// Package blocklist holds the addresses the edge refuses outright, and the
// strike record that decides who lands there.
//
// The rate limiter already sheds excess traffic with 429s, but it forgives
// instantly: an address that trips it a thousand times an hour costs the same
// as one that trips it once. That is fine for a noisy client and useless
// against a credential-stuffing run, which is happy to be throttled forever.
//
// This turns repetition into consequence. Trip the limiter enough times inside
// a window and the address stops being served at all, for a duration that
// doubles each time it comes back. Nothing here reads a log or shells out to
// another daemon -- the edge already sees every request, so it is the right
// place to make the decision, and it keeps orxies unprivileged.
//
// Blocks survive a restart. An attacker who only has to wait for a redeploy
// is not blocked, and a deploy is exactly when a site is most fragile.
package blocklist

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Entry is one blocked address.
type Entry struct {
	IP       string    `json:"ip"`
	Until    time.Time `json:"until"`
	Reason   string    `json:"reason"`
	Offenses int       `json:"offenses"` // how many times this address has been blocked
	Created  time.Time `json:"created"`
	Manual   bool      `json:"manual"` // added by an admin rather than by the limiter
}

// Active reports whether the block is still in force at t.
func (e Entry) Active(t time.Time) bool { return t.Before(e.Until) }

// Remaining is how much of the block is left, floored at zero.
func (e Entry) Remaining(t time.Time) time.Duration {
	if d := e.Until.Sub(t); d > 0 {
		return d
	}
	return 0
}

// Config tunes when the limiter's complaints become a block.
type Config struct {
	// Strikes inside Window before an address is blocked.
	Strikes int
	Window  time.Duration
	// First block length. Each subsequent offense doubles it, up to Max.
	Base time.Duration
	Max  time.Duration
	// Ceiling on remembered addresses, so a spoofed-source flood cannot
	// grow this map without bound.
	Capacity int
}

// DefaultConfig is deliberately forgiving for a human and unforgiving for a
// script: ten rejections in five minutes is far more than a person clicking
// refresh, and nothing a legitimate browser does on its own.
func DefaultConfig() Config {
	return Config{
		Strikes:  10,
		Window:   5 * time.Minute,
		Base:     15 * time.Minute,
		Max:      24 * time.Hour,
		Capacity: 10000,
	}
}

type strike struct {
	count int
	first time.Time
}

// List is a persistent set of blocked addresses. Safe for concurrent use.
type List struct {
	cfg  Config
	path string

	mu      sync.RWMutex
	entries map[string]Entry
	strikes map[string]strike

	// now is swappable so the tests do not have to sleep.
	now func() time.Time
}

// New loads the list at path, creating it if absent. A corrupt or unreadable
// file is not fatal: the edge must keep serving, so it starts empty and
// overwrites on the next change.
func New(path string, cfg Config) *List {
	l := &List{
		cfg:     cfg,
		path:    path,
		entries: map[string]Entry{},
		strikes: map[string]strike{},
		now:     time.Now,
	}
	l.load()
	return l
}

func (l *List) load() {
	b, err := os.ReadFile(l.path)
	if err != nil {
		return
	}
	var saved []Entry
	if err := json.Unmarshal(b, &saved); err != nil {
		return
	}
	now := l.now()
	for _, e := range saved {
		// Expired blocks are dropped on load, but the offense count is
		// kept so a returning attacker resumes the escalation rather
		// than starting again from fifteen minutes.
		if e.Active(now) {
			l.entries[e.IP] = e
		} else if e.Offenses > 0 {
			e.Until = time.Time{}
			l.entries[e.IP] = e
		}
	}
}

// Blocked reports whether ip is currently refused, and the entry if so.
func (l *List) Blocked(ip string) (Entry, bool) {
	l.mu.RLock()
	e, ok := l.entries[ip]
	l.mu.RUnlock()
	if !ok {
		return Entry{}, false
	}
	if !e.Active(l.now()) {
		return Entry{}, false
	}
	return e, true
}

// Strike records one rejection for ip and reports whether that tipped it into
// a block. Call it when the rate limiter refuses a request.
func (l *List) Strike(ip, reason string) (Entry, bool) {
	if ip == "" {
		return Entry{}, false
	}
	now := l.now()

	l.mu.Lock()
	defer l.mu.Unlock()

	if e, ok := l.entries[ip]; ok && e.Active(now) {
		return e, false // already blocked; nothing to escalate yet
	}

	s := l.strikes[ip]
	if s.count == 0 || now.Sub(s.first) > l.cfg.Window {
		s = strike{count: 0, first: now}
	}
	s.count++
	l.strikes[ip] = s

	if s.count < l.cfg.Strikes {
		return Entry{}, false
	}

	delete(l.strikes, ip)
	e := l.blockLocked(ip, reason, false, now)
	return e, true
}

// Block adds or extends a block. Duration zero means "use the escalating
// default for this address".
func (l *List) Block(ip, reason string, d time.Duration, manual bool) Entry {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.blockLocked(ip, reason, manual, now)
	if d > 0 {
		e.Until = now.Add(d)
		l.entries[ip] = e
		l.saveLocked()
	}
	return e
}

func (l *List) blockLocked(ip, reason string, manual bool, now time.Time) Entry {
	e := l.entries[ip]
	e.IP = ip
	e.Reason = reason
	e.Manual = manual
	e.Offenses++
	if e.Created.IsZero() {
		e.Created = now
	}

	// Double per offense, capped. A first-time tripwire costs fifteen
	// minutes; a persistent one ends up shut out for a day.
	d := l.cfg.Base
	for i := 1; i < e.Offenses && d < l.cfg.Max; i++ {
		d *= 2
	}
	if d > l.cfg.Max {
		d = l.cfg.Max
	}
	e.Until = now.Add(d)

	l.entries[ip] = e
	l.evictLocked(now)
	l.saveLocked()
	return e
}

// Unblock lifts a block immediately. Reports whether anything was lifted.
//
// The offense record goes too, deliberately. An admin unblocking an address is
// saying it was a false positive, and leaving the counter behind would mean the
// next honest mistake costs them twice as long.
func (l *List) Unblock(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.entries[ip]; !ok {
		return false
	}
	delete(l.entries, ip)
	delete(l.strikes, ip)
	l.saveLocked()
	return true
}

// All returns every entry, active first and soonest-to-expire first within
// that, then lapsed ones. Sorted so the page does not have to be.
func (l *List) All() []Entry {
	now := l.now()
	l.mu.RLock()
	out := make([]Entry, 0, len(l.entries))
	for _, e := range l.entries {
		out = append(out, e)
	}
	l.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		ai, aj := out[i].Active(now), out[j].Active(now)
		if ai != aj {
			return ai
		}
		if !out[i].Until.Equal(out[j].Until) {
			return out[i].Until.After(out[j].Until)
		}
		return out[i].IP < out[j].IP
	})
	return out
}

// ActiveCount is the number of addresses currently refused.
func (l *List) ActiveCount() int {
	now := l.now()
	l.mu.RLock()
	defer l.mu.RUnlock()
	n := 0
	for _, e := range l.entries {
		if e.Active(now) {
			n++
		}
	}
	return n
}

// Sweep drops lapsed entries that carry no history and stale strike counters.
// Cheap enough to call from the same ticker that refreshes the UI.
func (l *List) Sweep() {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	for ip, e := range l.entries {
		if !e.Active(now) && e.Offenses == 0 {
			delete(l.entries, ip)
		}
	}
	for ip, s := range l.strikes {
		if now.Sub(s.first) > l.cfg.Window {
			delete(l.strikes, ip)
		}
	}
}

// evictLocked keeps the map bounded. Lapsed entries go first, then the ones
// whose blocks expire soonest -- never an active block with a long tail, which
// is the entry actually doing work.
func (l *List) evictLocked(now time.Time) {
	if l.cfg.Capacity <= 0 || len(l.entries) <= l.cfg.Capacity {
		return
	}
	type kv struct {
		ip string
		e  Entry
	}
	all := make([]kv, 0, len(l.entries))
	for ip, e := range l.entries {
		all = append(all, kv{ip, e})
	}
	sort.Slice(all, func(i, j int) bool {
		ai, aj := all[i].e.Active(now), all[j].e.Active(now)
		if ai != aj {
			return !ai
		}
		return all[i].e.Until.Before(all[j].e.Until)
	})
	for i := 0; i < len(all)-l.cfg.Capacity; i++ {
		delete(l.entries, all[i].ip)
	}
}

// saveLocked writes the list atomically. Caller holds the write lock.
//
// A partially written blocklist that fails to parse would silently unblock
// everyone on the next restart, so the file is only ever swapped into place
// complete.
func (l *List) saveLocked() {
	if l.path == "" {
		return
	}
	out := make([]Entry, 0, len(l.entries))
	for _, e := range l.entries {
		out = append(out, e)
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return
	}
	tmp := l.path + ".tmp"
	if err := os.MkdirAll(filepath.Dir(l.path), 0o755); err != nil {
		return
	}
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, l.path)
}

// ValidIP reports whether s is an address this list can hold. The UI uses it
// to reject typos before they become entries nobody can find again.
func ValidIP(s string) bool { return net.ParseIP(s) != nil }
