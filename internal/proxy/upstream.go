package proxy

import (
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Pool holds the upstreams for a site and round-robins across them.
//
// It used to round-robin blindly, on the reasoning that a health checker per
// site was not worth the complexity at this scale. That reasoning holds right
// up until there is more than one replica -- at which point a dead one keeps
// receiving its full share, so half of all requests fail and stay failing.
// A pool that cannot skip a dead member turns a crashed worker into an outage
// instead of a non-event, and makes zero-downtime deploys impossible.
//
// The health tracking here is passive: it learns from the traffic already
// flowing rather than running a prober. A few consecutive transport failures
// take an upstream out of rotation for a cooldown, after which one request is
// allowed through to see whether it recovered. Nothing polls, nothing keeps a
// goroutine alive per site.
type Pool struct {
	upstreams []*url.URL
	next      atomic.Uint64

	// failuresToEject is how many consecutive transport errors take an
	// upstream out. One is too eager -- a single dropped connection during
	// a deploy would eject a healthy worker.
	failuresToEject int
	cooldown        time.Duration

	mu     sync.Mutex
	health map[string]*upstreamHealth

	now func() time.Time
}

type upstreamHealth struct {
	consecutiveFails int
	downUntil        time.Time
	// probing marks the single request let through after a cooldown, so a
	// burst of traffic does not all pile onto an upstream that may still
	// be dead.
	probing bool
}

// NewPool parses each upstream string into a *url.URL. Bare host:port is
// treated as http:// for ergonomics.
func NewPool(upstreams []string) (*Pool, error) {
	urls := make([]*url.URL, 0, len(upstreams))
	for _, raw := range upstreams {
		u, err := parseUpstream(raw)
		if err != nil {
			return nil, err
		}
		urls = append(urls, u)
	}
	return &Pool{
		upstreams:       urls,
		failuresToEject: 3,
		cooldown:        10 * time.Second,
		health:          map[string]*upstreamHealth{},
		now:             time.Now,
	}, nil
}

func parseUpstream(raw string) (*url.URL, error) {
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	return url.Parse(raw)
}

// Next picks the next healthy upstream. Caller must not mutate the result.
//
// If every upstream is ejected it returns one anyway. Refusing to serve when
// the health data says everything is dead is the wrong call: the data is
// inferred from failures that may have had a common cause (a database blip,
// a deploy), and trying is strictly better than a guaranteed 502.
func (p *Pool) Next() *url.URL {
	if len(p.upstreams) == 0 {
		return nil
	}
	if len(p.upstreams) == 1 {
		return p.upstreams[0] // nothing to choose between
	}

	now := p.now()
	start := p.next.Add(1) - 1

	p.mu.Lock()
	defer p.mu.Unlock()
	for i := 0; i < len(p.upstreams); i++ {
		u := p.upstreams[(start+uint64(i))%uint64(len(p.upstreams))]
		h := p.health[u.Host]
		if h == nil || now.After(h.downUntil) {
			if h != nil && h.downUntil.After(time.Time{}) && !h.probing {
				// Cooldown has elapsed: let exactly one request test it.
				h.probing = true
			}
			return u
		}
	}
	// Everything is ejected. Serve the round-robin pick anyway.
	return p.upstreams[start%uint64(len(p.upstreams))]
}

// Fail records a transport error against an upstream, ejecting it once the
// failures are consecutive enough to look like more than a blip.
func (p *Pool) Fail(host string) {
	if host == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	h := p.health[host]
	if h == nil {
		h = &upstreamHealth{}
		p.health[host] = h
	}
	h.consecutiveFails++
	h.probing = false
	if h.consecutiveFails >= p.failuresToEject {
		h.downUntil = p.now().Add(p.cooldown)
	}
}

// Succeed clears an upstream's failure record. Any successful response is
// proof it is alive, which is why this is called on the response path rather
// than by a prober.
func (p *Pool) Succeed(host string) {
	if host == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if h := p.health[host]; h != nil {
		h.consecutiveFails = 0
		h.downUntil = time.Time{}
		h.probing = false
	}
}

// Healthy reports whether an upstream is currently in rotation.
func (p *Pool) Healthy(host string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	h := p.health[host]
	return h == nil || p.now().After(h.downUntil)
}

// HealthyCount is how many upstreams are in rotation right now.
func (p *Pool) HealthyCount() int {
	now := p.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, u := range p.upstreams {
		if h := p.health[u.Host]; h == nil || now.After(h.downUntil) {
			n++
		}
	}
	return n
}

// Size returns the count of upstreams in this pool.
func (p *Pool) Size() int { return len(p.upstreams) }

// NextExcept picks a healthy upstream that is NOT the given host.
//
// Plain Next() is round-robin and will happily hand back the upstream that
// just failed, which makes a retry pointless. Returns nil when there is
// nothing else to try.
func (p *Pool) NextExcept(host string) *url.URL {
	if len(p.upstreams) < 2 {
		return nil
	}
	now := p.now()
	start := p.next.Add(1) - 1

	p.mu.Lock()
	defer p.mu.Unlock()

	// Prefer one that is both healthy and different.
	for i := 0; i < len(p.upstreams); i++ {
		u := p.upstreams[(start+uint64(i))%uint64(len(p.upstreams))]
		if u.Host == host {
			continue
		}
		if h := p.health[u.Host]; h == nil || now.After(h.downUntil) {
			return u
		}
	}
	// Nothing healthy left. Any different upstream still beats retrying the
	// one that just refused the connection.
	for i := 0; i < len(p.upstreams); i++ {
		u := p.upstreams[(start+uint64(i))%uint64(len(p.upstreams))]
		if u.Host != host {
			return u
		}
	}
	return nil
}
