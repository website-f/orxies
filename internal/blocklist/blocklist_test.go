package blocklist

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func fixed(t time.Time) func() time.Time { return func() time.Time { return t } }

func newAt(t *testing.T, now time.Time, cfg Config) *List {
	t.Helper()
	l := New(filepath.Join(t.TempDir(), "blocklist.json"), cfg)
	l.now = fixed(now)
	return l
}

func testCfg() Config {
	return Config{Strikes: 3, Window: time.Minute, Base: 10 * time.Minute, Max: time.Hour, Capacity: 100}
}

// The whole point: repetition, not a single rejection, is what blocks you.
func TestStrikesBelowThresholdDoNotBlock(t *testing.T) {
	now := time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC)
	l := newAt(t, now, testCfg())

	for i := 0; i < 2; i++ {
		if _, blocked := l.Strike("1.2.3.4", "rate limit"); blocked {
			t.Fatalf("blocked after %d strikes, threshold is 3", i+1)
		}
	}
	if _, ok := l.Blocked("1.2.3.4"); ok {
		t.Fatal("address blocked before reaching the threshold")
	}
}

func TestStrikeThresholdBlocks(t *testing.T) {
	now := time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC)
	l := newAt(t, now, testCfg())

	var e Entry
	var blocked bool
	for i := 0; i < 3; i++ {
		e, blocked = l.Strike("1.2.3.4", "rate limit")
	}
	if !blocked {
		t.Fatal("third strike did not block")
	}
	if got := e.Until.Sub(now); got != 10*time.Minute {
		t.Fatalf("first block ran %s, want the 10m base", got)
	}
	if _, ok := l.Blocked("1.2.3.4"); !ok {
		t.Fatal("Blocked() disagrees with Strike()")
	}
}

// Strikes must age out, or an address that trips the limiter once a day for a
// week ends up blocked for no reason.
func TestStrikesExpireOutsideWindow(t *testing.T) {
	now := time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC)
	l := newAt(t, now, testCfg())

	l.Strike("1.2.3.4", "rate limit")
	l.Strike("1.2.3.4", "rate limit")

	l.now = fixed(now.Add(2 * time.Minute)) // window is 1m
	if _, blocked := l.Strike("1.2.3.4", "rate limit"); blocked {
		t.Fatal("stale strikes still counted toward a block")
	}
}

func TestRepeatOffenderEscalates(t *testing.T) {
	now := time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC)
	l := newAt(t, now, testCfg())

	first := l.Block("1.2.3.4", "rate limit", 0, false)
	if got := first.Until.Sub(now); got != 10*time.Minute {
		t.Fatalf("first offense %s, want 10m", got)
	}
	second := l.Block("1.2.3.4", "rate limit", 0, false)
	if got := second.Until.Sub(now); got != 20*time.Minute {
		t.Fatalf("second offense %s, want 20m", got)
	}
	third := l.Block("1.2.3.4", "rate limit", 0, false)
	if got := third.Until.Sub(now); got != 40*time.Minute {
		t.Fatalf("third offense %s, want 40m", got)
	}
	// Fourth would be 80m, above the 1h ceiling.
	fourth := l.Block("1.2.3.4", "rate limit", 0, false)
	if got := fourth.Until.Sub(now); got != time.Hour {
		t.Fatalf("fourth offense %s, want the 1h cap", got)
	}
}

func TestUnblockClearsHistory(t *testing.T) {
	now := time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC)
	l := newAt(t, now, testCfg())

	l.Block("1.2.3.4", "rate limit", 0, false)
	l.Block("1.2.3.4", "rate limit", 0, false) // now on a 20m escalation

	if !l.Unblock("1.2.3.4") {
		t.Fatal("Unblock reported nothing to lift")
	}
	if _, ok := l.Blocked("1.2.3.4"); ok {
		t.Fatal("still blocked after Unblock")
	}
	// An admin unblocking means "that was wrong", so the next block must
	// start from the base again rather than from where the escalation was.
	again := l.Block("1.2.3.4", "rate limit", 0, false)
	if got := again.Until.Sub(now); got != 10*time.Minute {
		t.Fatalf("after unblock the escalation resumed at %s, want the 10m base", got)
	}
}

func TestUnblockUnknownIsHarmless(t *testing.T) {
	l := newAt(t, time.Now(), testCfg())
	if l.Unblock("9.9.9.9") {
		t.Fatal("Unblock claimed to lift a block that never existed")
	}
}

func TestBlockExpires(t *testing.T) {
	now := time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC)
	l := newAt(t, now, testCfg())
	l.Block("1.2.3.4", "rate limit", time.Minute, false)

	if _, ok := l.Blocked("1.2.3.4"); !ok {
		t.Fatal("not blocked immediately after Block")
	}
	l.now = fixed(now.Add(90 * time.Second))
	if _, ok := l.Blocked("1.2.3.4"); ok {
		t.Fatal("block outlived its expiry")
	}
}

// A block that a redeploy clears is not a block: that is when an attacker is
// most likely to be hammering the site.
func TestBlocksSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "blocklist.json")
	now := time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC)

	l := New(path, testCfg())
	l.now = fixed(now)
	l.Block("1.2.3.4", "rate limit", time.Hour, false)

	reopened := New(path, testCfg())
	reopened.now = fixed(now.Add(time.Minute))
	if _, ok := reopened.Blocked("1.2.3.4"); !ok {
		t.Fatal("block did not survive a reload")
	}
}

// Expired blocks should not reappear, but the offense count must persist so a
// returning attacker resumes escalating.
func TestExpiredBlockKeepsOffenseHistory(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "blocklist.json")
	now := time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC)

	l := New(path, testCfg())
	l.now = fixed(now)
	l.Block("1.2.3.4", "rate limit", time.Minute, false)

	reopened := New(path, testCfg())
	reopened.now = fixed(now.Add(time.Hour)) // long after it lapsed
	if _, ok := reopened.Blocked("1.2.3.4"); ok {
		t.Fatal("a lapsed block came back as active")
	}
	next := reopened.Block("1.2.3.4", "rate limit", 0, false)
	if got := next.Until.Sub(reopened.now()); got != 20*time.Minute {
		t.Fatalf("re-offense ran %s, want 20m (escalation remembered)", got)
	}
}

func TestAllOrdersActiveFirst(t *testing.T) {
	now := time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC)
	l := newAt(t, now, testCfg())

	l.Block("1.1.1.1", "old", time.Minute, false)
	l.Block("2.2.2.2", "long", 2*time.Hour, false)
	l.now = fixed(now.Add(30 * time.Minute)) // 1.1.1.1 has lapsed

	all := l.All()
	if len(all) != 2 {
		t.Fatalf("got %d entries, want 2", len(all))
	}
	if all[0].IP != "2.2.2.2" {
		t.Fatalf("active entry is not first: %v", all[0].IP)
	}
}

func TestActiveCountIgnoresLapsed(t *testing.T) {
	now := time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC)
	l := newAt(t, now, testCfg())
	l.Block("1.1.1.1", "x", time.Minute, false)
	l.Block("2.2.2.2", "y", time.Hour, false)

	l.now = fixed(now.Add(30 * time.Minute))
	if got := l.ActiveCount(); got != 1 {
		t.Fatalf("ActiveCount = %d, want 1", got)
	}
}

func TestCapacityEvictsLapsedFirst(t *testing.T) {
	now := time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC)
	cfg := testCfg()
	cfg.Capacity = 2
	l := newAt(t, now, cfg)

	l.Block("1.1.1.1", "lapsed", time.Minute, false)
	l.now = fixed(now.Add(10 * time.Minute))
	l.Block("2.2.2.2", "active", time.Hour, false)
	l.Block("3.3.3.3", "active", time.Hour, false)

	if _, ok := l.Blocked("2.2.2.2"); !ok {
		t.Fatal("an active block was evicted while a lapsed one survived")
	}
	if _, ok := l.Blocked("3.3.3.3"); !ok {
		t.Fatal("the newest active block was evicted")
	}
}

func TestValidIP(t *testing.T) {
	for _, ok := range []string{"1.2.3.4", "::1", "2001:db8::1"} {
		if !ValidIP(ok) {
			t.Errorf("ValidIP(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", "not-an-ip", "1.2.3", "1.2.3.4/24", "example.com"} {
		if ValidIP(bad) {
			t.Errorf("ValidIP(%q) = true", bad)
		}
	}
}

func TestCorruptFileDoesNotStopTheEdge(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "blocklist.json")
	if err := writeFile(path, "{not json"); err != nil {
		t.Fatal(err)
	}
	l := New(path, testCfg()) // must not panic
	if n := len(l.All()); n != 0 {
		t.Fatalf("got %d entries from a corrupt file, want 0", n)
	}
	// And it must still be usable.
	l.Block("1.2.3.4", "x", time.Minute, false)
	if _, ok := l.Blocked("1.2.3.4"); !ok {
		t.Fatal("list unusable after loading a corrupt file")
	}
}

func writeFile(path, content string) error {
	return os.WriteFile(path, []byte(content), 0o600)
}
