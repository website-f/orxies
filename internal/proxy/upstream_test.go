package proxy

import (
	"testing"
	"time"
)

func poolAt(t *testing.T, now time.Time, ups ...string) *Pool {
	t.Helper()
	p, err := NewPool(ups)
	if err != nil {
		t.Fatal(err)
	}
	p.now = func() time.Time { return now }
	return p
}

func TestRoundRobinAcrossHealthyUpstreams(t *testing.T) {
	p := poolAt(t, time.Now(), "127.0.0.1:1", "127.0.0.1:2")
	seen := map[string]int{}
	for i := 0; i < 10; i++ {
		seen[p.Next().Host]++
	}
	if seen["127.0.0.1:1"] != 5 || seen["127.0.0.1:2"] != 5 {
		t.Fatalf("uneven distribution: %v", seen)
	}
}

// The reason this exists: a dead replica must stop getting traffic.
func TestDeadUpstreamIsEjected(t *testing.T) {
	now := time.Now()
	p := poolAt(t, now, "127.0.0.1:1", "127.0.0.1:2")

	for i := 0; i < 3; i++ { // failuresToEject
		p.Fail("127.0.0.1:2")
	}
	if p.Healthy("127.0.0.1:2") {
		t.Fatal("upstream still healthy after 3 consecutive failures")
	}

	for i := 0; i < 10; i++ {
		if got := p.Next().Host; got == "127.0.0.1:2" {
			t.Fatalf("ejected upstream still served traffic on iteration %d", i)
		}
	}
	if n := p.HealthyCount(); n != 1 {
		t.Fatalf("HealthyCount = %d, want 1", n)
	}
}

// One blip during a deploy must not eject a healthy worker.
func TestSingleFailureDoesNotEject(t *testing.T) {
	p := poolAt(t, time.Now(), "127.0.0.1:1", "127.0.0.1:2")
	p.Fail("127.0.0.1:2")
	if !p.Healthy("127.0.0.1:2") {
		t.Fatal("one failure ejected an upstream")
	}
}

func TestSuccessResetsFailureRun(t *testing.T) {
	p := poolAt(t, time.Now(), "127.0.0.1:1", "127.0.0.1:2")
	p.Fail("127.0.0.1:2")
	p.Fail("127.0.0.1:2")
	p.Succeed("127.0.0.1:2") // recovered
	p.Fail("127.0.0.1:2")
	if !p.Healthy("127.0.0.1:2") {
		t.Fatal("failures either side of a success were treated as consecutive")
	}
}

func TestEjectedUpstreamReturnsAfterCooldown(t *testing.T) {
	now := time.Now()
	p := poolAt(t, now, "127.0.0.1:1", "127.0.0.1:2")
	for i := 0; i < 3; i++ {
		p.Fail("127.0.0.1:2")
	}
	if p.Healthy("127.0.0.1:2") {
		t.Fatal("not ejected")
	}
	p.now = func() time.Time { return now.Add(11 * time.Second) } // cooldown is 10s
	if !p.Healthy("127.0.0.1:2") {
		t.Fatal("upstream never came back after the cooldown")
	}
}

// Failing closed would turn a shared cause -- a database blip, a deploy --
// into a guaranteed outage. Trying is strictly better than a certain 502.
func TestAllDownStillServes(t *testing.T) {
	now := time.Now()
	p := poolAt(t, now, "127.0.0.1:1", "127.0.0.1:2")
	for _, h := range []string{"127.0.0.1:1", "127.0.0.1:2"} {
		for i := 0; i < 3; i++ {
			p.Fail(h)
		}
	}
	if p.HealthyCount() != 0 {
		t.Fatal("expected every upstream ejected")
	}
	if got := p.Next(); got == nil {
		t.Fatal("pool refused to serve anything with all upstreams down")
	}
}

// With one upstream there is nothing to fail over to, so health tracking must
// never take the only worker out of rotation.
func TestSingleUpstreamAlwaysServed(t *testing.T) {
	p := poolAt(t, time.Now(), "127.0.0.1:1")
	for i := 0; i < 10; i++ {
		p.Fail("127.0.0.1:1")
	}
	if got := p.Next(); got == nil || got.Host != "127.0.0.1:1" {
		t.Fatalf("sole upstream was ejected: %v", got)
	}
}

func TestEmptyPoolReturnsNil(t *testing.T) {
	p := poolAt(t, time.Now())
	if p.Next() != nil {
		t.Fatal("empty pool returned an upstream")
	}
}

func TestBareHostPortGetsHTTPScheme(t *testing.T) {
	p := poolAt(t, time.Now(), "127.0.0.1:8501")
	u := p.Next()
	if u.Scheme != "http" || u.Host != "127.0.0.1:8501" {
		t.Fatalf("parsed as %s://%s, want http://127.0.0.1:8501", u.Scheme, u.Host)
	}
}

func TestFailAndSucceedIgnoreEmptyHost(t *testing.T) {
	p := poolAt(t, time.Now(), "127.0.0.1:1")
	p.Fail("")    // must not panic or create an entry
	p.Succeed("") // ditto
	if n := p.HealthyCount(); n != 1 {
		t.Fatalf("HealthyCount = %d, want 1", n)
	}
}
