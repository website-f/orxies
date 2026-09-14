package proxy

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"orxies/internal/blocklist"
	"orxies/internal/config"
	"orxies/internal/metrics"
)

// staticSite serves a directory, which keeps these tests free of an upstream.
func blockTestRouter(t *testing.T, l *blocklist.List) *Router {
	t.Helper()
	www := t.TempDir()
	if err := os.MkdirAll(filepath.Join(www, "site"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(www, "site", "index.html"), []byte("served"), 0o644); err != nil {
		t.Fatal(err)
	}
	store := config.NewStore()
	site := &config.Site{Domain: "example.test", Root: "site", Enabled: true}
	// The router resolves the site from the store, so Reload alone is not
	// enough -- without this every request 404s.
	store.Replace([]*config.Site{site})
	r := NewRouter(store, metrics.NewRegistry(), false, www).WithBlocklist(l)
	r.Reload([]*config.Site{site})
	return r
}

func blockTestList(t *testing.T) *blocklist.List {
	t.Helper()
	return blocklist.New(filepath.Join(t.TempDir(), "b.json"), blocklist.DefaultConfig())
}

func get(r *Router, ip string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	req.Host = "example.test"
	req.RemoteAddr = ip + ":50000"
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestUnblockedAddressIsServed(t *testing.T) {
	r := blockTestRouter(t, blockTestList(t))
	if got := get(r, "1.2.3.4").Code; got != http.StatusOK {
		t.Fatalf("status %d, want 200 for an address that is not blocked", got)
	}
}

// The point of the whole feature: a blocked address gets nothing.
func TestBlockedAddressIsRefused(t *testing.T) {
	l := blockTestList(t)
	r := blockTestRouter(t, l)

	l.Block("1.2.3.4", "manual", time.Hour, true)

	w := get(r, "1.2.3.4")
	if w.Code != http.StatusForbidden {
		t.Fatalf("status %d, want 403 for a blocked address", w.Code)
	}
	// 429 would invite a retry. This address is not being asked to slow
	// down, it is being refused.
	if w.Code == http.StatusTooManyRequests {
		t.Error("blocked address got 429, which invites a retry")
	}
}

// One blocked address must not take out everyone else.
func TestBlockIsPerAddress(t *testing.T) {
	l := blockTestList(t)
	r := blockTestRouter(t, l)
	l.Block("1.2.3.4", "manual", time.Hour, true)

	if got := get(r, "5.6.7.8").Code; got != http.StatusOK {
		t.Fatalf("status %d for an unrelated address, want 200", got)
	}
}

func TestUnblockRestoresService(t *testing.T) {
	l := blockTestList(t)
	r := blockTestRouter(t, l)

	l.Block("1.2.3.4", "manual", time.Hour, true)
	if get(r, "1.2.3.4").Code != http.StatusForbidden {
		t.Fatal("precondition failed: address was not blocked")
	}

	l.Unblock("1.2.3.4")
	if got := get(r, "1.2.3.4").Code; got != http.StatusOK {
		t.Fatalf("status %d after unblock, want 200 -- the admin escape hatch is broken", got)
	}
}

// A router with no blocklist attached must behave exactly as before.
func TestNilBlocklistServesEverything(t *testing.T) {
	r := blockTestRouter(t, nil)
	if got := get(r, "1.2.3.4").Code; got != http.StatusOK {
		t.Fatalf("status %d with no blocklist, want 200", got)
	}
}

// An expired block must stop refusing without anything having to sweep it.
func TestExpiredBlockStopsRefusing(t *testing.T) {
	l := blockTestList(t)
	r := blockTestRouter(t, l)

	l.Block("1.2.3.4", "manual", 10*time.Millisecond, true)
	if get(r, "1.2.3.4").Code != http.StatusForbidden {
		t.Fatal("precondition failed: address was not blocked")
	}
	time.Sleep(30 * time.Millisecond)
	if got := get(r, "1.2.3.4").Code; got != http.StatusOK {
		t.Fatalf("status %d after the block lapsed, want 200", got)
	}
}
