package proxy

import (
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
	"testing"
)

// fakeTransport fails for the hosts named in fail, and records every host it
// was asked for.
type fakeTransport struct {
	fail  map[string]error
	calls []string
}

func (f *fakeTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	f.calls = append(f.calls, r.URL.Host)
	if err, bad := f.fail[r.URL.Host]; bad {
		return nil, err
	}
	return &http.Response{
		StatusCode: 200,
		Body:       io.NopCloser(strings.NewReader("ok")),
		Request:    r,
	}, nil
}

func dialRefused() error {
	return &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
}

func retryPool(t *testing.T, ups ...string) *Pool {
	t.Helper()
	p, err := NewPool(ups)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// The whole reason this exists: a restarting worker must not produce 502s.
func TestRetriesOntoTheHealthyUpstream(t *testing.T) {
	pool := retryPool(t, "127.0.0.1:1", "127.0.0.1:2")
	ft := &fakeTransport{fail: map[string]error{"127.0.0.1:1": dialRefused()}}
	rt := &retryTransport{base: ft, pool: pool, attempts: 2}

	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:1/", nil)
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("request failed despite a healthy upstream being available: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status %d, want 200", resp.StatusCode)
	}
	if len(ft.calls) != 2 || ft.calls[1] != "127.0.0.1:2" {
		t.Fatalf("calls %v, want a retry onto 127.0.0.1:2", ft.calls)
	}
}

// A POST is safe to replay ONLY because the dial failed, so nothing reached
// the server. This is the case that matters most: a checkout 502 is what
// people actually notice.
func TestRetriesPostWhenDialFailed(t *testing.T) {
	pool := retryPool(t, "127.0.0.1:1", "127.0.0.1:2")
	ft := &fakeTransport{fail: map[string]error{"127.0.0.1:1": dialRefused()}}
	rt := &retryTransport{base: ft, pool: pool, attempts: 2}

	req, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1:1/checkout",
		strings.NewReader("amount=100"))
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("POST not retried after a dial failure: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status %d, want 200", resp.StatusCode)
	}
}

// Past the dial, the request may already have been processed. Replaying it
// could take payment twice, so it must not be retried.
func TestDoesNotRetryAfterBytesMayHaveBeenSent(t *testing.T) {
	pool := retryPool(t, "127.0.0.1:1", "127.0.0.1:2")
	readErr := &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")}
	ft := &fakeTransport{fail: map[string]error{"127.0.0.1:1": readErr}}
	rt := &retryTransport{base: ft, pool: pool, attempts: 2}

	req, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1:1/checkout",
		strings.NewReader("amount=100"))
	if _, err := rt.RoundTrip(req); err == nil {
		t.Fatal("a mid-request failure was retried -- that risks double submission")
	}
	if len(ft.calls) != 1 {
		t.Fatalf("calls %v, want exactly one attempt", ft.calls)
	}
}

func TestGivesUpWhenEveryUpstreamRefuses(t *testing.T) {
	pool := retryPool(t, "127.0.0.1:1", "127.0.0.1:2")
	ft := &fakeTransport{fail: map[string]error{
		"127.0.0.1:1": dialRefused(),
		"127.0.0.1:2": dialRefused(),
	}}
	rt := &retryTransport{base: ft, pool: pool, attempts: 2}

	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:1/", nil)
	if _, err := rt.RoundTrip(req); err == nil {
		t.Fatal("reported success with every upstream down")
	}
	if len(ft.calls) > 2 {
		t.Fatalf("calls %v, want at most one retry", ft.calls)
	}
}

func TestSuccessIsNotRetried(t *testing.T) {
	pool := retryPool(t, "127.0.0.1:1", "127.0.0.1:2")
	ft := &fakeTransport{fail: map[string]error{}}
	rt := &retryTransport{base: ft, pool: pool, attempts: 2}

	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:1/", nil)
	if _, err := rt.RoundTrip(req); err != nil {
		t.Fatal(err)
	}
	if len(ft.calls) != 1 {
		t.Fatalf("calls %v, want exactly one", ft.calls)
	}
}

// A single upstream has nowhere to retry to; it must fail rather than loop.
func TestSingleUpstreamDoesNotLoop(t *testing.T) {
	pool := retryPool(t, "127.0.0.1:1")
	ft := &fakeTransport{fail: map[string]error{"127.0.0.1:1": dialRefused()}}
	rt := &retryTransport{base: ft, pool: pool, attempts: 3}

	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:1/", nil)
	if _, err := rt.RoundTrip(req); err == nil {
		t.Fatal("reported success with the only upstream down")
	}
	if len(ft.calls) != 1 {
		t.Fatalf("calls %v, want exactly one -- there is nowhere to retry", ft.calls)
	}
}

func TestIsUnreachable(t *testing.T) {
	yes := []error{
		&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED},
		syscall.ECONNREFUSED,
		syscall.EHOSTUNREACH,
	}
	for _, e := range yes {
		if !isUnreachable(e) {
			t.Errorf("isUnreachable(%v) = false, want true", e)
		}
	}
	no := []error{
		&net.OpError{Op: "read", Err: errors.New("reset")},
		&net.OpError{Op: "write", Err: errors.New("broken pipe")},
		errors.New("context deadline exceeded"),
	}
	for _, e := range no {
		if isUnreachable(e) {
			t.Errorf("isUnreachable(%v) = true, want false", e)
		}
	}
}
