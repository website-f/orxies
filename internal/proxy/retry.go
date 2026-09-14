package proxy

import (
	"errors"
	"net"
	"net/http"
	"syscall"
)

// retryTransport sends a request to another upstream when the first one could
// not be reached at all.
//
// Ejecting a dead upstream stops the NEXT request going to it, but the
// requests that discover it is dead still fail. With two instances and a
// three-failure threshold that is a handful of 502s every time a worker
// restarts -- which, since restarts are exactly what replicas exist to
// survive, defeats the point.
//
// Retrying is only safe because of what is being retried: a dial failure means
// the connection was never established, so the request did not reach the
// server and cannot have had an effect. That holds for POST as much as GET,
// which matters -- a checkout that 502s because a worker restarted is the
// failure people actually notice.
//
// Anything past the dial is not retried. Once bytes are on the wire the
// request may well have been processed, and replaying it could take payment
// twice.
type retryTransport struct {
	base     http.RoundTripper
	pool     *Pool
	attempts int
}

func (t *retryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	attempts := t.attempts
	if attempts < 1 {
		attempts = 1
	}

	var lastErr error
	for i := 0; i < attempts; i++ {
		resp, err := t.base.RoundTrip(req)
		if err == nil {
			if t.pool != nil {
				t.pool.Succeed(req.URL.Host)
			}
			return resp, nil
		}
		lastErr = err
		if t.pool != nil {
			t.pool.Fail(req.URL.Host)
		}

		if i == attempts-1 || !isUnreachable(err) {
			break
		}
		// A body that cannot be rewound cannot be replayed.
		if req.Body != nil && req.GetBody == nil {
			break
		}
		next := t.pool.NextExcept(req.URL.Host)
		if next == nil {
			break // nowhere else to go
		}
		if req.GetBody != nil {
			body, err := req.GetBody()
			if err != nil {
				break
			}
			req.Body = body
		}
		req.URL.Scheme = next.Scheme
		req.URL.Host = next.Host
	}
	return nil, lastErr
}

// isUnreachable reports whether the error means we never got a connection --
// the only case where replaying is guaranteed to be free of side effects.
func isUnreachable(err error) bool {
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETUNREACH) {
		return true
	}
	var oe *net.OpError
	if errors.As(err, &oe) {
		// "dial" is the connect phase. A failure while reading or writing
		// means bytes may already have been delivered and acted on.
		return oe.Op == "dial"
	}
	return false
}
