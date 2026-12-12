// Package proxy is the byte-shoveler — the actual HTTP reverse-proxy
// layer that turns a Host header into an upstream request.
package proxy

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"path/filepath"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"orxies/internal/blocklist"
	"orxies/internal/config"
	"orxies/internal/metrics"
	"orxies/internal/security"
)

// commonExploitPattern matches request paths that are never legitimate
// on a Django/Node/etc backend — wordpress probes, .env scans, git
// metadata scans. Mirrors what NPM's "Block Common Exploits" toggle
// does, and what the original JOBAPP nginx config rejected.
var commonExploitPattern = regexp.MustCompile(
	`(?i)^/(wp-admin|wp-login\.php|wp-content|xmlrpc\.php|\.env|\.git|phpmyadmin|administrator|cgi-bin|server-status|owa/)`,
)

// scannerUA is a fast pre-filter for the dumb half of vulnerability
// scanners. Real attackers don't ID themselves, but this trims log
// noise meaningfully.
var scannerUA = regexp.MustCompile(`(?i)(sqlmap|nikto|nmap|masscan|acunetix|nessus|libwww-perl|whatweb|wpscan)`)

// siteRuntime is the per-site cached state derived from a Site config:
// the upstream pool, the rate limiter, the reverse-proxy handler.
// Rebuilt whenever the config reloads.
type siteRuntime struct {
	site    *config.Site
	pool    *Pool // nil for static sites
	limiter *Limiter
	rp      *httputil.ReverseProxy // nil for static sites
	static  http.Handler           // non-nil for static (Root) sites
	// headers is the baseline security set merged with the site's
	// custom_headers (site wins). Precomputed per reload, and applied
	// as ONE map so keys in both can't be emitted twice.
	headers map[string]string
}

// Router is the HTTP handler that fronts everything. It implements
// http.Handler.
type Router struct {
	store        *config.Store
	registry     *metrics.Registry
	trustHeaders bool
	// blocks is the persistent refusal list. Nil disables blocking
	// entirely, which is what the tests and a bare router get.
	blocks *blocklist.List
	transport    http.RoundTripper
	wwwDir       string // base dir for relative static-site roots

	mu       sync.RWMutex
	runtimes map[string]*siteRuntime // keyed by Domain
	// closed once the router is asked to stop accepting new requests.
	stopping atomic.Bool
}

// WithBlocklist attaches the refusal list. Separate from NewRouter so the
// existing call sites and tests keep working unchanged.
func (r *Router) WithBlocklist(l *blocklist.List) *Router {
	r.blocks = l
	return r
}

// NewRouter wires the router. `trustHeaders` controls whether
// X-Forwarded-* from the client request are trusted (for client-IP
// extraction). Set false unless orxies itself sits behind another
// trusted L7 proxy. `wwwDir` is the base directory that relative
// static-site roots resolve under.
func NewRouter(store *config.Store, reg *metrics.Registry, trustHeaders bool, wwwDir string) *Router {
	return &Router{
		store:        store,
		registry:     reg,
		trustHeaders: trustHeaders,
		transport:    newProxyTransport(),
		wwwDir:       wwwDir,
		runtimes:     map[string]*siteRuntime{},
	}
}

// effectiveRoot resolves a site's Root to an absolute path: absolute
// roots are used as-is, relative roots resolve under wwwDir.
func (r *Router) effectiveRoot(root string) string {
	if filepath.IsAbs(root) {
		return root
	}
	return filepath.Join(r.wwwDir, root)
}

// newProxyTransport returns a tuned http.Transport for upstream calls.
// Connection pooling is the main perf win — without it, every request
// would do a full TCP handshake to the upstream.
func newProxyTransport() *http.Transport {
	return &http.Transport{
		MaxIdleConns:          200,
		MaxIdleConnsPerHost:   50,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		DisableCompression:    false,
		ForceAttemptHTTP2:     true,
	}
}

// Reload rebuilds the per-site runtime cache from a fresh site list.
// Called after the config watcher reports a change.
func (r *Router) Reload(sites []*config.Site) {
	next := make(map[string]*siteRuntime, len(sites))
	for _, s := range sites {
		if !s.Enabled {
			continue
		}
		rt := &siteRuntime{site: s}
		// Baseline security headers + this site's overrides, computed
		// once per reload. buildReverseProxy reads it below, so this
		// must be set before that call.
		rt.headers = security.MergeEdgeHeaders(s.CustomHeaders)
		if s.Root != "" {
			// Static site — serve files, no upstream pool.
			rt.static = staticHandler(r.effectiveRoot(s.Root), s.SPA)
		} else {
			pool, err := NewPool(s.Upstreams)
			if err != nil {
				continue
			}
			rt.pool = pool
			rt.rp = r.buildReverseProxy(rt)
		}
		if s.RateLimit.Enabled {
			rt.limiter = NewLimiter(s.RateLimit.RPS, s.RateLimit.Burst).
				WithGlobal(s.RateLimit.GlobalRPS, s.RateLimit.GlobalBurst).
				WithMaxInFlight(s.RateLimit.MaxInFlight)
		}
		next[s.Domain] = rt
		for _, a := range s.Aliases {
			next[a] = rt
		}
	}
	r.mu.Lock()
	r.runtimes = next
	r.mu.Unlock()
}

// buildReverseProxy constructs a per-site httputil.ReverseProxy. The
// director rewrites the request to the next upstream from the pool;
// the same proxy object can be reused across requests safely.
func (r *Router) buildReverseProxy(rt *siteRuntime) *httputil.ReverseProxy {
	// Baseline security headers merged with the site's custom_headers —
	// one map, so a key present in both isn't emitted twice.
	custom := rt.headers
	rp := &httputil.ReverseProxy{
		// With more than one instance, a dial failure is retried on another
		// before it ever becomes a 502. Ejecting a dead upstream stops the
		// NEXT request hitting it; this stops the requests that discover it
		// is dead from failing at all, which is what makes a worker restart
		// invisible instead of a handful of errors.
		Transport: func() http.RoundTripper {
			if rt.pool == nil || rt.pool.Size() < 2 {
				return r.transport
			}
			return &retryTransport{base: r.transport, pool: rt.pool, attempts: 2}
		}(),
		Director: func(req *http.Request) {
			target := rt.pool.Next()
			if target == nil {
				return
			}
			req.URL.Scheme = target.Scheme
			req.URL.Host = target.Host
			if target.Path != "" && target.Path != "/" {
				req.URL.Path = singleJoin(target.Path, req.URL.Path)
			}
			// Forwarded headers. We replace, not append — the client
			// shouldn't be able to inject upstream-trusted values.
			req.Header.Set("X-Forwarded-Host", req.Host)
			req.Header.Set("X-Forwarded-Proto", schemeOf(req))
			req.Header.Set("X-Real-IP", ClientIP(req, r.trustHeaders))
		},
		ModifyResponse: func(resp *http.Response) error {
			// A response of any status proves the upstream is alive and
			// answering, which is the whole basis for passive health
			// checking: the traffic already flowing is the probe.
			if rt.pool != nil && resp.Request != nil && resp.Request.URL != nil {
				rt.pool.Succeed(resp.Request.URL.Host)
			}
			for k, v := range custom {
				resp.Header.Set(k, v)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, req *http.Request, err error) {
			// Director rewrote req.URL to the upstream it picked, so this
			// is the one that just failed. Recording it is what lets a
			// dead replica drop out of rotation instead of taking its
			// full share of traffic with it.
			if rt.pool != nil {
				rt.pool.Fail(req.URL.Host)
			}
			if errors.Is(err, context.Canceled) {
				return
			}
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
		},
	}
	return rp
}

func singleJoin(a, b string) string {
	switch {
	case a == "" || a == "/":
		return b
	case b == "" || b == "/":
		return a
	case a[len(a)-1] == '/' && b[0] == '/':
		return a + b[1:]
	case a[len(a)-1] != '/' && b[0] != '/':
		return a + "/" + b
	default:
		return a + b
	}
}

func schemeOf(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	if xf := r.Header.Get("X-Forwarded-Proto"); xf != "" {
		return xf
	}
	return "http"
}

// Stop tells the router to start refusing new requests with 503. Used
// during shutdown so in-flight requests can drain.
func (r *Router) Stop() { r.stopping.Store(true) }

// ServeHTTP — the hot path.
func (r *Router) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	start := time.Now()
	if r.stopping.Load() {
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return
	}

	site, ok := r.store.Lookup(req.Host)
	if !ok {
		http.Error(w, "No site configured for "+sanitizeHostForLog(req.Host), http.StatusNotFound)
		return
	}

	// HTTP→HTTPS redirect (only if the request came in on plain HTTP).
	if site.HTTPToHTTPS && req.TLS == nil {
		target := "https://" + req.Host + req.URL.RequestURI()
		http.Redirect(w, req, target, http.StatusMovedPermanently)
		return
	}

	// Scanner / exploit pre-filter.
	if site.BlockCommonExploits {
		if commonExploitPattern.MatchString(req.URL.Path) ||
			scannerUA.MatchString(req.UserAgent()) {
			// 444 isn't a real status — closing the conn would be nicer
			// but we can't from this layer without hijacking. 403 is the
			// closest standards-respecting response that doesn't leak signal.
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
	}

	r.mu.RLock()
	rt := r.runtimes[site.Domain]
	r.mu.RUnlock()
	if rt == nil {
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return
	}

	// Refusal comes before rate limiting on purpose. A blocked address
	// should cost us one map lookup, not a token-bucket update and a 429
	// body on every request it sends -- which, for something hammering the
	// login endpoint, is the difference between shedding load and serving it.
	if r.blocks != nil {
		ip := ClientIP(req, r.trustHeaders)
		if _, blocked := r.blocks.Blocked(ip); blocked {
			// 403, not 429: 429 invites a retry, and this address is not
			// being asked to slow down, it is being refused.
			http.Error(w, "Forbidden", http.StatusForbidden)
			r.recordMetric(site.Domain, http.StatusForbidden, 0, time.Since(start))
			return
		}
	}

	if rt.limiter != nil {
		ip := ClientIP(req, r.trustHeaders)
		if !rt.limiter.Allow(ip) {
			// Repetition is what earns a block. One rejection is a busy
			// client; ten in five minutes is a script that has not noticed.
			if r.blocks != nil {
				r.blocks.Strike(ip, "rate limit on "+site.Domain)
			}
			w.Header().Set("Retry-After", "10")
			http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
			r.recordMetric(site.Domain, http.StatusTooManyRequests, 0, time.Since(start))
			return
		}

		// Concurrency gate. Rate limits bound arrivals; this bounds how
		// many requests are in the upstream at once, which is the limit
		// that actually protects a worker pool. Shed with 503 (not 429)
		// because the site is temporarily at capacity rather than the
		// client being abusive.
		release, ok := rt.limiter.Acquire()
		if !ok {
			w.Header().Set("Retry-After", "5")
			http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
			r.recordMetric(site.Domain, http.StatusServiceUnavailable, 0, time.Since(start))
			return
		}
		defer release()
	}

	// HSTS is set here, not in the merged header map, because it depends
	// on the request arriving over TLS — which ModifyResponse can't see.
	if v := security.EdgeHSTS(req.TLS != nil); v != "" {
		w.Header().Set("Strict-Transport-Security", v)
	}

	cw := &countingWriter{ResponseWriter: w, status: http.StatusOK}
	if rt.static != nil {
		// Static sites never pass through ModifyResponse, so the
		// baseline set is applied directly here. Without this, static
		// sites would be the only ones serving no security headers.
		for k, v := range rt.headers {
			cw.Header().Set(k, v)
		}
		rt.static.ServeHTTP(cw, req)
	} else {
		rt.rp.ServeHTTP(cw, req)
	}
	r.recordMetric(site.Domain, cw.status, cw.bytes, time.Since(start))
}

func (r *Router) recordMetric(domain string, status int, bytes int64, latency time.Duration) {
	s := r.registry.SiteFor(domain)
	s.Record(metrics.Sample{Status: status, Bytes: bytes, Latency: latency})
}

// countingWriter snoops the status code and the number of bytes
// written so we can populate metrics after ReverseProxy returns. It
// implements http.Flusher and http.Hijacker passthrough so streaming /
// WebSocket upgrades still work.
type countingWriter struct {
	http.ResponseWriter
	status      int
	bytes       int64
	wroteHeader bool
}

func (c *countingWriter) WriteHeader(code int) {
	if !c.wroteHeader {
		c.status = code
		c.wroteHeader = true
	}
	c.ResponseWriter.WriteHeader(code)
}

func (c *countingWriter) Write(b []byte) (int, error) {
	if !c.wroteHeader {
		c.wroteHeader = true
	}
	n, err := c.ResponseWriter.Write(b)
	c.bytes += int64(n)
	return n, err
}

func (c *countingWriter) Flush() {
	if f, ok := c.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Hijack lets ReverseProxy take over the connection for a WebSocket /
// protocol upgrade; without it the upgrade returns 502. It passes through
// to the underlying ResponseWriter, which is a real http.Hijacker.
func (c *countingWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if hj, ok := c.ResponseWriter.(http.Hijacker); ok {
		return hj.Hijack()
	}
	return nil, nil, errors.New("underlying ResponseWriter is not a http.Hijacker")
}

// sanitizeHostForLog strips anything not [a-zA-Z0-9.:-] so a malicious
// Host header can't inject newlines into 404 bodies / logs.
func sanitizeHostForLog(host string) string {
	out := make([]byte, 0, len(host))
	for i := 0; i < len(host) && i < 253; i++ {
		c := host[i]
		switch {
		case c >= 'a' && c <= 'z',
			c >= 'A' && c <= 'Z',
			c >= '0' && c <= '9',
			c == '.' || c == ':' || c == '-':
			out = append(out, c)
		}
	}
	return string(out)
}
