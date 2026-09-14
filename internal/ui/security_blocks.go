package ui

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"orxies/internal/blocklist"
)

// secBlockRow is one refused address, display-ready.
type secBlockRow struct {
	IP       string
	Reason   string
	Expires  string
	Remain   string
	Offenses string
	Source   string // "manual" or "automatic"
	Active   bool
	Repeat   bool // blocked before, so escalating
}

// pager is one panel's paging state. Templates only read it.
//
// Every long panel on this page used to render every row it had, which is why
// the page grew to the point of being unreadable: a busy night could put
// several hundred rows in a single card. Paging keeps each card a fixed,
// scannable size without hiding anything -- the rows are still all reachable.
type pager struct {
	Key     string
	Page    int
	Pages   int
	Total   int
	From    int // 1-based index of the first row shown
	To      int
	HasPrev bool
	HasNext bool
	PrevURL string
	NextURL string
	Shown   int
}

const secPageSize = 15

// paginate slices one panel and builds the links to move through it. The
// returned indices are safe to use directly on the slice.
func paginate(total, page int, base url.Values, key string) (pager, int, int) {
	if page < 1 {
		page = 1
	}
	pages := (total + secPageSize - 1) / secPageSize
	if pages < 1 {
		pages = 1
	}
	if page > pages {
		page = pages
	}
	lo := (page - 1) * secPageSize
	hi := lo + secPageSize
	if lo > total {
		lo = total
	}
	if hi > total {
		hi = total
	}

	link := func(p int) string {
		v := url.Values{}
		for k, vs := range base {
			// Carry the other panels' pages so moving one does not reset
			// the rest of the page.
			if k != key && len(vs) > 0 {
				v.Set(k, vs[0])
			}
		}
		if p > 1 {
			v.Set(key, strconv.Itoa(p))
		}
		if len(v) == 0 {
			return "/security"
		}
		return "/security?" + v.Encode()
	}

	pg := pager{
		Key: key, Page: page, Pages: pages, Total: total,
		From: lo + 1, To: hi, Shown: hi - lo,
		HasPrev: page > 1, HasNext: page < pages,
	}
	if pg.Total == 0 {
		pg.From = 0
	}
	if pg.HasPrev {
		pg.PrevURL = link(page - 1)
	}
	if pg.HasNext {
		pg.NextURL = link(page + 1)
	}
	return pg, lo, hi
}

// pageParam reads one panel's requested page from the query string.
func pageParam(q url.Values, key string) int {
	n, err := strconv.Atoi(q.Get(key))
	if err != nil || n < 1 {
		return 1
	}
	// A page number far past the end is a typo or a crawler; clamp rather
	// than allocate for it.
	if n > 100000 {
		n = 100000
	}
	return n
}

func (s *Server) blockRows() []secBlockRow {
	if s.Blocks == nil {
		return nil
	}
	now := time.Now()
	all := s.Blocks.All()
	out := make([]secBlockRow, 0, len(all))
	for _, e := range all {
		src := "automatic"
		if e.Manual {
			src = "manual"
		}
		r := secBlockRow{
			IP:       e.IP,
			Reason:   e.Reason,
			Offenses: strconv.Itoa(e.Offenses),
			Source:   src,
			Active:   e.Active(now),
			Repeat:   e.Offenses > 1,
		}
		if r.Active {
			r.Expires = e.Until.Local().Format(secTimeFmt)
			r.Remain = shortDuration(e.Remaining(now))
		} else {
			r.Expires = "lapsed"
			r.Remain = "—"
		}
		out = append(out, r)
	}
	return out
}

// shortDuration renders a block's remaining time the way someone reading an
// incident wants it: "4h 12m", not "4h12m3.002s".
func shortDuration(d time.Duration) string {
	if d <= 0 {
		return "0m"
	}
	// Check sub-minute BEFORE rounding: Round(time.Minute) turns 30s into
	// 1m, which would report a block as having a minute left when it is
	// seconds from lapsing.
	if d < time.Minute {
		return "<1m"
	}
	d = d.Round(time.Minute)
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	if h > 0 {
		return fmt.Sprintf("%dh %dm", h, m)
	}
	return fmt.Sprintf("%dm", m)
}

// handleUnblock lifts a block. This is the counterpart to automatic blocking:
// an edge that can refuse an address and never forgive it will eventually
// refuse a customer, and the person who needs to fix that should not have to
// SSH into the box to do it.
func (s *Server) handleUnblock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	if !s.Auth.CheckCSRF(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	if s.Blocks == nil {
		http.Error(w, "blocklist not enabled", http.StatusNotFound)
		return
	}

	ip := strings.TrimSpace(r.FormValue("ip"))
	user := s.user(r)
	if !blocklist.ValidIP(ip) {
		s.audit(r, user, "security.unblock", ip, "invalid")
		s.redirectSecurity(w, r)
		return
	}

	result := "not_found"
	if s.Blocks.Unblock(ip) {
		result = "ok"
	}
	// Lifting a block is exactly the action someone would want to hide, so
	// it goes in the same audit trail as every other admin change.
	s.audit(r, user, "security.unblock", ip, result)
	s.redirectSecurity(w, r)
}

// handleBlock adds a block by hand, for the address you can see misbehaving
// but that has not yet tripped the automatic threshold.
func (s *Server) handleBlock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	if !s.Auth.CheckCSRF(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	if s.Blocks == nil {
		http.Error(w, "blocklist not enabled", http.StatusNotFound)
		return
	}

	ip := strings.TrimSpace(r.FormValue("ip"))
	user := s.user(r)
	if !blocklist.ValidIP(ip) {
		s.audit(r, user, "security.block", ip, "invalid")
		s.redirectSecurity(w, r)
		return
	}

	d := time.Duration(0)
	switch r.FormValue("duration") {
	case "1h":
		d = time.Hour
	case "24h":
		d = 24 * time.Hour
	case "7d":
		d = 7 * 24 * time.Hour
	}
	reason := strings.TrimSpace(r.FormValue("reason"))
	if reason == "" {
		reason = "blocked by " + user
	}
	s.Blocks.Block(ip, reason, d, true)
	s.audit(r, user, "security.block", ip, "ok")
	s.redirectSecurity(w, r)
}

// redirectSecurity returns to the page the action came from, so paging state
// is not lost by pressing a button.
func (s *Server) redirectSecurity(w http.ResponseWriter, r *http.Request) {
	to := "/security"
	if ref := r.Referer(); ref != "" {
		if u, err := url.Parse(ref); err == nil && u.Host == r.Host && strings.HasPrefix(u.Path, "/security") {
			to = u.RequestURI()
		}
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}
