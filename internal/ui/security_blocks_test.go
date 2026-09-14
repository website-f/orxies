package ui

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestPaginateFirstPage(t *testing.T) {
	pg, lo, hi := paginate(40, 1, url.Values{}, "s")
	if lo != 0 || hi != secPageSize {
		t.Fatalf("slice [%d:%d], want [0:%d]", lo, hi, secPageSize)
	}
	if pg.Page != 1 || pg.Pages != 3 {
		t.Fatalf("page %d of %d, want 1 of 3", pg.Page, pg.Pages)
	}
	if pg.HasPrev {
		t.Error("first page offers a Newer link")
	}
	if !pg.HasNext {
		t.Error("first page of three has no Older link")
	}
	if pg.From != 1 || pg.To != secPageSize {
		t.Errorf("showing %d-%d, want 1-%d", pg.From, pg.To, secPageSize)
	}
}

// The last page is the one most likely to slice out of range.
func TestPaginateLastPagePartial(t *testing.T) {
	total := secPageSize*2 + 3
	pg, lo, hi := paginate(total, 3, url.Values{}, "s")
	if hi != total {
		t.Fatalf("hi = %d, want %d", hi, total)
	}
	if hi-lo != 3 {
		t.Fatalf("last page has %d rows, want 3", hi-lo)
	}
	if pg.HasNext {
		t.Error("last page offers an Older link")
	}
}

// A page number past the end must clamp, not panic or slice out of range.
func TestPaginateBeyondEndClamps(t *testing.T) {
	total := 10
	pg, lo, hi := paginate(total, 99, url.Values{}, "s")
	if lo < 0 || hi > total || lo > hi {
		t.Fatalf("bad slice [%d:%d] for total %d", lo, hi, total)
	}
	if pg.Page != pg.Pages {
		t.Errorf("page %d not clamped to %d", pg.Page, pg.Pages)
	}
}

func TestPaginateEmpty(t *testing.T) {
	pg, lo, hi := paginate(0, 1, url.Values{}, "s")
	if lo != 0 || hi != 0 {
		t.Fatalf("slice [%d:%d] for an empty list", lo, hi)
	}
	if pg.Pages != 1 || pg.From != 0 || pg.To != 0 {
		t.Errorf("empty pager reads %d-%d of %d pages", pg.From, pg.To, pg.Pages)
	}
	if pg.HasPrev || pg.HasNext {
		t.Error("empty pager offers navigation")
	}
}

// Moving one panel must not reset the others, or paging through the audit log
// throws away where you were in the attacker list.
func TestPaginateKeepsOtherPanelsPages(t *testing.T) {
	base := url.Values{"a": {"4"}, "d": {"2"}}
	pg, _, _ := paginate(100, 2, base, "d")

	if !strings.Contains(pg.NextURL, "a=4") {
		t.Errorf("next URL %q dropped the other panel's page", pg.NextURL)
	}
	if !strings.Contains(pg.NextURL, "d=3") {
		t.Errorf("next URL %q does not advance its own panel", pg.NextURL)
	}
}

// Page one is the default, so it should not clutter the URL.
func TestPaginateFirstPageOmittedFromURL(t *testing.T) {
	base := url.Values{"d": {"2"}}
	pg, _, _ := paginate(100, 2, base, "d")
	if strings.Contains(pg.PrevURL, "d=1") {
		t.Errorf("prev URL %q spells out page 1", pg.PrevURL)
	}
}

func TestPageParam(t *testing.T) {
	cases := map[string]int{"": 1, "0": 1, "-3": 1, "abc": 1, "2": 2, "17": 17}
	for in, want := range cases {
		if got := pageParam(url.Values{"s": {in}}, "s"); got != want {
			t.Errorf("pageParam(%q) = %d, want %d", in, got, want)
		}
	}
	// Absurd values are clamped rather than turned into a huge allocation.
	if got := pageParam(url.Values{"s": {"99999999999"}}, "s"); got > 100000 {
		t.Errorf("pageParam did not clamp: %d", got)
	}
}

func TestShortDuration(t *testing.T) {
	cases := []struct {
		in   time.Duration
		want string
	}{
		{0, "0m"},
		{-time.Minute, "0m"},
		{30 * time.Second, "<1m"},
		{5 * time.Minute, "5m"},
		{90 * time.Minute, "1h 30m"},
		{25 * time.Hour, "25h 0m"},
	}
	for _, c := range cases {
		if got := shortDuration(c.in); got != c.want {
			t.Errorf("shortDuration(%s) = %q, want %q", c.in, got, c.want)
		}
	}
}
