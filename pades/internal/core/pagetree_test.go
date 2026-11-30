package core

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gerege-systems/pdf"
)

// Page-tree walk bound (walkPages, APPEARANCE_SPEC §1): depth ≤ 32 alone let a node listed as its own kid, a cycle, or
// a subtree listed many times expand to 2^32+ nodes — Prepare / SuggestVisible / PageCount never returned.

// pageTreePDF — Catalog (1) + the given objects from 2 on (2 = the /Pages root).
func pageTreePDF(objs ...string) []byte {
	return fxPDF(append([]string{"<< /Type /Catalog /Pages 2 0 R >>"}, objs...)...)
}

// chainPDF — /Pages nodes 2…levels+1, node k listing node k+1 twice; the last lists leaf (raw object text) twice.
func chainPDF(levels int, leaf string) []byte {
	var objs []string
	for k := 2; k <= levels+1; k++ {
		objs = append(objs, fmt.Sprintf("<< /Type /Pages /Kids [%d 0 R %d 0 R] /Count 2 >>", k+1, k+1))
	}
	return pageTreePDF(append(objs, leaf)...)
}

// within — fails the test when f has not returned within 5 minutes (the unbounded walk never does).
func within(t *testing.T, name string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Minute):
		t.Fatalf("%s: /Pages walk did not return", name)
	}
}

// treeBound — the walk bound's error (ErrPDF, not ErrAppearance, and not some other parse failure).
func treeBound(err error) bool {
	return errors.Is(err, ErrPDF) && !errors.Is(err, ErrAppearance) && strings.Contains(err.Error(), "/Pages мод")
}

func TestPageTreeWalkBounded(t *testing.T) {
	selfKid := pageTreePDF("<< /Type /Pages /Kids [2 0 R 2 0 R] /Count 2 >>")
	cycle := pageTreePDF("<< /Type /Pages /Kids [3 0 R 3 0 R] /Count 2 >>", "<< /Type /Pages /Kids [2 0 R 2 0 R] /Count 2 >>")
	// 40 levels × 2 = 2^40 paths to an empty /Pages node, no page anywhere: no page limit ends it.
	wideDAG := chainPDF(40, "<< /Type /Pages /Kids [] /Count 0 >>")
	for name, doc := range map[string][]byte{"self-kid": selfKid, "cycle": cycle, "wide-dag": wideDAG} {
		within(t, name, func() {
			if n, err := PageCount(doc); !treeBound(err) {
				t.Errorf("%s: PageCount %d %v, want ErrPDF", name, n, err)
			}
		})
	}
	// Every walker shares the bound: DefaultStampPage / SuggestVisible (page list), invisible Prepare (first page) and
	// visible Prepare (n-th page). Each bounded walk enters 2^18 + 1 nodes, so only the self-kid case goes through all.
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	within(t, "self-kid entry points", func() {
		if p, n, err := DefaultStampPage(selfKid, ""); !treeBound(err) {
			t.Errorf("DefaultStampPage %d %d %v, want ErrPDF", p, n, err)
		}
		if _, err := SuggestVisible(selfKid, "", 1, 1000, 1000, 10000, 5000, false); !treeBound(err) {
			t.Errorf("SuggestVisible: %v, want ErrPDF", err)
		}
		if _, err := PrepareSignature(selfKid, now, "A B"); !treeBound(err) {
			t.Errorf("PrepareSignature: %v, want ErrPDF", err)
		}
		vis := Visible{Page: 1, X: 1000, Y: 1000, W: 22000, H: 6400, Name: "A B", Lang: "mn", Date: "2026-12-01 20:00 (+08)"}
		if _, err := PrepareSignatureVisible(selfKid, now, "A B", "", vis); !treeBound(err) {
			t.Errorf("PrepareSignatureVisible: %v, want ErrPDF", err)
		}
	})
}

// TestPageTreeWalkUnchanged — trees within the bound give what the unbounded walk gave.
func TestPageTreeWalkUnchanged(t *testing.T) {
	page := "<< /Type /Page /Parent 2 0 R " + letter + " >>"
	for _, tc := range []struct {
		name string
		doc  []byte
		n    int
	}{
		// The same /Page listed twice is two pages (a legal-looking DAG keeps its old count).
		{"page listed twice", pageTreePDF("<< /Type /Pages /Kids [3 0 R 3 0 R] /Count 2 >>", page), 2},
		// A cycle that does not branch stops at depth 32: the page is counted once per depth 1…32, as before.
		{"non-branching self-kid", pageTreePDF("<< /Type /Pages /Kids [3 0 R 2 0 R] /Count 2 >>", page), 32},
		// 2^17 listings of one page: the walk stops at the page limit (65 537) after ~2^17 nodes, inside the bound.
		{"page DAG to the page limit", chainPDF(17, page), 1<<16 + 1},
	} {
		within(t, tc.name, func() {
			if n, err := PageCount(tc.doc); n != tc.n || err != nil {
				t.Errorf("%s: PageCount %d %v, want %d", tc.name, n, err, tc.n)
			}
		})
	}
}

// TestPageTreeBalanced — a normal 2 000-page tree (20 × 100) is read whole, in order.
func TestPageTreeBalanced(t *testing.T) {
	const mid, per = 20, 100
	kids := make([]string, mid)
	objs := make([]string, 0, 1+mid+mid*per)
	for i := range mid {
		kids[i] = fmt.Sprintf("%d 0 R", 3+i)
	}
	objs = append(objs, "<< /Type /Pages /Kids ["+strings.Join(kids, " ")+fmt.Sprintf("] /Count %d >>", mid*per))
	for i := range mid {
		pk := make([]string, per)
		for j := range per {
			pk[j] = fmt.Sprintf("%d 0 R", 3+mid+i*per+j)
		}
		objs = append(objs, fmt.Sprintf("<< /Type /Pages /Parent 2 0 R /Kids [%s] /Count %d >>", strings.Join(pk, " "), per))
	}
	for i := range mid * per {
		objs = append(objs, fmt.Sprintf("<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %d 792] >>", 3+i/per, 600+i%7))
	}
	doc := pageTreePDF(objs...)
	if n, err := PageCount(doc); n != mid*per || err != nil {
		t.Fatalf("PageCount %d %v", n, err)
	}
	if p, n, err := DefaultStampPage(doc, ""); p != mid*per || n != mid*per || err != nil {
		t.Fatalf("DefaultStampPage %d %d %v", p, n, err)
	}
	s, err := SuggestVisible(doc, "", 0, 1000, 1000, 10000, 5000, false)
	if err != nil || s.Page != mid*per || len(s.Pages) != mid*per {
		t.Fatalf("SuggestVisible %+v %v", s.Page, err)
	}
	for i, p := range s.Pages {
		if !p.OK || p.W != (600+i%7)*100 || p.H != 79200 {
			t.Fatalf("page %d size %+v", i+1, p)
		}
	}
	inc, err := openIncremental(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []int{1, 100, 101, 1234, mid * per} {
		p, ok, err := nthPage(inc.cache, inc.root().Key("Pages"), k)
		ptr := p.GetPtr()
		if err != nil || !ok || ptr.GetID() != uint32(2+mid+k) {
			t.Errorf("nthPage %d: ok %v err %v", k, ok, err)
		}
	}
	if _, ok, err := nthPage(inc.cache, inc.root().Key("Pages"), mid*per+1); ok || err != nil {
		t.Errorf("nthPage past the end: ok %v err %v", ok, err)
	}
}

// TestPageTreeInlineKids — the walk descends into a direct (inline) /Pages kid, and a direct /Page is reached with the
// reference of the object that holds it (the native SDKs return the same "owner" reference).
func TestPageTreeInlineKids(t *testing.T) {
	for _, tc := range []struct {
		name string
		doc  []byte
		id   uint32
	}{
		{"inline /Pages kid", pageTreePDF("<< /Type /Pages /Kids [<< /Type /Pages /Kids [3 0 R] >>] /Count 1 >>",
			"<< /Type /Page /Parent 2 0 R "+letter+" >>"), 3},
		{"inline /Page kid", pageTreePDF("<< /Type /Pages /Kids [<< /Type /Page " + letter + " >>] /Count 1 >>"), 2},
	} {
		inc, err := openIncremental(tc.doc)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range []func() (pdf.Value, bool, error){
			func() (pdf.Value, bool, error) { return nthPage(inc.cache, inc.root().Key("Pages"), 1) },
			func() (pdf.Value, bool, error) { return firstPage(inc.cache, inc.root().Key("Pages")) },
		} {
			p, ok, err := f()
			ptr := p.GetPtr()
			if !ok || err != nil || ptr.GetID() != tc.id {
				t.Errorf("%s: ok %v err %v id %d", tc.name, ok, err, ptr.GetID())
			}
		}
	}
}
