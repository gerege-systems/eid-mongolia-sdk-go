package validate

import (
	"errors"
	"strings"
	"testing"

	"github.com/gerege-systems/eid-mongolia-sdk-go/pades/internal/pdfwork"
)

// TestExtractWorkLinear — Extract's work, as the PDF library's budget counts it, grows linearly (corpus v17): doubling
// the members of one object stream, or the references to one large member, at most doubles what is read, and the
// object stream is decoded once however many members are looked up. With the v0.1.4 reader a member lookup re-inflated
// its container and re-scanned the header (work × members: quadratic), and a reference re-parsed its target.
func TestExtractWorkLinear(t *testing.T) {
	extract := func(doc []byte) *pdfwork.Budget {
		t.Helper()
		if err := CheckStructure(doc); err != nil {
			t.Fatalf("CheckStructure: %v", err)
		}
		b := pdfwork.NewBudget()
		if _, err := extractWithBudget(doc, profileOwnSigner, b); !errors.Is(err, ErrNoSignature) {
			t.Fatalf("Extract: %v, want ErrNoSignature (the whole pass done)", err)
		}
		return b
	}
	members := func(n int) (*pdfwork.Budget, int64) {
		data, first, _ := headerHeavy(n)
		return extract(objStmPDF(data, first, n, 0)), int64(len(data))
	}
	b1, d1 := members(2000)
	b2, d2 := members(4000)
	// Decoded = the stream once + 32 bytes per xref entry.
	for _, c := range []struct {
		b *pdfwork.Budget
		d int64
		n int64
	}{{b1, d1, 2000}, {b2, d2, 4000}} {
		if got, max := c.b.Decoded(), c.d+32*(c.n+16); got > max {
			t.Errorf("%d members: decoded %d > the stream once + xref (%d)", c.n, got, max)
		}
	}
	if b2.Read() > 2*b1.Read()+64<<10 {
		t.Errorf("members ×2: read %d → %d (more than doubled)", b1.Read(), b2.Read())
	}

	// One 2 MiB string member referenced 4 × dicts times: read = the member once + the dictionaries.
	str := []byte("2 0 (" + strings.Repeat("x", 2<<20) + ")")
	refs := func(dicts int) *pdfwork.Budget { return extract(fanPDF(str, 4, 1, 2, dicts, 0)) }
	r1, r2 := refs(4000), refs(8000)
	if r2.Read()-r1.Read() > r1.Read() {
		t.Errorf("references ×2: read %d → %d (more than linear)", r1.Read(), r2.Read())
	}
	if r1.Read() > 2<<20+4000*128+1<<20 || r2.Decoded()-r1.Decoded() > 32*(4000+16) {
		t.Errorf("references: read %d (want the member once + the dictionaries), decoded %d → %d", r1.Read(),
			r1.Decoded(), r2.Decoded())
	}
}
