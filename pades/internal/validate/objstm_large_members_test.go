package validate

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/gerege-systems/eid-mongolia-sdk-go/pades/internal/pdfwork"
)

// largeMembersObjStm — n string members of size bytes each (two letters at random: the stream compresses about 5:1,
// so the structure scan's 16 × len(doc) budget admits it) in one FlateDecode object stream. Returns the stream data
// and /First.
func largeMembersObjStm(n, size int) ([]byte, int) {
	var hdr, body bytes.Buffer
	x := uint32(1)
	for i := range n {
		fmt.Fprintf(&hdr, "%d %d ", i+2, body.Len())
		body.WriteByte('(')
		for range size {
			x = x*1664525 + 1013904223
			body.WriteByte("ab"[x>>31])
		}
		body.WriteString(")\n")
	}
	return append(hdr.Bytes(), body.Bytes()...), hdr.Len()
}

// TestExtractLargeMembersWithinBudget — a document at CheckStructure's decoded object-stream bound (31 members of 1 MiB:
// 31 MiB decoded, Σ pairs × length just under 2^30) is extracted inside one operation's read budget: one pass parses
// each member once from the kept stream (Read ≈ the members + the encoded stream), where the pre-v0.1.5 meter charged
// each member lookup the whole decoded stream (~2^30 per pass).
func TestExtractLargeMembersWithinBudget(t *testing.T) {
	data, first := largeMembersObjStm(31, 1<<20)
	doc := objStmPDF(data, first, 31, 0)
	if err := CheckStructure(doc); err != nil {
		t.Fatalf("CheckStructure (%d B document, %d B decoded): %v", len(doc), len(data), err)
	}
	b := pdfwork.NewBudget()
	_, err := extractWithBudget(doc, profileOwnSigner, b)
	t.Logf("%d B document, %d B decoded: read %d B (%.0f%% of MaxRead), decoded %d B, err %v", len(doc), len(data),
		b.Read(), 100*float64(b.Read())/float64(b.MaxRead), b.Decoded(), err)
	if !errors.Is(err, ErrNoSignature) || pdfwork.Exceeded(b) {
		t.Fatalf("Extract: %v (exceeded %v), want ErrNoSignature inside the budget", err, pdfwork.Exceeded(b))
	}
	if b.Read() > int64(len(data)+len(doc))+1<<20 {
		t.Errorf("read %d > the members once + the document", b.Read())
	}
}
