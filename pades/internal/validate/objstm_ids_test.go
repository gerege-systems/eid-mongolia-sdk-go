package validate

import (
	"bytes"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/gerege-systems/pdf"

	"github.com/gerege-systems/eid-mongolia-sdk-go/pades/internal/pdfwork"
)

// objStmIDsPDF — obj 1 Catalog, obj 4 an unfiltered ObjStm (/N n, data = header + bodies, /First = len(header)), obj 2
// the xref stream (objects 0…5); members maps an object number (3 or 5) to its xref index in ObjStm 4.
func objStmIDsPDF(n int, header, bodies string, members map[int]int) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.5\n%" + strings.Repeat("x", 300) + "\n")
	off1 := b.Len()
	b.WriteString("1 0 obj\n<< /Type /Catalog >>\nendobj\n")
	off4 := b.Len()
	data := header + bodies
	fmt.Fprintf(&b, "4 0 obj\n<< /Type /ObjStm /N %d /First %d /Length %d >>\nstream\n%s\nendstream\nendobj\n", n, len(header), len(data), data)
	off2 := b.Len()
	row := func(t byte, f2 int, f3 byte) []byte { return []byte{t, byte(f2 >> 8), byte(f2), f3} }
	rows := [][]byte{row(0, 0, 0xff), row(1, off1, 0), row(1, off2, 0), row(0, 0, 0), row(1, off4, 0), row(0, 0, 0)}
	for num, idx := range members {
		rows[num] = row(2, 4, byte(idx))
	}
	fmt.Fprintf(&b, "2 0 obj\n<< /Type /XRef /Size 6 /W [1 2 1] /Index [0 6] /Root 1 0 R /Length %d >>\nstream\n", 6*4)
	b.Write(bytes.Join(rows, nil))
	fmt.Fprintf(&b, "\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", off2)
	return b.Bytes()
}

// TestCheckStructureObjStmIDs — an object-stream header that makes the first-id-match reader (Go core) and the
// index readers (validator, native SDKs) read different objects is ErrStructure; consistent headers pass.
func TestCheckStructureObjStmIDs(t *testing.T) {
	both := map[int]int{3: 0, 5: 1}
	for _, tc := range []struct {
		name    string
		n       int
		header  string
		members map[int]int
		bad     bool
	}{
		{"consistent", 2, "3 0 5 5 ", both, false},
		{"non-integer id (reads as 0) not referenced", 2, "[ 0 5 5 ", map[int]int{5: 1}, false},
		{"string, hex string and name tokens read as 0", 3, "(a) <0A> /N 0 5 5 ", map[int]int{5: 2}, false},
		{"malformed hex string ends the header", 2, "<0G> 0 5 5 ", map[int]int{5: 1}, true},
		{"/N 1: only the first pair is read", 1, "3 0 3 5 ", map[int]int{3: 0}, false},
		{"duplicate id", 2, "3 0 3 5 ", map[int]int{3: 1}, true},
		{"duplicate id after the member", 3, "3 0 5 5 3 0 ", both, true},
		{"id disagrees with the xref index", 2, "5 0 3 5 ", both, true},
		{"id 2^32 + 3 (uint32 → 3)", 2, "4294967299 0 5 5 ", both, true},
		{"id ≥ maxXrefSize", 2, fmt.Sprintf("%d 0 5 5 ", maxXrefSize), map[int]int{5: 1}, true},
		{"negative id", 2, "-3 0 5 5 ", map[int]int{5: 1}, true},
		{"id beyond int64", 2, "99999999999999999999 0 5 5 ", map[int]int{5: 1}, true},
		{"xref index beyond the header", 1, "3 0 5 5 ", both, true},
		{"xref index beyond /N", 1, "3 0 ", map[int]int{3: 0, 5: 1}, true},
		{"pair ended by a token the library rejects", 2, "3 0 5 ) ", both, true},
	} {
		doc := objStmIDsPDF(tc.n, tc.header, "<<>> <<>>", tc.members)
		err := CheckStructure(doc)
		if tc.bad != errors.Is(err, ErrStructure) || !tc.bad && err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

// TestGraphRecovered — checkObjStmGraph's recover: the work limit and runtime errors (reflect walk, library bugs) fail
// closed; the library's own parse panics are left to the caller as before.
func TestGraphRecovered(t *testing.T) {
	runtimeErr := func() (r any) {
		defer func() { r = recover() }()
		var a []int
		i := 1
		_ = a[i]
		return nil
	}()
	if _, ok := runtimeErr.(runtime.Error); !ok {
		t.Fatalf("not a runtime.Error: %T", runtimeErr)
	}
	for _, tc := range []struct {
		name string
		r    any
		want error
	}{
		{"work limit", &pdfwork.LimitError{What: "x"}, ErrStructure},
		{"library work budget", &pdf.BudgetError{Resource: "read", Limit: 1}, ErrStructure},
		{"runtime error", runtimeErr, ErrStructure},
		{"library parse error", fmt.Errorf("malformed PDF: x"), nil},
		{"library string panic", "not a stream", nil},
	} {
		if got := graphRecovered(tc.r); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestCheckObjStmIDsBudgetFailsClosed — the header-id check's reader exceeding its work budget is ErrStructure (it was
// swallowed as "accepted"); the same document under the default budget passes.
func TestCheckObjStmIDsBudgetFailsClosed(t *testing.T) {
	doc := objStmIDsPDF(2, "3 0 5 5 ", "<<>> <<>>", map[int]int{3: 0, 5: 1})
	if err := checkObjStmIDsWith(doc, pdfwork.NewBudget()); err != nil {
		t.Fatalf("default budget: %v", err)
	}
	// A read budget of what opening the reader costs: it is exhausted while opening (the library charges a whole 4 KiB
	// load before refunding) or by the check's own reads (containers, headers) — either way the library's
	// *pdf.BudgetError, which the check must turn into ErrStructure, never "accepted".
	b0 := pdfwork.NewBudget()
	if _, err := pdfwork.Open(doc, b0); err != nil {
		t.Fatal(err)
	}
	if err := checkObjStmIDsWith(doc, &pdfwork.Budget{MaxRead: b0.Read(), MaxDecoded: pdfwork.MaxDecoded}); !errors.Is(err, ErrStructure) {
		t.Fatalf("exhausted budget: %v, want ErrStructure", err)
	}
}
