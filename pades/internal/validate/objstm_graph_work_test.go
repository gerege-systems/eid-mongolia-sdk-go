package validate

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gerege-systems/eid-mongolia-sdk-go/pades/internal/padestest"
	"github.com/gerege-systems/eid-mongolia-sdk-go/pades/internal/pdfwork"
)

// extendsChainPDF — n tiny streams `<< /Extends 2 0 R >>`, each the container of one in-stream xref row, extending
// stream 2 whose dictionary is pad bytes. No /Type /ObjStm anywhere: the structure scan and the header-id check skip
// them; checkObjStmGraph walked every container's /Extends chain, re-parsing stream 2 each time.
func extendsChainPDF(n, pad int) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n")
	offs := map[int]int{}
	write := func(id int, body string) {
		offs[id] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", id, body)
	}
	write(1, "<< /Type /Catalog >>")
	write(2, "<< /Pad ("+strings.Repeat("x", pad)+") /Length 1 >>\nstream\nx\nendstream")
	for i := range n {
		write(3+i, "<< /Extends 2 0 R /Length 1 >>\nstream\nx\nendstream")
	}
	xid := 3 + 2*n
	offs[xid] = b.Len()
	var rows []byte
	for id := 0; id <= xid; id++ {
		row := []byte{0, 0, 0, 0, 0, 0xff, 0xff}
		if o, ok := offs[id]; ok {
			row = []byte{1, byte(o >> 24), byte(o >> 16), byte(o >> 8), byte(o), 0, 0}
		} else if id >= 3+n && id < xid {
			c := 3 + (id - 3 - n) // member id → its own container
			row = []byte{2, byte(c >> 24), byte(c >> 16), byte(c >> 8), byte(c), 0, 0}
		}
		rows = append(rows, row...)
	}
	fmt.Fprintf(&b, "%d 0 obj\n<< /Type /XRef /Size %d /W [1 4 2] /Index [0 %d] /Root 1 0 R /Length %d >>\nstream\n",
		xid, xid+1, xid+1, len(rows))
	b.Write(rows)
	fmt.Fprintf(&b, "\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", offs[xid])
	return b.Bytes()
}

// TestCheckStructureExtendsChainWork — checkObjStmGraph reads through a pdfwork budget: 1 000 containers extending one
// 4 MiB dictionary (4 GB of lexing unbounded) stop at the budget and are ErrStructure.
func TestCheckStructureExtendsChainWork(t *testing.T) {
	const pad = 4 << 20
	doc := extendsChainPDF(1000, pad)
	// Every chain step is charged: ten re-reads of stream 2's dictionary cost ten dictionaries.
	b := pdfwork.NewBudget()
	r, err := pdfwork.Open(doc, b)
	if err != nil {
		t.Fatal(err)
	}
	before := b.Read()
	for range 10 {
		resolveEntry(r, 2)
	}
	if b.Read()-before < 10*pad {
		t.Fatalf("10 re-reads of a %d-byte dictionary charged %d", pad, b.Read()-before)
	}
	done := make(chan error, 1)
	go func() { done <- CheckStructure(doc) }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrStructure) {
			t.Fatalf("CheckStructure: %v, want ErrStructure", err)
		}
	case <-time.After(2 * time.Minute):
		t.Fatal("CheckStructure did not return")
	}
	if err := CheckStructure(extendsChainPDF(3, 64)); err != nil {
		t.Errorf("control (short chains): %v", err)
	}
}

// TestUpperEndObjStmContract — ValidatePDF's extraction pass over documents at the upper end of CheckStructure's
// object-stream work (CI measurement: the contract workflow runs it with -v; skipped otherwise).
func TestUpperEndObjStmContract(t *testing.T) {
	if !testing.Verbose() {
		t.Skip("measurement: go test -v")
	}
	for _, c := range []struct {
		name         string
		objects, per int
	}{{"200 members/stream × 36 000 objects", 36_000, 200}, {"100 members/stream × 72 000 objects", 72_000, 100}} {
		doc := padestest.ObjStmHeavyPDF(c.objects, c.per, 110, 20)
		if err := CheckStructure(doc); err != nil {
			t.Fatalf("%s: CheckStructure %v", c.name, err)
		}
		b := pdfwork.NewBudget()
		start := time.Now()
		_, err := extractWithBudget(doc, profileOwnSigner, b)
		t.Logf("MEASURE extract %s (%d B): %v, read %d B (%.0f%%), decoded %d B (%.0f%%), err %v", c.name, len(doc),
			time.Since(start).Round(time.Millisecond), b.Read(), 100*float64(b.Read())/float64(b.MaxRead), b.Decoded(),
			100*float64(b.Decoded())/float64(b.MaxDecoded), err)
		if !errors.Is(err, ErrNoSignature) {
			t.Errorf("%s: extract %v, want ErrNoSignature (the whole pass done)", c.name, err)
		}
	}
}
