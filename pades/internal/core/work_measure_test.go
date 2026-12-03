package core

import (
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/gerege-systems/eid-mongolia-sdk-go/pades/internal/pdfwork"
)

// TestWorkMeasureContract — CI measurement of the pdfwork budget (it runs where the tests run verbose: the contract
// workflow's `go test -v -run Contract ./...`; skipped otherwise). Logs time and charged work for legitimate large
// inputs and for hostile inputs driven to each limit.
func TestWorkMeasureContract(t *testing.T) {
	if !testing.Verbose() {
		t.Skip("measurement: go test -v")
	}
	measure := func(name string, f func(b *pdfwork.Budget) error) {
		legit := strings.HasPrefix(name, "legit")
		b := pdfwork.NewBudget()
		defer func() {
			if legit && (b.Read() > b.MaxRead/4 || b.Decoded() > b.MaxDecoded/4) {
				t.Errorf("%s: less than 4× headroom (read %d, decoded %d)", name, b.Read(), b.Decoded())
			}
			if strings.Contains(name, " to the ") && !pdfwork.Exceeded(b) { // a loop that only a limit ends
				t.Errorf("%s: ended inside the budget (read %d, decoded %d)", name, b.Read(), b.Decoded())
			}
		}()
		start := time.Now()
		err := func() (err error) {
			defer func() {
				if r := recover(); r != nil {
					err = fmt.Errorf("%v", r)
				}
			}()
			return f(b)
		}()
		t.Logf("MEASURE %s: %v, read %d B (%.1f%% of %d), decoded %d B (%.1f%% of %d), err %v", name,
			time.Since(start).Round(time.Millisecond), b.Read(), 100*float64(b.Read())/float64(b.MaxRead), b.MaxRead,
			b.Decoded(), 100*float64(b.Decoded())/float64(b.MaxDecoded), b.MaxDecoded, err)
	}
	suggest := func(doc []byte, page int) func(b *pdfwork.Budget) error {
		return func(b *pdfwork.Budget) error {
			_, err := Op{Budget: b}.SuggestVisible(doc, "", page, 1000, 1000, 10000, 5000, false)
			return err
		}
	}
	// A full pass over every xref object on the same budget (pades scanSignatures / docId rules), then the page walk.
	pass := func(doc []byte, page int) func(b *pdfwork.Budget) error {
		return func(b *pdfwork.Budget) error {
			r, err := pdfwork.Open(doc, b)
			if err != nil {
				return err
			}
			c := pdfwork.NewCache()
			for _, x := range r.Xref() {
				v := c.Entry(r, x.Ptr())
				_, _ = c.Key(v, "ByteRange"), c.Key(c.Key(v, "A"), "URI")
			}
			return suggest(doc, page)(b)
		}
	}

	dense, _ := denseTfPDF(5000, 1<<20)
	measure(fmt.Sprintf("legit: dense Tf page, 5 000 runs, fonts in a 1 MiB object stream (%d B)", len(dense)), suggest(dense, 1))
	tagged := taggedObjStmPDF(t, 1500)
	measure(fmt.Sprintf("legit: 1 500-page tagged document in object streams (%d B), full pass + walk", len(tagged)), pass(tagged, 0))
	large := largeClassicPDF(9_000)
	measure(fmt.Sprintf("legit: %d-byte classic document, 9 000 pages with content, full pass + walk", len(large)), pass(large, 0))

	// Hostile, read limit: a 4 MiB array of 1-byte tokens re-read through the library (no cache) until the limit.
	tokens := pageTreePDF("<< /Type /Pages /Kids [] /Count 0 >>", "["+strings.Repeat("0 ", 2<<20)+"]")
	measure("hostile: 4 MiB of 1-byte tokens re-parsed to the read limit", func(b *pdfwork.Budget) error {
		r, err := pdfwork.Open(tokens, b)
		if err != nil {
			return err
		}
		xs := r.Xref()
		p := xs[3].Ptr()
		for {
			r.Resolve(p, p)
		}
	})
	// Hostile, per-lookup overhead: a 1-byte object (and a 1-byte object-stream member) re-resolved through the library
	// until the read limit — every lookup is charged only what it parses (the pre-v0.1.5 meter charged ≥ 64 bytes), so
	// this is the most lookups one operation can make.
	tiny := objectsPDF(map[int]string{1: "<< /Type /Catalog /Pages 2 0 R >>", 2: "<< /Type /Pages /Kids [] /Count 0 >>", 3: "0"}, nil)
	measure("hostile: 1-byte object re-resolved to the read limit", resolveLoop(tiny, 3))
	tinyMember := objectsPDF(map[int]string{
		1: "<< /Type /Catalog /Pages 2 0 R >>",
		2: "<< /Type /Pages /Kids [] /Count 0 >>",
		4: fxFlate("/Type /ObjStm /N 1 /First 4 ", "3 0 0"),
	}, map[int]int{3: 4})
	measure("hostile: 1-byte object-stream member re-resolved to the read limit", resolveLoop(tinyMember, 3))
	// Hostile: a 32 MiB member of an object stream looked up through the library (no SDK cache) until the limit — the
	// stream is decoded once (kept by the library), every lookup parses the member (read limit).
	big := objStmTreePDF("<< /Type /Pages /Kids [] /Pad (" + strings.Repeat("x", 32<<20) + ") >>")
	measure("hostile: 32 MiB object-stream member looked up to the limit", func(b *pdfwork.Budget) error {
		r, err := pdfwork.Open(big, b)
		if err != nil {
			return err
		}
		xs := r.Xref()
		p := xs[2].Ptr()
		for {
			r.Resolve(p, p)
		}
	})
	// Hostile shape A: a form XObject of 9 MB empty stored blocks whose /Length is a member of an object stream with an
	// oversized declared /Length, drawn by 100 000 Do.
	form := storedZlib(nil, 9<<20)
	shapeA := objectsPDF(map[int]string{
		1: "<< /Type /Catalog /Pages 2 0 R >>",
		2: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		3: "<< /Type /Page /Parent 2 0 R " + letter + " /Resources << /XObject << /Fm 6 0 R >> >> /Contents 4 0 R >>",
		4: fxStream("", strings.Repeat("q /Fm Do Q\n", 100_000)),
		5: fmt.Sprintf("<< /Type /ObjStm /N 1 /First 4 /Filter /FlateDecode /Length 9000000 >>\nstream\n%s\nendstream",
			storedZlib([]byte(fmt.Sprintf("7 0 %d", len(form))), 0)),
		6: fmt.Sprintf("<< /Type /XObject /Subtype /Form /BBox [0 0 1 1] /Filter /FlateDecode /Length 7 0 R >>\nstream\n%s\nendstream", form),
	}, map[int]int{7: 5})
	measure("hostile: shape A, 100 000 Do of a 9 MB stored-block form (length from an object stream)", func(b *pdfwork.Budget) error {
		_, err := Op{Budget: b}.SuggestVisible(shapeA, "", 1, 1000, 1000, 10000, 5000, false)
		return err
	})
	// Hostile shape B: an object stream of 9 MB empty stored blocks with a tiny output, looked up to the limit.
	shapeB := objectsPDF(map[int]string{
		1: "<< /Type /Catalog /Pages 2 0 R >>",
		3: zstream("/Type /ObjStm /N 1 /First 4 ", storedZlib([]byte("2 0 << /Type /Pages /Kids [] >>"), 9<<20)),
	}, map[int]int{2: 3})
	measure("hostile: shape B, 9 MB stored-block object stream with a tiny output looked up to the limit", func(b *pdfwork.Budget) error {
		r, err := pdfwork.Open(shapeB, b)
		if err != nil {
			return err
		}
		xs := r.Xref()
		p := xs[2].Ptr()
		for {
			r.Resolve(p, p)
		}
	})
	// Hostile, decoded limit: a form of 64 MiB of zeros (~64 KiB FlateDecode, the densest zlib) read again and again;
	// every read inflates it (decoded) and reads its encoded bytes (read).
	zeros := objectsPDF(map[int]string{
		1: "<< /Type /Catalog /Pages 2 0 R >>",
		2: "<< /Type /Pages /Kids [] /Count 0 >>",
		3: fxFlate("/Type /XObject /Subtype /Form /BBox [0 0 1 1] ", strings.Repeat("\x00", 64<<20)),
	}, nil)
	measure("hostile: 64 MiB-of-zeros form inflated to the decoded limit", readStreamLoop(zeros, 3))
	// Hostile, the slowest inflate per decoded byte: literal-heavy data (8-letter alphabet, ~2.3:1) read again and again.
	lit := make([]byte, 8<<20)
	for i, x := 0, uint32(1); i < len(lit); i++ {
		x = x*1664525 + 1013904223
		lit[i] = "abcdefgh"[x>>29]
	}
	literal := objectsPDF(map[int]string{
		1: "<< /Type /Catalog /Pages 2 0 R >>",
		2: "<< /Type /Pages /Kids [] /Count 0 >>",
		3: fxFlate("/Type /XObject /Subtype /Form /BBox [0 0 1 1] ", string(lit)),
	}, nil)
	measure(fmt.Sprintf("hostile: 8 MiB literal-heavy form (%d B) inflated to the limit", len(literal)), readStreamLoop(literal, 3))
	// Hostile, object-stream limit with a token-dense header: 300 000 header pairs, the member last.
	var head strings.Builder
	for i := range 300_000 {
		fmt.Fprintf(&head, "%d 0 ", 1_000_000+i)
	}
	dhdr := objStmHeaderPDF(head.String())
	measure("hostile: 300 000-pair object-stream header scanned to the limit", func(b *pdfwork.Budget) error {
		r, err := pdfwork.Open(dhdr, b)
		if err != nil {
			return err
		}
		xs := r.Xref()
		p := xs[2].Ptr()
		for {
			r.Resolve(p, p)
		}
	})
}

// resolveLoop — resolves object id through the library (no SDK cache) until a work limit stops it.
func resolveLoop(doc []byte, id int) func(b *pdfwork.Budget) error {
	return func(b *pdfwork.Budget) error {
		r, err := pdfwork.Open(doc, b)
		if err != nil {
			return err
		}
		xs := r.Xref()
		p := xs[id].Ptr()
		for {
			r.Resolve(p, p)
		}
	}
}

// readStreamLoop — reads object id's stream through the library until a work limit stops it.
func readStreamLoop(doc []byte, id int) func(b *pdfwork.Budget) error {
	return func(b *pdfwork.Budget) error {
		r, err := pdfwork.Open(doc, b)
		if err != nil {
			return err
		}
		xs := r.Xref()
		p := xs[id].Ptr()
		for {
			rd := r.Resolve(p, p).Reader()
			_, err := io.Copy(io.Discard, rd)
			_ = rd.Close()
			if err != nil {
				return err
			}
		}
	}
}

// largeClassicPDF — n pages, each with its own ~800-byte content stream, one shared font (classic xref).
func largeClassicPDF(n int) []byte {
	objs := []string{"", "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"}
	var kids []string
	for i := range n {
		kids = append(kids, fmt.Sprintf("%d 0 R", 4+2*i))
	}
	objs[0] = "<< /Type /Pages /Kids [" + strings.Join(kids, " ") + fmt.Sprintf("] /Count %d >>", n)
	line := strings.Repeat("BT /F1 10 Tf 72 700 Td (The quick brown fox jumps over the lazy dog) Tj ET\n", 10)
	for i := range n {
		objs = append(objs, fmt.Sprintf("<< /Type /Page /Parent 2 0 R %s /Resources << /Font << /F1 3 0 R >> >> /Contents %d 0 R >>", letter, 5+2*i),
			fxStream("", line))
	}
	return pageTreePDF(objs...)
}

// objStmHeaderPDF — objStmTreePDF whose object stream header lists the given pairs before object 2 (the member).
func objStmHeaderPDF(pairs string) []byte {
	member := "<< /Type /Pages /Kids [] >>"
	return xrefStmMember(pairs, member)
}

// xrefStmMember — obj 1 Catalog, obj 2 the last member of ObjStm 3 after the extra header pairs, obj 4 xref stream.
func xrefStmMember(pairs, member string) []byte {
	head := pairs + "2 0 "
	n := strings.Count(head, " ") / 2
	var b strings.Builder
	b.WriteString("%PDF-1.5\n%\xe2\xe3\xcf\xd3\n")
	off1 := b.Len()
	b.WriteString("1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
	off3 := b.Len()
	b.WriteString("3 0 obj\n" + fxFlate(fmt.Sprintf("/Type /ObjStm /N %d /First %d ", n, len(head)), head+member) + "\nendobj\n")
	off4 := b.Len()
	row := func(t byte, f2 int, f3 byte) string {
		return string([]byte{t, byte(f2 >> 24), byte(f2 >> 16), byte(f2 >> 8), byte(f2), f3})
	}
	// The library finds a member by its header id, not by this index (≤ 255 here).
	rows := row(0, 0, 0xff) + row(1, off1, 0) + row(2, 3, byte(min(n-1, 255))) + row(1, off3, 0) + row(1, off4, 0)
	fmt.Fprintf(&b, "4 0 obj\n<< /Type /XRef /Size 5 /W [1 4 1] /Index [0 5] /Root 1 0 R /Length %d >>\nstream\n", len(rows))
	b.WriteString(rows)
	fmt.Fprintf(&b, "\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", off4)
	return []byte(b.String())
}
