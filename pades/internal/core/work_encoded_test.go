package core

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/adler32"
	"strings"
	"testing"

	"github.com/gerege-systems/eid-mongolia-sdk-go/pades/internal/pdfwork"
)

// storedZlib — a zlib stream of about pad bytes of empty stored blocks, then data in one final stored block: the
// encoded input is large, the decoded output small.
func storedZlib(data []byte, pad int) []byte {
	z := []byte{0x78, 0x01}
	for range pad / 5 {
		z = append(z, 0x00, 0x00, 0x00, 0xff, 0xff)
	}
	n := len(data)
	z = append(z, 0x01, byte(n), byte(n>>8), ^byte(n), ^byte(n>>8))
	z = append(z, data...)
	return binary.BigEndian.AppendUint32(z, adler32.Checksum(data))
}

// objectsPDF — the given objects (id → raw text, in id order) and an xref stream (W [1 4 2]); stm maps an in-stream
// object to its container. The xref stream is the next id.
func objectsPDF(objs map[int]string, stm map[int]int) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
	offs := map[int]int{}
	maxID := 0
	for id := range objs {
		maxID = max(maxID, id)
	}
	for id := range stm {
		maxID = max(maxID, id)
	}
	for id := 1; id <= maxID; id++ {
		if o, ok := objs[id]; ok {
			offs[id] = b.Len()
			fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", id, o)
		}
	}
	xid := maxID + 1
	offs[xid] = b.Len()
	var rows []byte
	for id := 0; id <= xid; id++ {
		row := []byte{0, 0, 0, 0, 0, 0xff, 0xff}
		if o, ok := offs[id]; ok {
			row = []byte{1, byte(o >> 24), byte(o >> 16), byte(o >> 8), byte(o), 0, 0}
		} else if c, ok := stm[id]; ok {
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

func zstream(dict string, z []byte) string {
	return fmt.Sprintf("<< %s/Filter /FlateDecode /Length %d >>\nstream\n%s\nendstream", dict, len(z), z)
}

// Shape B: an object stream whose encoded input (2 MiB of empty stored blocks) is far larger than its output. The
// input is charged as read when the stream is decoded — once: the library keeps the decoded stream, so ten lookups add
// ten small parses (the pre-v0.1.5 meter charged every lookup the whole input, because the library inflated it again).
// Opening (pdfwork.OpenStrict) also reads the whole file once for the xref check. A read budget below the input refuses
// the first lookup.
func TestWorkObjStmEncodedLargerThanDecoded(t *testing.T) {
	const pad = 2 << 20
	data := "2 0 << /Type /Pages /Kids [] /Count 0 >>"
	doc := objectsPDF(map[int]string{
		1: "<< /Type /Catalog /Pages 2 0 R >>",
		3: zstream("/Type /ObjStm /N 1 /First 4 ", storedZlib([]byte(data), pad)),
	}, map[int]int{2: 3})
	b := pdfwork.NewBudget()
	inc := openWork(t, doc, b)
	xs := inc.rdr.Xref()
	p := xs[2].Ptr()
	for range 10 {
		if v := inc.rdr.Resolve(p, p); v.Key("Type").Name() != "Pages" {
			t.Fatalf("member not read: %v", v)
		}
	}
	file := int64(len(doc)) // the xref check at open
	if b.Read() < file+pad || b.Read() > file+pad+64<<10 || b.Decoded() > 4<<10 {
		t.Errorf("10 lookups: read %d (want the file once + the input once, %d…%d), decoded %d", b.Read(), file+pad, file+pad+64<<10, b.Decoded())
	}
	if _, err := pageCount(openWork(t, doc, limits(file+pad+64<<10, pdfwork.MaxDecoded))); err != nil {
		t.Fatalf("walk within the input once: %v", err)
	}
	err := func() (err error) {
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("%w: %v", ErrPDF, r)
			}
		}()
		inc, err := openIncrementalB(doc, limits(pad/2, pdfwork.MaxDecoded)) // the xref check reads the file: open refuses
		if err != nil {
			return err
		}
		inc.rdr.Resolve(p, p)
		return nil
	}()
	if !workLimit(err) {
		t.Errorf("open or one lookup over a read budget of half the input: %v", err)
	}
}

// Shape A: object stream 5 declares /Length 9 000 000 (its zlib data ends long before) and the form XObject 6 after it,
// 2 MiB of empty stored blocks, takes its /Length from member 7 of 5. Every `/Fm Do` re-reads the form through the
// library: the form's encoded data is charged as read on every read (the pre-v0.1.5 meter once read it free inside 5's
// declared range). 2 000 Do run out of budget.
func TestWorkFormDataNotFreeAfterLookup(t *testing.T) {
	const pad = 2 << 20
	form := storedZlib(nil, pad)
	z := storedZlib([]byte(fmt.Sprintf("7 0 %d", len(form))), 0)
	doc := objectsPDF(map[int]string{
		1: "<< /Type /Catalog /Pages 2 0 R >>",
		2: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		3: "<< /Type /Page /Parent 2 0 R " + letter + " /Resources << /XObject << /Fm 6 0 R >> >> /Contents 4 0 R >>",
		4: fxStream("", strings.Repeat("q /Fm Do Q\n", 2000)),
		5: fmt.Sprintf("<< /Type /ObjStm /N 1 /First 4 /Filter /FlateDecode /Length 9000000 >>\nstream\n%s\nendstream", z),
		6: fmt.Sprintf("<< /Type /XObject /Subtype /Form /BBox [0 0 1 1] /Filter /FlateDecode /Length 7 0 R >>\nstream\n%s\nendstream", form),
	}, map[int]int{7: 5})
	b := pdfwork.NewBudget()
	_, err := Op{Budget: b}.SuggestVisible(doc, "", 1, 1000, 1000, 10000, 5000, false)
	if !workLimit(err) || b.Read() <= b.MaxRead {
		t.Errorf("2 000 Do of a 2 MiB form: %v (read %d of %d, decoded %d)", err, b.Read(), b.MaxRead, b.Decoded())
	}
}
