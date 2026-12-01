package pades

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/gerege-systems/eid-mongolia-sdk-go/pades/internal/pdfwork"
)

// stampGuardPDF — нэг хуудас, e-Seal widget (5) → Sig (6), дардасны stream 7 (толгой hdr, өгөгдөл = маркерын мөр),
// 8 — энгийн толь, 9 — ObjStm 10-ын гишүүн («<< >>»); xref stream (11).
func stampGuardPDF(hdr, marker string) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n")
	offs := map[int]int{}
	obj := func(id int, body string) {
		offs[id] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", id, body)
	}
	obj(1, "<< /Type /Catalog /Pages 2 0 R >>")
	obj(2, "<< /Type /Pages /Kids [4 0 R] /Count 1 >>")
	obj(3, "<< /Producer (test) >>")
	obj(4, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Annots [5 0 R] >>")
	obj(5, "<< /Type /Annot /Subtype /Widget /FT /Sig /V 6 0 R /Rect [0 0 50 20] /AP << /N 7 0 R >> >>")
	obj(6, "<< /Type /Sig /ByteRange [0 10 20 30] >>")
	obj(7, fmt.Sprintf("<< %s >>\nstream\n%s\nendstream", fmt.Sprintf(hdr, len(marker)), marker))
	obj(8, "<< /Predictor 1 >>")
	stm := "9 0 << >>"
	obj(10, fmt.Sprintf("<< /Type /ObjStm /N 1 /First 4 /Length %d >>\nstream\n%s\nendstream", len(stm), stm))
	offs[11] = b.Len()
	var rows bytes.Buffer
	for id := 0; id <= 11; id++ {
		switch o, ok := offs[id]; {
		case id == 9:
			rows.Write([]byte{2, 0, 0, 0, 10, 0})
		case ok:
			rows.Write([]byte{1, byte(o >> 24), byte(o >> 16), byte(o >> 8), byte(o), 0})
		default:
			rows.Write([]byte{0, 0, 0, 0, 0, 0})
		}
	}
	fmt.Fprintf(&b, "11 0 obj\n<< /Type /XRef /Size 12 /W [1 4 1] /Root 1 0 R /Info 3 0 R /Length %d >>\nstream\n", rows.Len())
	b.Write(rows.Bytes())
	fmt.Fprintf(&b, "\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", offs[11])
	return b.Bytes()
}

// TestReadStampStreamGuard — дардасны stream-ийн толгойн /DecodeParms лавлагаатай (pdfwork.StreamGuard) бол stream-ийг
// уншихгүй: уншигдахгүй stream-тэй адил panic (docIDFromStamps → PDF_INVALID, TestDocIDFromStampsMalformed-ийн дүрэм);
// /Filter-тэй дардас өмнөх шигээ docId ""; шууд /Length-тэй, мөн /Resources нь object stream-ийн гишүүн (уншигч
// /Resources-ийг уншдаггүй) бол маркерын docId уншигдана — main-тэй ижил.
func TestReadStampStreamGuard(t *testing.T) {
	const id = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
	marker := "/EIDVerify <</URL (https://ca.eidmongolia.mn/verify/" + id + "/1)>> BDC\n"
	for _, c := range []struct {
		name, hdr, want string
		panics          bool
	}{
		{"direct /Length", "/Length %d", id, false},
		{"/DecodeParms holding a reference", "/Length %d /DecodeParms [8 0 R]", "", true},
		{"/DecodeParms with a predictor", "/Length %d /DecodeParms << /Predictor 12 /Columns 1000000000 >>", "", true},
		{"/Resources in an object stream", "/Length %d /Resources 9 0 R", id, false},
		{"/Filter (unchanged rule)", "/Length %d /Filter /FlateDecode", "", false},
	} {
		doc := stampGuardPDF(c.hdr, marker)
		b := pdfwork.NewBudget()
		r, err := pdfwork.Open(doc, b)
		if err != nil {
			t.Fatal(err)
		}
		xr := r.Xref()
		var got string
		var end int64
		panicked := func() (p bool) {
			defer func() { p = recover() != nil }()
			got, end = readStamp(r, pdfwork.NewCache(), b, xr[5].Ptr(), xr[6].Ptr(), 1)
			return false
		}()
		if panicked != c.panics {
			t.Errorf("%s: panicked %v, want %v", c.name, panicked, c.panics)
			continue
		}
		if c.panics {
			continue
		}
		if got != c.want || end != 50 {
			t.Errorf("%s: docId %q end %d, want %q 50", c.name, got, end, c.want)
		}
	}
}
