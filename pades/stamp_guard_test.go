package pades

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/gerege-systems/eid-mongolia-sdk-go/pades/internal/pdfwork"
)

// stampGuardPDF — нэг хуудас, e-Seal widget (5) → Sig (6), дардасны stream 7 (толгой hdr, өгөгдөл = маркерын мөр),
// 8 — энгийн толь.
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
	x := b.Len()
	b.WriteString("xref\n0 9\n0000000000 65535 f \n")
	for id := 1; id <= 8; id++ {
		fmt.Fprintf(&b, "%010d 00000 n \n", offs[id])
	}
	fmt.Fprintf(&b, "trailer\n<< /Size 9 /Root 1 0 R /Info 3 0 R >>\nstartxref\n%d\n%%%%EOF\n", x)
	return b.Bytes()
}

// TestReadStampStreamGuard — дардасны stream-ийн толгойд шууд бус /DecodeParms (pdfwork.StreamGuard) бол /Filter-тэй
// дардас шиг алгасна (docId ""); ижил дардас шууд /Length-тэй бол маркерын docId уншигдана.
func TestReadStampStreamGuard(t *testing.T) {
	const id = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
	marker := "/EIDVerify <</URL (https://ca.eidmongolia.mn/verify/" + id + "/1)>> BDC\n"
	for _, c := range []struct {
		name, hdr, want string
	}{
		{"direct /Length", "/Length %d", id},
		{"/DecodeParms holding a reference", "/Length %d /DecodeParms [8 0 R]", ""},
		{"/Filter (unchanged rule)", "/Length %d /Filter /FlateDecode", ""},
	} {
		doc := stampGuardPDF(c.hdr, marker)
		r, err := pdfwork.Open(doc, pdfwork.NewBudget())
		if err != nil {
			t.Fatal(err)
		}
		xr := r.Xref()
		got, end := readStamp(r, pdfwork.NewCache(), xr[5].Ptr(), xr[6].Ptr(), 1)
		if got != c.want || end != 50 {
			t.Errorf("%s: docId %q end %d, want %q 50", c.name, got, end, c.want)
		}
	}
}
