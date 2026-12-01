package core

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/gerege-systems/pdf"
)

// guardDSSBase — нэг хуудастай сонгодог PDF: /DSS /Certs [100 0 R], stream 100-ийн толгой hdr, өгөгдөл "hello";
// 8 — энгийн толь (/DecodeParms 8 0 R-д).
func guardDSSBase(hdr string) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n")
	offs := map[int]int{}
	obj := func(id int, body string) {
		offs[id] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", id, body)
	}
	obj(1, "<< /Type /Catalog /Pages 2 0 R /DSS 3 0 R >>")
	obj(2, "<< /Type /Pages /Kids [4 0 R] /Count 1 >>")
	obj(3, "<< /Certs [100 0 R] >>")
	obj(4, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] >>")
	obj(8, "<< /Predictor 1 >>")
	obj(100, "<< "+hdr+" >>\nstream\nhello\nendstream")
	x := b.Len()
	b.WriteString("xref\n0 5\n0000000000 65535 f \n")
	for id := 1; id <= 4; id++ {
		fmt.Fprintf(&b, "%010d 00000 n \n", offs[id])
	}
	fmt.Fprintf(&b, "8 1\n%010d 00000 n \n100 1\n%010d 00000 n \n", offs[8], offs[100])
	fmt.Fprintf(&b, "trailer\n<< /Size 101 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", x)
	return b.Bytes()
}

// TestAppendDSSGuardedOldStream — хуучин DSS-ийн stream-ийн /DecodeParms лавлагаа агуулсан бол (pdfwork.StreamGuard) AppendDSS
// түүнийг уншихгүй: хуучин заалт хэвээр, ижил агуулга шинэ stream болж давхар бичигдэнэ (алдаагүй). Аюулгүй толгойтой
// (шууд /Length) хуучин stream-тэй ижил агуулгыг дахин бичихгүй.
func TestAppendDSSGuardedOldStream(t *testing.T) {
	for _, c := range []struct {
		name  string
		hdr   string
		certs int
	}{
		{"guarded (/DecodeParms [8 0 R])", "/Length 5 /DecodeParms [8 0 R]", 2},
		{"safe (direct /Length)", "/Length 5", 1},
	} {
		out, err := AppendDSS(guardDSSBase(c.hdr), DSS{Certs: [][]byte{[]byte("hello")}})
		if err != nil {
			t.Fatalf("%s: AppendDSS: %v", c.name, err)
		}
		r, err := pdf.NewReader(bytes.NewReader(out), int64(len(out)))
		if err != nil {
			t.Fatal(err)
		}
		certs := r.Trailer().Key("Root").Key("DSS").Key("Certs")
		first := certs.Index(0).GetPtr()
		if certs.Len() != c.certs || first.GetID() != 100 {
			t.Errorf("%s: /Certs has %d entries (first %d), want %d with the old 100 0 R first", c.name, certs.Len(),
				first.GetID(), c.certs)
		}
	}
}
