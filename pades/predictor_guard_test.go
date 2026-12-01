package pades

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/gerege-systems/pdf"

	"github.com/gerege-systems/eid-mongolia-sdk-go/pades/internal/validate"
)

// predictorContainerPDF — объект 5 нь /Type-гүй stream 9-ийн гишүүн гэж xref-д заасан; stream 9-д /Filter /FlateDecode
// /DecodeParms << /Predictor 12 /Columns 10^11 >> (уншигч 2 × 10^11 байт хуваарилах байсан).
func predictorContainerPDF() []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n")
	offs := map[int]int{1: b.Len()}
	b.WriteString("1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
	offs[2] = b.Len()
	b.WriteString("2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n")
	offs[3] = b.Len()
	b.WriteString("3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >>\nendobj\n")
	data := zdeflate([]byte("5 0 << >>"))
	offs[9] = b.Len()
	fmt.Fprintf(&b, "9 0 obj\n<< /N 1 /First 4 /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 100000000000 >> /Length %d >>\nstream\n", len(data))
	b.Write(data)
	b.WriteString("\nendstream\nendobj\n")
	offs[10] = b.Len()
	var rows bytes.Buffer
	for id := 0; id <= 10; id++ {
		switch o, ok := offs[id]; {
		case id == 5:
			rows.Write([]byte{2, 0, 0, 0, 9, 0})
		case ok:
			rows.Write([]byte{1, byte(o >> 24), byte(o >> 16), byte(o >> 8), byte(o), 0})
		default:
			rows.Write([]byte{0, 0, 0, 0, 0, 0})
		}
	}
	fmt.Fprintf(&b, "10 0 obj\n<< /Type /XRef /Size 11 /W [1 4 1] /Root 1 0 R /Length %d >>\nstream\n", rows.Len())
	b.Write(rows.Bytes())
	fmt.Fprintf(&b, "\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", offs[10])
	return b.Bytes()
}

// TestPredictorColumnsEntryPoints — /Type-гүй агуулагчийн predictor /Columns 10^11: ValidatePDF, Prepare,
// SuggestPlacement бүгд урьдчилсан шалгалтаар (CheckStructure) PDF_INVALID, санах ой хуваарилалгүй. Хууль ёсны зураг
// (/Predictor 15 /Columns 2000) бүхий баримт гарын үсэг зурагдаж, шалгагдана.
func TestPredictorColumnsEntryPoints(t *testing.T) {
	p := loadOrCreatePKI(t)
	doc := predictorContainerPDF()
	if _, err := ValidatePDF(context.Background(), doc, ValidateOptions{Offline: true}); ErrorCode(err) != CodePDFInvalid {
		t.Errorf("ValidatePDF: %v", err)
	}
	if _, err := Prepare(doc, testOpts(p, p.citizen.cert)); ErrorCode(err) != CodePDFInvalid {
		t.Errorf("Prepare: %v", err)
	}
	if _, err := SuggestPlacement(doc, Appearance{X: 340, Y: 36, Width: 220, Height: 64}); ErrorCode(err) != CodePDFInvalid {
		t.Errorf("SuggestPlacement: %v", err)
	}

	// Хууль ёсны зураг: PNG predictor (15), мөр 2000 пиксел.
	base, err := os.ReadFile(filepath.Join(goldenDir, "input", "quartz-pdf13.pdf"))
	if err != nil {
		t.Fatal(err)
	}
	row := append([]byte{0}, bytes.Repeat([]byte{0x80}, 2000)...) // PNG filter None
	withImg := vAppendObject(t, base, "<< /Type /XObject /Subtype /Image /Width 2000 /Height 1 /ColorSpace /DeviceGray "+
		"/BitsPerComponent 8 /Filter /FlateDecode /DecodeParms << /Predictor 15 /Colors 1 /BitsPerComponent 8 /Columns 2000 >> /Length %d >>", zdeflate(row))
	if err := validate.CheckStructure(withImg); err != nil {
		t.Fatalf("CheckStructure (image /Columns 2000): %v", err)
	}
	signed := vSignWith(t, p, withImg, p.citizen, "GOLDEN TESTOV", vSigOpts{})
	rep, err := ValidatePDF(context.Background(), signed, ValidateOptions{Offline: true, Time: goldenNow,
		Roots: vPEMs(t, []string{"golden/pki/root.pem"}), Issuers: vPEMs(t, []string{"golden/pki/04.pem"})})
	if err != nil || len(rep.Signatures) != 1 || !rep.Signatures[0].CoversWholeDocument {
		t.Fatalf("ValidatePDF (image): %v", err)
	}
	for _, pr := range rep.Signatures[0].Problems {
		if pr == validate.ProblemIntegrity || pr == validate.ProblemMalformed {
			t.Fatalf("ValidatePDF (image): %v", rep.Signatures[0].Problems)
		}
	}
}

// vAppendObject — doc-ийн ард шинэ объект (дугаар = /Size; dictFmt-ийн %d = len(data)) бүхий сонгодог incremental revision.
func vAppendObject(t *testing.T, doc []byte, dictFmt string, data []byte) []byte {
	t.Helper()
	r, err := pdf.NewReader(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	tr := r.Trailer()
	root, info := tr.Key("Root").GetPtr(), tr.Key("Info").GetPtr()
	size := tr.Key("Size").Int64()
	prev := bytes.LastIndex(doc, []byte("startxref"))
	var prevOff int
	if _, err := fmt.Sscan(string(doc[prev+len("startxref"):]), &prevOff); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	b.Write(doc)
	objOff := b.Len()
	fmt.Fprintf(&b, "%d 0 obj\n"+dictFmt+"\nstream\n", size, len(data))
	b.Write(data)
	b.WriteString("\nendstream\nendobj\n")
	x := b.Len()
	infoRef := ""
	if info.GetID() != 0 {
		infoRef = fmt.Sprintf(" /Info %d 0 R", info.GetID())
	}
	fmt.Fprintf(&b, "xref\n%d 1\n%010d 00000 n \ntrailer\n<< /Size %d /Root %d 0 R%s /Prev %d >>\nstartxref\n%d\n%%%%EOF\n",
		size, objOff, size+1, root.GetID(), infoRef, prevOff, x)
	return b.Bytes()
}
