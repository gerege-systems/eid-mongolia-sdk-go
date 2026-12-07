package validate

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Hybrid-reference PDF (classic trailer + /XRefStm, ISO 32000-1 §7.5.8.4) — docs/specs/hybrid-xref.md.
// Fixture-ууд testdata/hybrid-xref/ (README.md-д хүлээгдэх дүн; бусад SDK ижил файлыг хуулна).

const (
	hybridBaseEnd   = 805  // 01-hybrid-base.pdf-ийн урт = 02-ийн гарын үсгийн revision-ий суурь
	hybridSignedEnd = 1537 // 02-hybrid-signed-mobile.pdf-ийн урт = ByteRange-ийн төгсгөл
)

func hybridFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "hybrid-xref", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestHybridXrefOpen(t *testing.T) {
	for _, name := range []string{"01-hybrid-base.pdf", "02-hybrid-signed-mobile.pdf", "04-hybrid-same-entry.pdf"} {
		t.Run(name, func(t *testing.T) {
			v, err := openView(hybridFixture(t, name), newPDFBudget())
			if err != nil {
				t.Fatalf("openView: %v", err)
			}
			// 5 нь зөвхөн /XRefStm-д (ObjStm 6 дотор): хүснэгтийн free мөрийг stream-ийнх орлоно.
			if e := v.xref[5]; e.kind != entComp || e.off != 6 {
				t.Fatalf("5-ын мөр: %+v", e)
			}
			o, err := v.deref(pdfRef{num: 5})
			if err != nil {
				t.Fatal(err)
			}
			if d, _ := o.(pdfDict); d["BaseFont"] != pdfName("Helvetica") {
				t.Fatalf("5: %v", o)
			}
		})
	}
}

func TestHybridXrefReject(t *testing.T) {
	for _, name := range []string{
		"03-hybrid-conflict.pdf",
		"05-hybrid-xrefstm-out-of-range.pdf",
		"06-hybrid-xrefstm-not-xref.pdf",
		"09-hybrid-stream-free-hides-older.pdf",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := openView(hybridFixture(t, name), newPDFBudget()); !errors.Is(err, errPDFSyntax) {
				t.Fatalf("хүлээсэн errPDFSyntax, авсан %v", err)
			}
		})
	}
}

// Mobile signer (PdfIncremental.finish) hybrid суурин дээр classic хүснэгт + /Prev бичнэ, /XRefStm-ийг дамжуулахгүй.
func TestHybridXrefMobileSignature(t *testing.T) {
	doc := hybridFixture(t, "02-hybrid-signed-mobile.pdf")
	if len(doc) != hybridSignedEnd || len(hybridFixture(t, "01-hybrid-base.pdf")) != hybridBaseEnd {
		t.Fatal("fixture-ийн урт өөрчлөгдсөн: README ба тогтмолыг шинэчил")
	}
	if got := testRevisions(doc).later(hybridBaseEnd); !got.SignaturesOnly || got.Signatures != 1 {
		t.Fatalf("авсан %+v", got)
	}
}

func TestHybridXrefLaterSections(t *testing.T) {
	for _, name := range []string{"07-hybrid-later-modifies.pdf", "08-hybrid-later-xrefstm-into-signed.pdf"} {
		t.Run(name, func(t *testing.T) {
			if got := testRevisions(hybridFixture(t, name)).later(hybridSignedEnd); got != (LaterChanges{}) {
				t.Fatalf("өөрчлөлт гэж мэдээлэгдсэнгүй: %+v", got)
			}
		})
	}
}
