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
	hybridBaseEnd   = 1256 // 01-hybrid-base.pdf-ийн урт = 02-ийн гарын үсгийн revision-ий суурь
	hybridSignedEnd = 2140 // 02-hybrid-signed-mobile.pdf-ийн урт = ByteRange-ийн төгсгөл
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
	if _, err := openView(hybridFixture(t, "24-plain-valid.pdf"), newPDFBudget()); err != nil {
		t.Fatalf("24-plain-valid.pdf: %v", err)
	}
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
		"10-hybrid-stm-beyond-size.pdf",
		"11-hybrid-stm-prev.pdf",
		"12-hybrid-stm-root.pdf",
		"13-hybrid-xrefstm-alias.pdf",
		"14-hybrid-stm-container-beyond-size.pdf",
		"15-hybrid-stm-gen-overflow.pdf",
		"16-hybrid-stm-duplicate-row.pdf",
		"17-hybrid-table-duplicate-row.pdf",
		"18-plain-inuse-beyond-size.pdf",
		"19-hybrid-same-section-free.pdf",
		"20-hybrid-stm-size-above-trailer.pdf",
		"21-plain-encrypt-older-section.pdf",
		"22-plain-startxref-outside-1024.pdf",
		"23-plain-junk-after-eof.pdf",
		"25-plain-obj0-in-use.pdf",
		"26-hybrid-stm-obj0-type1.pdf",
		"27-plain-subsection-1-free.pdf",
		"29-hybrid-stm-indirect-length.pdf",
		"30-plain-size-real.pdf",
		"31-hybrid-stm-predictor-colors2-bpc16.pdf",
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
	revs := testRevisions(doc)
	if got := revs.later(hybridBaseEnd); !got.SignaturesOnly || got.Signatures != 1 {
		t.Fatalf("profileBroad: авсан %+v", got)
	}
	// prod (profileOwnSigner): mobile signer-ийн яг хэлбэр.
	if got := revs.own.later(hybridBaseEnd); !got.SignaturesOnly || got.Signatures != 1 {
		t.Fatalf("profileOwnSigner: авсан %+v", got)
	}
}

// Гарын үсгийн дараах hybrid хэсэг аль ч профайлд өөрчлөлт (R5): 07 — зөвхөн stream-ээр 4-ийг солино (/Root ижил),
// 08 — /XRefStm мужийн доторх хуучин stream руу.
func TestHybridXrefLaterSections(t *testing.T) {
	for _, name := range []string{"07-hybrid-later-modifies.pdf", "08-hybrid-later-xrefstm-into-signed.pdf"} {
		t.Run(name, func(t *testing.T) {
			revs := testRevisions(hybridFixture(t, name))
			if got := revs.later(hybridSignedEnd); got != (LaterChanges{}) {
				t.Fatalf("өөрчлөлт гэж мэдээлэгдсэнгүй: %+v", got)
			}
			if got := revs.own.later(hybridSignedEnd); got != (LaterChanges{}) {
				t.Fatalf("profileOwnSigner: %+v", got)
			}
		})
	}
}

// R8: prod профайлд гарын үсгийн дараах (DSS-only) алхам Catalog-ийг ObjStm дотор бичихгүй. Хяналт: ижил алхам шууд
// Catalog-тай бол зөвшөөрөгдөнө (TestOwnSignerProfile-ийн «зөвхөн DSS» кейс).
func TestOwnProfileCompressedCatalogAfterSignature(t *testing.T) {
	base := shadowBase(nil)
	cat := "<</Type/Catalog/Pages 2 0 R/DSS<</Certs[23 0 R]>>>>"
	direct := appendRev(t, base, rev{objs: map[int]string{22: cat, 23: stream("", "DER")}, root: 22})
	if got := newRevisions(direct, knownSignatures(direct), profileOwnSigner).later(int64(len(base))); got != (LaterChanges{true, 0, false}) {
		t.Fatalf("хяналт (шууд Catalog): %+v", got)
	}
	packed := appendRev(t, base, rev{objs: map[int]string{23: stream("", "DER")}, compressed: map[int]string{22: cat}, root: 22})
	if got := newRevisions(packed, knownSignatures(packed), profileOwnSigner).later(int64(len(base))); got != (LaterChanges{}) {
		t.Fatalf("ObjStm доторх Catalog зөвшөөрөгдлөө: %+v", got)
	}
	t.Logf("profileBroad (шахалтыг зөвшөөрдөг): %+v", newRevisions(packed, knownSignatures(packed), profileBroad).later(int64(len(base))))
}

// R8: ObjStm-ийн агуулагч үе 0 байх ёстой — файл нээгдэнэ, харин 5-ыг уншихад алдаа (mobile ижил).
func TestHybridXrefObjStmContainerGeneration(t *testing.T) {
	v, err := openView(hybridFixture(t, "28-hybrid-objstm-gen1.pdf"), newPDFBudget())
	if err != nil {
		t.Fatalf("openView: %v", err)
	}
	if _, err := v.deref(pdfRef{num: 5}); err == nil {
		t.Fatal("үе 1-тэй ObjStm-оос объект уншигдлаа")
	}
}
