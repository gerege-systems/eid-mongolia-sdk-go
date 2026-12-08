package pades

import (
	"context"
	"crypto/x509"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/gerege-systems/eid-mongolia-sdk-go/pades/internal/validate"
)

// TestSignHybridXref — hybrid-reference PDF (classic trailer + /XRefStm, ca-eidmongolia-mn docs/specs/hybrid-xref.md;
// fixture 01, Word-ийн хэлбэр) SDK signer-ээр зурна (Prepare → Complete), гаралт validator-ийн хоёр горимд valid:
// prod (profileOwnSigner — Verify/ValidatePDF) ба profileBroad. Signer-ийн зурж чадах зүйл validator-т хүчинтэй.
func TestSignHybridXref(t *testing.T) {
	p := loadOrCreatePKI(t)
	res := citizenSign(t, p, hybridXrefFixture(t, "01-hybrid-base.pdf"))

	rep, err := Verify(res.PDF, VerifyOptions{Roots: [][]byte{p.root.cert.Raw}, Issuers: [][]byte{p.ca04.cert.Raw}, Time: goldenNow})
	if err != nil || rep.Indication != Valid || len(rep.Signatures) != 1 {
		t.Fatalf("own: %v %+v", err, rep)
	}

	raws, err := validate.ExtractBroad(res.PDF)
	if err != nil || len(raws) != 1 {
		t.Fatalf("broad Extract: %v (%d)", err, len(raws))
	}
	v := newValidator([]*x509.Certificate{p.root.cert}, nil, []*x509.Certificate{p.ca04.cert},
		func() time.Time { return goldenNow }, raws)
	brep, err := v.ValidatePDF(context.Background(), res.PDF)
	if err != nil || brep.Indication != Valid || len(brep.Signatures) != 1 {
		t.Fatalf("broad: %v %+v", err, brep)
	}
}

func hybridXrefFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("internal", "validate", "testdata", "hybrid-xref", name)) // #nosec G304 -- тест
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestPrepareRefusesHybridXrefRejects — README-ийн «reject» / «validator rejects» мөр бүрийн fixture-т signer (Prepare,
// pdfwork.Open StrictXref) гарын үсэг зурахгүй: validator-ийн татгалзахыг signer татгалзана (31 — R9 predictor).
func TestPrepareRefusesHybridXrefRejects(t *testing.T) {
	p := loadOrCreatePKI(t)
	readme := string(hybridXrefFixture(t, "README.md"))
	rows := regexp.MustCompile("(?m)^\\| `(\\d\\d-[\\w-]+\\.pdf)` \\| (?:reject|validator rejects)").FindAllStringSubmatch(readme, -1)
	if len(rows) < 24 {
		t.Fatalf("README: %d reject мөр", len(rows))
	}
	for _, m := range rows {
		t.Run(m[1], func(t *testing.T) {
			if _, err := Prepare(hybridXrefFixture(t, m[1]), testOpts(p, p.citizen.cert)); err == nil {
				t.Fatal("Prepare зурсан")
			}
		})
	}
}
