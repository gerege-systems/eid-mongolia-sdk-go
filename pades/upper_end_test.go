package pades

import (
	"testing"
	"time"

	"github.com/gerege-systems/eid-mongolia-sdk-go/pades/internal/padestest"
	"github.com/gerege-systems/eid-mongolia-sdk-go/pades/internal/pdfwork"
)

// TestUpperEndPrepareContract — a full visible Prepare (signature scan, docId, verify page, page walks, content scan,
// serialize) of documents at the upper end of CheckStructure's object-stream work must succeed inside one operation's
// budget (CI measurement: the contract workflow runs it with -v; skipped otherwise).
func TestUpperEndPrepareContract(t *testing.T) {
	if !testing.Verbose() {
		t.Skip("measurement: go test -v")
	}
	p := loadOrCreatePKI(t)
	for _, c := range []struct {
		name         string
		objects, per int
	}{{"200 members/stream × 36 000 objects", 36_000, 200}, {"100 members/stream × 72 000 objects", 72_000, 100}} {
		doc := padestest.ObjStmHeavyPDF(c.objects, c.per, 110, 20)
		o := testOpts(p, p.citizen.cert)
		o.Appearance = &Appearance{X: 340, Y: 36, Width: 220, Height: 64}
		b := pdfwork.NewBudget()
		start := time.Now()
		_, err := prepare(doc, o, b)
		t.Logf("MEASURE prepare %s (%d B): %v, plain %d B (%.0f%%), stm %d B (%.0f%%), err %v", c.name, len(doc),
			time.Since(start).Round(time.Millisecond), b.Plain, 100*float64(b.Plain)/float64(b.PlainMax), b.Stm,
			100*float64(b.Stm)/float64(b.StmMax), err)
		if err != nil {
			t.Errorf("%s: Prepare %v", c.name, err)
		}
	}
}
