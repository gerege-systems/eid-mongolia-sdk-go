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
		t.Logf("MEASURE prepare %s (%d B): %v, read %d B (%.0f%%), decoded %d B (%.0f%%), err %v", c.name, len(doc),
			time.Since(start).Round(time.Millisecond), b.Read(), 100*float64(b.Read())/float64(b.MaxRead), b.Decoded(),
			100*float64(b.Decoded())/float64(b.MaxDecoded), err)
		if err != nil {
			t.Errorf("%s: Prepare %v", c.name, err)
		}
		// Linear work: the object streams are decoded once per reader and every reader of the operation parses each
		// object once (CI: read 13 % / 26 % of MaxRead, decoded ≤ 1 %; the pre-v0.1.5 meter charged these documents
		// 55–56 % of its object-stream limit). At least 2× headroom at the upper end of CheckStructure's bounds.
		if b.Read() > b.MaxRead/2 || b.Decoded() > b.MaxDecoded/2 {
			t.Errorf("%s: less than 2× headroom (read %d, decoded %d)", c.name, b.Read(), b.Decoded())
		}
	}
}
