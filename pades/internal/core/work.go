package core

import (
	"github.com/gerege-systems/eid-mongolia-sdk-go/pades/internal/pdfwork"
	"github.com/gerege-systems/pdf"
)

// Work bound (pdfwork): every core reader is made by pdfwork.OpenStrict over the operation's pdfwork.Budget (bytes the PDF
// library reads; decoded object-stream bytes per member lookup), and everything that touches objects repeatedly — the
// page-tree walk, page geometry (/Parent inheritance), the verify-page scan, the content scan's resource lookups
// (Occupancy) and serialize — reads them through the operation's objCache, so each indirect object is parsed once per
// reader. Op shares one Budget between the core calls of one SDK operation (pades.Prepare).

// Op — core calls sharing one work budget. The zero Op gives each call a fresh pdfwork.NewBudget().
type Op struct{ Budget *pdfwork.Budget }

func (o Op) budget() *pdfwork.Budget {
	if o.Budget != nil {
		return o.Budget
	}
	return pdfwork.NewBudget()
}

// maxVerifyScanAnnots — the most /Annots entries one operation's verify-page scan (DefaultStampPage, SuggestVisible
// page 0) reads over all pages; the scan goes from the last page back while pages are verify pages, each up to
// maxVerifyAnnots entries. Legitimate documents end in a few verify pages with a few links each.
const maxVerifyScanAnnots = 1 << 17

// rethrowLimit — for recover()s that turn a library panic into a soft result (unscannable page, not a verify page): a
// work limit must still end the operation.
func rethrowLimit(r any) { pdfwork.Rethrow(r) }

// objCache — the operation's pdfwork.Cache plus the verify-page scan count.
type objCache struct {
	*pdfwork.Cache
	annots int
}

func newObjCache() *objCache { return &objCache{Cache: pdfwork.NewCache()} }

func (c *objCache) key(v pdf.Value, k string) pdf.Value { return c.Key(v, k) }
func (c *objCache) index(v pdf.Value, i int) pdf.Value  { return c.Index(v, i) }
func (c *objCache) isRef(v pdf.Value, i int) bool       { return c.IsRef(v, i) }
