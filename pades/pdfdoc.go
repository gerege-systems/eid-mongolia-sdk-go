package pades

import (
	"github.com/gerege-systems/pdf"

	"github.com/gerege-systems/eid-mongolia-sdk-go/pades/internal/pdfwork"
)

// pdfDoc — an untrusted input as the pades-level passes of one SDK operation read it (precheck's signature scan, the
// docId rules): one library reader whose reads are charged to the operation's pdfwork.Budget, and one object cache,
// so each object is parsed once however many passes and references reach it.
type pdfDoc struct {
	doc []byte
	b   *pdfwork.Budget
	r   *pdf.Reader
	c   *pdfwork.Cache
}

// newPDFDoc — b nil = a fresh default budget (callers outside an operation, tests).
func newPDFDoc(doc []byte, b *pdfwork.Budget) *pdfDoc {
	if b == nil {
		b = pdfwork.NewBudget()
	}
	return &pdfDoc{doc: doc, b: b}
}

// reader — opened on first use. It panics like the library does; callers recover.
func (d *pdfDoc) reader() (*pdf.Reader, error) {
	if d.r == nil {
		r, err := pdfwork.Open(d.doc, d.b)
		if err != nil {
			return nil, err
		}
		d.r, d.c = r, pdfwork.NewCache()
	}
	return d.r, nil
}
