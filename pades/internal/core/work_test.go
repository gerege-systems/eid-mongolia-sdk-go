package core

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/gerege-systems/pdf"

	"github.com/gerege-systems/eid-mongolia-sdk-go/pades/internal/pdfwork"
)

// Work bound (pdfwork, work.go): the PDF library re-parses an object on every Key / Index that reaches it, so the node
// bound alone left hours of parsing (a 4 MiB object reached 2^18 times). These tests assert the work counters — objects
// resolved (Cache.Resolves) and bytes the library charged to its budget (Budget.Read / Budget.Decoded) — not
// wall-clock time.

const pad = 4 << 20 // a 4 MiB object

func padded(dict string) string {
	return dict[:len(dict)-2] + "/Pad (" + strings.Repeat("x", pad) + ") >>"
}

func refs(id, n int) string { return strings.TrimSpace(strings.Repeat(fmt.Sprintf("%d 0 R ", id), n)) }

// objStmTreePDF — obj 1 Catalog (/Pages 2 0 R), obj 2 = member of the Flate ObjStm 3 (decoded: header + member),
// obj 4 the xref stream (W [1 4 1]).
func objStmTreePDF(member string) []byte { return objStmTreePDFLead(member, "") }

// objStmTreePDFLead — objStmTreePDF whose ObjStm xref offset points at lead (whitespace / a comment) before `3 0 obj`:
// the library's lexer skips it.
func objStmTreePDFLead(member, lead string) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.5\n%\xe2\xe3\xcf\xd3\n")
	off1 := b.Len()
	b.WriteString("1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
	off3 := b.Len()
	head := "2 0 "
	b.WriteString(lead + "3 0 obj\n" + fxFlate(fmt.Sprintf("/Type /ObjStm /N 1 /First %d ", len(head)), head+member) + "\nendobj\n")
	off4 := b.Len()
	row := func(t byte, f2 int, f3 byte) []byte {
		return []byte{t, byte(f2 >> 24), byte(f2 >> 16), byte(f2 >> 8), byte(f2), f3}
	}
	rows := bytes.Join([][]byte{row(0, 0, 0xff), row(1, off1, 0), row(2, 3, 0), row(1, off3, 0), row(1, off4, 0)}, nil)
	fmt.Fprintf(&b, "4 0 obj\n<< /Type /XRef /Size 5 /W [1 4 1] /Index [0 5] /Root 1 0 R /Length %d >>\nstream\n", len(rows))
	b.Write(rows)
	fmt.Fprintf(&b, "\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", off4)
	return b.Bytes()
}

func openWork(t *testing.T, doc []byte, b *pdfwork.Budget) *incremental {
	t.Helper()
	inc, err := openIncrementalB(doc, b)
	if err != nil {
		t.Fatal(err)
	}
	return inc
}

func limits(read, decoded int64) *pdfwork.Budget {
	return &pdfwork.Budget{MaxRead: read, MaxDecoded: decoded}
}

// workLimit — err is the operation failing on a work limit: the library's *pdf.BudgetError or pdfwork.LimitError,
// recovered into ErrPDF.
func workLimit(err error) bool {
	m := fmt.Sprint(err)
	return errors.Is(err, ErrPDF) && (strings.Contains(m, "хязгаар хэтэрлээ") || strings.Contains(m, " budget of "))
}

// A large self-kid is parsed once; the walk then ends at the node bound (it was 2^18 × 4 MiB of parsing).
func TestWorkLargeSelfKid(t *testing.T) {
	doc := pageTreePDF(padded("<< /Type /Pages /Kids [2 0 R 2 0 R] /Count 2 >>"))
	inc := openWork(t, doc, pdfwork.NewBudget())
	within(t, "large self-kid", func() {
		if _, err := pageCount(inc); !treeBound(err) {
			t.Errorf("pageCount: %v", err)
		}
	})
	if inc.cache.Resolves != 1 || inc.budget.Read() > 2*int64(len(doc)) {
		t.Errorf("resolves %d, read %d (document %d)", inc.cache.Resolves, inc.budget.Read(), len(doc))
	}
}

// The same node inside a Flate object stream: the one lookup decodes the stream once (charged its decoded length) and
// parses the member (charged as read).
func TestWorkObjStmSelfKid(t *testing.T) {
	doc := objStmTreePDF(padded("<< /Type /Pages /Kids [2 0 R 2 0 R] /Count 2 >>"))
	if len(doc) > 1<<20 {
		t.Fatalf("document %d bytes: the padding should compress", len(doc))
	}
	inc := openWork(t, doc, pdfwork.NewBudget())
	within(t, "objstm self-kid", func() {
		if _, err := pageCount(inc); !treeBound(err) {
			t.Errorf("pageCount: %v", err)
		}
	})
	s := int64(pad + 100)
	if d := inc.budget.Decoded(); inc.cache.Resolves != 1 || d < pad || d > s+1<<10 || inc.budget.Read() < pad {
		t.Errorf("resolves %d, decoded %d, read %d", inc.cache.Resolves, d, inc.budget.Read())
	}
	// The whole bounded walk decodes the stream once (with v0.1.4 every lookup re-inflated it: the old meter needed the
	// work of 4 lookups here).
	if _, err := pageCount(openWork(t, doc, limits(pdfwork.MaxRead, s+1<<10))); !treeBound(err) {
		t.Errorf("walk within one decode: %v", err)
	}
}

// Ten library lookups of one member, made without the SDK's cache (r.Resolve), decode its object stream once — the
// library keeps the decoded stream (pdfwork.MaxObjStmCache) — and charge the member's parse every time: the work is
// linear in the lookups however the container's xref offset is padded (whitespace or a comment before `3 0 obj`, which
// the library skips). The pre-v0.1.5 meter charged each lookup the whole decoded stream (≥ 11 × the stream here).
func TestWorkObjStmChargeNotEvaded(t *testing.T) {
	for name, lead := range map[string]string{
		"65 spaces": strings.Repeat(" ", 65),
		"comment":   "%c\n",
		"none":      "",
	} {
		doc := objStmTreePDFLead(padded("<< /Type /Pages /Kids [] /Count 0 >>"), lead)
		inc := openWork(t, doc, pdfwork.NewBudget())
		xs := inc.rdr.Xref()
		p := xs[2].Ptr()
		for range 10 {
			if v := inc.rdr.Resolve(p, p); v.Key("Type").Name() != "Pages" {
				t.Fatalf("%s: member not read: %v", name, v)
			}
		}
		if d, r := inc.budget.Decoded(), inc.budget.Read(); d < pad || d > pad+2<<10 || r < 10*pad || r > 11*pad {
			t.Errorf("%s: 10 lookups charged decoded %d (want one stream, %d…%d), read %d (want 10 parses, %d…%d)",
				name, d, pad, pad+2<<10, r, 10*pad, 11*pad)
		}
	}
}

// 65 537 kids naming one large page (no cycle): one parse; the result is unchanged (65 537 pages).
func TestWorkManyKidsOneLargePage(t *testing.T) {
	doc := pageTreePDF("<< /Type /Pages /Kids ["+refs(3, 1<<16+1)+"] /Count 65537 >>",
		padded("<< /Type /Page /Parent 2 0 R "+letter+" >>"))
	inc := openWork(t, doc, pdfwork.NewBudget())
	if n, err := pageCount(inc); n != 1<<16+1 || err != nil {
		t.Fatalf("pageCount %d %v", n, err)
	}
	if inc.cache.Resolves != 2 || inc.budget.Read() > 2*int64(len(doc)) {
		t.Errorf("resolves %d, read %d (document %d)", inc.cache.Resolves, inc.budget.Read(), len(doc))
	}
	inc = openWork(t, doc, pdfwork.NewBudget())
	s, err := suggestVisible(inc, "", 0, 1000, 1000, 10000, 5000, false)
	if err != nil || s.Page != 1<<16+1 || len(s.Pages) != 1<<16+1 || !s.Pages[0].OK {
		t.Fatalf("suggestVisible %d %d %v", s.Page, len(s.Pages), err)
	}
	if inc.budget.Read() > 2*int64(len(doc)) {
		t.Errorf("suggestVisible read %d (document %d)", inc.budget.Read(), len(doc))
	}
}

// A large, self-pointing /Parent under SuggestVisible: page geometry follows /Parent 32 times per key on every page
// (62 lookups × 65 537 pages), and the scanned page's /Resources inheritance too — one parse through the cache.
func TestWorkSelfParentSuggest(t *testing.T) {
	doc := pageTreePDF("<< /Type /Pages /Kids ["+refs(3, 1<<16+1)+"] /Count 65537 >>",
		"<< /Type /Page /Parent 4 0 R "+letter+" >>", padded("<< /Type /Pages /Parent 4 0 R >>"))
	inc := openWork(t, doc, pdfwork.NewBudget())
	s, err := suggestVisible(inc, "", 0, 1000, 1000, 10000, 5000, false)
	if err != nil || s.Page != 1<<16+1 || !s.Pages[1<<16].OK {
		t.Fatalf("suggestVisible %d %v", s.Page, err)
	}
	if inc.cache.Resolves != 3 || inc.budget.Read() > 2*int64(len(doc)) {
		t.Errorf("resolves %d, read %d (document %d)", inc.cache.Resolves, inc.budget.Read(), len(doc))
	}
}

// Each limit met passes; one byte less than the work fails. The library charges a whole 4 KiB buffer load before it
// refunds what the parser did not consume, so the read limit needs that much above the work to pass.
func TestWorkLimitBoundary(t *testing.T) {
	for name, doc := range map[string][]byte{
		"plain":         pageTreePDF("<< /Type /Pages /Kids ["+refs(3, 100)+"] /Count 100 >>", padded("<< /Type /Page /Parent 2 0 R "+letter+" >>")),
		"object stream": objStmTreePDF(padded("<< /Type /Pages /Kids [] /Count 0 >>")),
	} {
		inc := openWork(t, doc, pdfwork.NewBudget())
		want, err := pageCount(inc)
		if err != nil {
			t.Fatalf("%s: pageCount %v", name, err)
		}
		read, decoded := inc.budget.Read(), inc.budget.Decoded()
		run := func(b *pdfwork.Budget) (n int, err error) {
			defer func() {
				if r := recover(); r != nil {
					err = fmt.Errorf("%w: %v", ErrPDF, r)
				}
			}()
			inc, err := openIncrementalB(doc, b)
			if err != nil {
				return 0, err
			}
			return pageCount(inc)
		}
		if n, err := run(limits(read+4<<10, decoded)); n != want || err != nil {
			t.Errorf("%s: limits = work: %d %v", name, n, err)
		}
		if _, err := run(limits(read-1, decoded)); !workLimit(err) {
			t.Errorf("%s: read limit = work - 1: %v", name, err)
		}
		if _, err := run(limits(read+4<<10, decoded-1)); decoded > 0 && !workLimit(err) {
			t.Errorf("%s: decoded limit = work - 1: %v", name, err)
		}
	}
}

// A dense page — 5 000 text runs over 20 fonts that live in a ~1 MiB object stream — scans in one pass: each font
// object is looked up once (it was 5 000 lookups × the decoded stream: gigabytes → PDF_INVALID) and the stream is
// decoded once. Read counts the document's bytes plus what is parsed from the decoded stream — at most the stream once
// (CI: read 1 279 491 for a 218 437-byte document and a 1 058 998-byte stream).
func TestWorkDenseTfPage(t *testing.T) {
	doc, s := denseTfPDF(5000, 1<<20)
	inc := openWork(t, doc, pdfwork.NewBudget())
	sg, err := suggestVisible(inc, "", 1, 1000, 1000, 10000, 5000, false)
	if err != nil || sg.Placement.Status == PlaceUnscanned {
		t.Fatalf("suggestVisible %+v %v", sg.Placement, err)
	}
	if inc.budget.Decoded() > 2*s || inc.budget.Read() > 4*int64(len(doc))+s {
		t.Errorf("decoded %d (stream %d), read %d (document %d)", inc.budget.Decoded(), s, inc.budget.Read(), len(doc))
	}
}

// denseTfPDF — page 3 (/Resources 4 0 R, /Contents 5 0 R) with n text runs over fonts 10…29; objects 4, 10…29 and a
// filler (30, pad bytes) are members of one Flate object stream. Returns the document and the stream's decoded size.
func denseTfPDF(n, pad int) ([]byte, int64) {
	var fonts []string
	members := map[int]string{}
	for i := range 20 {
		fonts = append(fonts, fmt.Sprintf("/F%d %d 0 R", i, 10+i))
		members[10+i] = fxHelvetica()
	}
	members[4] = "<< /Font << " + strings.Join(fonts, " ") + " >> >>"
	members[30] = "(" + strings.Repeat("x", pad) + ")"
	var c strings.Builder
	for i := range n {
		fmt.Fprintf(&c, "BT /F%d 9 Tf %d %d Td (Hello world) Tj ET\n", i%20, 36+i%7*70, 36+i%70*10)
	}
	plain := map[int]string{
		1: "<< /Type /Catalog /Pages 2 0 R >>",
		2: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		3: "<< /Type /Page /Parent 2 0 R " + letter + " /Resources 4 0 R /Contents 5 0 R >>",
		5: fxStream("", c.String()),
	}
	return xrefStmPDF(plain, members)
}

// xrefStmPDF — plain objects plus members of one Flate object stream (object max+1), xref stream object max+2
// (W [1 4 2]). Returns the document and the stream's decoded size.
func xrefStmPDF(plain, members map[int]string) ([]byte, int64) {
	maxID := 0
	for id := range plain {
		maxID = max(maxID, id)
	}
	for id := range members {
		maxID = max(maxID, id)
	}
	stm, xid := maxID+1, maxID+2
	var ids []int
	for id := range members {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	var head, body strings.Builder
	index := map[int]int{}
	for i, id := range ids {
		index[id] = i
		fmt.Fprintf(&head, "%d %d ", id, body.Len())
		body.WriteString(members[id] + "\n")
	}
	data := head.String() + body.String()
	var b bytes.Buffer
	b.WriteString("%PDF-1.5\n%\xe2\xe3\xcf\xd3\n")
	offs := map[int]int{}
	for id := 1; id <= maxID; id++ {
		if o, ok := plain[id]; ok {
			offs[id] = b.Len()
			fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", id, o)
		}
	}
	offs[stm] = b.Len()
	fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", stm, fxFlate(fmt.Sprintf("/Type /ObjStm /N %d /First %d ", len(ids), head.Len()), data))
	offs[xid] = b.Len()
	var rows []byte
	for id := 0; id <= xid; id++ {
		row := []byte{0, 0, 0, 0, 0, 0, 0}
		if o, ok := offs[id]; ok {
			row = []byte{1, byte(o >> 24), byte(o >> 16), byte(o >> 8), byte(o), 0, 0}
		} else if i, ok := index[id]; ok {
			row = []byte{2, byte(stm >> 24), byte(stm >> 16), byte(stm >> 8), byte(stm), byte(i >> 8), byte(i)}
		}
		rows = append(rows, row...)
	}
	fmt.Fprintf(&b, "%d 0 obj\n<< /Type /XRef /Size %d /W [1 4 2] /Index [0 %d] /Root 1 0 R /Length %d >>\nstream\n",
		xid, xid+1, xid+1, len(rows))
	b.Write(rows)
	fmt.Fprintf(&b, "\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", offs[xid])
	return b.Bytes(), int64(len(data))
}

// maxPageTreeNodes exactly entered passes; one node more fails. 33 nodes × 65 536 empty kids: 1 + 33 + 33 × 65 536.
func TestPageTreeNodeBoundary(t *testing.T) {
	if maxPageTreeNodes != 1+33*65537 {
		t.Fatalf("maxPageTreeNodes %d", maxPageTreeNodes)
	}
	mid := "<< /Type /Pages /Kids [" + refs(4, 1<<16) + "] >>"
	empty := "<< /Type /Pages /Kids [] >>"
	exact := pageTreePDF("<< /Type /Pages /Kids ["+refs(3, 33)+"] >>", mid, empty)
	over := pageTreePDF("<< /Type /Pages /Kids ["+refs(3, 33)+" 4 0 R] >>", mid, empty)
	within(t, "node boundary", func() {
		if n, err := PageCount(exact); n != 0 || err != nil {
			t.Errorf("exactly maxPageTreeNodes: %d %v", n, err)
		}
		if _, err := PageCount(over); !treeBound(err) {
			t.Errorf("maxPageTreeNodes + 1: %v", err)
		}
	})
}

// The verify-page scan reads at most maxVerifyScanAnnots /Annots entries in one operation (it read up to 10 000 per
// page on every trailing verify page — 655 M for 65 537 pages). Exactly met passes; one entry more fails.
func TestVerifyScanBound(t *testing.T) {
	uri := "https://ca.eidmongolia.mn/verify/" + verifyDocA
	doc := func(firstAnnots int) []byte {
		// 1 Catalog, 2 Pages, 3 page 1, 4…16 pages 2…14, 17 = 10 000 entries, 18 = page 1's entries, 19 text, 20 link.
		kids := []string{"3 0 R"}
		objs := []string{"", "<< /Type /Page /Parent 2 0 R " + letter + " /Annots 18 0 R >>"}
		for i := 4; i <= 16; i++ {
			kids = append(kids, fmt.Sprintf("%d 0 R", i))
			objs = append(objs, "<< /Type /Page /Parent 2 0 R "+letter+" /Annots 17 0 R >>")
		}
		objs[0] = "<< /Type /Pages /Kids [" + strings.Join(kids, " ") + "] /Count 14 >>"
		objs = append(objs, "["+refs(19, maxVerifyAnnots-1)+" 20 0 R]", "["+refs(19, firstAnnots-1)+" 20 0 R]",
			"<< /Type /Annot /Subtype /Text >>", "<< /Type /Annot /Subtype /Link /A << /S /URI /URI ("+uri+") >> >>")
		return pageTreePDF(objs...)
	}
	// 13 pages × 10 000 + page 1's entries.
	if page, n, err := DefaultStampPage(doc(maxVerifyScanAnnots-13*maxVerifyAnnots), uri); page != 14 || n != 14 || err != nil {
		t.Errorf("exactly maxVerifyScanAnnots: %d %d %v", page, n, err)
	}
	if _, _, err := DefaultStampPage(doc(maxVerifyScanAnnots-13*maxVerifyAnnots+1), uri); !workLimit(err) {
		t.Errorf("maxVerifyScanAnnots + 1: %v", err)
	}
	if _, err := SuggestVisible(doc(maxVerifyScanAnnots-13*maxVerifyAnnots+1), uri, 0, 1000, 1000, 10000, 5000, false); !workLimit(err) {
		t.Errorf("SuggestVisible maxVerifyScanAnnots + 1: %v", err)
	}
}

// objCache returns exactly what the library returns.
func TestObjCacheMatchesLibrary(t *testing.T) {
	for name, doc := range placementGoldenInputs() {
		inc, err := openIncremental(doc)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		c := inc.cache
		cmp := func(path string, v, w pdf.Value) {
			if v.Kind() != w.Kind() || v.String() != w.String() {
				t.Errorf("%s %s: cache %s, library %s", name, path, v, w)
			}
		}
		root := inc.root()
		pages := c.key(root, "Pages")
		cmp("/Pages", pages, root.Key("Pages"))
		p, ok, err := nthPage(c, pages, 1)
		if !ok || err != nil {
			t.Fatalf("%s: page 1 %v", name, err)
		}
		for _, k := range append(p.Keys(), "Missing") {
			cmp(k, c.key(p, k), p.Key(k))
		}
		if mb := p.Key("MediaBox"); mb.Len() == 4 {
			for i := range 5 {
				cmp(fmt.Sprint("MediaBox ", i), c.index(mb, i), mb.Index(i))
			}
		}
		if c.Resolves == 0 {
			t.Errorf("%s: no reference went through the cache", name)
		}
	}
}

// A 1 500-page tagged document (structure element per page) whose objects pdfcpu put in object streams: the walk,
// geometry and verify scan read each object once — far inside the default budget.
func TestWorkLegitObjStmDocument(t *testing.T) {
	const n = 1500
	doc := taggedObjStmPDF(t, n)
	inc := openWork(t, doc, pdfwork.NewBudget())
	s, err := suggestVisible(inc, "", 0, 1000, 1000, 10000, 5000, false)
	if err != nil || s.Page != n || len(s.Pages) != n {
		t.Fatalf("suggestVisible %d %d %v", s.Page, len(s.Pages), err)
	}
	if inc.budget.Read() > pdfwork.MaxRead/4 || inc.budget.Decoded() > pdfwork.MaxDecoded/4 {
		t.Errorf("read %d, decoded %d: less than 4× headroom", inc.budget.Read(), inc.budget.Decoded())
	}
	if page, pn, err := DefaultStampPage(doc, "https://ca.eidmongolia.mn/verify/"+verifyDocA); page != n || pn != n || err != nil {
		t.Errorf("DefaultStampPage %d %d %v", page, pn, err)
	}
}

// taggedObjStmPDF — an n-page tagged document (a structure element per page) rewritten by pdfcpu with object streams.
func taggedObjStmPDF(t *testing.T, n int) []byte {
	t.Helper()
	objs := []string{"", "<< /Type /StructTreeRoot /K [" + func() string {
		var k []string
		for i := range n {
			k = append(k, fmt.Sprintf("%d 0 R", 4+n+i))
		}
		return strings.Join(k, " ")
	}() + "] >>"}
	var kids []string
	for i := range n {
		kids = append(kids, fmt.Sprintf("%d 0 R", 4+i))
	}
	objs[0] = "<< /Type /Pages /Kids [" + strings.Join(kids, " ") + fmt.Sprintf("] /Count %d >>", n)
	for i := range n {
		objs = append(objs, fmt.Sprintf("<< /Type /Page /Parent 2 0 R %s /StructParents %d /Tabs /S >>", letter, i))
	}
	for i := range n {
		objs = append(objs, fmt.Sprintf("<< /Type /StructElem /S /P /P 3 0 R /Pg %d 0 R /K 0 >>", 4+i))
	}
	classic := fxPDF(append([]string{"<< /Type /Catalog /Pages 2 0 R /StructTreeRoot 3 0 R /MarkInfo << /Marked true >> >>"}, objs...)...)
	doc := xrefStreamPDF(t, classic)
	if !bytes.Contains(doc, []byte("/ObjStm")) {
		t.Fatal("no object streams")
	}
	return doc
}
