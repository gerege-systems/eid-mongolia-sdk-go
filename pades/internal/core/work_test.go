package core

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/gerege-systems/pdf"
)

// Work bound (work.go): the PDF library re-parses an object on every Key / Index that reaches it, so the node bound
// alone left hours of parsing (a 4 MiB object reached 2^18 times). These tests assert the work counters — objects
// resolved (objCache.resolves) and bytes charged (workReader.used) — not wall-clock time.

const pad = 4 << 20 // a 4 MiB object

func padded(dict string) string {
	return dict[:len(dict)-2] + "/Pad (" + strings.Repeat("x", pad) + ") >>"
}

func refs(id, n int) string { return strings.TrimSpace(strings.Repeat(fmt.Sprintf("%d 0 R ", id), n)) }

// objStmTreePDF — obj 1 Catalog (/Pages 2 0 R), obj 2 = member of the Flate ObjStm 3 (decoded: header + member),
// obj 4 the xref stream (W [1 4 1]).
func objStmTreePDF(member string) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.5\n%\xe2\xe3\xcf\xd3\n")
	off1 := b.Len()
	b.WriteString("1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
	off3 := b.Len()
	head := "2 0 "
	b.WriteString("3 0 obj\n" + fxFlate(fmt.Sprintf("/Type /ObjStm /N 1 /First %d ", len(head)), head+member) + "\nendobj\n")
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

func openWork(t *testing.T, doc []byte, limit int64) *incremental {
	t.Helper()
	inc, err := openIncrementalLimit(doc, limit)
	if err != nil {
		t.Fatal(err)
	}
	return inc
}

func workLimit(err error) bool {
	return errors.Is(err, ErrPDF) && strings.Contains(fmt.Sprint(err), "хязгаар хэтэрлээ")
}

// A large self-kid is parsed once; the walk then ends at the node bound (it was 2^18 × 4 MiB of parsing).
func TestWorkLargeSelfKid(t *testing.T) {
	doc := pageTreePDF(padded("<< /Type /Pages /Kids [2 0 R 2 0 R] /Count 2 >>"))
	inc := openWork(t, doc, maxWork)
	within(t, "large self-kid", func() {
		if _, err := pageCount(inc); !treeBound(err) {
			t.Errorf("pageCount: %v", err)
		}
	})
	if inc.cache.resolves != 1 || inc.work.used > 2*int64(len(doc)) {
		t.Errorf("resolves %d, work %d (document %d)", inc.cache.resolves, inc.work.used, len(doc))
	}
}

// The same node inside a Flate object stream: the stream is inflated (measured) once and the one lookup is charged its
// decoded length — the library re-inflated it on every lookup.
func TestWorkObjStmSelfKid(t *testing.T) {
	doc := objStmTreePDF(padded("<< /Type /Pages /Kids [2 0 R 2 0 R] /Count 2 >>"))
	if len(doc) > 1<<20 {
		t.Fatalf("document %d bytes: the padding should compress", len(doc))
	}
	inc := openWork(t, doc, maxWork)
	within(t, "objstm self-kid", func() {
		if _, err := pageCount(inc); !treeBound(err) {
			t.Errorf("pageCount: %v", err)
		}
	})
	s := int64(pad + 100)
	if inc.cache.resolves != 1 || inc.work.used < pad || inc.work.used > 2*s+int64(len(doc))+1<<20 {
		t.Errorf("resolves %d, work %d", inc.cache.resolves, inc.work.used)
	}
	// The whole bounded walk fits in the work of 16 lookups (uncached, each lookup re-inflated the stream).
	if _, err := pageCount(openWork(t, doc, 16*s)); !treeBound(err) {
		t.Errorf("walk within 16 lookups of work: %v", err)
	}
}

// 65 537 kids naming one large page (no cycle): one parse; the result is unchanged (65 537 pages).
func TestWorkManyKidsOneLargePage(t *testing.T) {
	doc := pageTreePDF("<< /Type /Pages /Kids ["+refs(3, 1<<16+1)+"] /Count 65537 >>",
		padded("<< /Type /Page /Parent 2 0 R "+letter+" >>"))
	inc := openWork(t, doc, maxWork)
	if n, err := pageCount(inc); n != 1<<16+1 || err != nil {
		t.Fatalf("pageCount %d %v", n, err)
	}
	if inc.cache.resolves != 2 || inc.work.used > 2*int64(len(doc)) {
		t.Errorf("resolves %d, work %d (document %d)", inc.cache.resolves, inc.work.used, len(doc))
	}
	inc = openWork(t, doc, maxWork)
	s, err := suggestVisible(inc, "", 0, 1000, 1000, 10000, 5000, false)
	if err != nil || s.Page != 1<<16+1 || len(s.Pages) != 1<<16+1 || !s.Pages[0].OK {
		t.Fatalf("suggestVisible %d %d %v", s.Page, len(s.Pages), err)
	}
	if inc.work.used > 3*int64(len(doc)) {
		t.Errorf("suggestVisible work %d (document %d)", inc.work.used, len(doc))
	}
}

// A large, self-pointing /Parent under SuggestVisible: page geometry follows /Parent 32 times per key on every page
// (62 lookups × 65 537 pages) — one parse through the cache. Only the scanned page's Occupancy reads /Resources through
// the library (≤ 32 parses of the parent, once per operation).
func TestWorkSelfParentSuggest(t *testing.T) {
	doc := pageTreePDF("<< /Type /Pages /Kids ["+refs(3, 1<<16+1)+"] /Count 65537 >>",
		"<< /Type /Page /Parent 4 0 R "+letter+" >>", padded("<< /Type /Pages /Parent 4 0 R >>"))
	inc := openWork(t, doc, maxWork)
	s, err := suggestVisible(inc, "", 0, 1000, 1000, 10000, 5000, false)
	if err != nil || s.Page != 1<<16+1 || !s.Pages[1<<16].OK {
		t.Fatalf("suggestVisible %d %v", s.Page, err)
	}
	if inc.cache.resolves != 3 || inc.work.used > 40*int64(len(doc)) {
		t.Errorf("resolves %d, work %d (document %d)", inc.cache.resolves, inc.work.used, len(doc))
	}
}

// The work limit exactly met passes; one byte less fails.
func TestWorkLimitBoundary(t *testing.T) {
	doc := pageTreePDF("<< /Type /Pages /Kids ["+refs(3, 100)+"] /Count 100 >>", padded("<< /Type /Page /Parent 2 0 R "+letter+" >>"))
	inc := openWork(t, doc, maxWork)
	if n, err := pageCount(inc); n != 100 || err != nil {
		t.Fatalf("pageCount %d %v", n, err)
	}
	used := inc.work.used
	if inc, err := openIncrementalLimit(doc, used); err != nil {
		t.Fatalf("limit = work: open %v", err)
	} else if n, err := pageCount(inc); n != 100 || err != nil || inc.work.used != used {
		t.Fatalf("limit = work: %d %v (work %d)", n, err, inc.work.used)
	}
	err := func() (err error) {
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("%w: %v", ErrPDF, r)
			}
		}()
		inc, err := openIncrementalLimit(doc, used-1)
		if err != nil {
			return err
		}
		_, err = pageCount(inc)
		return err
	}()
	if !workLimit(err) {
		t.Fatalf("limit = work - 1: %v", err)
	}
	if _, err := PageCount(doc); err != nil {
		t.Fatalf("PageCount: %v", err)
	}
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
		if c.resolves == 0 {
			t.Errorf("%s: no reference went through the cache", name)
		}
	}
}

// A 1 500-page tagged document (structure element per page) whose objects pdfcpu put in object streams: the walk,
// geometry and verify scan read each object once — far inside maxWork.
func TestWorkLegitObjStmDocument(t *testing.T) {
	const n = 1500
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
	inc := openWork(t, doc, maxWork)
	s, err := suggestVisible(inc, "", 0, 1000, 1000, 10000, 5000, false)
	if err != nil || s.Page != n || len(s.Pages) != n {
		t.Fatalf("suggestVisible %d %d %v", s.Page, len(s.Pages), err)
	}
	if inc.work.used > 256<<20 {
		t.Errorf("work %d", inc.work.used)
	}
	t.Logf("1 500-page object-stream document (%d bytes): work %d bytes, %d objects resolved", len(doc), inc.work.used, inc.cache.resolves)
	if page, pn, err := DefaultStampPage(doc, "https://ca.eidmongolia.mn/verify/"+verifyDocA); page != n || pn != n || err != nil {
		t.Errorf("DefaultStampPage %d %d %v", page, pn, err)
	}
}
