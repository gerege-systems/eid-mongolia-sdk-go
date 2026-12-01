package core

import (
	"fmt"

	"github.com/gerege-systems/pdf"
)

// PageSize — a page's visible size (CropBox, else MediaBox, after /Rotate), h100. OK = false when the page geometry
// cannot be read (no usable box, /Rotate not a multiple of 90) — a stamp cannot go on that page.
type PageSize struct {
	W, H int
	OK   bool
}

// Suggestion — SuggestVisible's result: the resolved page (1-based), the placement Prepare would choose there, and the
// visible size of every page in /Pages tree order.
type Suggestion struct {
	Page      int
	Placement Placement
	Pages     []PageSize
}

// SuggestVisible — the placement PrepareSignatureVisible would choose (PLACEMENT_SPEC.md §6, §6b) without writing
// anything. page 0 = DefaultStampPage(doc, verifyURI) (verifyURI "" = no verify pages to skip → the last page); x, y,
// w, h in h100. The rect must lie inside the page (ErrAppearance otherwise), exactly as for Prepare.
func SuggestVisible(doc []byte, verifyURI string, page, x, y, w, h int, exact bool) (s Suggestion, err error) {
	return Op{}.SuggestVisible(doc, verifyURI, page, x, y, w, h, exact)
}

// SuggestVisible — SuggestVisible charged to o's budget.
func (o Op) SuggestVisible(doc []byte, verifyURI string, page, x, y, w, h int, exact bool) (s Suggestion, err error) {
	defer func() {
		if r := recover(); r != nil {
			s, err = Suggestion{}, fmt.Errorf("%w: %v", ErrPDF, r)
		}
	}()
	inc, err := openIncrementalB(doc, o.budget())
	if err != nil {
		return Suggestion{}, err
	}
	return suggestVisible(inc, verifyURI, page, x, y, w, h, exact)
}

func suggestVisible(inc *incremental, verifyURI string, page, x, y, w, h int, exact bool) (s Suggestion, err error) {
	c := inc.cache
	pages, err := pageList(c, c.key(inc.root(), "Pages"))
	if err != nil {
		return Suggestion{}, err
	}
	n := len(pages)
	if page == 0 {
		page = n
		if verifyURI != "" {
			page = lastContentPage(c, pages, verifyURI)
		}
	}
	if page < 1 || page > n {
		return Suggestion{}, fmt.Errorf("%w: page %d > хуудасны тоо %d", ErrAppearance, page, n)
	}
	s.Page = page
	s.Pages = make([]PageSize, n)
	for i, p := range pages {
		if box, rot, err := pageGeometry(c, p); err == nil {
			vw, vh := box[2]-box[0], box[3]-box[1]
			if rot == 90 || rot == 270 {
				vw, vh = vh, vw
			}
			s.Pages[i] = PageSize{W: vw, H: vh, OK: true}
		}
	}
	box, rot, err := pageGeometry(c, pages[page-1])
	if err != nil {
		return Suggestion{}, err
	}
	if _, err := VisibleRect(box, rot, x, y, w, h); err != nil {
		return Suggestion{}, err
	}
	s.Placement = placeOnPage(c, pages[page-1], box, rot, x, y, w, h, exact)
	return s, nil
}

// pageList — the /Page objects in /Pages tree order (depth ≤ 32, at most 65 537 — as PageCount / DefaultStampPage).
func pageList(c *objCache, root pdf.Value) ([]pdf.Value, error) {
	var pages []pdf.Value
	err := walkPages(c, root, func(v pdf.Value) bool {
		pages = append(pages, v)
		return len(pages) <= 1<<16
	})
	return pages, err
}

// maxPageTreeNodes — the most /Pages tree nodes one walk enters (APPEARANCE_SPEC §1): 1 + 33 × 65 537 = 2 162 722.
// The depth limit alone does not bound the walk: a node listed as its own kid (`/Kids [1 0 R 1 0 R]`), a cycle
// between two nodes, or a subtree listed many times makes up to 2^32 nodes out of a few objects. The walk stops at the
// page limit (65 537 pages) and a page is at depth ≤ 32, so a tree in which every node leads to a page enters at most
// 65 537 pages + 32 ancestors each ≤ 33 × 65 537 nodes — whatever the fan-out (single-kid /Pages wrappers are legal).
const maxPageTreeNodes = 1 + 33*(1<<16+1)

// walkPages — calls page for every /Type /Page node of the /Pages tree in /Kids order, depth ≤ 32 (root = 0); page
// returns false to end the walk. Nodes are not deduplicated: an object listed twice is entered twice (the same /Page
// listed twice is two pages, as before). Every entered node — the root and each /Kids element, whatever its type,
// including those past the depth limit — counts; entering the node after the maxPageTreeNodes-th → ErrPDF. Every tree
// within the budget gives the same pages as the unbounded walk. A /Kids element that is a direct (inline) dictionary
// of /Type /Page or /Pages → ErrPDF (ISO 32000-1 §7.7.3.2: kids are indirect; a direct page has no object number of
// its own, so the widget's page revision would overwrite the object holding it). Nodes are read through the
// operation's objCache (each object parsed once).
func walkPages(c *objCache, root pdf.Value, page func(pdf.Value) bool) error {
	visits := 0
	done := false
	var walk func(v pdf.Value, depth int, direct bool) error
	walk = func(v pdf.Value, depth int, direct bool) error {
		if visits++; visits > maxPageTreeNodes {
			return fmt.Errorf("%w: /Pages мод %d-аас олон зангилаатай (давталт эсвэл хэт олон удаа заасан дэд мод)",
				ErrPDF, maxPageTreeNodes)
		}
		if depth > maxSerializeDepth {
			return nil
		}
		t := c.key(v, "Type").Name()
		if direct && (t == "Page" || t == "Pages") {
			return fmt.Errorf("%w: /Kids-ийн шууд (inline) /%s — хүүхэд шууд бус лавлагаа байх ёстой", ErrPDF, t)
		}
		switch t {
		case "Page":
			done = !page(v)
		case "Pages":
			kids := c.key(v, "Kids")
			for i := 0; i < kids.Len() && !done; i++ {
				if err := walk(c.index(kids, i), depth+1, !c.isRef(kids, i)); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(root, 0, false)
}
