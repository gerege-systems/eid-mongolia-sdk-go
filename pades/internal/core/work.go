package core

import (
	"bytes"
	"fmt"
	"io"
	"reflect"

	"github.com/gerege-systems/pdf"
)

// The PDF library (github.com/gerege-systems/pdf) caches nothing: every Key / Index that reaches a reference parses the
// object again, and an object inside an object stream re-inflates that stream up to the object on every lookup. A
// node count alone therefore does not bound time — the same 9 MB object reached 2^18 times is hours of parsing. Every
// core operation (one openIncremental) is bounded two ways:
//
//   - objCache: the page-tree walk, page geometry (/Parent inheritance) and the verify-page scan resolve each indirect
//     object at most once per operation;
//   - workReader: every byte the library reads from the document, plus a whole decoded object stream for each lookup
//     inside it, is charged to maxWork; past it the operation fails with ErrPDF — a backstop for every other path.

// maxWork — the most library work (bytes, see workReader) one core operation may do. A legitimate operation reads each
// object it needs about once: a 2 000-page tree is a few MB; a 1 500-page document whose pages sit in object streams
// is (pages × decoded stream length) — 1 500 × 100 KB = 150 MB. 1 GiB of parsing / inflating is seconds.
const maxWork = 1 << 30

// maxVerifyScanAnnots — the most /Annots entries one operation's verify-page scan (DefaultStampPage, SuggestVisible
// page 0) reads over all pages; the scan goes from the last page back while pages are verify pages, each up to
// maxVerifyAnnots entries. Legitimate documents end in a few verify pages with a few links each.
const maxVerifyScanAnnots = 1 << 17

// limitError — a core work limit was exceeded. It is panicked from inside the library's reads (and the verify-page
// scan); recover()s that soften a library panic (Occupancy → unscannable, isVerifyPage → content page) re-panic it
// (rethrowLimit), and the operation's entry point returns it as ErrPDF.
type limitError struct{ what string }

func (e *limitError) Error() string {
	return "PDF задлалын хязгаар хэтэрлээ: " + e.what
}

func rethrowLimit(r any) {
	if e, ok := r.(*limitError); ok {
		panic(e)
	}
}

// workReader — the document as the PDF library reads it (io.ReaderAt), charging each read's length to limit. A read
// that starts at the `N G obj` of an object stream is the start of a member lookup (the library resolves the
// container first): it is charged the stream's whole decoded length as well (measured once per operation, the
// measurement charged too) — an upper bound of what the lookup inflates.
type workReader struct {
	doc         []byte
	rd          *bytes.Reader
	limit, used int64
	rdr         *pdf.Reader
	stmRef      map[uint32]any   // object-stream number → its reference (the library's objptr)
	stmSize     map[uint32]int64 // decoded length; absent = not measured yet
	measuring   bool
}

func newWorkReader(doc []byte, limit int64) *workReader {
	return &workReader{doc: doc, rd: bytes.NewReader(doc), limit: limit, stmRef: map[uint32]any{}, stmSize: map[uint32]int64{}}
}

// attach — the opened reader: object streams are the containers named by xref entries.
func (w *workReader) attach(rdr *pdf.Reader) {
	w.rdr = rdr
	xs := rdr.Xref()
	for i := range xs {
		s := xs[i].Stream()
		if id := s.GetID(); id != 0 {
			w.stmRef[id] = s
		}
	}
}

func (w *workReader) charge(n int64) {
	if w.used += n; w.used > w.limit {
		panic(&limitError{fmt.Sprintf("ажил > %d байт", w.limit)})
	}
}

func (w *workReader) ReadAt(p []byte, off int64) (int, error) {
	w.charge(int64(len(p)))
	if w.rdr != nil && !w.measuring {
		if id, ok := objHeaderAt(w.doc, off); ok {
			if ref, ok := w.stmRef[id]; ok {
				n, measured := w.stmSize[id]
				if !measured {
					n = w.measure(id, ref)
				}
				w.charge(n)
			}
		}
	}
	return w.rd.ReadAt(p, off)
}

// measure — the decoded length of object stream id (0 when it cannot be read: the lookup then fails the same way).
func (w *workReader) measure(id uint32, ref any) (n int64) {
	w.measuring = true
	defer func() {
		w.measuring = false
		if r := recover(); r != nil {
			rethrowLimit(r)
			n = 0
		}
		w.stmSize[id] = n
	}()
	v := w.rdr.Resolve(pdf.Value{}.GetPtr(), ref)
	n, _ = io.Copy(io.Discard, io.LimitReader(v.Reader(), w.limit-w.used+1))
	w.charge(n)
	return n
}

// objHeaderAt — `N G obj` at doc[off:] (after PDF whitespace): N.
func objHeaderAt(doc []byte, off int64) (uint32, bool) {
	if off < 0 || off >= int64(len(doc)) {
		return 0, false
	}
	b := doc[off:]
	i := 0
	for i < len(b) && i < 64 && isSpace(b[i]) {
		i++
	}
	num := func() (uint64, bool) {
		s := i
		var v uint64
		for i < len(b) && i-s < 10 && b[i] >= '0' && b[i] <= '9' {
			v = v*10 + uint64(b[i]-'0')
			i++
		}
		return v, i > s
	}
	id, ok := num()
	if !ok || i >= len(b) || !isSpace(b[i]) {
		return 0, false
	}
	for i < len(b) && isSpace(b[i]) {
		i++
	}
	if _, ok := num(); !ok {
		return 0, false
	}
	for i < len(b) && isSpace(b[i]) {
		i++
	}
	if !bytes.HasPrefix(b[i:], []byte("obj")) || id > 1<<32-1 {
		return 0, false
	}
	return uint32(id), true
}

// objCache — one operation's indirect objects, each resolved by the library once: key / index return what
// Value.Key / Value.Index return, taking a reference from the cache. The library does not export its dictionary,
// array or reference types; they are read with reflect (as validate.checkObjStmGraph does) and anything else falls
// back to the library call.
type objCache struct {
	rdr      *pdf.Reader
	objs     map[any]pdf.Value
	resolves int // references resolved (cache misses)
	annots   int // verify-page scan: /Annots entries read (maxVerifyScanAnnots)
}

var (
	objptrType = reflect.TypeOf(pdf.Value{}.GetPtr())
	dictType   = reflect.TypeOf(pdf.GetDict())
)

func newObjCache(rdr *pdf.Reader) *objCache {
	return &objCache{rdr: rdr, objs: map[any]pdf.Value{}}
}

// key — v.Key(k).
func (c *objCache) key(v pdf.Value, k string) pdf.Value {
	raw := reflect.ValueOf(v.RawData())
	if !raw.IsValid() || raw.Type() != dictType || dictType.Kind() != reflect.Map {
		return v.Key(k)
	}
	e := raw.MapIndex(reflect.ValueOf(k).Convert(dictType.Key()))
	if !e.IsValid() {
		return c.rdr.Resolve(v.GetPtr(), nil)
	}
	return c.resolve(v, e.Interface())
}

// index — v.Index(i).
func (c *objCache) index(v pdf.Value, i int) pdf.Value {
	raw := reflect.ValueOf(v.RawData())
	if !raw.IsValid() || raw.Kind() != reflect.Slice || i < 0 || i >= raw.Len() {
		return v.Index(i)
	}
	return c.resolve(v, raw.Index(i).Interface())
}

func (c *objCache) resolve(parent pdf.Value, x any) pdf.Value {
	if x == nil || reflect.TypeOf(x) != objptrType {
		return c.rdr.Resolve(parent.GetPtr(), x)
	}
	if v, ok := c.objs[x]; ok {
		return v
	}
	c.resolves++
	v := c.rdr.Resolve(parent.GetPtr(), x)
	c.objs[x] = v
	return v
}
