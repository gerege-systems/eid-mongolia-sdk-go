// Package pdfwork bounds the work github.com/gerege-systems/pdf does for one SDK operation (Prepare, SuggestPlacement,
// SealPDF, Complete's DSS revision, ValidatePDF's extraction).
//
// The library caches nothing: every Key / Index that reaches a reference parses the object again, and a lookup of an
// object inside an object stream re-inflates the stream and re-reads its header up to the object. Every reader the SDK
// builds over an untrusted document is therefore made with Open, whose io.ReaderAt charges the operation's Budget, and
// the loops that touch objects repeatedly read them through a Cache (each reference resolved once per reader).
//
// The only other readers are validate.checkObjStmGraph (CheckStructure: resolves each object-stream container named by
// the xref once, reads its header dictionary, /Extends chains ≤ 64) — bounded by the container count, not by repeated
// access.
package pdfwork

import (
	"bytes"
	"fmt"
	"io"
	"reflect"
	"sort"

	"github.com/gerege-systems/pdf"
)

// Default limits per SDK operation (one Budget shared by every reader of that operation).
//
// MaxPlain — bytes the library reads from the documents plus each object-stream lookup's header (the pairs it may
// lex). Once a reader is open, every read is cut to readQuantum bytes (a short read the library's buffer and stream
// readers handle), so what is charged follows what the lexer consumes: an object costs its size rounded up to 64
// bytes, however the file is laid out. A legitimate operation reads each object about once (the passes over all
// objects share one cache).
//
// MaxStm — decoded object-stream bytes: each member lookup is charged its container's whole decoded length (the
// library inflates up to the member). One pass over every member is bounded by validate.CheckStructure's object-stream
// work (Σ header pairs × decoded length); the page walk adds pages × decoded length.
//
// Measured on the CI runner (TestWorkMeasureContract, 2026-12-01): 1-byte tokens re-lexed to MaxPlain take 2.3 s, a
// member of a 32 MiB-decoded stream looked up to MaxStm 1.8 s, a 300 000-pair header scanned to MaxPlain 0.5 s — a
// hostile input at both limits costs ~4 s. Legitimate large inputs use at most 13 % of MaxPlain and 7 % of MaxStm (a
// 9 MB classic document with 9 000 pages read whole: 4.9 MB; a 1 500-page tagged document in object streams: 8.6 MB /
// 36 MB; a page with 5 000 text runs over fonts in a 1 MiB object stream: 0.2 MB / 23 MB). An input whose one pass
// over every object-stream member costs more than MaxStm (CheckStructure allows up to 2^30) is refused.
const (
	MaxPlain = 64 << 20
	MaxStm   = 512 << 20
)

// Budget — the work one SDK operation may do; shared by all its readers. Plain and Stm are what was charged.
type Budget struct {
	PlainMax, StmMax int64
	Plain, Stm       int64
}

// NewBudget — a Budget with the default limits.
func NewBudget() *Budget { return &Budget{PlainMax: MaxPlain, StmMax: MaxStm} }

// Exceeded — a limit was passed (a reader of this operation panicked with *LimitError, perhaps where a lenient step
// recovered it): the operation must fail.
func (b *Budget) Exceeded() bool { return b.Plain > b.PlainMax || b.Stm > b.StmMax }

func (b *Budget) plain(n int64) {
	if b.Plain += n; b.Plain > b.PlainMax {
		panic(&LimitError{fmt.Sprintf("PDF уншилт > %d байт", b.PlainMax)})
	}
}

func (b *Budget) stm(n int64) {
	if b.Stm += n; b.Stm > b.StmMax {
		panic(&LimitError{fmt.Sprintf("object stream задлалт > %d байт", b.StmMax)})
	}
}

// LimitError — a Budget (or another per-operation work limit) was exceeded. It is panicked from inside the library's
// reads; a recover() that softens a library panic must re-panic it (Rethrow) so the operation fails (PDF_INVALID).
type LimitError struct{ What string }

func (e *LimitError) Error() string {
	return "PDF задлалын хязгаар хэтэрлээ: " + e.What
}

// Rethrow re-panics r when it is a *LimitError.
func Rethrow(r any) {
	if e, ok := r.(*LimitError); ok {
		panic(e)
	}
}

// Open — a library reader over doc whose reads are charged to b. It may panic (the library does); callers recover.
func Open(doc []byte, b *Budget) (*pdf.Reader, error) {
	w := &reader{doc: doc, rd: bytes.NewReader(doc), b: b, stmAt: map[int64]int{}, stm: map[int]stmInfo{}}
	r, err := pdf.NewReader(w, int64(len(doc)))
	if err != nil {
		return nil, err
	}
	if err := w.attach(r); err != nil {
		return nil, err
	}
	return r, nil
}

type stmInfo struct {
	measured bool
	size     int64 // decoded length
	header   int64 // /First: the header the lookup lexes
}

// reader — the io.ReaderAt behind a library reader. An object-stream container is recognised by the xref offset the
// library reads it from (its own xref entry), not by re-parsing the bytes there: the library's lexer skips any amount
// of whitespace and comments before `N G obj`.
type reader struct {
	doc       []byte
	rd        *bytes.Reader
	b         *Budget
	rdr       *pdf.Reader
	stmAt     map[int64]int // xref offset of an object-stream container → index in the xref
	stm       map[int]stmInfo
	measuring bool
}

var errLayout = fmt.Errorf("pdfwork: unexpected github.com/gerege-systems/pdf xref layout")

// attach — the containers named by in-stream xref entries, and their own xref offsets (read with reflect: the library
// does not export inStream / offset; a changed layout fails closed).
func (w *reader) attach(r *pdf.Reader) error {
	w.rdr = r
	xs := reflect.ValueOf(r.Xref())
	if xs.Len() == 0 {
		return nil
	}
	e0 := xs.Index(0)
	for _, f := range []string{"inStream", "stream", "offset", "ptr"} {
		if !e0.FieldByName(f).IsValid() {
			return errLayout
		}
	}
	containers := map[uint64]bool{}
	for i := 0; i < xs.Len(); i++ {
		if e := xs.Index(i); e.FieldByName("inStream").Bool() {
			containers[e.FieldByName("stream").FieldByName("id").Uint()] = true
		}
	}
	ids := make([]int, 0, len(containers))
	for id := range containers {
		if id < uint64(xs.Len()) {
			ids = append(ids, int(id))
		}
	}
	sort.Ints(ids)
	for _, id := range ids {
		e := xs.Index(id)
		if !e.FieldByName("inStream").Bool() && e.FieldByName("offset").Int() > 0 {
			w.stmAt[e.FieldByName("offset").Int()] = id
		}
	}
	return nil
}

// readQuantum — the most bytes one read returns once the reader is open.
const readQuantum = 64

// ReadAt — the library's read, cut to readQuantum once the reader is open (n < len(p) with a nil error: the library
// reads through io.SectionReader, its buffer and bufio/zlib, all of which take short reads; NewReader's own direct
// ReadAt calls come before attach and get full reads).
func (w *reader) ReadAt(p []byte, off int64) (int, error) {
	if w.rdr != nil && len(p) > readQuantum {
		p = p[:readQuantum]
	}
	w.b.plain(int64(len(p)))
	if id, ok := w.stmAt[off]; ok && w.rdr != nil && !w.measuring {
		s := w.stm[id]
		if !s.measured {
			s = w.measure(id)
		}
		w.b.stm(s.size)
		w.b.plain(s.header)
	}
	return w.rd.ReadAt(p, off)
}

// measure — container id's decoded length and header length, once per reader (the measurement is charged too).
func (w *reader) measure(id int) (s stmInfo) {
	w.measuring = true
	defer func() {
		w.measuring = false
		if r := recover(); r != nil {
			Rethrow(r)
			s = stmInfo{} // unreadable: the lookup that follows fails the same way
		}
		s.measured = true
		w.stm[id] = s
	}()
	xs := w.rdr.Xref()
	p := xs[id].Ptr()
	v := w.rdr.Resolve(p, p)
	n, _ := io.Copy(io.Discard, io.LimitReader(v.Reader(), w.b.StmMax-w.b.Stm+1))
	w.b.stm(n)
	s.size = n
	s.header = min(max(v.Key("First").Int64(), 0), n)
	return s
}

// ref — a library reference (objptr) as a comparable key.
type ref struct {
	id  uint64
	gen uint64
}

var objptrType = reflect.TypeOf(pdf.Value{}.GetPtr())

// rawRef — the reference stored under key k (dictionary or stream dictionary) or at index i (array) of raw, if that
// entry is a reference. Values are read with reflect without Interface() (a stream's header is an unexported field).
func rawRef(raw any, k string, i int) (ref, bool) {
	rv := reflect.ValueOf(raw)
	if !rv.IsValid() {
		return ref{}, false
	}
	var e reflect.Value
	switch {
	case rv.Kind() == reflect.Slice:
		if i < 0 || i >= rv.Len() {
			return ref{}, false
		}
		e = rv.Index(i)
	case rv.Kind() == reflect.Map || rv.Kind() == reflect.Struct:
		m := rv
		if rv.Kind() == reflect.Struct {
			if m = rv.FieldByName("hdr"); !m.IsValid() || m.Kind() != reflect.Map {
				return ref{}, false
			}
		}
		if m.Type().Key().Kind() != reflect.String {
			return ref{}, false
		}
		e = m.MapIndex(reflect.ValueOf(k).Convert(m.Type().Key()))
	default:
		return ref{}, false
	}
	if e.IsValid() && e.Kind() == reflect.Interface {
		e = e.Elem()
	}
	if !e.IsValid() || e.Type() != objptrType {
		return ref{}, false
	}
	return ref{id: e.FieldByName("id").Uint(), gen: e.FieldByName("gen").Uint()}, true
}

// Cache — one reader's indirect objects, each resolved by the library once. Key / Index return exactly what
// Value.Key / Value.Index return. Resolves counts cache misses.
type Cache struct {
	objs     map[ref]pdf.Value
	Resolves int
}

// NewCache — an empty cache (for one reader: references are per document).
func NewCache() *Cache { return &Cache{objs: map[ref]pdf.Value{}} }

// Key — v.Key(k).
func (c *Cache) Key(v pdf.Value, k string) pdf.Value {
	r, ok := rawRef(v.RawData(), k, -1)
	if !ok {
		return v.Key(k)
	}
	return c.get(r, func() pdf.Value { return v.Key(k) })
}

// Index — v.Index(i).
func (c *Cache) Index(v pdf.Value, i int) pdf.Value {
	r, ok := rawRef(v.RawData(), "", i)
	if !ok {
		return v.Index(i)
	}
	return c.get(r, func() pdf.Value { return v.Index(i) })
}

// IsRef — element i of array v is an indirect reference.
func (c *Cache) IsRef(v pdf.Value, i int) bool {
	_, ok := rawRef(v.RawData(), "", i)
	return ok
}

// Entry — the object of xref entry ptr (r.Resolve(ptr, ptr)).
func (c *Cache) Entry(r *pdf.Reader, ptr any) pdf.Value {
	rv := reflect.ValueOf(ptr)
	if !rv.IsValid() || rv.Type() != objptrType {
		return r.Resolve(pdf.Value{}.GetPtr(), ptr)
	}
	key := ref{id: rv.FieldByName("id").Uint(), gen: rv.FieldByName("gen").Uint()}
	return c.get(key, func() pdf.Value { return r.Resolve(pdf.Value{}.GetPtr(), ptr) })
}

func (c *Cache) get(r ref, load func() pdf.Value) pdf.Value {
	if v, ok := c.objs[r]; ok {
		return v
	}
	c.Resolves++
	v := load()
	c.objs[r] = v
	return v
}
