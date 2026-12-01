// Package pdfwork bounds the work github.com/gerege-systems/pdf does for one SDK operation (Prepare, SuggestPlacement,
// SealPDF, Complete's DSS revision, ValidatePDF's extraction).
//
// The library caches nothing: every Key / Index that reaches a reference parses the object again, and a lookup of an
// object inside an object stream re-inflates the stream and re-reads its header up to the object. Every reader the SDK
// builds over an untrusted document is therefore made with Open, whose io.ReaderAt charges the operation's Budget, and
// the loops that touch objects repeatedly read them through a Cache (each reference resolved once per reader). That
// includes validate.CheckStructure's own readers (checkObjStmGraph re-reads every container's /Extends chain).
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
// MaxPlain — bytes the library reads from the documents. Once a reader is open, every read is cut to readQuantum bytes (a short read the library's buffer and stream
// readers handle), so what is charged follows what the lexer consumes: an object costs its size rounded up to 64
// bytes, however the file is laid out. A legitimate operation reads each object about once (the passes over all
// objects share one cache).
//
// MaxStm — decoded object-stream bytes: each member lookup is charged its container's whole decoded length, header
// pairs included (the library inflates and re-reads the header up to the member, with no index or cache of its own —
// a pass over every member is O(decoded bytes × members per stream), and nothing exported lets a caller serve members
// from a decoded copy). One pass over every member is what validate.CheckStructure bounds (Σ header pairs × decoded
// length ≤ 2^30); Prepare adds page walks (pages × decoded length). MaxStm = 1.5 GiB keeps every document
// CheckStructure accepts within one operation's budget for a pass plus walks over a minority of pages.
//
// Measured on the CI runner (TestWorkMeasureContract / TestUpperEnd*Contract, run 46555320780): 1-byte tokens to
// MaxPlain 6.8 s, a 32 MiB-decoded member looked up to MaxStm 14.7 s; documents at the upper end of CheckStructure
// (200 members/stream × 36 000 objects, 100 × 72 000) through a full Prepare: 4.9 s / 6.6 s at 55–56 % of MaxStm.
const (
	MaxPlain = 64 << 20
	MaxStm   = 3 << 29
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
	w := &reader{doc: doc, rd: bytes.NewReader(doc), b: b, stmAt: map[int64]int{}, stm: map[int]stmInfo{},
		inStm: map[uint64]bool{}, starts: map[int64]bool{}, lookup: -1}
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
	measured         bool
	size             int64 // decoded length
	headerAt         int64 // the container's own xref offset
	dataFrom, dataTo int64 // the encoded stream data [from, to) in the file, as declared (/Length)
	cin              int64 // encoded bytes the inflate actually consumed (≤ dataTo - dataFrom)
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
	inStm     map[uint64]bool // ids of in-stream objects
	starts    map[int64]bool  // xref offsets of plain objects
	measuring bool
	// lookup — the container whose member lookup is reading its encoded data (-1 none): reads that continue it
	// sequentially from the data start, within the encoded bytes the inflate really consumed (cin), are the inflate
	// input already charged to MaxStm (max of decoded and consumed length). Any other read ends it. next — where the
	// lookup's next sequential read must start.
	lookup int
	next   int64
	// While measuring: the declared data range and the furthest read in it.
	mFrom, mTo, mEnd int64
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
		e := xs.Index(i)
		if !e.FieldByName("inStream").Bool() && e.FieldByName("offset").Int() > 0 {
			w.starts[e.FieldByName("offset").Int()] = true
		}
		if e.FieldByName("inStream").Bool() {
			w.inStm[e.FieldByName("ptr").FieldByName("id").Uint()] = true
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
	if w.measuring && off >= w.mFrom && off < w.mTo {
		w.mEnd = max(w.mEnd, off+int64(len(p)))
	}
	if id, ok := w.stmAt[off]; ok && w.rdr != nil && !w.measuring {
		s := w.stm[id]
		if !s.measured {
			s = w.measure(id, off)
		}
		w.b.stm(max(s.size, s.cin))
		w.b.plain(int64(len(p)))
		w.lookup, w.next = id, s.dataFrom
		return w.rd.ReadAt(p, off)
	}
	if w.lookup >= 0 {
		s := w.stm[w.lookup]
		switch {
		case off > s.headerAt && off < s.dataFrom && !w.starts[off]:
			w.b.plain(int64(len(p))) // the rest of the container's dictionary
			return w.rd.ReadAt(p, off)
		case off == w.next && off >= s.dataFrom && off+int64(len(p)) <= s.dataFrom+s.cin+readQuantum:
			w.next += int64(len(p)) // encoded data the lookup inflates: charged as max(decoded, consumed)
			return w.rd.ReadAt(p, off)
		}
		w.lookup = -1
	}
	w.b.plain(int64(len(p)))
	return w.rd.ReadAt(p, off)
}

// measure — container id's decoded length and the encoded bytes its inflate consumes, once per reader (the
// measurement is charged too). A container whose encoded input is larger than its output (empty stored blocks) is
// charged the input.
func (w *reader) measure(id int, at int64) (s stmInfo) {
	w.measuring = true
	defer func() {
		w.measuring = false
		if r := recover(); r != nil {
			Rethrow(r)
			s = stmInfo{} // unreadable: the lookup that follows fails the same way
		}
		s.measured, s.headerAt = true, at
		w.stm[id] = s
	}()
	xs := w.rdr.Xref()
	p := xs[id].Ptr()
	v := w.rdr.Resolve(p, p)
	// A header reference into an object stream (/Length, /Filter, /DecodeParms …) makes the library's Reader recurse
	// into a member lookup of this container without end — a stack overflow no recover() catches. CheckStructure
	// (checkObjStmGraph) rejects such a container; it measures as 0 here and is never decoded.
	if w.refsIntoStream(v.RawData(), 0) {
		return s
	}
	// Зөвхөн шууд /Type /ObjStm, /DecodeParms-гүй агуулагчийг задална (validate.CheckStructure-ийн ObjStm-ийн дүрэмтэй
	// ижил): /Type-гүй stream-ийг уншигч гишүүн хайлтаар хэзээ ч задлахгүй (panic), харин predictor-ийн /Columns нь
	// 1+Columns байтын буфер хуваарилна (out-of-memory). Бусад нь 0 гэж хэмжигдэж задлагдахгүй.
	if !directObjStm(v.RawData()) {
		return s
	}
	if f := reflect.ValueOf(v.RawData()).FieldByName("offset"); f.IsValid() && f.Kind() == reflect.Int64 {
		if l := v.Key("Length").Int64(); l > 0 && f.Int() >= 0 {
			s.dataFrom, s.dataTo = f.Int(), f.Int()+l
		}
	}
	w.mFrom, w.mTo, w.mEnd = s.dataFrom, s.dataTo, s.dataFrom
	n, _ := io.Copy(io.Discard, io.LimitReader(v.Reader(), w.b.StmMax-w.b.Stm+1))
	s.cin = max(w.mEnd-s.dataFrom, 0)
	w.b.stm(max(n, s.cin))
	s.size = n
	return s
}

// directObjStm — raw is a stream whose dictionary has a direct /Type /ObjStm and no /DecodeParms.
func directObjStm(raw any) bool {
	rv := reflect.ValueOf(raw)
	if rv.Kind() != reflect.Struct {
		return false
	}
	hdr := rv.FieldByName("hdr")
	if !hdr.IsValid() || hdr.Kind() != reflect.Map {
		return false
	}
	key := func(k string) reflect.Value { return hdr.MapIndex(reflect.ValueOf(k).Convert(hdr.Type().Key())) }
	if key("DecodeParms").IsValid() {
		return false
	}
	t := key("Type")
	for t.IsValid() && t.Kind() == reflect.Interface && !t.IsNil() {
		t = t.Elem()
	}
	return t.IsValid() && t.Kind() == reflect.String && t.String() == "ObjStm"
}

// refsIntoStream — raw (a stream's header, dictionaries and arrays in it, depth ≤ 32) holds a reference to an object
// inside an object stream.
func (w *reader) refsIntoStream(raw any, depth int) bool {
	return refsInto(reflect.ValueOf(raw), depth, w.inStm)
}

func refsInto(v reflect.Value, depth int, in map[uint64]bool) bool {
	if depth > 32 || !v.IsValid() {
		return false
	}
	switch v.Kind() {
	case reflect.Interface:
		return !v.IsNil() && refsInto(v.Elem(), depth, in)
	case reflect.Map:
		it := v.MapRange()
		for it.Next() {
			if refsInto(it.Value(), depth+1, in) {
				return true
			}
		}
	case reflect.Slice:
		for i := 0; i < v.Len(); i++ {
			if refsInto(v.Index(i), depth+1, in) {
				return true
			}
		}
	case reflect.Struct:
		if v.Type() == objptrType {
			return in[v.FieldByName("id").Uint()]
		}
		if h := v.FieldByName("hdr"); h.IsValid() {
			return refsInto(h, depth+1, in)
		}
	}
	return false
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

// StreamGuard — for one reader: decides whether the library may read a stream (Value.Reader) without work or memory
// that validate.CheckStructure does not bound. The library's stream reader (gerege-systems/pdf read.go Value.Reader,
// applyFilter) reads, with its own uncached Key/Index, exactly:
//   - /Length (an indirect object whose body is itself a reference makes the library panic — one hop at most);
//   - /Filter, and each element of a /Filter array;
//   - /DecodeParms, each element of a /DecodeParms array, and /Predictor and /Columns in each parameter dictionary;
//     with /Predictor 12 it allocates two buffers of 1+Columns bytes and decodes a whole row (ignoring any outer limit).
//
// A stream is unsafe when:
//   - /Length, /Filter or /DecodeParms (at any depth) references an object stored in an object stream (each such
//     dereference is a full member lookup, uncached);
//   - /Filter or /DecodeParms holds any indirect reference (followed without a cache; no writer in this repository's
//     180 corpus/golden PDFs emits one in a stream it reads);
//   - a /DecodeParms dictionary has /Predictor other than 1 (/Columns 10^9 is an unrecoverable out-of-memory; DSS and
//     stamp streams in the corpora never use predictors — xref streams do, and validate.CheckStructure caps their
//     /Columns);
//   - /Length is a reference to a plain object whose parse costs more than maxLengthObjBytes (an integer object is a few
//     bytes; a padded one would be re-read on every open). Each such object is measured once per guard, against b.
//
// Other dictionary keys (/Resources, /Type …) are not read by the stream reader and do not matter. Callers skip an
// unsafe stream (absent evidence) or, where a read failure is already fatal, fail.
type StreamGuard struct {
	in     map[uint64]bool
	b      *Budget
	length map[uint64]bool // plain /Length object → acceptable
}

// maxLengthObjBytes — the most plain bytes resolving an indirect /Length may read.
const maxLengthObjBytes = 4 << 10

// NewStreamGuard — the guard for reader r, whose reads are charged to b (object numbers stored in object streams are
// read once from r's xref).
func NewStreamGuard(r *pdf.Reader, b *Budget) *StreamGuard {
	g := &StreamGuard{in: map[uint64]bool{}, b: b, length: map[uint64]bool{}}
	xs := reflect.ValueOf(r.Xref())
	for i := 0; i < xs.Len(); i++ {
		e := xs.Index(i)
		in, ptr := e.FieldByName("inStream"), e.FieldByName("ptr")
		if !in.IsValid() || !ptr.IsValid() {
			g.in = nil // unknown layout: every stream counts as unsafe (fail closed)
			return g
		}
		if in.Bool() {
			g.in[ptr.FieldByName("id").Uint()] = true
		}
	}
	return g
}

// Unsafe — v is a stream the library must not read (see StreamGuard), or the xref layout is unknown.
func (g *StreamGuard) Unsafe(v pdf.Value) bool {
	if v.Kind() != pdf.Stream {
		return false
	}
	hdr := reflect.ValueOf(v.RawData()).FieldByName("hdr")
	if g.in == nil || !hdr.IsValid() || hdr.Kind() != reflect.Map {
		return true
	}
	entry := func(k string) reflect.Value { return hdr.MapIndex(reflect.ValueOf(k).Convert(hdr.Type().Key())) }
	for _, k := range []string{"Length", "Filter", "DecodeParms"} {
		if e := entry(k); e.IsValid() && refsInto(e, 0, g.in) {
			return true
		}
	}
	for _, k := range []string{"Filter", "DecodeParms"} {
		if e := entry(k); e.IsValid() && hasRef(e, 0) {
			return true
		}
	}
	if e := entry("DecodeParms"); e.IsValid() && predictor(e, 0) {
		return true
	}
	if e := entry("Length"); e.IsValid() {
		if r, ok := asRef(e); ok {
			okLen, seen := g.length[r.id]
			if !seen {
				okLen = g.measureLength(v)
				g.length[r.id] = okLen
			}
			if !okLen {
				return true
			}
		}
	}
	return false
}

// measureLength — resolving v's indirect /Length reads at most maxLengthObjBytes and yields an integer.
func (g *StreamGuard) measureLength(v pdf.Value) (ok bool) {
	if g.b == nil {
		return false
	}
	defer func() {
		if r := recover(); r != nil {
			Rethrow(r)
			ok = false
		}
	}()
	before := g.b.Plain
	l := v.Key("Length")
	return g.b.Plain-before <= maxLengthObjBytes && l.Kind() == pdf.Integer
}

// asRef — v (a raw value) is an indirect reference.
func asRef(v reflect.Value) (ref, bool) {
	for v.IsValid() && v.Kind() == reflect.Interface && !v.IsNil() {
		v = v.Elem()
	}
	if !v.IsValid() || v.Kind() != reflect.Struct || v.Type() != objptrType {
		return ref{}, false
	}
	return ref{id: v.FieldByName("id").Uint(), gen: v.FieldByName("gen").Uint()}, true
}

// predictor — a parameter dictionary in v (the dictionary itself or an array element, depth ≤ 4) has /Predictor
// other than the integer 1.
func predictor(v reflect.Value, depth int) bool {
	if depth > 4 || !v.IsValid() {
		return depth > 4
	}
	switch v.Kind() {
	case reflect.Interface:
		return !v.IsNil() && predictor(v.Elem(), depth)
	case reflect.Map:
		p := v.MapIndex(reflect.ValueOf("Predictor").Convert(v.Type().Key()))
		if !p.IsValid() {
			return false
		}
		for p.Kind() == reflect.Interface && !p.IsNil() {
			p = p.Elem()
		}
		return p.Kind() != reflect.Int64 || p.Int() != 1
	case reflect.Slice:
		for i := 0; i < v.Len(); i++ {
			if predictor(v.Index(i), depth+1) {
				return true
			}
		}
	}
	return false
}

// hasRef — v (a raw value: reference, dictionary, array) is or holds an indirect reference (depth ≤ 32; deeper → true).
func hasRef(v reflect.Value, depth int) bool {
	if depth > 32 {
		return true
	}
	if !v.IsValid() {
		return false
	}
	switch v.Kind() {
	case reflect.Interface:
		return !v.IsNil() && hasRef(v.Elem(), depth)
	case reflect.Map:
		it := v.MapRange()
		for it.Next() {
			if hasRef(it.Value(), depth+1) {
				return true
			}
		}
	case reflect.Slice:
		for i := 0; i < v.Len(); i++ {
			if hasRef(v.Index(i), depth+1) {
				return true
			}
		}
	case reflect.Struct:
		return v.Type() == objptrType
	}
	return false
}
