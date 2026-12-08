// Package pdfwork bounds the work github.com/gerege-systems/pdf does for one SDK operation (Prepare, SuggestPlacement,
// SealPDF, Complete's DSS revision, ValidatePDF's extraction).
//
// Since gerege-systems/pdf v0.1.5 the library meters itself: every reader the SDK builds over an untrusted document is
// made with Open, which passes the operation's Budget (a *pdf.Budget, shared by all readers of the operation) to
// pdf.NewReaderOptions. The library decodes each object stream once per reader and indexes its header, guards reference
// cycles inside one lookup and bounds predictor and cross-reference parameters before allocating. Loops that touch
// objects repeatedly still read them through a Cache (each reference resolved once per reader), so a pass over a
// document is one lookup per object. That includes validate.CheckStructure's own readers.
package pdfwork

import (
	"bytes"
	"errors"
	"reflect"

	"github.com/gerege-systems/pdf"
)

// Default limits per SDK operation (one Budget shared by every reader of that operation).
//
// MaxRead — pdf.Budget.MaxRead: bytes the library's parser consumes (from the file and from decoded object streams
// kept in memory, refunding what a 4 KiB load did not use), raw stream bytes read from the file, and the %EOF search.
// The pre-v0.1.5 meter (an io.ReaderAt charging 64-byte reads) had the same 64 MiB limit; the library charges exact
// bytes, so a lookup costs what it parses — the per-reader Cache keeps a pass at one lookup per object, and
// validate.CheckStructure caps the objects (2^21 xref entries) and the document (MaxPDFBytes).
//
// MaxDecoded — pdf.Budget.MaxDecoded: bytes every stream filter produces (FlateDecode output, PNG predictor output and
// the inflated input it consumes) plus 32 bytes per cross-reference entry. The pre-v0.1.5 meter charged only object
// streams, once per member lookup (the library then re-inflated the container for every member); the limit stays
// 1.5 GiB and now also covers content, form, DSS and stamp streams. Every read of a stream also charges its encoded
// bytes to MaxRead, so inflate work is bounded by min(MaxDecoded, MaxRead × the compression ratio): the slowest shape
// per decoded byte (literal-heavy data, ~2.3:1, ~180 MB/s on the CI runner) stops at the read limit after ~150 MB.
//
// MaxObjStmCache — decoded object-stream bytes one reader keeps (pdf.Options.MaxObjStmCache; the library's default is
// 8 MiB). The library charges an entry its data plus 8 bytes per decoded chunk and 32 bytes per header pair; a stream
// that does not fit is decoded again on every member lookup and charged again (fail closed: the budget, not the
// cache, bounds the work). validate.CheckStructure caps decoded FlateDecode object streams at 32 MiB in all
// (maxObjStmBytes) and the document at 10 MiB, so 48 MiB keeps every object stream of documents real writers produce
// (a few hundred members per stream); only a document with on the order of a million header pairs can overflow it.
//
// Read per operation, for a document CheckStructure accepts: one reader's pass parses each object once — the file's
// objects (≤ the document), the decoded object streams' members (≤ 32 MiB + uncompressed streams in the document) —
// and reads each stream's encoded bytes once (≤ the document): within MaxRead for one pass even at those bounds.
// Operations with several readers (Prepare) walk pages, not every member, in all but the first.
const (
	MaxRead        = 64 << 20
	MaxDecoded     = 3 << 29
	MaxObjStmCache = 48 << 20
)

// Budget — the work one SDK operation may do; shared by all its readers (safe for concurrent use). Read() and
// Decoded() report what was charged, Err() the *pdf.BudgetError once a limit was passed (it stays passed: every later
// lookup panics with it and every stream read returns it).
type Budget = pdf.Budget

// NewBudget — a Budget with the default limits.
func NewBudget() *Budget { return &pdf.Budget{MaxRead: MaxRead, MaxDecoded: MaxDecoded} }

// Exceeded — a limit of b was passed (a reader of this operation panicked with *pdf.BudgetError or a stream read
// returned it, perhaps where a lenient step recovered or ignored it): the operation must fail.
func Exceeded(b *Budget) bool { return b != nil && b.Err() != nil }

// LimitError — another per-operation work limit (the verify-page scan) was exceeded. It is panicked like the library's
// *pdf.BudgetError; a recover() that softens a library panic must re-panic both (Rethrow) so the operation fails
// (PDF_INVALID).
type LimitError struct{ What string }

func (e *LimitError) Error() string {
	return "PDF задлалын хязгаар хэтэрлээ: " + e.What
}

// Rethrow re-panics r when it is a work limit: *LimitError or the library's *pdf.BudgetError.
func Rethrow(r any) {
	switch e := r.(type) {
	case *LimitError:
		panic(e)
	case *pdf.BudgetError:
		panic(e)
	}
}

// CheckRead panics with the *pdf.BudgetError carried by err, the error of a stream read: the library returns the work
// limit from Read instead of panicking, and a caller that treats an unreadable stream as absent must not carry on.
func CheckRead(err error) {
	var be *pdf.BudgetError
	if errors.As(err, &be) {
		panic(be)
	}
}

// Open — a library reader over doc whose work is charged to b. It may panic (the library does); callers recover. A
// limit passed while opening panics with the *pdf.BudgetError, as a later lookup would. The validator reads through
// Open: its own xref rules (validate.openView) decide what it rejects, as in the CA.
func Open(doc []byte, b *Budget) (*pdf.Reader, error) {
	r, err := pdf.NewReaderOptions(bytes.NewReader(doc), int64(len(doc)), &pdf.Options{Budget: b, MaxObjStmCache: MaxObjStmCache})
	if err != nil {
		CheckRead(err)
		return nil, err
	}
	return r, nil
}

// OpenStrict — Open after the library's StrictXref check: a file whose cross-reference the e-ID validator rejects
// (ca-eidmongolia-mn docs/specs/hybrid-xref.md) does not open. The signer's base reader (core) uses it, so Prepare
// and Seal refuse what the validator rejects, as the TS/.NET/Java SDKs do. The check runs on a reader of its own over
// a fresh budget (one read of the file plus the xref sections), so b meters the operation's reads as before.
func OpenStrict(doc []byte, b *Budget) (*pdf.Reader, error) {
	if _, err := pdf.NewReaderOptions(bytes.NewReader(doc), int64(len(doc)), &pdf.Options{Budget: NewBudget(), StrictXref: true}); err != nil {
		return nil, err
	}
	return Open(doc, b)
}

// refsInto — v (a raw value: a stream's header, dictionaries and arrays in it, depth ≤ 32) holds a reference to an
// object number in in.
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
// The rules predate gerege-systems/pdf v0.1.5 (which caches object streams, guards reference cycles and caps predictor
// parameters itself); they are kept unchanged so that which DSS and stamp streams count as evidence — and so every
// report — stays the same (validate corpus, case dss-ocsp-stream-predictor). A stream is unsafe when:
//   - /Length, /Filter or /DecodeParms (at any depth) references an object stored in an object stream;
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
	before := g.b.Read()
	l := v.Key("Length")
	return g.b.Read()-before <= maxLengthObjBytes && l.Kind() == pdf.Integer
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
