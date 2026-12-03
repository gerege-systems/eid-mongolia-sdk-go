package validate

import (
	"io"
	"reflect"
	"runtime"
	"strconv"
	"strings"

	"github.com/gerege-systems/pdf"

	"github.com/gerege-systems/eid-mongolia-sdk-go/pades/internal/pdfwork"
)

// checkObjStmIDs — every reader must find the same object-stream member. gerege-systems/pdf (Go core: Prepare,
// SealPDF, SuggestPlacement — it re-writes the Catalog and the stamp page from what it reads) takes the FIRST header
// pair whose uint32(id) equals the object number, ignoring the xref entry's index; this validator (pdfobj.go) and the
// native SDKs take the pair at the xref index. They read the same object only when the pair at the index carries the
// object number and no other pair does — otherwise what is signed differs from what an index-based viewer showed.
// Fail-closed (ErrStructure) for every object stream named by an xref entry when:
//   - an integer header id is negative or ≥ maxXrefSize (uint32 truncation lets 2^32 + 5 stand for object 5), or does
//     not fit int64 (the library panics on it);
//   - an integer header id appears twice;
//   - an xref entry (object n, this container, index i) has no header pair i, or pair i's id ≠ n.
//
// The header is read like the library (`id, _ := readToken().(int64)` per pair, at most /N pairs, ending at the end
// of the data; a non-integer token is 0; a token its lexer panics on ends the header — headerLex). A container the library
// cannot read (not a /Type /ObjStm stream, undecodable) fails every lookup in every reader and is skipped. Containers
// are checked in the order of their first member's object number. xref fields are read with reflect, as in
// checkObjStmGraph (missing field → fail-closed). The native SDKs' Structure.checkObjStmIDs is identical.
func checkObjStmIDs(doc []byte) error { return checkObjStmIDsWith(doc, pdfwork.NewBudget()) }

// checkObjStmIDsWith — checkObjStmIDs over budget b. Recover as checkObjStmGraph (graphRecovered): a library panic is
// left to the caller (it makes the document PDF_INVALID), the reader's work limit or a runtime.Error is ErrStructure —
// fail closed, never "accepted" (corpus v16; it was nil).
func checkObjStmIDsWith(doc []byte, b *pdfwork.Budget) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = graphRecovered(r)
		}
	}()
	r, err := pdfwork.Open(doc, b)
	if err != nil {
		return nil
	}
	xr := reflect.ValueOf(r.Xref())
	if xr.Len() == 0 {
		return nil
	}
	if e := xr.Index(0); !e.FieldByName("inStream").IsValid() || !e.FieldByName("stream").IsValid() ||
		!e.FieldByName("ptr").IsValid() || !e.FieldByName("offset").IsValid() {
		return ErrStructure
	}
	members := map[ref][][2]int64{} // container → (object number, header index)
	var order []ref
	for i := 0; i < xr.Len(); i++ {
		e := xr.Index(i)
		if !e.FieldByName("inStream").Bool() {
			continue
		}
		c := refOf(e.FieldByName("stream"))
		if _, ok := members[c]; !ok {
			order = append(order, c)
		}
		members[c] = append(members[c], [2]int64{int64(refOf(e.FieldByName("ptr")).id), e.FieldByName("offset").Int()})
	}
	for _, c := range order {
		if int(c.id) >= xr.Len() || refOf(xr.Index(int(c.id)).FieldByName("ptr")) != c {
			continue
		}
		ids, ok, err := objStmHeaderIDs(r, int(c.id))
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		for _, m := range members[c] {
			if m[1] < 0 || m[1] >= int64(len(ids)) || ids[m[1]] != m[0] {
				return ErrStructure
			}
		}
	}
	return nil
}

// objStmHeaderIDs — the ids of the header pairs of object stream c as the library reads them (non-integer → 0);
// ok = false when c is not a readable /Type /ObjStm stream (the library panics or the data cannot be decoded).
func objStmHeaderIDs(r *pdf.Reader, c int) (ids []int64, ok bool, err error) {
	defer func() {
		if r := recover(); r != nil {
			pdfwork.Rethrow(r) // the work limit is not "unreadable": checkObjStmIDsWith makes it ErrStructure
			ids, ok, err = nil, false, nil
		}
	}()
	v := resolveEntry(r, c)
	if v.Kind() != pdf.Stream || v.Key("Type").Name() != "ObjStm" {
		return nil, false, nil
	}
	n := v.Key("N").Int64()
	data, rerr := io.ReadAll(io.LimitReader(v.Reader(), maxObjStmBytes+1))
	pdfwork.CheckRead(rerr) // the work limit is not "unreadable" (recovered below → ErrStructure)
	if rerr != nil || len(data) > maxObjStmBytes {
		return nil, false, nil
	}
	h := &headerLex{b: data}
	seen := map[int64]bool{}
	for i := int64(0); i < n; i++ {
		tok, ok := h.token()
		if !ok {
			break
		}
		id := int64(0)
		if isIntegerToken(tok) {
			v, perr := strconv.ParseInt(tok, 10, 64)
			if perr != nil || v < 0 || v >= maxXrefSize || seen[v] {
				return nil, true, ErrStructure
			}
			seen[v] = true
			id = v
		}
		if _, ok := h.token(); !ok {
			break // end of data or a token the library panics on: this pair is never matched
		}
		ids = append(ids, id)
	}
	return ids, true, nil
}

// headerLex — the library's readToken as an object-stream header reads it (the native SDKs' PdfLexer.headerToken,
// identical): a keyword / number is returned as its text; a delimiter token ([ ] { } << >>), a string or a name is
// consumed and returned as "" (not an integer → 0). ok = false at the end of data or at a token the library panics on
// (a lone ")" or ">", an unterminated or malformed string, a malformed # escape in a name).
type headerLex struct {
	b   []byte
	pos int
}

func (h *headerLex) token() (string, bool) {
	b := h.b
	for h.pos < len(b) {
		if isPDFSpace(b[h.pos]) {
			h.pos++
		} else if b[h.pos] == '%' {
			for h.pos < len(b) && b[h.pos] != '\r' && b[h.pos] != '\n' {
				h.pos++
			}
		} else {
			break
		}
	}
	if h.pos >= len(b) {
		return "", false
	}
	c := b[h.pos]
	next := byte(0)
	if h.pos+1 < len(b) {
		next = b[h.pos+1]
	}
	switch {
	case c == '[' || c == ']' || c == '{' || c == '}':
		h.pos++
		return "", true
	case (c == '<' || c == '>') && next == c:
		h.pos += 2
		return "", true
	case c == '<':
		h.pos++
		return "", h.hexString()
	case c == '(':
		h.pos++
		return "", h.literalString()
	case c == '/':
		h.pos++
		return "", h.name()
	case c == ')' || c == '>':
		return "", false
	}
	s := h.pos
	for h.pos < len(b) && !isPDFSpace(b[h.pos]) && !isPDFDelim(b[h.pos]) {
		h.pos++
	}
	return string(b[s:h.pos]), true
}

func isHex(c byte) bool { return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F' }

// hexString — after "<": digit pairs (whitespace anywhere) up to ">"; a non-hex byte or the end of data fails.
func (h *headerLex) hexString() bool {
	next := func() (byte, bool) {
		for h.pos < len(h.b) && isPDFSpace(h.b[h.pos]) {
			h.pos++
		}
		if h.pos >= len(h.b) {
			return 0, false
		}
		h.pos++
		return h.b[h.pos-1], true
	}
	for {
		c, ok := next()
		if !ok {
			return false
		}
		if c == '>' {
			return true
		}
		c2, ok := next()
		if !ok || !isHex(c) || !isHex(c2) {
			return false
		}
	}
}

// literalString — after "(": balanced parentheses; escapes n r b t f ( ) \\ EOL and octal ≤ 255 (any other escape
// fails); the end of data fails.
func (h *headerLex) literalString() bool {
	b := h.b
	for depth := 1; h.pos < len(b); {
		c := b[h.pos]
		h.pos++
		switch c {
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return true
			}
		case '\\':
			if h.pos >= len(b) {
				return false
			}
			e := b[h.pos]
			h.pos++
			switch {
			case strings.IndexByte("nrbtf()\\\n", e) >= 0:
			case e == '\r':
				if h.pos < len(b) && b[h.pos] == '\n' {
					h.pos++
				}
			case '0' <= e && e <= '7':
				x := int(e - '0')
				for k := 0; k < 2 && h.pos < len(b) && '0' <= b[h.pos] && b[h.pos] <= '7'; k++ {
					x = x*8 + int(b[h.pos]-'0')
					h.pos++
				}
				if x > 255 {
					return false
				}
			default:
				return false
			}
		}
	}
	return false
}

// name — after "/": regular bytes up to a delimiter or whitespace; "#" must be followed by two hex digits.
func (h *headerLex) name() bool {
	b := h.b
	for h.pos < len(b) && !isPDFSpace(b[h.pos]) && !isPDFDelim(b[h.pos]) {
		if b[h.pos] == '#' {
			if h.pos+2 >= len(b) || !isHex(b[h.pos+1]) || !isHex(b[h.pos+2]) {
				return false
			}
			h.pos += 3
		} else {
			h.pos++
		}
	}
	return true
}

// isIntegerToken — the library's isInteger: optional sign, one or more digits.
func isIntegerToken(s string) bool {
	if len(s) > 0 && (s[0] == '+' || s[0] == '-') {
		s = s[1:]
	}
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// graphRecovered — checkObjStmGraph's recover: a library panic is left to the caller (nil; it fails the document
// itself), the work limit of its reader (pdfwork: each container re-reads its /Extends chain — 100 000 tiny streams
// extending one stream with a 5 MB dictionary were ~500 GB of lexing) is ErrStructure.
// A runtime.Error (index out of range, nil dereference — the reflect walk or a library bug) is ErrStructure too: the
// check must fail closed, not silently pass and skip its guards.
func graphRecovered(r any) error {
	switch r.(type) {
	case *pdfwork.LimitError, *pdf.BudgetError, runtime.Error:
		return ErrStructure
	}
	return nil
}
