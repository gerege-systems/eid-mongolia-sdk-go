package validate

import (
	"bytes"
	"io"
	"reflect"
	"strconv"

	"github.com/gerege-systems/pdf"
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
// of the data; a non-integer token is 0; a token its lexer panics on ends the header). A container the library
// cannot read fails every lookup in every reader and is left to them. xref fields are read with reflect, as in
// checkObjStmGraph (missing field → fail-closed).
func checkObjStmIDs(doc []byte) (err error) {
	defer func() {
		if recover() != nil {
			err = nil // the caller makes a document the library panics on PDF_INVALID
		}
	}()
	r, err := pdf.NewReader(bytes.NewReader(doc), int64(len(doc)))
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
		ids, ok, err := objStmHeaderIDs(resolveEntry(r, int(c.id)))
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

// objStmHeaderIDs — the ids of the header pairs of object stream v as the library reads them (non-integer → 0);
// ok = false when v is not a readable /Type /ObjStm stream.
func objStmHeaderIDs(v pdf.Value) (ids []int64, ok bool, err error) {
	if v.Kind() != pdf.Stream || v.Key("Type").Name() != "ObjStm" {
		return nil, false, nil
	}
	n := v.Key("N").Int64()
	data, rerr := io.ReadAll(io.LimitReader(v.Reader(), maxObjStmBytes+1))
	if rerr != nil && len(data) == 0 || len(data) > maxObjStmBytes {
		return nil, false, nil
	}
	l := &nestLex{b: data}
	seen := map[int64]bool{}
	for i := int64(0); i < n; i++ {
		t := l.next()
		if t == tEOF || t == tErr {
			break
		}
		id := int64(0)
		if t == tWord && isIntegerToken(l.val) {
			v, perr := strconv.ParseInt(l.val, 10, 64)
			if perr != nil || v < 0 || v >= maxXrefSize || seen[v] {
				return nil, true, ErrStructure
			}
			seen[v] = true
			id = v
		}
		if t2 := l.next(); t2 == tErr {
			break // the library panics reading this pair's offset: the pair is never matched
		}
		ids = append(ids, id)
	}
	return ids, true, nil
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
