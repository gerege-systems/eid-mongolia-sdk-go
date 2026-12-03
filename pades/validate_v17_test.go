package pades

import (
	"bytes"
	"fmt"
	"sort"
	"strings"
)

// Corpus v17 (README «v17»): reference structures the PDF reader resolves inside itself, predictor and
// cross-reference parameters, and many references to one large member. Every input is unsigned and built here
// deterministically (no keys, no time): `-update` writes a missing file; existing files are never rewritten.

func v17Cases() []vCase {
	in := func(name string) vCase {
		return vCase{Name: name, Input: "validate/input/" + name + ".pdf", Offline: true}
	}
	return []vCase{
		in("objstm-length-self"),          // ObjStm 3 /Length 4 0 R, 4 = member of 3 → PDF_INVALID
		in("objstm-filter-self"),          // ObjStm 3 /Filter 4 0 R, 4 = member of 3 (/FlateDecode) → PDF_INVALID
		in("objstm-decodeparms-self"),     // ObjStm 3 /DecodeParms 4 0 R, 4 = member of 3 → PDF_INVALID
		in("objstm-container-in-itself"),  // xref: ObjStm 3 itself listed as member 1 of stream 3 → PDF_INVALID
		in("objstm-mutual-length"),        // ObjStm 3 /Length → member of 5, ObjStm 5 /Length → member of 3 → PDF_INVALID
		in("xref-predictor-truncated"),    // xref stream, PNG Up rows (/Columns 7), data one row minus 3 bytes short → PDF_INVALID
		in("xref-predictor-bad-tag"),      // xref stream, PNG row tag 5 (no such PNG filter) → PDF_INVALID
		in("stream-columns-zero-bomb"),    // image /DecodeParms << /Predictor 12 /Columns 0 >> over 64 MiB of zeros → PDF_INVALID
		in("xref-w-zero-small"),           // xref stream /W [0 0 0] /Index [0 3] → PDF_INVALID
		in("xref-index-total-over"),       // /Index [0 1048576 0 1048576 0 1]: each pair ≤ 2^21, rows 2^21 + 1 → PDF_INVALID
		in("xref-object-2-23"),            // /Index [0 3 8388608 1]: object number 2^23 → PDF_INVALID
		in("objstm-many-refs-one-member"), // 20 000 dictionaries × 4 references to one 4 MiB string member → PDF_NO_SIGNATURE
	}
}

func v17Inputs() map[string][]byte {
	catalog := "<< /Type /Catalog /Pages 7 0 R >>"
	pages := "<< /Type /Pages /Kids [] /Count 0 >>"
	return map[string][]byte{
		// The container's own dictionary points into the container: the reader would resolve the container to read
		// the container (v0.1.4: a stack overflow; v0.1.5: a cycle error).
		"objstm-length-self": v17PDF(map[int]string{
			1: catalog,
			3: v17ObjStm("/Length 4 0 R", false, "120", pages),
		}, map[int][2]int{4: {3, 0}, 7: {3, 1}}, "", nil),
		"objstm-filter-self": v17PDF(map[int]string{
			1: catalog,
			3: v17ObjStm("/Filter 4 0 R", true, "/FlateDecode", pages),
		}, map[int][2]int{4: {3, 0}, 7: {3, 1}}, "", nil),
		"objstm-decodeparms-self": v17PDF(map[int]string{
			1: catalog,
			3: v17ObjStm("/Filter /FlateDecode /DecodeParms 4 0 R", true, "<< /Predictor 1 >>", pages),
		}, map[int][2]int{4: {3, 0}, 7: {3, 1}}, "", nil),
		"objstm-container-in-itself": v17PDF(map[int]string{
			1: catalog,
			3: v17ObjStm("/Filter /FlateDecode", true, "0", pages),
		}, map[int][2]int{3: {3, 0}, 7: {3, 1}}, "", nil),
		// Each container's /Length is a member of the other.
		"objstm-mutual-length": v17PDF(map[int]string{
			1: catalog,
			3: v17ObjStm("/Length 6 0 R", false, "0120", pages),
			5: v17ObjStm("/Length 4 0 R", false, "0120", "0"),
		}, map[int][2]int{4: {3, 0}, 7: {3, 1}, 6: {5, 0}, 8: {5, 1}}, "", nil),
		// Cross-reference rows PNG-Up encoded (/Predictor 12 /Columns 7, W [1 4 2]); the reader reads every row.
		"xref-predictor-truncated": v17PDF(map[int]string{1: catalog, 7: pages}, nil,
			"/DecodeParms << /Predictor 12 /Columns 7 >>", func(rows []byte) []byte {
				p := v17PNGUp(rows, 7)
				return p[:len(p)-(8+3)] // the last row and 3 bytes of the one before
			}),
		"xref-predictor-bad-tag": v17PDF(map[int]string{1: catalog, 7: pages}, nil,
			"/DecodeParms << /Predictor 12 /Columns 7 >>", func(rows []byte) []byte {
				p := v17PNGUp(rows, 7)
				p[8] = 5 // the second row's filter type
				return p
			}),
		// /Columns 0: the PNG predictor consumes input and produces nothing — 64 MiB of inflate for no output.
		"stream-columns-zero-bomb": v17PDF(map[int]string{
			1: "<< /Type /Catalog /Pages 2 0 R >>",
			2: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
			3: "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im 4 0 R >> >> >>",
			4: v17Stream("/Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 8 "+
				"/Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 0 >>", vDeflate(make([]byte, 64<<20))),
		}, nil, "", nil),
		"xref-w-zero-small":     vXrefStreamPDF([]int{0, 0, 0}, "/Index [0 3]", nil),
		"xref-index-total-over": vXrefStreamPDF([]int{1, 4, 2}, "/Index [0 1048576 0 1048576 0 1]", nil),
		"xref-object-2-23":      vXrefStreamPDF([]int{1, 4, 2}, "/Index [0 3 8388608 1]", nil),
		"objstm-many-refs-one-member": func() []byte {
			objs := map[int]string{
				1: "<< /Type /Catalog /Pages 7 0 R /AcroForm << /Fields [" + v17Refs(9, 20000) + "] >> >>",
				3: v17ObjStm("/Filter /FlateDecode", true, "("+strings.Repeat("x", 4<<20)+")", pages),
			}
			for k := range 20000 {
				objs[9+k] = "<< /FT 4 0 R /A 4 0 R /Subtype 4 0 R /Contents 4 0 R >>"
			}
			return v17PDF(objs, map[int][2]int{4: {3, 0}, 7: {3, 1}}, "", nil)
		}(),
	}
}

// v17Refs — n references `id 0 R`, id+1 … (space-separated).
func v17Refs(id, n int) string {
	var b strings.Builder
	for k := range n {
		if k > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%d 0 R", id+k)
	}
	return b.String()
}

// v17Stream — a stream object body: << dict /Length len(data) >> stream … endstream.
func v17Stream(dict string, data []byte) string {
	return fmt.Sprintf("<< %s /Length %d >>\nstream\n%s\nendstream", dict, len(data), data)
}

// v17ObjStm — the spec of an object stream whose members are given in header order; v17PDF builds it
// (v17BuildObjStm), numbering member k with the object that inStm maps to {this stream, k}. dict holds /Length (when
// not direct), /Filter, /DecodeParms; flate deflates the data; a direct /Length is added unless dict sets one.
func v17ObjStm(dict string, flate bool, members ...string) string {
	return v17ObjStmPlaceholder + "\x00" + dict + "\x00" + fmt.Sprint(flate) + "\x00" + strings.Join(members, "\x01")
}

const v17ObjStmPlaceholder = "\x00objstm"

// v17BuildObjStm — the object stream body for v17ObjStm's spec, with member k numbered ids[k].
func v17BuildObjStm(spec string, ids []int) string {
	parts := strings.SplitN(strings.TrimPrefix(spec, v17ObjStmPlaceholder+"\x00"), "\x00", 3)
	dict, flate, members := parts[0], parts[1] == "true", strings.Split(parts[2], "\x01")
	var head, body strings.Builder
	for k, m := range members {
		fmt.Fprintf(&head, "%d %d ", ids[k], body.Len())
		body.WriteString(m + "\n")
	}
	data := []byte(head.String() + body.String())
	if flate {
		data = vDeflate(data)
	}
	d := fmt.Sprintf("/Type /ObjStm /N %d /First %d %s", len(members), head.Len(), dict)
	if !strings.Contains(dict, "/Length") {
		d += fmt.Sprintf(" /Length %d", len(data))
	}
	return fmt.Sprintf("<< %s >>\nstream\n%s\nendstream", d, data)
}

// v17PNGUp — rows (each cols bytes) PNG-Up encoded: every row prefixed by filter type 2 and differenced against the
// row above (the first against zeros).
func v17PNGUp(rows []byte, cols int) []byte {
	var out []byte
	prev := make([]byte, cols)
	for i := 0; i+cols <= len(rows); i += cols {
		out = append(out, 2)
		for j := range cols {
			out = append(out, rows[i+j]-prev[j])
		}
		copy(prev, rows[i:i+cols])
	}
	return out
}

// v17PDF — %PDF-1.7, the plain objects in id order (v17ObjStm specs built into object streams), then an xref stream
// (W [1 4 2], FlateDecode, the next free id) covering 0…its own id: plain objects type 1, inStm (id → {container,
// index}) type 2 — inStm wins over a plain object of the same id —, the rest free. xrefDict is added to the xref
// stream's dictionary; encode (nil: none) transforms the raw rows before deflating.
func v17PDF(objs map[int]string, inStm map[int][2]int, xrefDict string, encode func([]byte) []byte) []byte {
	maxID := 0
	for id := range objs {
		maxID = max(maxID, id)
	}
	for id := range inStm {
		maxID = max(maxID, id)
	}
	ids := make([]int, 0, len(objs))
	for id := range objs {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
	offs := map[int]int{}
	for _, id := range ids {
		body := objs[id]
		if strings.HasPrefix(body, v17ObjStmPlaceholder) {
			var members []int
			for m, e := range inStm {
				if e[0] == id {
					members = append(members, m)
				}
			}
			sort.Slice(members, func(i, j int) bool { return inStm[members[i]][1] < inStm[members[j]][1] })
			body = v17BuildObjStm(body, members)
		}
		offs[id] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", id, body)
	}
	xid := maxID + 1
	offs[xid] = b.Len()
	var rows []byte
	for id := 0; id <= xid; id++ {
		if e, ok := inStm[id]; ok {
			rows = append(rows, 2, byte(e[0]>>24), byte(e[0]>>16), byte(e[0]>>8), byte(e[0]), byte(e[1]>>8), byte(e[1]))
		} else if o, ok := offs[id]; ok {
			rows = append(rows, 1, byte(o>>24), byte(o>>16), byte(o>>8), byte(o), 0, 0)
		} else {
			rows = append(rows, 0, 0, 0, 0, 0, 0xff, 0xff)
		}
	}
	if encode != nil {
		rows = encode(rows)
	}
	z := vDeflate(rows)
	if xrefDict != "" {
		xrefDict += " "
	}
	fmt.Fprintf(&b, "%d 0 obj\n<< /Type /XRef /Size %d /W [1 4 2] /Root 1 0 R %s/Filter /FlateDecode /Length %d >>\nstream\n",
		xid, xid+1, xrefDict, len(z))
	b.Write(z)
	fmt.Fprintf(&b, "\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", offs[xid])
	return b.Bytes()
}
