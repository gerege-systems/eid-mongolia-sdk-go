package padestest

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"strings"
)

// ObjStmHeavyPDF — a legitimate document at the upper end of validate.CheckStructure's object-stream work (Σ header
// pairs × decoded length): objects members in Flate object streams of perStream members each (pdfTeX writes ~100,
// iText ~200). The first pages members are pages (MediaBox, a shared content stream with text, a shared Helvetica);
// the rest are structure elements padded to about memberBytes. Catalog (1), Pages (2), content (3) and font (4) are
// plain objects; an xref stream (W [1 4 2]) closes the file.
func ObjStmHeavyPDF(objects, perStream, memberBytes, pages int) []byte {
	const first = 5 // first member
	streams := (objects + perStream - 1) / perStream
	stmID := first + objects  // first object-stream id
	xrefID := stmID + streams // xref stream id
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
	offs := map[int]int{}
	write := func(id int, body string) {
		offs[id] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", id, body)
	}
	var kids []string
	for i := range pages {
		kids = append(kids, fmt.Sprintf("%d 0 R", first+i))
	}
	write(1, "<< /Type /Catalog /Pages 2 0 R >>")
	write(2, fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), pages))
	content := strings.Repeat("BT /F1 10 Tf 72 700 Td (Quarterly table report, row) Tj ET\n", 40)
	write(3, fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(content), content))
	write(4, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
	member := func(i int) string {
		if i < pages {
			return "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 3 0 R /Resources << /Font << /F1 4 0 R >> >> >>"
		}
		m := fmt.Sprintf("<< /Type /StructElem /S /TD /P 1 0 R /K %d /T (", i)
		return m + strings.Repeat("c", max(memberBytes-len(m)-4, 1)) + ") >>"
	}
	index := map[int][2]int{} // member id → (stream id, index)
	for s := range streams {
		var head, body strings.Builder
		for k := 0; k < perStream && s*perStream+k < objects; k++ {
			i := s*perStream + k
			fmt.Fprintf(&head, "%d %d ", first+i, body.Len())
			body.WriteString(member(i) + "\n")
			index[first+i] = [2]int{stmID + s, k}
		}
		var z bytes.Buffer
		w := zlib.NewWriter(&z)
		_, _ = w.Write([]byte(head.String() + body.String()))
		_ = w.Close()
		write(stmID+s, fmt.Sprintf("<< /Type /ObjStm /N %d /First %d /Filter /FlateDecode /Length %d >>\nstream\n%s\nendstream",
			strings.Count(head.String(), " ")/2, head.Len(), z.Len(), z.String()))
	}
	offs[xrefID] = b.Len()
	var rows []byte
	for id := 0; id <= xrefID; id++ {
		row := []byte{0, 0, 0, 0, 0, 0xff, 0xff}
		if o, ok := offs[id]; ok {
			row = []byte{1, byte(o >> 24), byte(o >> 16), byte(o >> 8), byte(o), 0, 0}
		} else if x, ok := index[id]; ok {
			row = []byte{2, byte(x[0] >> 24), byte(x[0] >> 16), byte(x[0] >> 8), byte(x[0]), byte(x[1] >> 8), byte(x[1])}
		}
		rows = append(rows, row...)
	}
	fmt.Fprintf(&b, "%d 0 obj\n<< /Type /XRef /Size %d /W [1 4 2] /Index [0 %d] /Root 1 0 R /Length %d >>\nstream\n",
		xrefID, xrefID+1, xrefID+1, len(rows))
	b.Write(rows)
	fmt.Fprintf(&b, "\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", offs[xrefID])
	return b.Bytes()
}
