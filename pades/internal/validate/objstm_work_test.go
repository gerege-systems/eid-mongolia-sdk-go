package validate

import (
	"bytes"
	"compress/zlib"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// ObjStm-ийн гишүүн хайлтын ажлын хил (maxObjStmWork = 200 × maxObjStmBytes, corpus v16): хилийн яг доорх дайсагнасан
// хэлбэр (ганц том толгой — токенчлол; 200 гишүүн × 32 MiB — inflate) CheckStructure-ийг давж, gerege-systems/pdf-ийн
// бодит ажил хязгаартай хугацаанд дуусна; нэг гишүүн нэмэхэд татгалзана.

// objStmPDF — нэг FlateDecode ObjStm (/N = len(offs), гишүүн i = объект i+2, offset offs[i]) + бүгдийг заасан xref stream;
// pad — файлын төгсгөлийн тайлбар (nestScan-ийн 16×len(doc) уншилтын төсөвт). Гарын үсэггүй.
func objStmPDF(hdrAndBody []byte, first, n, pad int) []byte {
	var z bytes.Buffer
	zw, _ := zlib.NewWriterLevel(&z, zlib.BestSpeed)
	_, _ = zw.Write(hdrAndBody)
	_ = zw.Close()
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n")
	o1 := b.Len()
	b.WriteString("1 0 obj\n<< /Type /Catalog >>\nendobj\n")
	stm := n + 2
	ost := b.Len()
	fmt.Fprintf(&b, "%d 0 obj\n<< /Type /ObjStm /N %d /First %d /Filter /FlateDecode /Length %d >>\nstream\n", stm, n, first, z.Len())
	b.Write(z.Bytes())
	b.WriteString("\nendstream\nendobj\n")
	x := b.Len()
	var rows bytes.Buffer
	row := func(typ byte, f2, f3 int) {
		rows.WriteByte(typ)
		rows.Write([]byte{byte(f2 >> 24), byte(f2 >> 16), byte(f2 >> 8), byte(f2)})
		rows.Write([]byte{byte(f3 >> 16), byte(f3 >> 8), byte(f3)})
	}
	row(0, 0, 0)
	row(1, o1, 0)
	for i := range n {
		row(2, stm, i)
	}
	row(1, ost, 0)
	row(1, x, 0)
	fmt.Fprintf(&b, "%d 0 obj\n<< /Type /XRef /Size %d /Root 1 0 R /W [1 4 3] /Length %d >>\nstream\n", stm+1, stm+2, rows.Len())
	b.Write(rows.Bytes())
	fmt.Fprintf(&b, "\nendstream\nendobj\n")
	if pad > 0 {
		b.WriteString("%" + strings.Repeat("x", pad) + "\n")
	}
	fmt.Fprintf(&b, "startxref\n%d\n%%%%EOF\n", x)
	return b.Bytes()
}

// headerHeavy — n гишүүн «0», толгой «id off» (токенчлол давамгай). Буцаана: өгөгдөл, /First, ажил (n × урт).
func headerHeavy(n int) ([]byte, int, int64) {
	var hdr, body bytes.Buffer
	for i := range n {
		fmt.Fprintf(&hdr, "%d %d ", i+2, body.Len())
		body.WriteString("0 ")
	}
	data := append(hdr.Bytes(), body.Bytes()...)
	return data, hdr.Len(), int64(n) * int64(len(data))
}

// inflateHeavy — 200 гишүүн, өгөгдөл ~size байт: гишүүд төгсгөлд (хайлт бүр бараг бүх stream-ийг задална), дунд нь хоосон зай.
func inflateHeavy(n, size int) ([]byte, int, int64) {
	var hdr bytes.Buffer
	for i := range n {
		fmt.Fprintf(&hdr, "%d %d ", i+2, 0)
	}
	head := hdr.Len()
	hdr.Reset()
	gap := size - head - 2*n - 32*n
	for i := range n {
		fmt.Fprintf(&hdr, "%d %d ", i+2, gap+2*i)
	}
	h := hdr.Bytes()
	h = append(h, bytes.Repeat([]byte(" "), head+32*n-len(h))...) // толгойн урт тогтмол
	data := append(append(h, bytes.Repeat([]byte(" "), gap)...), bytes.Repeat([]byte("0 "), n)...)
	return data, len(h), int64(n) * int64(len(data))
}

func TestObjStmWorkBoundary(t *testing.T) {
	// Токенчлол (maxObjStmPairReads = 2^26): ганц ObjStm-д 8192 гишүүн — хил дээр; 8193 — татгалзана.
	const n = 8192 // n² = maxObjStmPairReads
	at, first, w := headerHeavy(n)
	over, overFirst, _ := headerHeavy(n + 1)
	if w > maxObjStmWork {
		t.Fatalf("header-heavy ажил %d > maxObjStmWork", w)
	}
	if err := CheckStructure(objStmPDF(over, overFirst, n+1, 0)); !errors.Is(err, ErrStructure) {
		t.Fatalf("хос² хилээс дээш (n=%d): %v", n+1, err)
	}
	doc := objStmPDF(at, first, n, 0)
	if err := CheckStructure(doc); err != nil {
		t.Fatalf("хос² хил дээр (n=%d): %v", n, err)
	}
	// Задлалт (maxObjStmWork = 200 × 32 MiB): 200 гишүүн × ~32 MiB — хил дээр; 201 гишүүн — татгалзана. 16×len(doc)
	// уншилтын төсөвт 2.1 MiB тайлбар.
	size := maxObjStmBytes - 64<<10
	data, ifirst, iw := inflateHeavy(maxObjStmMembers, size)
	odata, ofirst, ow := inflateHeavy(maxObjStmMembers+1, size)
	if iw > maxObjStmWork || ow <= maxObjStmWork {
		t.Fatalf("inflate хэлбэр %d / %d", iw, ow)
	}
	if err := CheckStructure(objStmPDF(odata, ofirst, maxObjStmMembers+1, 2100<<10)); !errors.Is(err, ErrStructure) {
		t.Fatalf("задлалтын хилээс дээш: %v", err)
	}
	idoc := objStmPDF(data, ifirst, maxObjStmMembers, 2100<<10)
	if err := CheckStructure(idoc); err != nil {
		t.Fatalf("задлалтын хил дээр: %v", err)
	}
	if raceEnabled {
		t.Skip("-race: уншигчийн бодит хугацааг хэмжихгүй (CheckStructure-ийн хил шалгагдсан)")
	}
	// Хил дээрх хамгийн хүнд хоёр хэлбэрийн уншигчийн бодит хугацаа (CI, 2026-12-01: ~10 с, ~3 с).
	for _, c := range []struct {
		name string
		doc  []byte
	}{{fmt.Sprintf("header-heavy n=%d", n), doc}, {"inflate-heavy 200 × 32 MiB", idoc}} {
		start := time.Now()
		_, err := Extract(c.doc)
		d := time.Since(start)
		t.Logf("%s: Extract %v (%v)", c.name, d, err)
		if !errors.Is(err, ErrNoSignature) {
			t.Errorf("%s: %v", c.name, err)
		}
		if d > time.Minute {
			t.Errorf("%s: %v > 1m", c.name, d)
		}
	}
}
