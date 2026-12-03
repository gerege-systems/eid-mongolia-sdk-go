package validate

import (
	"bytes"
	"compress/zlib"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gerege-systems/pdf"

	"github.com/gerege-systems/eid-mongolia-sdk-go/pades/internal/pdfwork"
)

// ObjStm-ийн гишүүн хайлтын ажлын хил (corpus v16; nesting.go chargeObjStm): Σ хос² ≤ 2^25, задлалтын ажил ≤ 2^33,
// нэг дамжлага Σ хос × max(n, c) ≤ 2^30 — хил дээрх дайсагнасан хэлбэр бүр CheckStructure-ийг давж, gerege-systems/pdf-ийн
// бодит ажил хязгаартай хугацаанд дуусна; хилээс дээш нь татгалзана.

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

// fillData — n байт: blank (зай), alpha8 (8 үсгийн цагаан толгойноос санамсаргүй, ~2.7:1 шахагдана), random (шахагдахгүй).
func fillData(kind string, n int) []byte {
	b := make([]byte, n)
	switch kind {
	case "blank":
		for i := range b {
			b[i] = ' '
		}
	case "alpha8":
		_, _ = rand.Read(b)
		for i := range b {
			b[i] = "abcdefgh"[b[i]&7]
		}
	default:
		_, _ = rand.Read(b)
		for i := range b {
			if b[i] == '0' || b[i] == ' ' { // гишүүний «0 »-тэй андуурагдахгүй (offset нь тодорхой)
				b[i] = 'x'
			}
		}
	}
	return b
}

// endHeavy — pairs гишүүн, бүгд size байт өгөгдлийн төгсгөлд, дунд нь kind төрлийн дүүргэлт.
func endHeavy(kind string, pairs, size int) ([]byte, int) {
	var hdr bytes.Buffer
	gap := size - 32*pairs - 2*pairs
	for i := range pairs {
		fmt.Fprintf(&hdr, "%d %d ", i+2, gap+2*i)
	}
	h := append(hdr.Bytes(), bytes.Repeat([]byte(" "), 32*pairs-hdr.Len())...)
	data := append(append(h, fillData(kind, gap)...), bytes.Repeat([]byte("0 "), pairs)...)
	return data, len(h)
}

// readerWork — уншигчийн (gerege-systems/pdf) бодит ажил: Extract-ийн давталт шиг xref-ийн объект бүрийг resolve
// (CheckStructure-гүй — хилээс дээш хэлбэрийг ч хэмжинэ).
func readerWork(doc []byte) (d time.Duration) {
	start := time.Now()
	defer func() {
		_ = recover()
		d = time.Since(start)
	}()
	r, err := pdf.NewReader(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		return
	}
	for _, x := range r.Xref() {
		r.Resolve(x.Ptr(), x.Ptr())
	}
	return
}

func TestObjStmWorkBoundary(t *testing.T) {
	// Токенчлол (maxObjStmPairReads = 2^25): ганц ObjStm-д 5792 гишүүн — хил дээр (5792² ≤ 2^25); 5793 — татгалзана.
	const n = 5792
	at, first, _ := headerHeavy(n)
	over, overFirst, _ := headerHeavy(n + 1)
	if err := CheckStructure(objStmPDF(over, overFirst, n+1, 0)); !errors.Is(err, ErrStructure) {
		t.Fatalf("хос² хилээс дээш (n=%d): %v", n+1, err)
	}
	headerDoc := objStmPDF(at, first, n, 0)
	if err := CheckStructure(headerDoc); err != nil {
		t.Fatalf("хос² хил дээр (n=%d): %v", n, err)
	}
	// Задлалт (maxObjStmWork = 2^33, шахсан байтын жин 32): literal давамгай өгөгдөл (~2.3:1) 200 гишүүн × 2.6 MB — хилд
	// багтана (~0.9 × 2^33), × 3.2 MB — хэтэрнэ; урт match-тай (зай) 32 × 32 MiB — нэг дамжлагын хилд (Σ хос × max(n, c)
	// ≤ 2^30) багтана, 33 × 32 MiB — хэтэрнэ.
	literal := func(size int) []byte {
		data, f := endHeavy("alpha8", 200, size)
		return objStmPDF(data, f, 200, 0)
	}
	if err := CheckStructure(literal(3_200_000)); !errors.Is(err, ErrStructure) {
		t.Fatalf("задлалтын хилээс дээш: %v", err)
	}
	literalDoc := literal(2_600_000)
	blankData, blankFirst := endHeavy("blank", 32, maxObjStmBytes-64<<10)
	blankDoc := objStmPDF(blankData, blankFirst, 32, 2100<<10)
	overData, overFirst2 := endHeavy("blank", 33, maxObjStmBytes-64<<10)
	if err := CheckStructure(objStmPDF(overData, overFirst2, 33, 2100<<10)); !errors.Is(err, ErrStructure) {
		t.Fatalf("дамжлагын хилээс дээш: %v", err)
	}
	for name, d := range map[string][]byte{"literal": literalDoc, "blank": blankDoc} {
		if err := CheckStructure(d); err != nil {
			t.Fatalf("задлалтын хил дээр (%s): %v", name, err)
		}
	}
	// /Extends гинж (64 × 512, бүх xref эхний stream рүү; Σ хос² = 2^24 хилд багтана) — уншигчид минут болох ажил: xref-ийн
	// заасан ObjStm /Extends-тэй тул CheckStructure хурдан татгалзана.
	chain := extendsMembersPDF(64, 512)
	start := time.Now()
	_, err := Extract(chain)
	if d := time.Since(start); !errors.Is(err, ErrStructure) || d > 5*time.Second {
		t.Fatalf("/Extends гинж: %v (%v)", err, d)
	}
	if raceEnabled {
		t.Skip("-race: уншигчийн бодит хугацааг хэмжихгүй (CheckStructure-ийн хил шалгагдсан)")
	}
	// Хил дээрх хамгийн хүнд хэлбэрүүдийн бодит хугацаа (ubuntu runner, 2026-12-01: 3.5–5.2 с, ~4 с, ~3.5 с).
	for _, c := range []struct {
		name string
		doc  []byte
	}{{fmt.Sprintf("header-heavy n=%d", n), headerDoc}, {"literal 200 × 2.6 MB", literalDoc}, {"blank 32 × 32 MiB", blankDoc}} {
		start := time.Now()
		_, err := Extract(c.doc)
		d := time.Since(start)
		t.Logf("%s: Extract %v (%v)", c.name, d, err)
		if !errors.Is(err, ErrNoSignature) || d > 15*time.Second {
			t.Errorf("%s: %v (%v)", c.name, err, d)
		}
	}
	t.Logf("/Extends 8 × 512 (хүлээн авсан бол) уншигчийн ажил: %v", readerWork(extendsMembersPDF(8, 512)))
}

// extendsMembersPDF — chain ObjStm (FlateDecode), stream k нь k+1-ийг /Extends-ээр заана; stream k-д объект
// 2+k·members … (members ширхэг), харин xref-ийн бүх type-2 мөр ЭХНИЙ stream рүү заана (уншигч дугаараар хайж, олоогүй
// бол /Extends-ийг дагана — хайлт бүрд гинжийн k+1 stream-ийг задалж токенчилно).
func extendsMembersPDF(chain, members int) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n")
	o1 := b.Len()
	b.WriteString("1 0 obj\n<< /Type /Catalog >>\nendobj\n")
	total := chain * members
	stmBase := total + 2 // stream k = stmBase + k
	offs := make([]int, chain)
	for k := range chain {
		var hdr, body bytes.Buffer
		for i := range members {
			fmt.Fprintf(&hdr, "%d %d ", 2+k*members+i, body.Len())
			body.WriteString("0 ")
		}
		var z bytes.Buffer
		zw := zlib.NewWriter(&z)
		_, _ = zw.Write(append(hdr.Bytes(), body.Bytes()...))
		_ = zw.Close()
		ext := ""
		if k+1 < chain {
			ext = fmt.Sprintf(" /Extends %d 0 R", stmBase+k+1)
		}
		offs[k] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n<< /Type /ObjStm /N %d /First %d%s /Filter /FlateDecode /Length %d >>\nstream\n", stmBase+k, members, hdr.Len(), ext, z.Len())
		b.Write(z.Bytes())
		b.WriteString("\nendstream\nendobj\n")
	}
	x := b.Len()
	var rows bytes.Buffer
	row := func(typ byte, f2, f3 int) {
		rows.WriteByte(typ)
		rows.Write([]byte{byte(f2 >> 24), byte(f2 >> 16), byte(f2 >> 8), byte(f2)})
		rows.Write([]byte{byte(f3 >> 16), byte(f3 >> 8), byte(f3)})
	}
	row(0, 0, 0)
	row(1, o1, 0)
	for i := range total {
		row(2, stmBase, i)
	}
	for k := range chain {
		row(1, offs[k], 0)
	}
	row(1, x, 0)
	size := stmBase + chain + 1
	fmt.Fprintf(&b, "%d 0 obj\n<< /Type /XRef /Size %d /Root 1 0 R /W [1 4 3] /Length %d >>\nstream\n", size-1, size, rows.Len())
	b.Write(rows.Bytes())
	fmt.Fprintf(&b, "\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", x)
	return b.Bytes()
}

// fanPDF — нэг FlateDecode ObjStm (гишүүд 2…n+1, data/first) + dicts ширхэг энгийн толь, бүгдийн /FT /A /Subtype
// /Contents нь target гишүүн рүү заана (кэшгүй Key нь лавлагаа бүрд гишүүнийг дахин хайна); pad — уншилтын төсөвт тайлбар.
func fanPDF(data []byte, first, n, target, dicts, pad int) []byte {
	var z bytes.Buffer
	zw, _ := zlib.NewWriterLevel(&z, zlib.BestSpeed)
	_, _ = zw.Write(data)
	_ = zw.Close()
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n")
	offs := map[int]int{1: b.Len()}
	b.WriteString("1 0 obj\n<< /Type /Catalog >>\nendobj\n")
	stm := n + 2
	offs[stm] = b.Len()
	fmt.Fprintf(&b, "%d 0 obj\n<< /Type /ObjStm /N %d /First %d /Filter /FlateDecode /Length %d >>\nstream\n", stm, n, first, z.Len())
	b.Write(z.Bytes())
	b.WriteString("\nendstream\nendobj\n")
	for k := range dicts {
		id := stm + 1 + k
		offs[id] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n<< /FT %d 0 R /A %d 0 R /Subtype %d 0 R /Contents %d 0 R >>\nendobj\n", id, target, target, target, target)
	}
	if pad > 0 {
		b.WriteString("%" + strings.Repeat("x", pad) + "\n")
	}
	xid := stm + 1 + dicts
	offs[xid] = b.Len()
	var rows bytes.Buffer
	row := func(typ byte, f2, f3 int) {
		rows.WriteByte(typ)
		rows.Write([]byte{byte(f2 >> 24), byte(f2 >> 16), byte(f2 >> 8), byte(f2)})
		rows.Write([]byte{byte(f3 >> 16), byte(f3 >> 8), byte(f3)})
	}
	for id := 0; id <= xid; id++ {
		switch o, ok := offs[id]; {
		case ok:
			row(1, o, 0)
		case id >= 2 && id < stm:
			row(2, stm, id-2)
		default:
			row(0, 0, 0)
		}
	}
	fmt.Fprintf(&b, "%d 0 obj\n<< /Type /XRef /Size %d /Root 1 0 R /W [1 4 3] /Length %d >>\nstream\n", xid, xid+1, rows.Len())
	b.Write(rows.Bytes())
	fmt.Fprintf(&b, "\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", offs[xid])
	return b.Bytes()
}

// TestExtractLookupsCached — Extract бүх уншилтыг pdfwork.Cache-аар хийдэг тул нэг гишүүн рүү заасан олон лавлагаа нэг
// хайлт л болно (CheckStructure-ийн тоолсон ажил). Кэшгүй үед (main, 4.5 GiB төсөвтэй хувилбар) 43–57 с / 17.6 с байсан
// хэлбэрүүд: (A) 5 792 гишүүнтэй ObjStm-ийн СҮҮЛИЙН гишүүн рүү 16 000 толины 64 000 лавлагаа; (B) 31 MiB-ийн тэмдэгт мөр
// агуулсан ганц гишүүн рүү мөн 64 000 лавлагаа.
func TestExtractLookupsCached(t *testing.T) {
	const n, dicts = 5792, 16000
	hdata, hfirst, _ := headerHeavy(n)
	strData := []byte("2 0 (" + strings.Repeat("x", 31<<20) + ")")
	for _, c := range []struct {
		name string
		doc  []byte
	}{
		{"A: 16 000 dicts → last of 5 792 members", fanPDF(hdata, hfirst, n, 2+n-1, dicts, 0)},
		{"B: 16 000 dicts → one 31 MiB string member", fanPDF(strData, 4, 1, 2, dicts, 4200<<10)},
	} {
		if err := CheckStructure(c.doc); err != nil {
			t.Fatalf("%s: CheckStructure %v", c.name, err)
		}
		if raceEnabled {
			continue
		}
		b := pdfwork.NewBudget()
		start := time.Now()
		_, err := extractWithBudget(c.doc, profileOwnSigner, b)
		d := time.Since(start)
		t.Logf("%s (%d B): Extract %v, read %d B (%.1f%% of MaxRead), decoded %d B, err %v", c.name, len(c.doc), d,
			b.Read(), 100*float64(b.Read())/float64(b.MaxRead), b.Decoded(), err)
		if !errors.Is(err, ErrNoSignature) || d > 15*time.Second {
			t.Errorf("%s: %v (%v)", c.name, err, d)
		}
	}
}
