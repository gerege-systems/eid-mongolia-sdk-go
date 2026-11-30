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

// TestObjStmWorkCalibrate — TEMPORARY: CI-д уншигчийн хугацааг хэмжиж хилийг тогтооно (-race-гүй).
func TestObjStmWorkCalibrate(t *testing.T) {
	if raceEnabled {
		t.Skip("-race")
	}
	for _, c := range []struct {
		kind        string
		pairs, size int
		pad         int
	}{
		{"blank", 200, 24 << 20, 2100 << 10},
		{"alpha8", 200, 8 << 20, 0},
		{"alpha8", 100, 16 << 20, 0},
		{"random", 200, 8 << 20, 0},
		{"random", 50, 8 << 20, 0},
	} {
		data, first := endHeavy(c.kind, c.pairs, c.size)
		doc := objStmPDF(data, first, c.pairs, c.pad)
		posSum := int64(0)
		for i := range c.pairs {
			posSum += int64(first + c.size - 32*c.pairs - 2*c.pairs + 2*i)
		}
		comp := len(doc)
		d := readerWork(doc)
		t.Logf("CAL %s pairs=%d n=%d doc=%d posSum=%d L*c=%d time=%v", c.kind, c.pairs, len(data), comp, posSum,
			(posSum/int64(len(data)))*int64(comp), d)
	}
	for _, n := range []int{2048, 4096, 5792, 8192} {
		data, first, _ := headerHeavy(n)
		t.Logf("CAL header-heavy n=%d pairs²=%d time=%v", n, n*n, readerWork(objStmPDF(data, first, n, 0)))
	}
	// /Extends гинж: 8 stream × 512 гишүүн (64 × 512-ийн бодит ажил минут болно).
	t.Logf("CAL extends-chain 8x512 reader work %v", readerWork(extendsChainPDF(8, 512)))
}

func TestObjStmWorkBoundary(t *testing.T) {
	// Токенчлол (maxObjStmPairReads = 2^25): ганц ObjStm-д 5792 гишүүн — хил дээр (5792² ≤ 2^25); 5793 — татгалзана.
	const n = 5792
	at, first, _ := headerHeavy(n)
	over, overFirst, _ := headerHeavy(n + 1)
	if err := CheckStructure(objStmPDF(over, overFirst, n+1, 0)); !errors.Is(err, ErrStructure) {
		t.Fatalf("хос² хилээс дээш (n=%d): %v", n+1, err)
	}
	doc := objStmPDF(at, first, n, 0)
	if err := CheckStructure(doc); err != nil {
		t.Fatalf("хос² хил дээр (n=%d): %v", n, err)
	}
	// /Extends гинж (64 × 512, бүх xref эхний stream рүү; Σ хос² = 2^24 хилд багтана) — уншигчид минут болох ажил: xref-ийн
	// заасан ObjStm /Extends-тэй тул CheckStructure хурдан татгалзана.
	chain := extendsChainPDF(64, 512)
	start := time.Now()
	_, err := Extract(chain)
	if d := time.Since(start); !errors.Is(err, ErrStructure) || d > 5*time.Second {
		t.Fatalf("/Extends гинж: %v (%v)", err, d)
	}
	if raceEnabled {
		t.Skip("-race: уншигчийн бодит хугацааг хэмжихгүй (CheckStructure-ийн хил шалгагдсан)")
	}
	start = time.Now()
	_, err = Extract(doc)
	d := time.Since(start)
	t.Logf("header-heavy n=%d: Extract %v (%v)", n, d, err)
	if !errors.Is(err, ErrNoSignature) || d > 30*time.Second {
		t.Errorf("header-heavy n=%d: %v (%v)", n, err, d)
	}
}

// extendsChainPDF — chain ObjStm (FlateDecode), stream k нь k+1-ийг /Extends-ээр заана; stream k-д объект
// 2+k·members … (members ширхэг), харин xref-ийн бүх type-2 мөр ЭХНИЙ stream рүү заана (уншигч дугаараар хайж, олоогүй
// бол /Extends-ийг дагана — хайлт бүрд гинжийн k+1 stream-ийг задалж токенчилно).
func extendsChainPDF(chain, members int) []byte {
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
