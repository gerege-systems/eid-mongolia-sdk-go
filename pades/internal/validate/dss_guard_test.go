package validate

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/gerege-systems/eid-mongolia-sdk-go/pades/internal/pdfwork"
)

// dssPDF — xref stream баримт: Catalog /DSS (<Certs|OCSPs|CRLs> тус бүр streams ширхэг stream), нэг Sig толь (зөвхөн
// Extract DSS-д хүрэхийн тулд; ByteRange буруу → malformed), сонголтоор нэг FlateDecode ObjStm (stmData/stmFirst,
// гишүүн 2). length — DSS stream бүрийн /Length-ийн бичлэг ("5", "8 0 R" г.м.); extra — нэмэлт энгийн объектууд
// (дугаар → бие). Stream бүрийн өгөгдөл "hello".
func dssPDF(streams int, length string, stmData []byte, stmFirst int, extra map[int]string) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n")
	offs := map[int]int{}
	inStm := map[int]bool{}
	obj := func(id int, body string) {
		offs[id] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", id, body)
	}
	const first = 100 // DSS stream-ууд 100-аас
	var arrs [3]strings.Builder
	for k := range 3 {
		for i := range streams {
			id := first + k*streams + i
			fmt.Fprintf(&arrs[k], "%d 0 R ", id)
			obj(id, fmt.Sprintf("<< /Length %s >>\nstream\nhello\nendstream", length))
		}
	}
	obj(1, fmt.Sprintf("<< /Type /Catalog /DSS << /Certs [%s] /OCSPs [%s] /CRLs [%s] >> >>", arrs[0].String(), arrs[1].String(), arrs[2].String()))
	obj(3, "<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached /Contents <00> /ByteRange [0 1 2 3] >>")
	for id, body := range extra {
		obj(id, body)
	}
	if stmData != nil {
		var z bytes.Buffer
		zw, _ := zlib.NewWriterLevel(&z, zlib.BestSpeed)
		_, _ = zw.Write(stmData)
		_ = zw.Close()
		offs[4] = b.Len()
		fmt.Fprintf(&b, "4 0 obj\n<< /Type /ObjStm /N 1 /First %d /Filter /FlateDecode /Length %d >>\nstream\n", stmFirst, z.Len())
		b.Write(z.Bytes())
		b.WriteString("\nendstream\nendobj\n")
		inStm[2] = true
	}
	xid := first + 3*streams
	for id := range offs {
		xid = max(xid, id+1)
	}
	offs[xid] = b.Len()
	var rows bytes.Buffer
	for id := 0; id <= xid; id++ {
		switch o, ok := offs[id]; {
		case inStm[id]:
			rows.Write([]byte{2, 0, 0, 0, 4, 0, 0, 0})
		case ok:
			rows.Write([]byte{1, byte(o >> 24), byte(o >> 16), byte(o >> 8), byte(o), 0, 0, 0})
		default:
			rows.Write([]byte{0, 0, 0, 0, 0, 0, 0, 0})
		}
	}
	fmt.Fprintf(&b, "%d 0 obj\n<< /Type /XRef /Size %d /Root 1 0 R /W [1 4 3] /Length %d >>\nstream\n", xid, xid+1, rows.Len())
	b.Write(rows.Bytes())
	fmt.Fprintf(&b, "\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", offs[xid])
	return b.Bytes()
}

// TestExtractDSSStreamHeaderGuardContract — (the Contract workflow runs it with -v: the timings below land in its log) DSS stream-ийн /Length нь object stream-ийн гишүүн рүү заасан бол (64 × 3 stream, бүгд
// 22 MiB literal давамгай ObjStm-ийн СҮҮЛИЙН гишүүн рүү) уншигчийн Value.Reader гишүүнийг stream бүрд кэшгүй хайдаг —
// CheckStructure тоолдоггүй ажил (засварын өмнө MaxStm хүртэл ~9 с, дараа нь PDF_INVALID). Ийм stream-ийг алгасна
// (нотолгоо алга): Extract хурдан дуусч, гарын үсэг задарна. Хууль ёсны DSS stream (шууд /Length, эсвэл object stream-д
// БИШ энгийн шууд бус объект `/Length 8 0 R`) өмнөх шигээ уншигдана.
func TestExtractDSSStreamHeaderGuardContract(t *testing.T) {
	data, first := endHeavy("alpha8", 1, 22<<20)
	hostile := dssPDF(64, "2 0 R", data, first, nil)
	if err := CheckStructure(hostile); err != nil {
		t.Fatalf("CheckStructure: %v", err)
	}
	b := pdfwork.NewBudget()
	start := time.Now()
	sigs, err := extractWithBudget(hostile, profileOwnSigner, b)
	d := time.Since(start)
	t.Logf("guarded Extract: %v, stm %d B (%.1f%% of MaxStm), err %v", d, b.Stm, 100*float64(b.Stm)/float64(b.StmMax), err)
	if err != nil || len(sigs) != 1 || sigs[0].DSS == nil {
		t.Fatalf("Extract: %v (%d)", err, len(sigs))
	}
	if n := len(sigs[0].DSS.Certs) + len(sigs[0].DSS.OCSPs) + len(sigs[0].DSS.CRLs); n != 0 {
		t.Errorf("%d DSS streams read; want 0 (headers reference an object-stream member)", n)
	}
	if b.Stm > b.StmMax/4 {
		t.Errorf("stm %d B > MaxStm/4 — DSS reads are still re-resolving the member", b.Stm)
	}
	if !raceEnabled && d > 10*time.Second {
		t.Errorf("Extract %v > 10 s", d)
	}
	if !raceEnabled {
		// Засварын өмнөх зардал: ижил 192 stream-ийг уншигчийн Value.Reader-аар (кэшгүй) уншина.
		start, n := time.Now(), 0
		func() {
			defer func() { _ = recover() }()
			rb := pdfwork.NewBudget()
			r, err := pdfwork.Open(hostile, rb)
			if err != nil {
				return
			}
			c := pdfwork.NewCache()
			for _, key := range []string{"Certs", "OCSPs", "CRLs"} {
				arr := c.Key(c.Key(c.Key(r.Trailer(), "Root"), "DSS"), key)
				for i := range arr.Len() {
					_, _ = io.ReadAll(c.Index(arr, i).Reader())
					n++
				}
			}
		}()
		t.Logf("unguarded (before the fix): %d stream reads in %v", n, time.Since(start))
	}

	// Хууль ёсны: шууд /Length ба object stream-д БИШ шууд бус /Length.
	for name, doc := range map[string][]byte{
		"direct /Length":             dssPDF(2, "5", nil, 0, nil),
		"indirect /Length (classic)": dssPDF(2, "8 0 R", nil, 0, map[int]string{8: "5"}),
	} {
		sigs, err := Extract(doc)
		if err != nil || len(sigs) != 1 || sigs[0].DSS == nil {
			t.Fatalf("%s: %v", name, err)
		}
		d := sigs[0].DSS
		if len(d.Certs) != 2 || len(d.OCSPs) != 2 || len(d.CRLs) != 2 || string(d.Certs[0]) != "hello" {
			t.Errorf("%s: certs %q ocsps %d crls %d", name, d.Certs, len(d.OCSPs), len(d.CRLs))
		}
	}
}
