package validate

import (
	"bytes"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/gerege-systems/eid-mongolia-sdk-go/pades/internal/pdfwork"
)

// dssPDF — xref stream баримт: Catalog /DSS (<Certs|OCSPs|CRLs> тус бүр streams ширхэг stream), нэг Sig толь (зөвхөн
// Extract DSS-д хүрэхийн тулд; ByteRange буруу → malformed), сонголтоор нэг FlateDecode ObjStm (stmData/stmFirst,
// гишүүн 2). hdr — DSS stream бүрийн толины агуулга ("/Length 5", "/Length 8 0 R /Filter 9 0 R" г.м.), data — stream
// бүрийн өгөгдөл; extra — нэмэлт энгийн объектууд (дугаар → бие).
func dssPDF(streams int, hdr string, data []byte, stmData []byte, stmFirst int, extra map[int]string) []byte {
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
			obj(id, fmt.Sprintf("<< %s >>\nstream\n%s\nendstream", hdr, data))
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

// deflated — zlib(b).
func deflated(b []byte) []byte {
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	_, _ = w.Write(b)
	_ = w.Close()
	return z.Bytes()
}

// guardHostile — 64 × 3 DSS stream, толгой нь hdr (extra-ийн объектуудаар дамжиж) size байт literal давамгай ObjStm-ийн
// СҮҮЛИЙН гишүүн (2) рүү хүрнэ.
func guardHostile(t *testing.T, hdr string, extra map[int]string, size int) []byte {
	t.Helper()
	data, first := endHeavy("alpha8", 1, size)
	copy(data[len(data)-2:], "12") // гишүүн = 12: /Predictor 12 (PNG Up) — уншигч panic хийлгүй /Columns-ийг ч хайна
	flat := deflated([]byte("hello"))
	if strings.Contains(hdr, "%d") {
		hdr = fmt.Sprintf(hdr, len(flat))
	}
	doc := dssPDF(64, hdr, flat, data, first, extra)
	if err := CheckStructure(doc); err != nil {
		t.Fatalf("CheckStructure: %v", err)
	}
	return doc
}

// TestExtractDSSStreamHeaderGuardContract — (the Contract workflow runs it with -v: the timings land in its log) DSS
// stream-ийн /Length /Filter /DecodeParms (шууд, эсвэл энгийн шууд бус толь / массиваар, хоёр шат хүртэл) object
// stream-ийн гишүүн рүү хүрвэл уншигчийн Value.Reader гишүүнийг stream бүрд кэшгүй хайдаг — CheckStructure тоолдоггүй
// ажил (засварын өмнө MaxStm хүртэл ~11 с, дараа нь PDF_INVALID). Ийм stream-ийг алгасна (нотолгоо алга): Extract хурдан
// дуусч, гарын үсэг задарна. Хууль ёсны DSS stream (шууд /Length, object stream-д БИШ шууд бус /Length, шууд
// /Filter /FlateDecode) өмнөх шигээ уншигдана.
func TestExtractDSSStreamHeaderGuardContract(t *testing.T) {
	// CheckStructure-ийн давж буй хэлбэрүүд (pdfwork.StreamGuard алгасна). Уншигч /Filter-ийн массивын элемент,
	// /DecodeParms-ийн массивын элемент, параметрийн толины /Predictor /Columns-ийг кэшгүй resolve хийдэг.
	for _, c := range []struct {
		name  string
		hdr   string
		extra map[int]string
	}{
		{"/Length → member", "/Length 2 0 R", nil},
		{"/DecodeParms nested array holding a reference", "/Length %d /Filter [/FlateDecode] /DecodeParms [[8 0 R]]",
			map[int]string{8: "<< /Predictor 2 0 R >>"}},
		{"/DecodeParms /JBIG2Globals → member", "/Length %d /Filter /FlateDecode /DecodeParms << /JBIG2Globals 2 0 R >>", nil},
	} {
		// 4 MiB гишүүн: stream бүрийн уншилт гишүүнийг дахин задлан шинжилнэ (192+ × 4 MiB ≥ 768 MiB > MaxRead/4) — ажлын
		// тоолуур хамгаалалтыг ялгана.
		hostile := guardHostile(t, c.hdr, c.extra, 4<<20)
		b := pdfwork.NewBudget()
		start := time.Now()
		sigs, err := extractWithBudget(hostile, profileOwnSigner, b)
		d := time.Since(start)
		t.Logf("%s: guarded Extract %v, read %d B (%.1f%% of MaxRead), decoded %d B, err %v", c.name, d, b.Read(),
			100*float64(b.Read())/float64(b.MaxRead), b.Decoded(), err)
		if err != nil || len(sigs) != 1 || sigs[0].DSS == nil {
			t.Fatalf("%s: Extract: %v (%d)", c.name, err, len(sigs))
		}
		if n := len(sigs[0].DSS.Certs) + len(sigs[0].DSS.OCSPs) + len(sigs[0].DSS.CRLs); n != 0 {
			t.Errorf("%s: %d DSS streams read; want 0", c.name, n)
		}
		if b.Read() > b.MaxRead/4 {
			t.Errorf("%s: read %d B > MaxRead/4 — the stream header is still dereferenced", c.name, b.Read())
		}
		if !raceEnabled && d > 10*time.Second {
			t.Errorf("%s: Extract %v > 10 s", c.name, d)
		}
	}
	// Шууд бус /Filter, /DecodeParms ба /Filter массивын лавлагаа — CheckStructure аль хэдийн татгалздаг (PDF_INVALID).
	for _, c := range []struct {
		name  string
		hdr   string
		extra map[int]string
	}{
		{"/Filter → member", "/Length %d /Filter 2 0 R", nil},
		{"/Filter → plain array → member", "/Length %d /Filter 9 0 R", map[int]string{9: "[2 0 R]"}},
		{"/Filter [ref]", "/Length %d /Filter [9 0 R]", map[int]string{9: "/FlateDecode"}},
		{"/DecodeParms → member", "/Length %d /DecodeParms 2 0 R", nil},
		{"/DecodeParms → plain dict → member", "/Length %d /Filter /FlateDecode /DecodeParms 8 0 R", map[int]string{8: "<< /Predictor 2 0 R >>"}},
		{"direct /DecodeParms dict, /Predictor → member", "/Length %d /Filter /FlateDecode /DecodeParms << /Predictor 2 0 R /Columns 2 0 R >>", nil},
		{"/DecodeParms array → plain dict → member", "/Length %d /Filter [/FlateDecode] /DecodeParms [8 0 R]",
			map[int]string{8: "<< /Predictor 2 0 R /Columns 2 0 R >>"}},
	} {
		data, first := endHeavy("alpha8", 1, 1<<20)
		flat := deflated([]byte("hello"))
		doc := dssPDF(64, fmt.Sprintf(c.hdr, len(flat)), flat, data, first, c.extra)
		start := time.Now()
		if _, err := Extract(doc); !errors.Is(err, ErrStructure) || time.Since(start) > 10*time.Second {
			t.Errorf("%s: %v (%v), want ErrStructure from CheckStructure", c.name, err, time.Since(start))
		}
	}
	if !raceEnabled {
		// Засварын өмнөх зардал (/DecodeParms → энгийн толь → гишүүн): ижил stream-уудыг Value.Reader-аар (кэшгүй) уншина.
		hostile := guardHostile(t, "/Length 2 0 R", nil, 22<<20)
		b := pdfwork.NewBudget()
		gstart := time.Now()
		_, gerr := extractWithBudget(hostile, profileOwnSigner, b)
		t.Logf("22 MiB, /Length → member: guarded Extract %v, read %.1f%% of MaxRead, err %v", time.Since(gstart),
			100*float64(b.Read())/float64(b.MaxRead), gerr)
		start, n := time.Now(), 0
		func() {
			defer func() { _ = recover() }()
			r, err := pdfwork.Open(hostile, pdfwork.NewBudget())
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
		t.Logf("unguarded (before the fix, /Length → member): %d stream reads in %v", n, time.Since(start))
	}

	// Хууль ёсны: шууд /Length, object stream-д БИШ шууд бус /Length, шууд /Filter /FlateDecode (+ шууд DecodeParms-гүй).
	flat := deflated([]byte("hello"))
	for name, doc := range map[string][]byte{
		"direct /Length":              dssPDF(2, "/Length 5", []byte("hello"), nil, 0, nil),
		"indirect /Length (classic)":  dssPDF(2, "/Length 8 0 R", []byte("hello"), nil, 0, map[int]string{8: "5"}),
		"direct /Filter /FlateDecode": dssPDF(2, fmt.Sprintf("/Length %d /Filter /FlateDecode", len(flat)), flat, nil, 0, nil),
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

// TestStreamGuardDecisions — pdfwork.StreamGuard зөвхөн уншигчийн уншдаг утгаар (/Length /Filter /DecodeParms)
// шийднэ, санах ой хуваарилахгүйгээр (stream-ийг уншихгүй — зөвхөн шийдвэр):
//   - /DecodeParms << /Predictor 12 /Columns 10^9 >> (шууд утга) — unsafe (уншигч 2 × 10^9 байт хуваарилна);
//   - /Predictor 1 — safe; /Resources нь object stream-ийн гишүүн — safe (уншигч уншдаггүй);
//   - /Length → энгийн жижиг объект — safe; → 8 KiB зайтай энгийн объект — unsafe (stream бүрд дахин задална).
func TestStreamGuardDecisions(t *testing.T) {
	data, first := endHeavy("alpha8", 1, 64<<10)
	pad := "<<" + strings.Repeat(" ", 8<<10) + ">>"
	for _, c := range []struct {
		name   string
		hdr    string
		extra  map[int]string
		unsafe bool
	}{
		{"predictor 12, /Columns 10^9", "/Length 5 /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 1000000000 >>", nil, true},
		{"predictor in a /DecodeParms array", "/Length 5 /Filter [/FlateDecode] /DecodeParms [<< /Predictor 15 /Columns 5 >>]", nil, true},
		{"/Predictor 1", "/Length 5 /Filter /FlateDecode /DecodeParms << /Predictor 1 >>", nil, false},
		{"/Resources → object-stream member", "/Length 5 /Resources 2 0 R", nil, false},
		{"/Length → small plain object", "/Length 8 0 R", map[int]string{8: "5"}, false},
		{"/Length → padded plain object", "/Length 8 0 R", map[int]string{8: strings.Repeat(" ", 8<<10) + "5"}, true},
		{"/Length → plain dictionary", "/Length 8 0 R", map[int]string{8: pad}, true},
	} {
		doc := dssPDF(1, c.hdr, []byte("hello"), data, first, c.extra)
		b := pdfwork.NewBudget()
		r, err := pdfwork.Open(doc, b)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		cache := pdfwork.NewCache()
		e := cache.Index(cache.Key(cache.Key(cache.Key(r.Trailer(), "Root"), "DSS"), "Certs"), 0)
		if got := pdfwork.NewStreamGuard(r, b).Unsafe(e); got != c.unsafe {
			t.Errorf("%s: unsafe %v, want %v", c.name, got, c.unsafe)
		}
	}
}

// xrefParmsPDF — нэг Catalog, шүүлтүүргүй xref stream (/W [1 2 1]), толь нь parms-ийг агуулна.
func xrefParmsPDF(parms string) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.5\n")
	off1 := b.Len()
	b.WriteString("1 0 obj\n<< /Type /Catalog >>\nendobj\n")
	off2 := b.Len()
	rows := []byte{0, 0, 0, 0xff, 1, byte(off1 >> 8), byte(off1), 0, 1, byte(off2 >> 8), byte(off2), 0}
	fmt.Fprintf(&b, "2 0 obj\n<< /Type /XRef /Size 3 /W [1 2 1] /Root 1 0 R %s /Length %d >>\nstream\n", parms, len(rows))
	b.Write(rows)
	fmt.Fprintf(&b, "\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", off2)
	return b.Bytes()
}

// TestCheckStructureXrefPredictorColumns — xref stream-ийн /DecodeParms /Columns ≤ maxPredictorColumns (64), бүхэл;
// /DecodeParms-ийн доторх лавлагаа → ErrStructure (уншигч 1+Columns байтын буфер хуваарилна — 10^9 нь out-of-memory).
func TestCheckStructureXrefPredictorColumns(t *testing.T) {
	for _, c := range []struct {
		parms string
		bad   bool
	}{
		{"/DecodeParms << /Predictor 12 /Columns 4 >>", false},
		{"/DecodeParms << /Predictor 12 /Columns 5 >>", false},
		{fmt.Sprintf("/DecodeParms << /Predictor 12 /Columns %d >>", maxPredictorColumns), false},
		{fmt.Sprintf("/DecodeParms << /Predictor 12 /Columns %d >>", maxPredictorColumns+1), true},
		{"/DecodeParms << /Predictor 12 /Columns 1000000000 >>", true},
		{"/DecodeParms [<< /Predictor 12 /Columns 1000000000 >>]", true},
		{"/DecodeParms << /Predictor 12 /Columns 0 >>", true},
		{"/DecodeParms << /Predictor 12 /Columns 2.5 >>", true},
		{"/DecodeParms << /Predictor 12 /Columns 1 0 R >>", true},
		{"", false},
	} {
		err := CheckStructure(xrefParmsPDF(c.parms))
		if c.bad != errors.Is(err, ErrStructure) || !c.bad && err != nil {
			t.Errorf("%q: %v", c.parms, err)
		}
	}
}

// untypedContainerPDF — xref stream баримт: объект 5 нь stream 9-ийн гишүүн гэж xref-д заасан; stream 9-д /Type алга
// (эсвэл typ), /Filter /FlateDecode /DecodeParms parms. Уншигч /Type-ийг шалгахаас өмнө (v0.1.4 үеийн pdfwork-ийн
// хэмжигч) агуулагчийг задалж болох байсан — predictor-ийн /Columns 10^11 нь out-of-memory.
func untypedContainerPDF(typ, parms string) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n")
	offs := map[int]int{1: b.Len()}
	b.WriteString("1 0 obj\n<< /Type /Catalog >>\nendobj\n")
	data := deflated([]byte("5 0 << >>"))
	offs[9] = b.Len()
	fmt.Fprintf(&b, "9 0 obj\n<< %s /N 1 /First 4 /Filter /FlateDecode /DecodeParms %s /Length %d >>\nstream\n", typ, parms, len(data))
	b.Write(data)
	b.WriteString("\nendstream\nendobj\n")
	offs[10] = b.Len()
	var rows bytes.Buffer
	for id := 0; id <= 10; id++ {
		switch o, ok := offs[id]; {
		case id == 5:
			rows.Write([]byte{2, 0, 0, 0, 9, 0})
		case ok:
			rows.Write([]byte{1, byte(o >> 24), byte(o >> 16), byte(o >> 8), byte(o), 0})
		default:
			rows.Write([]byte{0, 0, 0, 0, 0, 0})
		}
	}
	fmt.Fprintf(&b, "10 0 obj\n<< /Type /XRef /Size 11 /W [1 4 1] /Root 1 0 R /Length %d >>\nstream\n", rows.Len())
	b.Write(rows.Bytes())
	fmt.Fprintf(&b, "\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", offs[10])
	return b.Bytes()
}

// TestCheckStructureImageParmsRef — /DecodeParms массивын лавлагаа элемент зөвхөн /Filter массивын ижил индекст зургийн
// кодек шууд нэрээр байвал зөвшөөрөгдөнө (сканнерын PDF); бусад бүх хэлбэр татгалзагдана. Бусад SDK ижил жагсаалттай.
func TestCheckStructureImageParmsRef(t *testing.T) {
	for _, c := range []struct {
		name, dict string
		bad        bool
	}{
		{"scanner image: Flate + DCT, [null ref]", "/Filter [/FlateDecode /DCTDecode] /DecodeParms [null 2 0 R]", false},
		{"/DecodeParms before /Filter", "/DecodeParms [null 2 0 R] /Filter [/FlateDecode /DCTDecode]", false},
		{"single image codec", "/Filter [/JBIG2Decode] /DecodeParms [2 0 R]", false},
		{"CCITT and JPX", "/Filter [/CCITTFaxDecode /JPXDecode] /DecodeParms [2 0 R 2 0 R]", false},
		{"a direct parameter dictionary before the reference", "/Filter [/FlateDecode /DCTDecode] /DecodeParms [<< /Predictor 12 /Columns 8 >> 2 0 R]", false},
		{"the reference belongs to FlateDecode", "/Filter [/FlateDecode /DCTDecode] /DecodeParms [2 0 R null]", true},
		{"both elements, one FlateDecode", "/Filter [/DCTDecode /FlateDecode] /DecodeParms [2 0 R 2 0 R]", true},
		{"other filter name", "/Filter [/LZWDecode] /DecodeParms [2 0 R]", true},
		{"abbreviated filter name", "/Filter [/DCT] /DecodeParms [2 0 R]", true},
		{"no /Filter", "/DecodeParms [2 0 R]", true},
		{"/Filter is a name", "/Filter /DCTDecode /DecodeParms [2 0 R]", true},
		{"/Filter is a reference", "/Filter 2 0 R /DecodeParms [2 0 R]", true},
		{"/Filter holds a reference", "/Filter [2 0 R /DCTDecode] /DecodeParms [null 2 0 R]", true},
		{"/Filter holds a null", "/Filter [null /DCTDecode] /DecodeParms [null 2 0 R]", true},
		{"/Filter holds an array", "/Filter [[/FlateDecode] /DCTDecode] /DecodeParms [null 2 0 R]", true},
		{"more parameters than filters", "/Filter [/DCTDecode] /DecodeParms [null 2 0 R]", true},
		{"the last duplicate /Filter counts", "/Filter [/DCTDecode] /Filter [/FlateDecode] /DecodeParms [2 0 R]", true},
		{"a duplicate /Filter null", "/Filter [/DCTDecode] /Filter null /DecodeParms [2 0 R]", true},
		{"a scalar parameter element", "/Filter [/FlateDecode /DCTDecode] /DecodeParms [5 2 0 R]", true},
		{"/Columns reference beside an image codec", "/Filter [/DCTDecode] /DecodeParms [<< /Columns 2 0 R >>]", true},
		{"/Columns over the limit beside an image codec", "/Filter [/DCTDecode] /DecodeParms [<< /Columns 1048577 >>]", true},
		{"/Type /ObjStm", "/Type /ObjStm /N 1 /First 4 /Filter [/DCTDecode] /DecodeParms [2 0 R]", true},
		{"/Type /XRef", "/Type /XRef /Size 1 /W [1 1 1] /Filter [/DCTDecode] /DecodeParms [2 0 R]", true},
	} {
		doc := []byte("%PDF-1.7\n1 0 obj\n<< " + c.dict + " /Length 4 >>\nstream\nabcd\nendstream\nendobj\n2 0 obj\n<< >>\nendobj\n%%EOF\n")
		if err := CheckStructure(doc); c.bad != errors.Is(err, ErrStructure) || !c.bad && err != nil {
			t.Errorf("%s: %v, want rejected=%v", c.name, err, c.bad)
		}
	}
	// Өөрийнхөө гишүүн рүү заасан /Type-гүй агуулагч (давхар /Filter-ийн сүүлийнх хүчинтэй): урьдчилсан шалгалт татгалзана,
	// эсвэл уншигч агуулагчийг задлахгүй бөгөөд төгсгөлгүй давтахгүй.
	doc := untypedContainerPDF("", "[null 5 0 R] /Filter [/FlateDecode /DCTDecode]")
	if err := CheckStructure(doc); err != nil {
		if !errors.Is(err, ErrStructure) {
			t.Fatalf("self-referencing container: %v", err)
		}
		return
	}
	b := pdfwork.NewBudget()
	r, err := pdfwork.Open(doc, b)
	if err != nil {
		t.Fatal(err)
	}
	before := b.Decoded()
	func() {
		defer func() { _ = recover() }()
		resolveEntry(r, 5)
	}()
	if b.Decoded() != before {
		t.Errorf("the lookup decoded the container: %d → %d", before, b.Decoded())
	}
}

// TestCheckStructureStreamPredictorColumns — ЯМАР Ч stream-ийн /DecodeParms (толь эсвэл толины массив): /Columns шууд
// бүхэл 1…maxStreamColumns (2^20), /Predictor /Columns ба массивын элемент лавлагаагүй — эс бөгөөс ErrStructure
// (санах ой хуваарилахгүй — урьдчилсан шалгалтын шийдвэр). Зөвшөөрөгдсөн хил дээрх /Type-гүй агуулагчийг pdfwork measure
// задлахгүй (Stm = 0); /DecodeParms-тэй /Type /ObjStm агуулагч ч мөн адил.
func TestCheckStructureStreamPredictorColumns(t *testing.T) {
	for _, c := range []struct {
		name, typ, parms string
		bad              bool
	}{
		{"untyped, /Columns 10^11", "", "<< /Predictor 12 /Columns 100000000000 >>", true},
		{"untyped, array form", "", "[<< /Predictor 12 /Columns 100000000000 >>]", true},
		{"untyped, /Columns 2^20 + 1", "", fmt.Sprintf("<< /Predictor 12 /Columns %d >>", maxStreamColumns+1), true},
		{"untyped, /Columns → reference", "", "<< /Predictor 12 /Columns 1 0 R >>", true},
		{"untyped, /Predictor → reference", "", "<< /Predictor 1 0 R /Columns 5 >>", true},
		{"untyped, array element reference", "", "[1 0 R]", true},
		{"untyped, /Columns 2^20 (boundary)", "", fmt.Sprintf("<< /Predictor 12 /Columns %d >>", maxStreamColumns), false},
		{"/Type /ObjStm with /DecodeParms", "/Type /ObjStm", "<< /Predictor 12 /Columns 5 >>", true},
	} {
		doc := untypedContainerPDF(c.typ, c.parms)
		start := time.Now()
		err := CheckStructure(doc)
		if c.bad != errors.Is(err, ErrStructure) || !c.bad && err != nil || time.Since(start) > 5*time.Second {
			t.Errorf("%s: %v (%v)", c.name, err, time.Since(start))
		}
		if c.bad {
			if _, err := Extract(doc); !errors.Is(err, ErrStructure) {
				t.Errorf("%s: Extract %v, want ErrStructure", c.name, err)
			}
		}
	}
	// /Type-гүй агуулагчийг задлахгүй: уншигч гишүүн хайхдаа /Type-ийг задлахаас өмнө шалгаж panic хийнэ (predictor-ийн
	// буфер хуваарилагдахгүй) — xref-ийн уншилтаас хойш задалсан байт нэмэгдэхгүй.
	for _, doc := range [][]byte{
		untypedContainerPDF("", fmt.Sprintf("<< /Predictor 12 /Columns %d >>", maxStreamColumns)),
	} {
		b := pdfwork.NewBudget()
		r, err := pdfwork.Open(doc, b)
		if err != nil {
			t.Fatal(err)
		}
		before := b.Decoded()
		func() {
			defer func() { _ = recover() }()
			resolveEntry(r, 5)
		}()
		if b.Decoded() != before {
			t.Errorf("the lookup decoded a container without /Type /ObjStm: decoded %d → %d", before, b.Decoded())
		}
	}
}
