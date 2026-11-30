package core

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"strconv"

	"github.com/gerege-systems/pdf"

	"github.com/gerege-systems/eid-mongolia-sdk-go/pades/assets"
	"github.com/gerege-systems/eid-mongolia-sdk-go/pades/internal/pdfwork"
	"github.com/gerege-systems/eid-mongolia-sdk-go/pades/internal/qr"
)

// Харагдах гарын үсэг — APPEARANCE_SPEC.md (pades-client/1). Widget нь сонгосон хуудсан дээр /Rect-тэй, /AP /N нь
// шахалтгүй form XObject (verify хуудасны фонт asset, өөрийн QR). Бүх урт/координат 1/100 pt-ийн БҮХЭЛ тоо (h100):
// бичихдээ Num100. Native SDK бүр 1:1 давтана; validator (internal/validate) ижил функцээр дахин үүсгэж тулгана.

// ErrAppearance — харагдах гарын үсгийн байршил/хэмжээ/хуудас буруу эсвэл бичвэр багтахгүй (REQUEST_INVALID).
var ErrAppearance = errors.New("pades: харагдах гарын үсэг")

// Visible — PrepareSignatureVisible-ийн оролт: байршил (харагдах хуудасны орон зайд, h100) ба бичвэр.
type Visible struct {
	Page       int // 1-ээс эхэлсэн, шийдэгдсэн (0 биш)
	X, Y, W, H int // h100; эх = CropBox (байхгүй бол MediaBox)-ийн /Rotate-ийн дараах харагдах зүүн доод булан
	Name       string
	Role       string
	Lang       string // "mn" | "en"
	Date       string // «YYYY-MM-DD HH:MM (+08)»
	URL        string // https://ca.eidmongolia.mn/verify/<docID>/<revIndex>; Seal-тэй хоосон бол QR-гүй тамга (§6.2)
	// Seal — байгууллагын тамганы дардас (APPEARANCE_SPEC.md §6): гарын үсэг зурагчийн гэрчилгээ e-Seal үед л. URL-тэй
	// бол QR-тэй тамга (§6.5), хоосон бол QR-гүй (§6.2).
	Seal bool
	// Avoid — scan the page and move the stamp off existing content (PLACEMENT_SPEC.md); false = exactly (X, Y).
	Avoid bool
	// Exact — with Avoid: never move; the page is still scanned so the status says "overlap" when content is under
	// the rect (PLACEMENT_SPEC.md §6a).
	Exact bool
	// Tamper — ЗӨВХӨН validator-ийн халдлагын тест (pades багц хэзээ ч тавихгүй).
	Tamper *VisibleTamper
}

// VisibleTamper — харагдах revision-ийг бичихийн өмнө өөрчлөх тестийн hook (халдлагын хувилбар үүсгэх).
type VisibleTamper struct {
	// Body — объектын биеийг солино; role: "widget", "form", "F1.0"…"F1.4", "F2.0"…"F2.4".
	Body func(role string, body []byte) []byte
	// AnnotsPage — widget-ийг /P биш энэ хуудасны /Annots-д нэмнэ (1-ээс); −1 бол аль ч /Annots-д нэмэхгүй.
	AnnotsPage int
	// Extra — хуучин объектуудыг (дугаар → бие, үе 0) энэ revision-д дахин бичнэ.
	Extra map[uint32][]byte
	// SealRole — QR-тэй тамганы дардсанд (Seal + URL) Role-ийн мөрийг зурна (§6.5 хориглодог — сөрөг вектор).
	SealRole bool
	// NoMinModule — QR модулийн 1 pt-ийн доод хязгаарыг алгасна (45 pt-оос намхан дардас — сөрөг вектор).
	NoMinModule bool
}

// AppearanceParams — form XObject-ийн оролт (validator ч мөн үүгээр дахин үүсгэнэ).
type AppearanceParams struct {
	W, H   int // харагдах (эргүүлэлтийн дараах) өргөн, өндөр, h100; BBox = /Rect-ийн хэмжээ (90/270-д солигдоно)
	Rotate int // хуудасны /Rotate: 0 | 90 | 180 | 270
	Name   string
	Role   string
	Lang   string
	Date   string
	URL    string
	// Seal — байгууллагын тамганы дардас (APPEARANCE_SPEC.md §6): SealLabels, Role үл тооно. URL хоосон бол QR-гүй
	// (§6.2), эс бөгөөс иргэний дардасны бүтэц (§3) — QR, /EIDVerify BDC — тамганы label-тай, үүргийн мөргүй (§6.5).
	Seal bool
	// sealRole, noMinModule — ЗӨВХӨН тестийн сөрөг вектор (VisibleTamper.SealRole / NoMinModule); validator хэзээ ч
	// тавихгүй (өөр багц — тавих боломжгүй).
	sealRole, noMinModule bool
}

// APPEARANCE_SPEC.md §3-ийн тогтмолууд (h100 = 1/100 pt).
const (
	apPad       = 400 // хүрээнээс QR/бичвэр хүртэл
	apGap       = 400 // QR ба бичвэрийн хооронд
	apMinModule = 100 // QR модулийн доод хэмжээ (1 pt)
	apMaxSize   = 11  // нэрийн фонтын хэмжээ (pt): 11 → 7
	apMinSize   = 7
	apBodyDelta = 2   // бусад мөр = нэрийн хэмжээ − 2
	apLeading   = 125 // мөрийн өндөр = size × 1.25 pt
	apDescent   = 25  // суурь шугам = мөрийн хайрцгийн доороос size × 0.25 pt
	apMaxLines  = 2   // нэр, үүрэг тус бүр ≤ 2 мөр (илүү бол «…»)
	// MaxAppearanceSide — өргөн/өндрийн дээд хэмжээ (14400 pt = PDF-ийн хуудасны дээд хязгаар), h100.
	MaxAppearanceSide = 1440000
)

// AppearanceLabels — 3 дахь мөр (APPEARANCE_SPEC.md §3).
var AppearanceLabels = map[string]string{
	"mn": "eID Mongolia-аар зурсан",
	"en": "Signed with eID Mongolia",
}

// SealLabels — тамганы дардасны 2 дахь мөр (APPEARANCE_SPEC.md §6).
var SealLabels = map[string]string{
	"mn": "eID Mongolia-аар тамгалсан",
	"en": "Sealed with eID Mongolia",
}

// Round100 — pt → h100: floor(v × 100 + 0.5) (IEEE-754 double; бүх хэлэнд ижил).
func Round100(v float64) int { return SatInt(math.Floor(v*100 + 0.5)) }

// Num100 — h100 → PDF тоо: бүхэл бол «N», эс бөгөөс «N.d» / «N.dd» (төгсгөлийн тэггүй), сөрөгт «-».
func Num100(v int) string {
	sign := ""
	if v < 0 {
		sign, v = "-", -v
	}
	s := sign + strconv.Itoa(v/100)
	switch f := v % 100; {
	case f == 0:
	case f%10 == 0:
		s += "." + strconv.Itoa(f/10)
	default:
		s += fmt.Sprintf(".%02d", f)
	}
	return s
}

// apRotation — хуудасны /Rotate-ийн эсрэг (цагийн зүүний эсрэг) эргүүлэх content-ийн `cm` (0 бол "") ба BBox-ийн
// хэмжээ (хэрэглэгчийн орон зайд, /Rect-тэй ижил чиг). /Matrix-ийг ашиглахгүй — PDFKit эргүүлсэн /Matrix-тэй
// дүрслэлийг зурдаггүй (2026-10-15 шалгасан).
func apRotation(rot, w, h int) (cm string, bw, bh int, err error) {
	switch rot {
	case 0:
		return "", w, h, nil
	case 90:
		return "0 1 -1 0 " + Num100(h) + " 0 cm", h, w, nil
	case 180:
		return "-1 0 0 -1 " + Num100(w) + " " + Num100(h) + " cm", w, h, nil
	case 270:
		return "0 -1 1 0 0 " + Num100(w) + " cm", h, w, nil
	}
	return "", 0, 0, fmt.Errorf("%w: /Rotate %d", ErrAppearance, rot)
}

type apLine struct {
	font, size  int
	color, text string
}

// AppearanceContent — form XObject-ийн content stream (APPEARANCE_SPEC.md §3; Seal бол §6.2 эсвэл §6.5).
func AppearanceContent(p AppearanceParams, reg, bld *assets.Font) ([]byte, error) {
	if p.Seal && p.URL == "" {
		return sealContent(p, reg, bld)
	}
	labels := AppearanceLabels
	if p.Seal {
		// §6.5: иргэний дардас (§3) яг ижил — label = тамганых, үүргийн мөр хэзээ ч үгүй.
		labels = SealLabels
		if !p.sealRole {
			p.Role = ""
		}
	}
	label, ok := labels[p.Lang]
	if !ok {
		return nil, fmt.Errorf("%w: хэл %q", ErrAppearance, p.Lang)
	}
	if !asciiURL(p.URL) {
		return nil, fmt.Errorf("%w: URL ASCII биш", ErrAppearance)
	}
	if p.W <= 0 || p.H <= 0 || p.W > MaxAppearanceSide || p.H > MaxAppearanceSide {
		return nil, fmt.Errorf("%w: хэмжээ", ErrAppearance)
	}
	m, err := qr.Encode([]byte(p.URL))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAppearance, err)
	}
	n := len(m)
	mod := (p.H - 2*apPad) / n
	if mod < apMinModule && (!p.noMinModule || mod <= 0) {
		return nil, fmt.Errorf("%w: хэт жижиг (өндөр ≥ %s pt)", ErrAppearance, Num100(2*apPad+n*apMinModule))
	}
	tx := apPad + mod*n + apGap
	tw := p.W - tx - apPad
	w := &pageWriter{reg: reg, bld: bld}
	var lines []apLine
	for f := apMaxSize; f >= apMinSize && lines == nil && tw > 0; f-- {
		lines = apLayout(w, p, label, f, tw)
	}
	if lines == nil {
		return nil, fmt.Errorf("%w: хэт жижиг (бичвэр багтахгүй)", ErrAppearance)
	}
	total := 0
	for _, l := range lines {
		total += l.size * apLeading
	}
	cm, _, _, err := apRotation(p.Rotate, p.W, p.H)
	if err != nil {
		return nil, err
	}
	w.op("/EIDVerify <</URL (%s)>> BDC", p.URL)
	if cm != "" {
		w.op("q")
		w.op("%s", cm)
	}
	w.op("%s RG", colOK)
	w.op("1 w")
	w.op("0.5 0.5 %s %s re S", Num100(p.W-100), Num100(p.H-100))
	w.op("q %s 0 0 %s %s %s cm", Num100(mod), Num100(mod), Num100(apPad), Num100((p.H-mod*n)/2))
	w.op("0 0 0 rg")
	for r := range n {
		for c := 0; c < n; {
			if !m[r][c] {
				c++
				continue
			}
			s := c
			for c < n && m[r][c] {
				c++
			}
			w.op("%d %d %d 1 re", s, n-1-r, c-s)
		}
	}
	w.op("f")
	w.op("Q")
	cursor := p.H - apPad - (p.H-2*apPad-total)/2
	for _, l := range lines {
		cursor -= l.size * apLeading
		w.op("%s rg", l.color)
		w.op("BT /F%d %d Tf %s %s Td %s Tj ET", l.font, l.size, Num100(tx), Num100(cursor+l.size*apDescent), w.glyphHex(l.font, l.text))
	}
	if cm != "" {
		w.op("Q")
	}
	w.op("EMC")
	return w.ops.Bytes(), nil
}

// sealContent — байгууллагын тамганы дардасны content stream (APPEARANCE_SPEC.md §6): иргэний дардастай ижил хүрээ,
// фонт, мөрийн дүрэм; QR, /EIDVerify BDC, үүрэг үгүй; бичвэр pad-аас эхэлж бүтэн өргөнийг (W − 2·pad) эзэлнэ.
func sealContent(p AppearanceParams, reg, bld *assets.Font) ([]byte, error) {
	label, ok := SealLabels[p.Lang]
	if !ok {
		return nil, fmt.Errorf("%w: хэл %q", ErrAppearance, p.Lang)
	}
	if p.W <= 0 || p.H <= 0 || p.W > MaxAppearanceSide || p.H > MaxAppearanceSide {
		return nil, fmt.Errorf("%w: хэмжээ", ErrAppearance)
	}
	p.Role = ""
	tw := p.W - 2*apPad
	w := &pageWriter{reg: reg, bld: bld}
	var lines []apLine
	for f := apMaxSize; f >= apMinSize && lines == nil && tw > 0; f-- {
		lines = apLayout(w, p, label, f, tw)
	}
	if lines == nil {
		return nil, fmt.Errorf("%w: хэт жижиг (бичвэр багтахгүй)", ErrAppearance)
	}
	total := 0
	for _, l := range lines {
		total += l.size * apLeading
	}
	cm, _, _, err := apRotation(p.Rotate, p.W, p.H)
	if err != nil {
		return nil, err
	}
	if cm != "" {
		w.op("q")
		w.op("%s", cm)
	}
	w.op("%s RG", colOK)
	w.op("1 w")
	w.op("0.5 0.5 %s %s re S", Num100(p.W-100), Num100(p.H-100))
	cursor := p.H - apPad - (p.H-2*apPad-total)/2
	for _, l := range lines {
		cursor -= l.size * apLeading
		w.op("%s rg", l.color)
		w.op("BT /F%d %d Tf %s %s Td %s Tj ET", l.font, l.size, Num100(apPad), Num100(cursor+l.size*apDescent), w.glyphHex(l.font, l.text))
	}
	if cm != "" {
		w.op("Q")
	}
	return w.ops.Bytes(), nil
}

// apLayout — нэрийн фонт f (pt)-д мөрүүд: нэр (F2, f, ≤ 2 мөр), үүрэг (F1, f−2, ≤ 2 мөр), label, огноо (F1, f−2, нэг
// мөр). Аль нэг мөр өргөнд (tw) эсвэл нийт өндөр (H − 2·pad)-д багтахгүй бол nil.
func apLayout(w *pageWriter, p AppearanceParams, label string, f, tw int) []apLine {
	b := f - apBodyDelta
	limit := tw * 10 // h100 → 1/1000 pt
	var lines []apLine
	for _, t := range w.wrapLimit(2, f, p.Name, limit, apMaxLines) {
		lines = append(lines, apLine{2, f, colText, t})
	}
	if p.Role != "" {
		for _, t := range w.wrapLimit(1, b, p.Role, limit, apMaxLines) {
			lines = append(lines, apLine{1, b, colText, t})
		}
	}
	lines = append(lines, apLine{1, b, colOK, label}, apLine{1, b, colMuted, p.Date})
	total := 0
	for _, l := range lines {
		if l.text == "" || w.width1000(l.font, l.size, l.text) > limit {
			return nil
		}
		total += l.size * apLeading
	}
	if total > p.H-2*apPad {
		return nil
	}
	return lines
}

// AppearanceObjects — /AP /N form XObject ба түүний 2 фонт (11 объект): ids = [form, F1 ×5, F2 ×5] (F1 = NotoSans,
// F2 = NotoSans-Bold; объект бүр fontBodies-ийн дарааллаар). Буцаах нь объектын бие (ids-ийн дарааллаар).
func AppearanceObjects(p AppearanceParams, ids [11]uint32) ([][]byte, error) {
	reg, err := assets.Regular()
	if err != nil {
		return nil, err
	}
	bld, err := assets.Bold()
	if err != nil {
		return nil, err
	}
	_, bw, bh, err := apRotation(p.Rotate, p.W, p.H)
	if err != nil {
		return nil, err
	}
	content, err := AppearanceContent(p, reg, bld)
	if err != nil {
		return nil, err
	}
	out := make([][]byte, 0, len(ids))
	out = append(out, streamObj(fmt.Sprintf(" /Type /XObject /Subtype /Form /BBox [0 0 %s %s] /Resources << /Font << /F1 %d 0 R /F2 %d 0 R >> >>",
		Num100(bw), Num100(bh), ids[1], ids[6]), content))
	r := fontBodies([5]uint32(ids[1:6]), reg)
	b := fontBodies([5]uint32(ids[6:11]), bld)
	out = append(out, r[:]...)
	return append(out, b[:]...), nil
}

// VisibleWidget — харагдах гарын үсгийн талбар/widget-ийн бие (APPEARANCE_SPEC.md §2). rect — хэрэглэгчийн орон
// зайн [x1 y1 x2 y2] (h100).
func VisibleWidget(fieldName string, rect [4]int, pageID uint32, pageGen int, sigID, formID uint32) []byte {
	return fmt.Appendf(nil, "<<\n  /Type /Annot\n  /Subtype /Widget\n  /Rect [%s %s %s %s]\n  /P %d %d R\n  /F 4\n  /FT /Sig\n  /T (%s)\n  /V %d 0 R\n  /AP << /N %d 0 R >>\n>>",
		Num100(rect[0]), Num100(rect[1]), Num100(rect[2]), Num100(rect[3]), pageID, pageGen, fieldName, sigID, formID)
}

// VisibleRect — харагдах орон зайн (x, y, w, h) → хэрэглэгчийн орон зайн /Rect (APPEARANCE_SPEC.md §1). box —
// [llx lly urx ury] (хэвийн болгосон, h100), rot — 0/90/180/270. Тэгш өнцөгт хуудаснаас гарвал ErrAppearance.
func VisibleRect(box [4]int, rot, x, y, w, h int) ([4]int, error) {
	bw, bh := box[2]-box[0], box[3]-box[1]
	vw, vh := bw, bh
	if rot == 90 || rot == 270 {
		vw, vh = bh, bw
	}
	if x < 0 || y < 0 || w <= 0 || h <= 0 || x+w > vw || y+h > vh {
		return [4]int{}, fmt.Errorf("%w: тэгш өнцөгт хуудасны (CropBox) гадна", ErrAppearance)
	}
	// Харагдах (vx, vy) → хэрэглэгчийн (ux, uy).
	pt := func(vx, vy int) (int, int) {
		switch rot {
		case 90:
			return box[2] - vy, box[1] + vx
		case 180:
			return box[2] - vx, box[3] - vy
		case 270:
			return box[0] + vy, box[3] - vx
		}
		return box[0] + vx, box[1] + vy
	}
	x1, y1 := pt(x, y)
	x2, y2 := pt(x+w, y+h)
	return [4]int{min(x1, x2), min(y1, y2), max(x1, x2), max(y1, y2)}, nil
}

// pageGeometry — хуудасны (удамшсан) CropBox (байхгүй бол MediaBox) h100-аар хэвийн болгосон ба /Rotate (0–270).
// Objects are read through the operation's objCache (a large or self-referencing /Parent is parsed once).
func pageGeometry(c *objCache, page pdf.Value) (box [4]int, rot int, err error) {
	inh := func(key string) pdf.Value {
		v := page
		for range maxSerializeDepth {
			if x := c.key(v, key); !x.IsNull() {
				return x
			}
			if v = c.key(v, "Parent"); v.Kind() != pdf.Dict {
				break
			}
		}
		return pdf.Value{}
	}
	b := inh("CropBox")
	if b.IsNull() {
		b = inh("MediaBox")
	}
	if b.Kind() != pdf.Array || b.Len() != 4 {
		return box, 0, fmt.Errorf("%w: хуудасны MediaBox алга", ErrAppearance)
	}
	var f [4]int
	for i := range 4 {
		e := c.index(b, i)
		if e.Kind() != pdf.Integer && e.Kind() != pdf.Real {
			return box, 0, fmt.Errorf("%w: хуудасны хайрцаг буруу", ErrAppearance)
		}
		v := e.Float64()
		if math.IsNaN(v) || math.IsInf(v, 0) || math.Abs(v) > 1e7 {
			return box, 0, fmt.Errorf("%w: хуудасны хайрцаг буруу", ErrAppearance)
		}
		f[i] = Round100(v)
	}
	box = [4]int{min(f[0], f[2]), min(f[1], f[3]), max(f[0], f[2]), max(f[1], f[3])}
	if r := inh("Rotate"); !r.IsNull() {
		if r.Kind() != pdf.Integer || r.Int64()%90 != 0 {
			return box, 0, fmt.Errorf("%w: хуудасны /Rotate 90-ийн үржвэр биш", ErrAppearance)
		}
		rot = int((r.Int64()%360 + 360) % 360)
	}
	return box, rot, nil
}

// nthPage — /Pages модны n дэх (1-ээс) /Page (модны дарааллаар, гүн ≤ 32; walkPages-ийн зангилааны хязгаартай).
func nthPage(c *objCache, v pdf.Value, n int) (pdf.Value, bool, error) {
	if n < 1 {
		return pdf.Value{}, false, nil
	}
	var found pdf.Value
	ok := false
	err := walkPages(c, v, func(p pdf.Value) bool {
		if n--; n == 0 {
			found, ok = p, true
		}
		return n > 0
	})
	if err != nil {
		return pdf.Value{}, false, err
	}
	return found, ok, nil
}

// PageCount — баримтын /Pages модны /Page объектын тоо (модыг тоолно, /Count-д итгэхгүй).
func PageCount(doc []byte) (n int, err error) {
	defer func() {
		if r := recover(); r != nil {
			n, err = 0, fmt.Errorf("%w: %v", ErrPDF, r)
		}
	}()
	inc, err := openIncremental(doc)
	if err != nil {
		return 0, err
	}
	return pageCount(inc)
}

func pageCount(inc *incremental) (n int, err error) {
	err = walkPages(inc.cache, inc.cache.key(inc.root(), "Pages"), func(pdf.Value) bool {
		n++
		return n <= 1<<16
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

// DefaultStampPage — `appearance.page` 0 / байхгүй үеийн хуудас (PLACEMENT_SPEC §1a): баримтын (модны дарааллаар)
// eID verify хуудас БИШ сүүлийн хуудас (1-ээс), мөн хуудасны тоо n. Verify хуудас = /Annots-д `/Subtype /Link`,
// `/A << /S /URI /URI verifyURI >>` (verifyURI = "https://ca.eidmongolia.mn/verify/" + docId, байт-ижил) annotation-тай
// хуудас. Бүх хуудас verify бол n. Хуудсыг уншиж чадахгүй бол агуулгын хуудас гэж үзнэ.
func DefaultStampPage(doc []byte, verifyURI string) (page, n int, err error) {
	return Op{}.DefaultStampPage(doc, verifyURI)
}

// DefaultStampPage — DefaultStampPage charged to o's budget.
func (o Op) DefaultStampPage(doc []byte, verifyURI string) (page, n int, err error) {
	defer func() {
		if r := recover(); r != nil {
			page, n, err = 0, 0, fmt.Errorf("%w: %v", ErrPDF, r)
		}
	}()
	inc, err := openIncrementalB(doc, o.budget())
	if err != nil {
		return 0, 0, err
	}
	return defaultStampPage(inc, verifyURI)
}

func defaultStampPage(inc *incremental, verifyURI string) (page, n int, err error) {
	c := inc.cache
	pages, err := pageList(c, c.key(inc.root(), "Pages"))
	if err != nil {
		return 0, 0, err
	}
	return lastContentPage(c, pages, verifyURI), len(pages), nil
}

// lastContentPage — the last page (1-based) that is not a verify page of verifyURI; all verify pages → len(pages).
func lastContentPage(c *objCache, pages []pdf.Value, verifyURI string) int {
	for i := len(pages) - 1; i >= 0; i-- {
		if !isVerifyPage(c, pages[i], verifyURI) {
			return i + 1
		}
	}
	return len(pages)
}

// maxVerifyAnnots — isVerifyPage-ийн уншиx /Annots-ийн дээд тоо (PLACEMENT_SPEC §3.7-тэй ижил).
const maxVerifyAnnots = 10000

// isVerifyPage — хуудсын /Annots-д verifyURI руу заасан Link байгаа эсэх (PLACEMENT_SPEC §1a). Уншиж чадахгүй → false.
// Объектыг үйлдлийн objCache-аар уншина; нэг үйлдлийн бүх хуудсаар уншсан /Annots-ийн элемент > maxVerifyScanAnnots →
// pdfwork.LimitError (ErrPDF).
func isVerifyPage(c *objCache, page pdf.Value, verifyURI string) (ok bool) {
	defer func() {
		if r := recover(); r != nil {
			rethrowLimit(r)
			ok = false
		}
	}()
	annots := c.key(page, "Annots")
	if annots.Kind() != pdf.Array {
		return false
	}
	for i := range min(annots.Len(), maxVerifyAnnots) {
		if c.annots++; c.annots > maxVerifyScanAnnots {
			panic(&pdfwork.LimitError{What: fmt.Sprintf("verify хуудасны хайлт > %d annotation", maxVerifyScanAnnots)})
		}
		a := c.index(annots, i)
		if a.Kind() != pdf.Dict || c.key(a, "Subtype").Name() != "Link" {
			continue
		}
		act := c.key(a, "A")
		if act.Kind() == pdf.Dict && c.key(act, "S").Name() == "URI" && c.key(act, "URI").Kind() == pdf.String &&
			c.key(act, "URI").RawString() == verifyURI {
			return true
		}
	}
	return false
}

// glyphHex — F1/F2 бичвэрийн `<GGGG…>` (PAGE_SPEC.md §2).
func (w *pageWriter) glyphHex(id int, s string) string {
	var b bytes.Buffer
	b.WriteByte('<')
	for _, g := range w.gids(id, s) {
		fmt.Fprintf(&b, "%04X", g)
	}
	b.WriteByte('>')
	return b.String()
}
