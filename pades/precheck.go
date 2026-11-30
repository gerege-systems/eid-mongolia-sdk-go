package pades

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"

	"github.com/digitorus/pkcs7"
	"github.com/gerege-systems/pdf"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"

	eid "github.com/gerege-systems/eid-mongolia-sdk-go"
	"github.com/gerege-systems/eid-mongolia-sdk-go/pades/internal/pdfwork"
)

// precheck — PRECHECKS.md-ийн «хөнгөн» шалгуур (validator-гүй; native SDK-ууд яг ижлээр давтана). Буцаах: шинэ баримт
// эсэх (гарын үсгийн объект алга), энэ гарын үсгийн revIndex, шалгасан e-Seal гарын үсгүүд (Sig толины объектын дугаар →
// байрлал; APPEARANCE_SPEC.md §6.6 docIdFromStamps). issuers — eID олгогч CA (04/05 + signer-ийн олгогч).
func precheck(doc []byte, issuers []*x509.Certificate) (newDoc bool, revIndex int, seals map[uint32]int, err error) {
	return precheckIn(newPDFDoc(doc, nil), issuers)
}

// precheckIn — precheck over the operation's pdfDoc.
func precheckIn(d *pdfDoc, issuers []*x509.Certificate) (newDoc bool, revIndex int, seals map[uint32]int, err error) {
	doc := d.doc
	if encrypted(doc) {
		return false, 0, nil, newErr(CodePDFEncrypted, "шифрлэгдсэн PDF дэмжигдэхгүй", nil)
	}
	sigs, locked, hasDSS, err := scanSignaturesIn(d)
	if err != nil {
		return false, 0, nil, newErr(CodePDFInvalid, "PDF биш эсвэл эвдэрсэн", err)
	}
	if len(sigs) == 0 {
		return true, 1, nil, nil
	}
	if len(sigs) >= MaxSignatures {
		return false, 0, nil, newErr(CodePDFTooManySignatures, "баримтад хэт олон гарын үсэг байна", nil)
	}
	leaves := make([]*x509.Certificate, len(sigs))
	stamped := make([]bool, len(sigs))
	for i, s := range sigs {
		leaf, ts, err := checkPriorSignature(doc, s)
		if err != nil {
			return false, 0, nil, newErr(CodePDFPriorSignatureInvalid, "өмнөх гарын үсэг хүчингүй", err)
		}
		leaves[i], stamped[i] = leaf, ts
	}
	if locked {
		return false, 0, nil, newErr(CodePDFLocked, "баримт certification (DocMDP P=1) гарын үсгээр түгжигдсэн", nil)
	}
	for i, s := range sigs {
		if s.subFilter != "ETSI.CAdES.detached" || !issuedByAny(leaves[i], issuers) || !stamped[i] || !hasDSS {
			return false, 0, nil, newErr(CodePDFForeignSignature, "баримтад eID-ийн биш гарын үсэг байна", nil)
		}
	}
	return false, len(sigs) + 1, stampSources(sigs, leaves), nil
}

// stampSources — APPEARANCE_SPEC.md §6.6 алхам 2.2-ийн эх: шалгасан гарын үсгүүдээс ЗӨВХӨН e-Seal гэрчилгээтэй
// (eid.IsSealCertificate) нь, Sig толины объектын дугаар → байрлал (1 + ByteRange[2]+[3] нь бага шалгасан гарын үсгийн
// тоо — PRECHECKS #6 / validator-ийн revIndex). Иргэний гарын үсэг хэзээ ч docId-ийн эх болохгүй (v0.30.0-ийн зан).
func stampSources(sigs []sigDict, leaves []*x509.Certificate) map[uint32]int {
	out := map[uint32]int{}
	for i, s := range sigs {
		if !eid.IsSealCertificate(leaves[i]) {
			continue
		}
		rev := 1
		for _, o := range sigs {
			if o.byteRange[2]+o.byteRange[3] < s.byteRange[2]+s.byteRange[3] {
				rev++
			}
		}
		out[s.obj] = rev
	}
	return out
}

type sigDict struct {
	obj       uint32
	byteRange []int64
	subFilter string
}

// scanSignatures — xref-ийн (сүүлийн revision) объект бүрээс /ByteRange ба /Contents хоёулаа бүхий толь (объектын
// дугаараар эрэмбэлсэн) ба DocMDP P=1 түгжээ (Catalog /Perms /DocMDP эсвэл аль нэг Sig-ийн /Reference).
func scanSignatures(doc []byte) (sigs []sigDict, locked, hasDSS bool, err error) {
	return scanSignaturesIn(newPDFDoc(doc, nil))
}

// scanSignaturesIn — scanSignatures over the operation's pdfDoc (objects through its cache and budget).
func scanSignaturesIn(d *pdfDoc) (sigs []sigDict, locked, hasDSS bool, err error) {
	defer func() {
		if r := recover(); r != nil {
			sigs, locked, hasDSS, err = nil, false, false, fmt.Errorf("PDF задлах: %v", r)
		}
	}()
	r, err := d.reader()
	if err != nil {
		return nil, false, false, err
	}
	c := d.c
	root := c.Key(r.Trailer(), "Root")
	if root.Kind() != pdf.Dict {
		return nil, false, false, errors.New("Catalog алга") //lint:ignore ST1005 Catalog = PDF объектын нэр
	}
	hasDSS = c.Key(root, "DSS").Kind() == pdf.Dict
	if docMDPP1(c, c.Key(c.Key(root, "Perms"), "DocMDP")) {
		locked = true
	}
	for _, x := range r.Xref() {
		v := c.Entry(r, x.Ptr())
		if v.Kind() != pdf.Dict || c.Key(v, "ByteRange").IsNull() || c.Key(v, "Contents").IsNull() {
			continue
		}
		ptr := x.Ptr()
		s := sigDict{obj: ptr.GetID(), subFilter: c.Key(v, "SubFilter").Name()}
		br := c.Key(v, "ByteRange")
		for i := range br.Len() {
			e := c.Index(br, i)
			if e.Kind() != pdf.Integer {
				s.byteRange = nil
				break
			}
			s.byteRange = append(s.byteRange, e.Int64())
		}
		if docMDPP1(c, v) {
			locked = true
		}
		sigs = append(sigs, s)
	}
	sort.Slice(sigs, func(i, j int) bool { return sigs[i].obj < sigs[j].obj })
	return sigs, locked, hasDSS, nil
}

// docMDPP1 — Sig толийн /Reference массивын аль нэг мөр /TransformMethod /DocMDP, /TransformParams /P 1.
func docMDPP1(c *pdfwork.Cache, sig pdf.Value) bool {
	ref := c.Key(sig, "Reference")
	for i := range ref.Len() {
		e := c.Index(ref, i)
		m := c.Key(e, "TransformMethod")
		p := c.Key(c.Key(e, "TransformParams"), "P")
		if (m.IsNull() || m.Name() == "DocMDP") && p.Kind() == pdf.Integer && p.Int64() == 1 {
			return true
		}
	}
	return false
}

// checkPriorSignature — ByteRange [0 a b c]: a > 0, doc[a] = '<', doc[b-1] = '>', b+c ≤ len; /Contents-ийн hex-ийн эхний
// ASN.1 элемент = CMS SignedData, signer ганц, гарын үсэг (messageDigest + signedAttrs) ByteRange-ийн байт дээр
// криптограф хүчинтэй. Гинж/цуцлалт шалгахгүй (validator-ийн ажил).
func checkPriorSignature(doc []byte, s sigDict) (leaf *x509.Certificate, stamped bool, err error) {
	br := s.byteRange
	if len(br) != 4 || br[0] != 0 || br[1] <= 0 || br[2] <= br[1]+1 || br[3] < 0 || br[2]+br[3] > int64(len(doc)) {
		return nil, false, errors.New("ByteRange буруу")
	}
	a, b := br[1], br[2]
	if doc[a] != '<' || doc[b-1] != '>' {
		return nil, false, errors.New("ByteRange нь /Contents-ийг заахгүй")
	}
	// Гарын үсгийн revision-ий төгсгөл: doc[:b+c]-ийн төгсгөлийн CR/LF-ийг хассаны дараа "%%EOF".
	if !bytes.HasSuffix(bytes.TrimRight(doc[:b+br[3]], "\r\n"), []byte("%%EOF")) {
		return nil, false, errors.New("ByteRange нь revision-ий төгсгөл (%%EOF) хүртэл биш")
	}
	raw := make([]byte, (b-a-2)/2)
	if (b-a-2)%2 != 0 {
		return nil, false, errors.New("/Contents hex сондгой")
	}
	if _, err := hex.Decode(raw, doc[a+1:b-1]); err != nil {
		return nil, false, fmt.Errorf("/Contents hex: %w", err)
	}
	in := cryptobyte.String(raw)
	var der cryptobyte.String
	if !in.ReadASN1Element(&der, cbasn1.SEQUENCE) {
		return nil, false, errors.New("CMS DER биш")
	}
	p7, err := pkcs7.Parse(der)
	if err != nil || len(p7.Signers) != 1 {
		return nil, false, errors.New("CMS задрахгүй / signer ганц биш")
	}
	if leaf = p7.GetOnlySigner(); leaf == nil {
		return nil, false, errors.New("signer cert алга")
	}
	signed := make([]byte, 0, br[1]+br[3])
	signed = append(append(signed, doc[:a]...), doc[b:b+br[3]]...)
	p7.Content = signed
	if err := p7.Verify(); err != nil {
		return nil, false, fmt.Errorf("гарын үсэг: %w", err)
	}
	for _, at := range p7.Signers[0].UnauthenticatedAttributes {
		stamped = stamped || at.Type.Equal(oidSignatureTimeStampToken)
	}
	return leaf, stamped, nil
}

var oidSignatureTimeStampToken = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 14}

// issuedByAny — leaf-ийн олгогч нь issuers-ийн аль нэг (subject DN тэнцүү + гарын үсэг шалгагдсан).
func issuedByAny(leaf *x509.Certificate, issuers []*x509.Certificate) bool {
	for _, is := range issuers {
		if bytes.Equal(leaf.RawIssuer, is.RawSubject) && leaf.CheckSignatureFrom(is) == nil {
			return true
		}
	}
	return false
}
