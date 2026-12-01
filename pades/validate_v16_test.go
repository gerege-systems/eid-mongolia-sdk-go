package pades

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
	"golang.org/x/crypto/ocsp"

	"github.com/gerege-systems/eid-mongolia-sdk-go/pades/internal/core"
	"github.com/gerege-systems/eid-mongolia-sdk-go/pades/internal/validate"
)

// validate corpus v16 (README «v16»): 2026-11-27-ны review-ийн үлдсэн дөрвөн цоорхой. Бүгд offline; оролт = golden
// output quartz-pdf13.pdf-ийн гарын үсгийн revision + өөр DSS (v4-тэй ижил арга), эсвэл ObjStm-ийн хэлбэр. -update нэг
// удаа бичнэ (байгаа файлыг дахин бичихгүй).
//
//  1. CRL-ийн хүрээ (validate.CRLScopeOf): иргэний OCSP ба 04-ийн CRL хасагдаж, доорх 04 CRL нэмэгдсэн.
//  2. DSS-ийн OCSP-ийн delegated responder (validate.OCSPResponderOK): иргэний OCSP-г 04-ийн responder зурсан, 04 CRL-гүй.
//  3. TSA-ийн гэрчилгээний цуцлалт: TSA-ийн OCSP ба 04 CRL-ийг сольсон/хассан.
//  4. ObjStm-ийн ажлын хил (Σ хос × урт ≤ 200 × 32 MiB, Σ хос² ≤ 2^26): 200-аар хэсэглэсэн tagged баримт (v15-д татгалзагддаг), хилээс
//     дээш ганц ObjStm.
func v16Cases() []vCase {
	in := func(name string) vCase {
		return vCase{Name: name, Input: "validate/input/" + name + ".pdf", Offline: true}
	}
	return []vCase{
		in("dss-crl-idp-user-certs"),                                           // IDP: DP = иргэний CDP, onlyContainsUserCerts → valid
		in("dss-crl-noncritical-ext"),                                          // үл мэдэх non-critical өргөтгөл → valid
		in("dss-crl-idp-ca-certs"),                                             // IDP onlyContainsCACerts → indeterminate
		in("dss-crl-idp-other-dp"),                                             // IDP DP өөр URI → indeterminate
		in("dss-crl-idp-some-reasons"),                                         // IDP onlySomeReasons → indeterminate (good-ийн нотолгоо биш)
		in("dss-crl-idp-indirect"),                                             // IDP indirectCRL → indeterminate
		in("dss-crl-delta"),                                                    // Delta CRL Indicator (цэвэр) → indeterminate
		in("dss-crl-delta-revoked"),                                            // цэвэр бүрэн CRL + иргэнийг агуулсан delta → invalid / revoked
		in("dss-crl-unknown-critical"),                                         // үл мэдэх critical өргөтгөл → indeterminate
		in("dss-crl-national-shape"),                                           // үндэсний CRL-ийн хэлбэр: AKI + CRL Number, мөрүүд non-critical invalidityDate → valid
		in("dss-ocsp-delegated"),                                               // 04-ийн responder: OCSPSigning, nocheck, producedAt-д хүчинтэй → valid
		in("dss-ocsp-delegated-nocheck"),                                       // nocheck-гүй → indeterminate
		in("dss-ocsp-delegated-no-eku"),                                        // OCSPSigning-гүй → indeterminate
		in("dss-ocsp-delegated-expired"),                                       // responder 2026-06-01-нд дууссан (producedAt-аас өмнө) → indeterminate
		in("dss-ocsp-delegated-other-ca"),                                      // 05-ийн олгосон responder → indeterminate
		in("dss-tsa-revoked"),                                                  // TSA revoked T−1ц → timestamp_invalid
		in("dss-tsa-revoked-after-signing"),                                    // TSA revoked T+3с keyCompromise (genTime-аас хойш) → timestamp_invalid
		in("dss-tsa-revoked-after-signing-affiliation"),                        // TSA revoked T+3с affiliationChanged → timestamp хэвээр, valid
		in("dss-tsa-revoked-after-signing-superseded"),                         // superseded → valid
		in("dss-tsa-revoked-after-signing-cessation"),                          // cessationOfOperation → valid
		in("dss-tsa-revoked-before-cessation"),                                 // TSA revoked T (genTime-аас өмнө) cessationOfOperation → timestamp_invalid
		in("dss-tsa-no-revocation"),                                            // TSA-ийн нотолгоо алга → revocation_unavailable
		in("dss-tsa-crl-only"),                                                 // TSA-д зөвхөн цэвэр 04 CRL → valid
		in("dss-tsa-merge-ocsp-unspecified-crl-cessation"),                     // TSA: OCSP revoked T+3с шалтгаангүй + CRL T+3с cessation → timestamp_invalid
		in("dss-ocsp-stream-predictor"),                                        // иргэний цорын ганц (good) OCSP: /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 1 >> → уншихгүй → revocation_unavailable
		in("stream-predictor-columns-over-cap"),                                // гарын үсгийн дараах revision-д зураг: /DecodeParms << /Predictor 12 /Columns 2097152 >> → PDF_INVALID
		in("stream-predictor-columns-at-cap"),                                  // ижил, /Columns 1048576 (2^20, хил) → бүтэц зөвшөөрөгдөнө (modified_after_signing)
		in("dss-tsa-merge-ocsp-cessation-crl-unspecified"),                     // урвуу: OCSP cessation + CRL шалтгаангүй → timestamp_invalid
		{Name: "online-ocsp-unknown", Input: "golden/output/quartz-pdf13.pdf"}, // онлайн OCSP unknown → CRL (404) → DSS → valid
		in("objstm-chunked-large"),                                             // 550 хуудас, 55k tag объект, ObjStm бүр 200 гишүүн (нэг дамжлагын хилийн ~95%), B-B → задарна
		in("objstm-work-over-bound"),                                           // 1300 гишүүн × ~6.7 MB (зай): задлалтын ажил > 2^33 → PDF_INVALID
		in("objstm-pair-reads-over-bound"),                                     // ганц ObjStm 5793 гишүүн: Σ хос² > 2^25 → PDF_INVALID
	}
}

// objStmWorkLimit, objStmPairReadsLimit, objStmCompressedWeight — validate.maxObjStmWork, maxObjStmPairReads,
// objStmCompressedWeight (README v16).
const (
	objStmWorkLimit        = 1 << 33
	objStmPairReadsLimit   = 1 << 25
	objStmCompressedWeight = 32
	objStmPassLimit        = 1 << 30
)

// objStmStats — урьдчилсан шалгалтын ObjStm-ийн ажил (validate.chargeObjStm-тэй ижил): posSum = Σ First + offset,
// lc = Σ ⌊posSum_s / n_s⌋ × c_s, work = posSum + objStmCompressedWeight × lc, reads = Σ гишүүн²; v15 — v14/v15-ийн
// ажил Σ гишүүн × задалсан урт (≤ 1 GiB).
type objStmStats struct{ posSum, lc, work, reads, v15 int64 }

func v16Inputs(t *testing.T, p *goldenPKI) map[string][]byte {
	t.Helper()
	base, err := os.ReadFile(filepath.Join(goldenDir, "output", "quartz-pdf13.pdf"))
	if err != nil {
		t.Fatal(err)
	}
	ca05 := v4CA05(t, p)
	cit, tsa := p.citizen.cert, p.tsa.cert
	T := goldenTime.UTC()
	day := 24 * time.Hour
	fresh := T.Add(5 * time.Second)
	cdp := cit.CRLDistributionPoints[0]
	crl := func(iss *gCert, exts []pkix.Extension, revoked ...x509.RevocationListEntry) []byte {
		out, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(16), ThisUpdate: T.Add(-time.Hour),
			NextUpdate: T.Add(30 * day), ExtraExtensions: exts, RevokedCertificateEntries: revoked}, iss.cert, iss.key)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	deltaInd, _ := asn1.Marshal(big.NewInt(15))
	delta := pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 27}, Critical: true, Value: deltaInd}
	unknown := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 16}
	citRevoked := x509.RevocationListEntry{SerialNumber: cit.SerialNumber, RevocationTime: T.Add(-2 * time.Hour), ReasonCode: ocsp.KeyCompromise}

	// Иргэний OCSP ба 04-ийн бүх CRL хасагдана; DSS-д зөвхөн crls (TSA-ийн OCSP хэвээр).
	citCRL := func(crls ...[]byte) []byte {
		return v16WithDSS(t, p, base, func(der []byte) bool { return ocspOf(der, cit, p.ca04.cert) }, nil, crls)
	}
	// Иргэний OCSP-г leaf-ээр сольж, 04-ийн CRL хасагдана.
	citOCSP := func(leaf []byte) []byte {
		return v16WithDSS(t, p, base, func(der []byte) bool { return ocspOf(der, cit, p.ca04.cert) }, [][]byte{leaf}, nil)
	}
	// TSA-ийн OCSP-г leaf-ээр (nil бол хасна) сольж, 04-ийн CRL-ийг crls-ээр.
	tsaDSS := func(leaf []byte, crls ...[]byte) []byte {
		var add [][]byte
		if leaf != nil {
			add = [][]byte{leaf}
		}
		return v16WithDSS(t, p, base, func(der []byte) bool { return ocspOf(der, tsa, p.ca04.cert) }, add, crls)
	}
	nb, na := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	delegated := func(parent *gCert, eku, nocheck bool, notBefore, notAfter time.Time, status int, revokedAt time.Time, serial *big.Int) []byte {
		r := v16Responder(t, parent, eku, nocheck, notBefore, notAfter)
		out, err := ocsp.CreateResponse(p.ca04.cert, r.cert, ocsp.Response{Status: status, SerialNumber: serial, ThisUpdate: fresh,
			NextUpdate: fresh.Add(day), RevokedAt: revokedAt, RevocationReason: ocsp.KeyCompromise, IssuerHash: crypto.SHA1,
			Certificate: r.cert}, r.key)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	tsaReason := func(reason int, revokedAt time.Time) []byte {
		out, err := ocsp.CreateResponse(p.ca04.cert, p.ca04.cert, ocsp.Response{Status: ocsp.Revoked, SerialNumber: tsa.SerialNumber,
			ThisUpdate: fresh, NextUpdate: fresh.Add(day), RevokedAt: revokedAt, RevocationReason: reason, IssuerHash: crypto.SHA1}, p.ca04.key)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	invalidity, _ := asn1.Marshal(T.Add(-50 * day))
	national := func(serial int64) x509.RevocationListEntry {
		return x509.RevocationListEntry{SerialNumber: big.NewInt(serial), RevocationTime: T.Add(-49 * day),
			ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 24}, Value: invalidity}}}
	}
	tsaOCSP := func(status int, revokedAt time.Time) []byte {
		return tOCSP(t, p, p.ca04.cert, tsa.SerialNumber, status, fresh, fresh.Add(day), revokedAt)
	}
	clean04 := crl(p.ca04, nil)
	return map[string][]byte{
		"dss-crl-idp-user-certs":   citCRL(crl(p.ca04, []pkix.Extension{vIDPExt([]string{cdp}, true, false, false, false)})),
		"dss-crl-noncritical-ext":  citCRL(crl(p.ca04, []pkix.Extension{{Id: unknown, Value: []byte{0x05, 0x00}}})),
		"dss-crl-idp-ca-certs":     citCRL(crl(p.ca04, []pkix.Extension{vIDPExt(nil, false, true, false, false)})),
		"dss-crl-idp-other-dp":     citCRL(crl(p.ca04, []pkix.Extension{vIDPExt([]string{"http://crl.pki.test/04-part2.crl"}, false, false, false, false)})),
		"dss-crl-idp-some-reasons": citCRL(crl(p.ca04, []pkix.Extension{vIDPExt([]string{cdp}, false, false, true, false)})),
		"dss-crl-idp-indirect":     citCRL(crl(p.ca04, []pkix.Extension{vIDPExt([]string{cdp}, false, false, false, true)})),
		"dss-crl-delta":            citCRL(crl(p.ca04, []pkix.Extension{delta})),
		"dss-crl-delta-revoked":    citCRL(clean04, crl(p.ca04, []pkix.Extension{delta}, citRevoked)),
		"dss-crl-unknown-critical": citCRL(crl(p.ca04, []pkix.Extension{{Id: unknown, Critical: true, Value: []byte{0x05, 0x00}}})),
		"dss-crl-national-shape":   citCRL(crl(p.ca04, nil, national(900001), national(900002))),

		"dss-ocsp-delegated":                citOCSP(delegated(p.ca04, true, true, nb, na, ocsp.Good, time.Time{}, cit.SerialNumber)),
		"dss-ocsp-delegated-nocheck":        citOCSP(delegated(p.ca04, true, false, nb, na, ocsp.Good, time.Time{}, cit.SerialNumber)),
		"dss-ocsp-delegated-no-eku":         citOCSP(delegated(p.ca04, false, true, nb, na, ocsp.Good, time.Time{}, cit.SerialNumber)),
		"dss-ocsp-delegated-expired":        citOCSP(delegated(p.ca04, true, true, nb, time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC), ocsp.Good, time.Time{}, cit.SerialNumber)),
		"dss-ocsp-delegated-other-ca":       citOCSP(delegated(ca05, true, true, nb, na, ocsp.Good, time.Time{}, cit.SerialNumber)),
		"stream-predictor-columns-over-cap": vPredictorImage(t, base, 2097152),
		"stream-predictor-columns-at-cap":   vPredictorImage(t, base, 1048576),
		"dss-ocsp-stream-predictor": func() []byte {
			leaf := tOCSP(t, p, p.ca04.cert, cit.SerialNumber, ocsp.Good, fresh, fresh.Add(day), time.Time{})
			return vPredictorStream(t, citOCSP(leaf), leaf)
		}(),

		"dss-tsa-revoked":                           tsaDSS(tsaOCSP(ocsp.Revoked, T.Add(-time.Hour))),
		"dss-tsa-revoked-after-signing":             tsaDSS(tsaOCSP(ocsp.Revoked, T.Add(3*time.Second))),
		"dss-tsa-no-revocation":                     tsaDSS(nil),
		"dss-tsa-revoked-after-signing-affiliation": tsaDSS(tsaReason(ocsp.AffiliationChanged, T.Add(3*time.Second))),
		"dss-tsa-revoked-after-signing-superseded":  tsaDSS(tsaReason(ocsp.Superseded, T.Add(3*time.Second))),
		"dss-tsa-revoked-after-signing-cessation":   tsaDSS(tsaReason(ocsp.CessationOfOperation, T.Add(3*time.Second))),
		"dss-tsa-revoked-before-cessation":          tsaDSS(tsaReason(ocsp.CessationOfOperation, T)),
		"dss-tsa-crl-only":                          tsaDSS(nil, clean04),
		"dss-tsa-merge-ocsp-unspecified-crl-cessation": tsaDSS(tsaReason(ocsp.Unspecified, T.Add(3*time.Second)),
			crl(p.ca04, nil, x509.RevocationListEntry{SerialNumber: tsa.SerialNumber, RevocationTime: T.Add(3 * time.Second), ReasonCode: ocsp.CessationOfOperation})),
		"dss-tsa-merge-ocsp-cessation-crl-unspecified": tsaDSS(tsaReason(ocsp.CessationOfOperation, T.Add(3*time.Second)),
			crl(p.ca04, nil, x509.RevocationListEntry{SerialNumber: tsa.SerialNumber, RevocationTime: T.Add(3 * time.Second)})),

		"objstm-chunked-large":         vSignWith(t, p, v16Tagged(t), p.citizen, "GOLDEN TESTOV", vSigOpts{}),
		"objstm-work-over-bound":       vObjStmEndPDF(1300, 6_720_000, 512<<10),
		"objstm-pair-reads-over-bound": vManyMembersPDF(5793),
	}
}

// v16Tagged — vTaggedPDF(55000, 200): нэг дамжлагын хил (Σ хос × урт ≤ 2^30)-ийн ~95%-д, бусад хилд багтдаг.
func v16Tagged(t *testing.T) []byte {
	t.Helper()
	doc, st := vTaggedPDF(55000, 200)
	if st.v15 <= 9*(1<<30)/10 || st.v15 > objStmPassLimit || st.work > objStmWorkLimit || st.reads > objStmPairReadsLimit {
		t.Fatalf("tagged: ObjStm ажил %+v", st)
	}
	if err := validate.CheckStructure(doc); err != nil {
		t.Fatalf("tagged: CheckStructure %v", err)
	}
	return doc
}

// vObjStmEndPDF — нэг FlateDecode ObjStm: pairs гишүүн («0»), бүгд size байт өгөгдлийн төгсгөлд (дунд нь хоосон зай —
// хайлт бүр бараг бүх stream-ийг задална) + бүгдийг заасан xref stream; pad — 16×len(doc) уншилтын төсөвт тайлбар.
func vObjStmEndPDF(pairs, size, pad int) []byte {
	var hdr bytes.Buffer
	gap := size - 32*pairs - 2*pairs
	for i := range pairs {
		fmt.Fprintf(&hdr, "%d %d ", i+2, gap+2*i)
	}
	h := append(hdr.Bytes(), bytes.Repeat([]byte(" "), 32*pairs-hdr.Len())...)
	data := append(append(h, bytes.Repeat([]byte(" "), gap)...), bytes.Repeat([]byte("0 "), pairs)...)
	z := zdeflate(data)
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n")
	o1 := b.Len()
	b.WriteString("1 0 obj\n<< /Type /Catalog >>\nendobj\n")
	stm := pairs + 2
	ost := b.Len()
	fmt.Fprintf(&b, "%d 0 obj\n<< /Type /ObjStm /N %d /First %d /Filter /FlateDecode /Length %d >>\nstream\n", stm, pairs, len(h), len(z))
	b.Write(z)
	b.WriteString("\nendstream\nendobj\n")
	x := b.Len()
	var rows bytes.Buffer
	row := func(typ byte, f2, f3 int) {
		rows.WriteByte(typ)
		rows.Write([]byte{byte(f2 >> 16), byte(f2 >> 8), byte(f2)})
		rows.Write([]byte{byte(f3 >> 16), byte(f3 >> 8), byte(f3)})
	}
	row(0, 0, 0)
	row(1, o1, 0)
	for i := range pairs {
		row(2, stm, i)
	}
	row(1, ost, 0)
	row(1, x, 0)
	fmt.Fprintf(&b, "%d 0 obj\n<< /Type /XRef /Size %d /Root 1 0 R /W [1 3 3] /Length %d >>\nstream\n", stm+1, stm+2, rows.Len())
	b.Write(rows.Bytes())
	b.WriteString("\nendstream\nendobj\n%" + string(bytes.Repeat([]byte("x"), pad)) + "\n")
	fmt.Fprintf(&b, "startxref\n%d\n%%%%EOF\n", x)
	return b.Bytes()
}

// ocspOf — der нь cert-ийн (олгогч issuer) OCSP хариу эсэх.
func ocspOf(der []byte, cert, issuer *x509.Certificate) bool {
	r, err := ocsp.ParseResponseForCert(der, cert, issuer)
	return err == nil && r.SerialNumber.Cmp(cert.SerialNumber) == 0
}

// v16WithDSS — base-ийн эхний гарын үсгийн revision дээр DSS-ийг дахин угсарна: dropOCSP-д тохирсон OCSP ба 04-ийн бүх
// CRL-ийг хасаад addOCSP / addCRL нэмнэ; бусад нотолгоо, гэрчилгээ хэвээр.
func v16WithDSS(t *testing.T, p *goldenPKI, base []byte, dropOCSP func([]byte) bool, addOCSP, addCRL [][]byte) []byte {
	t.Helper()
	raws, err := validate.Extract(base)
	if err != nil || len(raws) != 1 || raws[0].DSS == nil {
		t.Fatalf("base: %v", err)
	}
	signed := base[:raws[0].SignedEnd]
	sigs, _, _, err := scanSignatures(signed)
	if err != nil || len(sigs) != 1 || len(sigs[0].byteRange) != 4 {
		t.Fatalf("ByteRange: %v", err)
	}
	contents, err := core.SignatureContents(signed, [4]int64(sigs[0].byteRange))
	if err != nil {
		t.Fatal(err)
	}
	d := core.DSS{Certs: raws[0].DSS.Certs, Contents: contents}
	for _, der := range raws[0].DSS.OCSPs {
		if !dropOCSP(der) {
			d.OCSPs = append(d.OCSPs, der)
		}
	}
	for _, der := range raws[0].DSS.CRLs {
		if c, err := x509.ParseRevocationList(der); err == nil && bytes.Equal(c.RawIssuer, p.ca04.cert.RawSubject) {
			continue
		}
		d.CRLs = append(d.CRLs, der)
	}
	d.OCSPs = append(d.OCSPs, addOCSP...)
	d.CRLs = append(d.CRLs, addCRL...)
	out, err := core.AppendDSS(signed, d)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// v16Responder — parent-ийн олгосон OCSP responder (RSA-2048; eku — id-kp-OCSPSigning, nocheck — id-pkix-ocsp-nocheck).
func v16Responder(t *testing.T, parent *gCert, eku, nocheck bool, notBefore, notAfter time.Time) *gCert {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(3000 + time.Now().UnixNano()%1000000), NotBefore: notBefore, NotAfter: notAfter,
		Subject: pkix.Name{CommonName: "TEST ONLY Golden OCSP Responder", Country: []string{"MN"}}, KeyUsage: x509.KeyUsageDigitalSignature}
	if eku {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}
	}
	if nocheck {
		tmpl.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 5}, Value: []byte{0x05, 0x00}}}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent.cert, &key.PublicKey, parent.key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &gCert{cert: c, key: key}
}

// vIDPExt — Issuing Distribution Point (RFC 5280 §5.2.5, critical): uris → distributionPoint fullName (URI);
// onlyContainsUserCerts / onlyContainsCACerts / onlySomeReasons (keyCompromise) / indirectCRL.
func vIDPExt(uris []string, user, ca, someReasons, indirect bool) pkix.Extension {
	var b cryptobyte.Builder
	flag := func(b *cryptobyte.Builder, tag int, on bool) {
		if on {
			b.AddASN1(cbasn1.Tag(tag).ContextSpecific(), func(b *cryptobyte.Builder) { b.AddUint8(0xff) })
		}
	}
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		if len(uris) > 0 {
			b.AddASN1(cbasn1.Tag(0).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) {
				b.AddASN1(cbasn1.Tag(0).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) {
					for _, u := range uris {
						b.AddASN1(cbasn1.Tag(6).ContextSpecific(), func(b *cryptobyte.Builder) { b.AddBytes([]byte(u)) })
					}
				})
			})
		}
		flag(b, 1, user)
		flag(b, 2, ca)
		if someReasons {
			b.AddASN1(cbasn1.Tag(3).ContextSpecific(), func(b *cryptobyte.Builder) { b.AddBytes([]byte{0x06, 0x40}) })
		}
		flag(b, 4, indirect)
	})
	return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true, Value: b.BytesOrPanic()}
}

// vTaggedPDF — бүтцийн хувьд бодит tagged PDF (гарын үсэггүй): paras/100 хуудас (FlateDecode content, MCID бүхий 100
// мөр), StructTreeRoot → Document → Sect (хуудас бүрд) → P (MCID), ParentTree (10 хуудас тутам Kids навч), бүх толь
// perStream гишүүнтэй FlateDecode ObjStm-д (iText 200, qpdf 100), xref stream /W [1 4 2]. st — урьдчилсан
// шалгалтын ObjStm-ийн ажил.
func vTaggedPDF(paras, perStream int) (doc []byte, st objStmStats) {
	pages := (paras + 99) / 100
	const base = 7
	pageNum := func(k int) int { return base + 3*k }
	pBase := base + 3*pages
	leaves := (pages + 9) / 10
	leafBase := pBase + paras
	objs := map[int]string{} // ObjStm-д орох толь
	ref := func(n int) string { return strconv.Itoa(n) + " 0 R" }
	var kids, sects, leafRefs bytes.Buffer
	for k := range pages {
		fmt.Fprintf(&kids, "%s ", ref(pageNum(k)))
		fmt.Fprintf(&sects, "%s ", ref(pageNum(k)+2))
	}
	for l := range leaves {
		fmt.Fprintf(&leafRefs, "%s ", ref(leafBase+l))
	}
	objs[1] = "<< /Type /Catalog /Pages 2 0 R /StructTreeRoot 3 0 R /MarkInfo << /Marked true >> /Lang (mn-MN) >>"
	objs[2] = fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", kids.String(), pages)
	objs[3] = fmt.Sprintf("<< /Type /StructTreeRoot /K 5 0 R /ParentTree 6 0 R /ParentTreeNextKey %d >>", pages)
	objs[4] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
	objs[5] = fmt.Sprintf("<< /Type /StructElem /S /Document /P 3 0 R /K [%s] >>", sects.String())
	objs[6] = fmt.Sprintf("<< /Kids [%s] >>", leafRefs.String())
	contents := map[int][]byte{}
	for k := range pages {
		lo, hi := k*100, min(paras, (k+1)*100)
		var pk, cs bytes.Buffer
		cs.WriteString("BT /F1 7 Tf 8 TL 40 810 Td\n")
		for i := lo; i < hi; i++ {
			fmt.Fprintf(&pk, "%s ", ref(pBase+i))
			fmt.Fprintf(&cs, "/P <</MCID %d>> BDC (Paragraph %d on page %d) Tj T* EMC\n", i-lo, i+1, k+1)
			objs[pBase+i] = fmt.Sprintf("<< /Type /StructElem /S /P /P %s /Pg %s /K %d >>", ref(pageNum(k)+2), ref(pageNum(k)), i-lo)
		}
		cs.WriteString("ET\n")
		contents[pageNum(k)+1] = zdeflate(cs.Bytes())
		objs[pageNum(k)] = fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> "+
			"/Contents %s /StructParents %d /Tabs /S >>", ref(pageNum(k)+1), k)
		objs[pageNum(k)+2] = fmt.Sprintf("<< /Type /StructElem /S /Sect /P 5 0 R /K [%s] >>", pk.String())
	}
	for l := range leaves {
		var nums bytes.Buffer
		lo, hi := l*10, min(pages, (l+1)*10)
		for k := lo; k < hi; k++ {
			fmt.Fprintf(&nums, "%d [", k)
			for i := k * 100; i < min(paras, (k+1)*100); i++ {
				fmt.Fprintf(&nums, "%s ", ref(pBase+i))
			}
			nums.WriteString("] ")
		}
		objs[leafBase+l] = fmt.Sprintf("<< /Limits [%d %d] /Nums [%s] >>", lo, hi-1, nums.String())
	}
	dictNums := make([]int, 0, len(objs))
	for n := range objs {
		dictNums = append(dictNums, n)
	}
	slices.Sort(dictNums)
	next := leafBase + leaves
	type loc struct{ stm, idx int }
	inStm := map[int]loc{}
	offsets := map[int]int{}
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
	for k := range pages {
		n := pageNum(k) + 1
		offsets[n] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n<< /Filter /FlateDecode /Length %d >>\nstream\n", n, len(contents[n]))
		b.Write(contents[n])
		b.WriteString("\nendstream\nendobj\n")
	}
	for s := 0; s < len(dictNums); s += perStream {
		chunk := dictNums[s:min(len(dictNums), s+perStream)]
		var hdr, body bytes.Buffer
		var offs []int
		for i, n := range chunk {
			offs = append(offs, body.Len())
			fmt.Fprintf(&hdr, "%d %d ", n, body.Len())
			body.WriteString(objs[n])
			body.WriteByte('\n')
			inStm[n] = loc{next, i}
		}
		data := append(hdr.Bytes(), body.Bytes()...)
		z := zdeflate(data)
		var pos int64
		for _, o := range offs {
			pos += int64(hdr.Len() + o)
		}
		st.posSum += pos
		st.lc += pos / int64(len(data)) * int64(len(z))
		st.reads += int64(len(chunk)) * int64(len(chunk))
		st.v15 += int64(len(chunk)) * int64(len(data))
		offsets[next] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n<< /Type /ObjStm /N %d /First %d /Filter /FlateDecode /Length %d >>\nstream\n", next, len(chunk), hdr.Len(), len(z))
		b.Write(z)
		b.WriteString("\nendstream\nendobj\n")
		next++
	}
	xref := next
	offsets[xref] = b.Len()
	var rows bytes.Buffer
	row := func(typ byte, f2 uint32, f3 uint16) {
		var r [7]byte
		r[0] = typ
		binary.BigEndian.PutUint32(r[1:5], f2)
		binary.BigEndian.PutUint16(r[5:7], f3)
		rows.Write(r[:])
	}
	for n := 0; n <= xref; n++ {
		switch l, ok := inStm[n]; {
		case n == 0:
			row(0, 0, 65535)
		case ok:
			row(2, uint32(l.stm), uint16(l.idx)) // #nosec G115 -- тестийн жижиг тоо
		default:
			row(1, uint32(offsets[n]), 0) // #nosec G115 -- тестийн файл < 4 GiB
		}
	}
	z := zdeflate(rows.Bytes())
	fmt.Fprintf(&b, "%d 0 obj\n<< /Type /XRef /Size %d /W [1 4 2] /Root 1 0 R /Filter /FlateDecode /Length %d >>\nstream\n", xref, xref+1, len(z))
	b.Write(z)
	fmt.Fprintf(&b, "\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", offsets[xref])
	st.work = st.posSum + objStmCompressedWeight*st.lc
	return b.Bytes(), st
}

func zdeflate(b []byte) []byte {
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	_, _ = w.Write(b)
	_ = w.Close()
	return z.Bytes()
}

// TestObjStmWorkRealisticLarge — ХЯЗГААР (known limit): 10 MiB-д багтах, хууль ёсны бичигчийн хэлбэртэй том tagged баримт
// (1500 хуудас, 150k P элемент, ObjStm бүр 200 гишүүн, 3.3 MB) нэг дамжлагын хил (Σ хос × max(n, c) = 2.78·10^9 > 2^30)-ээс
// хэтэрч PDF_INVALID хэвээр. Бусад хоёр хилд багтана. Хил (ба pdfwork.MaxStm 1.5 GiB) зөвхөн gerege-systems/pdf-д
// задалсан object stream-ийн кэш + гишүүний индекс орсны дараа өсөж болно (одоо гишүүн бүрд stream-ийг дахин задалдаг:
// нэмсэн хил бүр хүсэлт бүрийн хамгийн муу хугацааг шууд өсгөнө — corpus v16-ийн хоёр дахь review). Хэмжилтийг хадгална.
func TestObjStmWorkRealisticLarge(t *testing.T) {
	doc, st := vTaggedPDF(150000, 200)
	t.Logf("tagged: %d bytes, ObjStm %+v", len(doc), st)
	if st.v15 <= objStmPassLimit || st.work > objStmWorkLimit || st.reads > objStmPairReadsLimit || len(doc) > validate.MaxPAdESInputBytes {
		t.Fatalf("тестийн баримт: %d байт, %+v", len(doc), st)
	}
	if err := validate.CheckStructure(doc); !errors.Is(err, validate.ErrStructure) {
		t.Fatalf("CheckStructure: %v — хил өөрчлөгдсөн бол энэ тестийг шинэчил", err)
	}
	t.Skip("known limit: Σ pairs × length > 2^30 (gerege-systems/pdf has no decoded object-stream cache / member index)")
}

// tsaOnlineRT — ocsp.pki.test/04 дээр зөвхөн TSA-ийн serial-д resp; бусад хүсэлт → 404 (онлайн OCSP/CRL хариугүй → DSS).
type tsaOnlineRT struct {
	serial *big.Int
	resp   []byte
}

func (rt tsaOnlineRT) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
	}
	status, out := http.StatusNotFound, []byte(nil)
	if req, err := ocsp.ParseRequest(body); err == nil && r.URL.Host == "ocsp.pki.test" && req.SerialNumber.Cmp(rt.serial) == 0 && rt.resp != nil {
		status, out = http.StatusOK, rt.resp
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(out)), Header: http.Header{}, Request: r}, nil
}

// TestValidatePDFOnlineTSARevocation — TSA-ийн гэрчилгээний онлайн OCSP (DSS-д TSA-ийн нотолгоо алга): keyCompromise →
// цагийн тэмдэгт итгэхгүй; genTime-аас хойш cessationOfOperation → хэвээр; nocheck-гүй delegated responder → ашиглахгүй,
// revocation_unavailable (алдаа, удаашралгүй — гарын үсэг зурагчийнхтай ижил дараалал).
func TestValidatePDFOnlineTSARevocation(t *testing.T) {
	p := loadOrCreatePKI(t)
	doc := readValidateInput(t, "dss-tsa-no-revocation.pdf")
	tsa := p.tsa.cert
	T := goldenTime.UTC()
	fresh := T.Add(5 * time.Second)
	nb, na := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	resp := func(signer *gCert, status, reason int, revokedAt time.Time) []byte {
		tmpl := ocsp.Response{Status: status, SerialNumber: tsa.SerialNumber, ThisUpdate: fresh, NextUpdate: fresh.Add(24 * time.Hour),
			RevokedAt: revokedAt, RevocationReason: reason, IssuerHash: crypto.SHA1}
		if signer != p.ca04 {
			tmpl.Certificate = signer.cert
		}
		out, err := ocsp.CreateResponse(p.ca04.cert, signer.cert, tmpl, signer.key)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	noNocheck := v16Responder(t, p.ca04, true, false, nb, na)
	for _, c := range []struct {
		name     string
		resp     []byte
		want     validate.Indication
		problems []string
		trusted  bool
	}{
		{"keyCompromise after genTime", resp(p.ca04, ocsp.Revoked, ocsp.KeyCompromise, T.Add(3*time.Second)), validate.Indeterminate, []string{validate.ProblemTimestampInvalid}, false},
		{"cessationOfOperation after genTime", resp(p.ca04, ocsp.Revoked, ocsp.CessationOfOperation, T.Add(3*time.Second)), validate.Valid, []string{}, true},
		{"good", resp(p.ca04, ocsp.Good, 0, time.Time{}), validate.Valid, []string{}, true},
		{"delegated responder without nocheck", resp(noNocheck, ocsp.Good, 0, time.Time{}), validate.Indeterminate, []string{validate.ProblemRevocationUnknown}, true},
		{"no answer", nil, validate.Indeterminate, []string{validate.ProblemRevocationUnknown}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			start := time.Now()
			rep, err := ValidatePDF(context.Background(), doc, validateOpts(t, tsaOnlineRT{serial: tsa.SerialNumber, resp: c.resp}))
			if err != nil {
				t.Fatal(err)
			}
			if d := time.Since(start); d > 30*time.Second {
				t.Errorf("%v", d)
			}
			s := rep.Signatures[0]
			if s.Indication != c.want || !slices.Equal(s.Problems, c.problems) || s.Timestamp == nil || s.Timestamp.Trusted != c.trusted {
				t.Fatalf("%s %v timestamp %+v", s.Indication, s.Problems, s.Timestamp)
			}
		})
	}
}

// unknownRT — ocsp.pki.test/04: ямар ч serial-д 04-ийн зурсан «unknown» хариу; бусад (CRL) → 404.
type unknownRT struct{ p *goldenPKI }

func (rt unknownRT) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
	}
	status, out := http.StatusNotFound, []byte(nil)
	if req, err := ocsp.ParseRequest(body); err == nil && r.URL.Host == "ocsp.pki.test" {
		th := goldenTime.Add(5 * time.Second).UTC()
		if der, err := ocsp.CreateResponse(rt.p.ca04.cert, rt.p.ca04.cert, ocsp.Response{Status: ocsp.Unknown, SerialNumber: req.SerialNumber,
			ThisUpdate: th, NextUpdate: th.Add(24 * time.Hour), IssuerHash: crypto.SHA1}, rt.p.ca04.key); err == nil {
			status, out = http.StatusOK, der
		}
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(out)), Header: http.Header{}, Request: r}, nil
}

// TestValidatePDFOnlineOCSPUnknownFallsBack — онлайн OCSP «unknown» (иргэн, TSA, CA бүгдэд) нь хариугүйтэй адил: CDP CRL
// (404), дараа нь баримтын DSS-ийн хүчинтэй нотолгоо → valid, `-LT` (өмнө нь revocation_unavailable).
func TestValidatePDFOnlineOCSPUnknownFallsBack(t *testing.T) {
	p := loadOrCreatePKI(t)
	doc, err := os.ReadFile(filepath.Join(goldenDir, "output", "quartz-pdf13.pdf"))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := ValidatePDF(context.Background(), doc, validateOpts(t, unknownRT{p}))
	if err != nil {
		t.Fatal(err)
	}
	s := rep.Signatures[0]
	if s.Indication != validate.Valid || len(s.Problems) != 0 || s.Timestamp == nil || !s.Timestamp.Trusted ||
		s.Certificate == nil || s.Certificate.Revocation.Status != "good" {
		t.Fatalf("%s %v %+v", s.Indication, s.Problems, s.Certificate)
	}
}

// vPredictorStream — doc-ийн сүүлийн (core.AppendDSS-ийн бичсэн, сонгодог xref-тэй DSS-only) revision-д der-ийн stream-ийг
// `/Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 1 >>` (PNG Up, мөр бүр 1 байт) хэлбэрээр дахин бичнэ —
// толь нь лавлагаагүй тул revision-ий дүрэм (шинэ LTV stream: зөвхөн /Length /Filter /DecodeParms, ref-гүй) зөвшөөрнө;
// predictor-тэй stream-ийг Go уншихгүй (pdfwork.StreamGuard), predictor-ийг задалдаг порт OCSP-г уншина. revision-ий xref
// offset ба startxref-ийг шинэчилнэ.
func vPredictorStream(t *testing.T, doc, der []byte) []byte {
	t.Helper()
	old := append([]byte(fmt.Sprintf("<< /Length %d >>\nstream\n", len(der))), der...)
	at := bytes.LastIndex(doc, old)
	sx := bytes.LastIndex(doc, []byte("startxref\n"))
	xr := bytes.LastIndex(doc, []byte("\nxref\n"))
	if at < 0 || sx < 0 || xr < at {
		t.Fatalf("OCSP stream / classic xref not found (at %d, xref %d)", at, xr)
	}
	var rows []byte
	prev := byte(0)
	for _, c := range der {
		rows = append(rows, 2, c-prev) // PNG Up: Columns 1, өмнөх мөрөөс зөрүү
		prev = c
	}
	enc := zdeflate(rows)
	repl := append([]byte(fmt.Sprintf("<< /Length %d /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 1 >> >>\nstream\n", len(enc))), enc...)
	delta := len(repl) - len(old)
	var b bytes.Buffer
	b.Write(doc[:at])
	b.Write(repl)
	b.Write(doc[at+len(old) : xr+1])
	// xref хэсгийн мөрүүд: «start count» эсвэл «0000012345 00000 n » (20 байт).
	for _, ln := range strings.SplitAfter(string(doc[xr+1:sx]), "\n") {
		var off, gen int
		var kind string
		if len(ln) == 20 {
			if n, _ := fmt.Sscanf(ln, "%010d %05d %1s", &off, &gen, &kind); n == 3 && kind == "n" && off > at {
				ln = fmt.Sprintf("%010d %05d n \n", off+delta, gen)
			}
		}
		b.WriteString(ln)
	}
	var sxv int
	if _, err := fmt.Sscanf(string(doc[sx+len("startxref\n"):]), "%d", &sxv); err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(&b, "startxref\n%d\n%%%%EOF\n", sxv+delta)
	return b.Bytes()
}

// vPredictorImage — base-ийн (гарын үсэгтэй) ард зурагтай incremental revision: /Width = /Columns = columns,
// /DecodeParms << /Predictor 12 /Columns columns >>, өгөгдөл нь жижиг (бүтцийн шалгалт л; зургийг хэн ч задлахгүй).
func vPredictorImage(t *testing.T, base []byte, columns int) []byte {
	t.Helper()
	return vAppendObject(t, base, fmt.Sprintf("<< /Type /XObject /Subtype /Image /Width %d /Height 1 /ColorSpace /DeviceGray "+
		"/BitsPerComponent 8 /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns %d >> /Length %%d >>", columns, columns), zdeflate([]byte{2, 0}))
}
