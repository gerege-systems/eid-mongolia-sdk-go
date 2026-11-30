package validate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
	"golang.org/x/crypto/ocsp"
)

// CRL-ийн хүрээ (RFC 5280 §6.3.3), delegated OCSP responder (RFC 6960 §4.2.2.2), TSA-ийн цуцлалт — 2026-11-27-ны
// review-ийн үлдсэн цоорхой 1–3 (validate corpus v16-ийн unit тал).

const crlURL = "http://crl.pki.test/a.crl"

// tIssue — parent-ийн олгосон гэрчилгээ (tmpl-ийн serial/хугацаа хоосон бол бөглөнө).
func tIssue(t *testing.T, parent *tCA, tmpl *x509.Certificate) *tCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if tmpl.SerialNumber == nil {
		serialSeq++
		tmpl.SerialNumber = big.NewInt(serialSeq)
	}
	if tmpl.NotBefore.IsZero() {
		tmpl.NotBefore, tmpl.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent.cert, &key.PublicKey, parent.key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &tCA{cert: c, key: key}
}

// idpExt — Issuing Distribution Point (critical): uris → distributionPoint fullName; user/ca/someReasons/indirect.
func idpExt(uris []string, user, ca, someReasons, indirect bool) pkix.Extension {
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
			b.AddASN1(cbasn1.Tag(3).ContextSpecific(), func(b *cryptobyte.Builder) { b.AddBytes([]byte{0x06, 0x40}) }) // keyCompromise
		}
		flag(b, 4, indirect)
	})
	return pkix.Extension{Id: oidExtIssuingDistPoint, Critical: true, Value: b.BytesOrPanic()}
}

// dpFullURI / dpRelCN — DistributionPointName: fullName [0] { URI } эсвэл nameRelativeToCRLIssuer [1] { CN=cn }.
func dpFullURI(u string) []byte {
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.Tag(0).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.Tag(6).ContextSpecific(), func(b *cryptobyte.Builder) { b.AddBytes([]byte(u)) })
	})
	return b.BytesOrPanic()
}

func dpRelCN(cn string) []byte {
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.Tag(1).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1ObjectIdentifier(asn1.ObjectIdentifier{2, 5, 4, 3})
			b.AddASN1(cbasn1.UTF8String, func(b *cryptobyte.Builder) { b.AddBytes([]byte(cn)) })
		})
	})
	return b.BytesOrPanic()
}

// cdp — CRL Distribution Points-ийн нэг DP: name (DistributionPointName DER), reasons, cRLIssuer.
type cdp struct {
	name               []byte
	reasons, crlIssuer bool
}

// cdpExt — гэрчилгээний CRL Distribution Points өргөтгөл (raw).
func cdpExt(dps ...cdp) pkix.Extension {
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		for _, d := range dps {
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1(cbasn1.Tag(0).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) { b.AddBytes(d.name) })
				if d.reasons {
					b.AddASN1(cbasn1.Tag(1).ContextSpecific(), func(b *cryptobyte.Builder) { b.AddBytes([]byte{0x06, 0x40}) })
				}
				if d.crlIssuer {
					b.AddASN1(cbasn1.Tag(2).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) {
						b.AddASN1(cbasn1.Tag(6).ContextSpecific(), func(b *cryptobyte.Builder) { b.AddBytes([]byte("http://other.pki.test")) })
					})
				}
			})
		}
	})
	return pkix.Extension{Id: oidExtCRLDistPoints, Value: b.BytesOrPanic()}
}

// idpRaw — IDP: dpName (DistributionPointName DER, nil — алга), attrOnly — onlyContainsAttributeCerts.
func idpRaw(dpName []byte, attrOnly bool) pkix.Extension {
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		if dpName != nil {
			b.AddASN1(cbasn1.Tag(0).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) { b.AddBytes(dpName) })
		}
		if attrOnly {
			b.AddASN1(cbasn1.Tag(5).ContextSpecific(), func(b *cryptobyte.Builder) { b.AddUint8(0xff) })
		}
	})
	return pkix.Extension{Id: oidExtIssuingDistPoint, Critical: true, Value: b.BytesOrPanic()}
}

func tCRLWith(t *testing.T, signer *tCA, exts []pkix.Extension, entries ...x509.RevocationListEntry) *x509.RevocationList {
	t.Helper()
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: time.Now(),
		NextUpdate: time.Now().Add(time.Hour), ExtraExtensions: exts, RevokedCertificateEntries: entries}, signer.cert, signer.key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCRLScopeOf(t *testing.T) {
	root := newTCA(t, "root", nil, 1, true)
	a := newTCA(t, "issuer A", root, 2, true)
	leaf := tIssue(t, a, &x509.Certificate{Subject: pkix.Name{CommonName: "leaf"}, KeyUsage: x509.KeyUsageDigitalSignature,
		CRLDistributionPoints: []string{"http://mirror.pki.test/a.crl", crlURL}})
	noCDP := tIssue(t, a, &x509.Certificate{Subject: pkix.Name{CommonName: "leaf without CDP"}, KeyUsage: x509.KeyUsageDigitalSignature})
	subCA := tIssue(t, a, &x509.Certificate{Subject: pkix.Name{CommonName: "sub CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, CRLDistributionPoints: []string{crlURL}})
	// cRLSign-гүй олгогч (KeyUsage = зөвхөн certSign).
	noCRLSign := tIssue(t, root, &x509.Certificate{Subject: pkix.Name{CommonName: "issuer without cRLSign"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign})
	noCRLSignLeaf := tIssue(t, noCRLSign, &x509.Certificate{Subject: pkix.Name{CommonName: "leaf B"}, KeyUsage: x509.KeyUsageDigitalSignature})

	delta, _ := asn1.Marshal(big.NewInt(1))
	unknown := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}
	invalidity, _ := asn1.Marshal(time.Now().Add(-2 * time.Hour).UTC())
	entry := func(exts ...pkix.Extension) x509.RevocationListEntry {
		return x509.RevocationListEntry{SerialNumber: big.NewInt(4242), RevocationTime: time.Now().Add(-time.Hour), ReasonCode: 1,
			ExtraExtensions: exts}
	}
	// CreateRevocationList cRLSign-гүй олгогчоор CRL үүсгэхгүй — ижил нэр/түлхүүртэй cRLSign-тэй хуулбараар зурна.
	withCRLSign := *noCRLSign.cert
	withCRLSign.KeyUsage |= x509.KeyUsageCRLSign
	noCRLSignCRL := tCRLWith(t, &tCA{cert: &withCRLSign, key: noCRLSign.key}, nil)
	withCDP := func(dps ...cdp) *x509.Certificate {
		return tIssue(t, a, &x509.Certificate{Subject: pkix.Name{CommonName: "leaf with raw CDP"}, KeyUsage: x509.KeyUsageDigitalSignature,
			ExtraExtensions: []pkix.Extension{cdpExt(dps...)}}).cert
	}
	relLeaf := withCDP(cdp{name: dpRelCN("CRL1")})
	issuerDPLeaf := withCDP(cdp{name: dpFullURI(crlURL), crlIssuer: true})
	reasonsLeaf := withCDP(cdp{name: dpFullURI(crlURL), reasons: true})
	mixedLeaf := withCDP(cdp{name: dpFullURI(crlURL), reasons: true}, cdp{name: dpFullURI("http://crl.pki.test/full.crl")})
	// Үндэсний MNICA-2022 / MNRCA-2021 CRL-ийн хэлбэр (2026-12-01-нд шалгасан): зөвхөн AKI + CRL Number, IDP-гүй, critical
	// өргөтгөлгүй; мөр бүрд non-critical Invalidity Date.
	nationalShape := tCRLWith(t, a, nil,
		x509.RevocationListEntry{SerialNumber: big.NewInt(9001), RevocationTime: time.Now().Add(-48 * time.Hour),
			ExtraExtensions: []pkix.Extension{{Id: oidEntryInvalidityDate, Value: invalidity}}},
		x509.RevocationListEntry{SerialNumber: big.NewInt(9002), RevocationTime: time.Now().Add(-47 * time.Hour),
			ExtraExtensions: []pkix.Extension{{Id: oidEntryInvalidityDate, Value: invalidity}}})
	for _, c := range []struct {
		name         string
		crl          *x509.RevocationList
		cert, issuer *x509.Certificate
		want         CRLScope
	}{
		{"plain", tCRLWith(t, a, nil), leaf.cert, a.cert, CRLComplete},
		{"IDP user certs, DP = CDP", tCRLWith(t, a, []pkix.Extension{idpExt([]string{crlURL}, true, false, false, false)}), leaf.cert, a.cert, CRLComplete},
		{"IDP DP one of several names", tCRLWith(t, a, []pkix.Extension{idpExt([]string{"ldap://x", crlURL}, false, false, false, false)}), leaf.cert, a.cert, CRLComplete},
		{"IDP without DP name", tCRLWith(t, a, []pkix.Extension{idpExt(nil, true, false, false, false)}), noCDP.cert, a.cert, CRLComplete},
		{"IDP user certs, CA cert", tCRLWith(t, a, []pkix.Extension{idpExt([]string{crlURL}, true, false, false, false)}), subCA.cert, a.cert, CRLOutOfScope},
		{"IDP CA certs, CA cert", tCRLWith(t, a, []pkix.Extension{idpExt([]string{crlURL}, false, true, false, false)}), subCA.cert, a.cert, CRLComplete},
		{"IDP CA certs, end entity", tCRLWith(t, a, []pkix.Extension{idpExt(nil, false, true, false, false)}), leaf.cert, a.cert, CRLOutOfScope},
		{"IDP other DP", tCRLWith(t, a, []pkix.Extension{idpExt([]string{"http://crl.pki.test/other.crl"}, false, false, false, false)}), leaf.cert, a.cert, CRLOutOfScope},
		{"IDP DP, cert without CDP", tCRLWith(t, a, []pkix.Extension{idpExt([]string{crlURL}, false, false, false, false)}), noCDP.cert, a.cert, CRLOutOfScope},
		{"IDP indirect", tCRLWith(t, a, []pkix.Extension{idpExt([]string{crlURL}, false, false, false, true)}), leaf.cert, a.cert, CRLOutOfScope},
		{"IDP onlySomeReasons", tCRLWith(t, a, []pkix.Extension{idpExt([]string{crlURL}, false, false, true, false)}), leaf.cert, a.cert, CRLPartial},
		{"IDP garbage", tCRLWith(t, a, []pkix.Extension{{Id: oidExtIssuingDistPoint, Critical: true, Value: []byte{0x30, 0x03, 0x81, 0x01, 0x07}}}), leaf.cert, a.cert, CRLOutOfScope},
		{"delta CRL", tCRLWith(t, a, []pkix.Extension{{Id: oidExtDeltaCRLIndicator, Critical: true, Value: delta}}), leaf.cert, a.cert, CRLPartial},
		{"unknown critical extension", tCRLWith(t, a, []pkix.Extension{{Id: unknown, Critical: true, Value: []byte{0x05, 0x00}}}), leaf.cert, a.cert, CRLOutOfScope},
		{"unknown non-critical extension", tCRLWith(t, a, []pkix.Extension{{Id: unknown, Value: []byte{0x05, 0x00}}}), leaf.cert, a.cert, CRLComplete},
		{"entry reasonCode + invalidityDate", tCRLWith(t, a, nil, entry(pkix.Extension{Id: oidEntryInvalidityDate, Value: invalidity})), leaf.cert, a.cert, CRLComplete},
		{"entry unknown critical", tCRLWith(t, a, nil, entry(pkix.Extension{Id: unknown, Critical: true, Value: []byte{0x05, 0x00}})), leaf.cert, a.cert, CRLOutOfScope},
		{"entry certificateIssuer (indirect)", tCRLWith(t, a, nil, entry(pkix.Extension{Id: oidEntryCertIssuer, Critical: true, Value: []byte{0x30, 0x00}})), leaf.cert, a.cert, CRLOutOfScope},
		{"issuer without cRLSign", noCRLSignCRL, noCRLSignLeaf.cert, noCRLSign.cert, CRLOutOfScope},
		{"other issuer", tCRLWith(t, root, nil), leaf.cert, a.cert, CRLOutOfScope},
		{"national CRL shape (AKI, CRL Number, entries with invalidityDate)", nationalShape, leaf.cert, a.cert, CRLComplete},
		{"IDP onlyContainsAttributeCerts", tCRLWith(t, a, []pkix.Extension{idpRaw(nil, true)}), leaf.cert, a.cert, CRLOutOfScope},
		{"IDP nameRelativeToCRLIssuer = CDP", tCRLWith(t, a, []pkix.Extension{idpRaw(dpRelCN("CRL1"), false)}), relLeaf, a.cert, CRLComplete},
		{"IDP nameRelativeToCRLIssuer ≠ CDP", tCRLWith(t, a, []pkix.Extension{idpRaw(dpRelCN("CRL2"), false)}), relLeaf, a.cert, CRLOutOfScope},
		{"IDP name matches only a cRLIssuer DP", tCRLWith(t, a, []pkix.Extension{idpRaw(dpFullURI(crlURL), false)}), issuerDPLeaf, a.cert, CRLOutOfScope},
		{"IDP name matches a reasons-limited DP", tCRLWith(t, a, []pkix.Extension{idpRaw(dpFullURI(crlURL), false)}), reasonsLeaf, a.cert, CRLPartial},
		{"IDP name matches the full DP", tCRLWith(t, a, []pkix.Extension{idpRaw(dpFullURI("http://crl.pki.test/full.crl"), false)}), mixedLeaf, a.cert, CRLComplete},
		{"no IDP, every DP reasons-limited", tCRLWith(t, a, nil), reasonsLeaf, a.cert, CRLPartial},
		{"no IDP, one DP not reasons-limited", tCRLWith(t, a, nil), mixedLeaf, a.cert, CRLComplete},
	} {
		if got := CRLScopeOf(c.crl, c.cert, c.issuer); got != c.want {
			t.Errorf("%s: %d, хүлээсэн %d", c.name, got, c.want)
		}
		if got := CRLFor(c.crl, c.cert, c.issuer); got != (c.want == CRLComplete) {
			t.Errorf("%s: CRLFor %v", c.name, got)
		}
	}
}

// TestCRLRevokedIn — бүрэн CRL: жагсаалтад байвал; хэсэгчилсэн (delta / onlySomeReasons): removeFromCRL-ээс бусад
// шалтгаантай мөр; хүрээнд ороогүй CRL — хэзээ ч.
func TestCRLRevokedIn(t *testing.T) {
	root := newTCA(t, "root", nil, 1, true)
	a := newTCA(t, "issuer A", root, 2, true)
	leaf := newTCA(t, "leaf", a, 77, false)
	at := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	listed := func(reason int) *x509.RevocationList {
		return tCRLWith(t, a, nil, x509.RevocationListEntry{SerialNumber: big.NewInt(77), RevocationTime: at, ReasonCode: reason})
	}
	for _, c := range []struct {
		name  string
		crl   *x509.RevocationList
		scope CRLScope
		want  bool
	}{
		{"complete, listed", listed(1), CRLComplete, true},
		{"partial, keyCompromise", listed(1), CRLPartial, true},
		{"partial, removeFromCRL", listed(reasonRemoveFromCRL), CRLPartial, false},
		{"out of scope", listed(1), CRLOutOfScope, false},
		{"complete, not listed", tCRLWith(t, a, nil), CRLComplete, false},
	} {
		got, reason, ok := CRLRevokedIn(c.crl, leaf.cert, c.scope)
		if ok != c.want || ok && (!got.Equal(at) || reason != 1) {
			t.Errorf("%s: %v %d %v", c.name, got, reason, ok)
		}
	}
}

func TestOCSPResponderOK(t *testing.T) {
	root := newTCA(t, "root", nil, 1, true)
	a := newTCA(t, "issuer A", root, 2, true)
	b := newTCA(t, "issuer B", root, 3, true)
	produced := time.Now().UTC().Truncate(time.Minute)
	noCheck := pkix.Extension{Id: oidOCSPNoCheck, Value: []byte{0x05, 0x00}}
	responder := func(parent *tCA, eku bool, nocheck bool, nb, na time.Time) *x509.Certificate {
		tmpl := &x509.Certificate{Subject: pkix.Name{CommonName: "OCSP responder"}, KeyUsage: x509.KeyUsageDigitalSignature,
			NotBefore: nb, NotAfter: na}
		if eku {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}
		}
		if nocheck {
			tmpl.ExtraExtensions = []pkix.Extension{noCheck}
		}
		return tIssue(t, parent, tmpl).cert
	}
	h := time.Hour
	// Ижил subject + түлхүүртэй дахин олгосон олгогч (өөр serial).
	reissued := *a.cert
	reissued.Raw = append([]byte{}, a.cert.Raw...)
	reissued.Raw[len(reissued.Raw)-1] ^= 0x01
	for _, c := range []struct {
		name string
		rc   *x509.Certificate
		want bool
	}{
		{"signed by the issuer (no certificate)", nil, true},
		{"issuer embeds itself", a.cert, true},
		{"issuer re-issued (same subject and key)", &reissued, true},
		{"delegated: EKU, nocheck, valid at producedAt", responder(a, true, true, produced.Add(-h), produced.Add(h)), true},
		{"delegated without OCSPSigning EKU", responder(a, false, true, produced.Add(-h), produced.Add(h)), false},
		{"delegated without nocheck", responder(a, true, false, produced.Add(-h), produced.Add(h)), false},
		{"delegated expired before producedAt", responder(a, true, true, produced.Add(-2*h), produced.Add(-h)), false},
		{"delegated not yet valid at producedAt", responder(a, true, true, produced.Add(h), produced.Add(2*h)), false},
		{"delegated issued by another CA", responder(b, true, true, produced.Add(-h), produced.Add(h)), false},
	} {
		resp := &ocsp.Response{Certificate: c.rc, ProducedAt: produced}
		if got := OCSPResponderOK(resp, a.cert); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	// producedAt алга (тэг) — delegated хариуг ашиглахгүй.
	if OCSPResponderOK(&ocsp.Response{Certificate: responder(a, true, true, produced.Add(-h), produced.Add(h))}, a.cert) {
		t.Error("zero producedAt: accepted")
	}
}

// TestValidatePDFTSARevocation — TSA-ийн гэрчилгээний цуцлалт: revoked (цагаас үл хамааран) → цагийн тэмдэгт итгэхгүй
// (timestamp_invalid, шалгах цаг = одоо); тогтоогдоогүй → revocation_unavailable (цаг хэвээр); good → өмнөх шиг.
func TestValidatePDFTSARevocation(t *testing.T) {
	p := newPKI(t)
	signed := signPDF(t, minimalPDF(t), p.leaf, []*x509.Certificate{p.issuing.cert}, tsaServer(t, p.tsa, p.issuing.cert))
	signerGood := CertStatus{Issued: true}
	revokedTSA := func(d time.Duration, reason int) CertStatus {
		return CertStatus{Issued: true, Revoked: true, RevokedAt: time.Now().Add(d), Reason: reason}
	}
	for _, c := range []struct {
		name     string
		tsa      CertStatus
		want     Indication
		problems []string
		trusted  bool
	}{
		{"TSA good", CertStatus{Issued: true}, Valid, nil, true},
		{"TSA revoked before the token (cessationOfOperation)", revokedTSA(-24*time.Hour, ReasonCessationOfOperation), Indeterminate, []string{ProblemTimestampInvalid}, false},
		{"TSA revoked after the token, keyCompromise", revokedTSA(time.Hour, 1), Indeterminate, []string{ProblemTimestampInvalid}, false},
		{"TSA revoked after the token, cACompromise", revokedTSA(time.Hour, 2), Indeterminate, []string{ProblemTimestampInvalid}, false},
		{"TSA revoked after the token, unspecified / no reason", revokedTSA(time.Hour, 0), Indeterminate, []string{ProblemTimestampInvalid}, false},
		{"TSA revoked after the token, affiliationChanged", revokedTSA(time.Hour, ReasonAffiliationChanged), Valid, nil, true},
		{"TSA revoked after the token, superseded", revokedTSA(time.Hour, ReasonSuperseded), Valid, nil, true},
		{"TSA revoked after the token, cessationOfOperation", revokedTSA(time.Hour, ReasonCessationOfOperation), Valid, nil, true},
		{"TSA status unknown", CertStatus{}, Indeterminate, []string{ProblemRevocationUnknown}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			tsa := c.tsa
			s := only(t, mustPDF(t, p.validator(fakeStatus{st: signerGood, tsa: &tsa}), signed))
			if s.Indication != c.want || !slices.Equal(s.Problems, c.problems) {
				t.Fatalf("%s %v, хүлээсэн %s %v", s.Indication, s.Problems, c.want, c.problems)
			}
			if s.Timestamp == nil || s.Timestamp.Trusted != c.trusted || (s.SigningTime != nil) != c.trusted {
				t.Fatalf("timestamp %+v signing_time %v", s.Timestamp, s.SigningTime)
			}
		})
	}
}

// TestValidatePDFTSAKeptSignerRevocation — TSA-ийн гэрчилгээ genTime-аас хойш cessationOfOperation-оор цуцлагдсан ч цагийн
// тэмдэг хүчинтэй тул зурагчийн цуцлалт токены цагтай харьцуулагдана: хойш → revoked_after_signing, өмнө → revoked.
func TestValidatePDFTSAKeptSignerRevocation(t *testing.T) {
	p := newPKI(t)
	signed := signPDF(t, minimalPDF(t), p.leaf, []*x509.Certificate{p.issuing.cert}, tsaServer(t, p.tsa, p.issuing.cert))
	tsa := CertStatus{Issued: true, Revoked: true, RevokedAt: time.Now().Add(time.Hour), Reason: ReasonCessationOfOperation}
	for _, c := range []struct {
		name    string
		signer  time.Duration
		want    Indication
		problem string
	}{
		{"signer revoked after the token", 30 * time.Minute, Valid, ProblemRevokedAfter},
		{"signer revoked before the token", -time.Hour, Invalid, ProblemRevoked},
	} {
		st := fakeStatus{st: CertStatus{Issued: true, Revoked: true, RevokedAt: time.Now().Add(c.signer)}, tsa: &tsa}
		s := only(t, mustPDF(t, p.validator(st), signed))
		if s.Indication != c.want || !slices.Equal(s.Problems, []string{c.problem}) || s.Timestamp == nil || !s.Timestamp.Trusted {
			t.Errorf("%s: %s %v %+v", c.name, s.Indication, s.Problems, s.Timestamp)
		}
	}
}

// TestCertStatusAddRevocation — DSS/онлайн цуцалсан нотолгооны нэгтгэл: хамгийн эрт цаг, benign бус шалтгаан давамгай.
func TestCertStatusAddRevocation(t *testing.T) {
	t0 := time.Date(2026, 10, 14, 4, 0, 0, 0, time.UTC)
	var s CertStatus
	s.AddRevocation(t0.Add(2*time.Hour), ReasonCessationOfOperation)
	s.AddRevocation(t0.Add(time.Hour), ReasonSuperseded)
	if !s.Revoked || !s.RevokedAt.Equal(t0.Add(time.Hour)) || !benignReason(s.Reason) {
		t.Fatalf("benign: %+v", s)
	}
	s.AddRevocation(t0.Add(3*time.Hour), 1) // keyCompromise хожуу ч давамгай
	s.AddRevocation(t0.Add(4*time.Hour), ReasonSuperseded)
	if !s.RevokedAt.Equal(t0.Add(time.Hour)) || s.Reason != 1 {
		t.Fatalf("keyCompromise: %+v", s)
	}
	gen := t0
	for _, c := range []struct {
		at     time.Duration
		reason int
		want   bool
	}{
		{time.Second, ReasonAffiliationChanged, true}, {time.Second, ReasonSuperseded, true}, {time.Second, ReasonCessationOfOperation, true},
		{0, ReasonCessationOfOperation, false}, {-time.Second, ReasonCessationOfOperation, false},
		{time.Second, 0, false}, {time.Second, 1, false}, {time.Second, 2, false}, {time.Second, 6, false}, {time.Second, 9, false},
	} {
		if got := BenignTSARevocation(gen.Add(c.at), c.reason, gen); got != c.want {
			t.Errorf("BenignTSARevocation(%v, %d) = %v", c.at, c.reason, got)
		}
	}
}
