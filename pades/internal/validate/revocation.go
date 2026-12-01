package validate

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"slices"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
	"golang.org/x/crypto/ocsp"
)

// OCSPResponderOK — RFC 6960 §4.2.2.2: хариуг (гарын үсгийг нь x/crypto/ocsp шалгасан) олгогч өөрөө зурсан —
// resp.Certificate алга, эсвэл олгогч / ижил subject + түлхүүртэй дахин олгосон хувь — эсвэл олгогчийн delegated
// responder зурсан. Delegated responder-ийн гэрчилгээ:
//   - олгогчийнх: RawIssuer = issuer.RawSubject, гарын үсэг issuer-ийн түлхүүрээр;
//   - id-kp-OCSPSigning EKU-тэй;
//   - id-pkix-ocsp-nocheck-тэй (responder-ийн цуцлалтыг шалгахгүй; nocheck-гүй responder-ийн хариуг ашиглахгүй —
//     fail-closed, eID-ийн responder nocheck-тэй);
//   - хариуны producedAt нь түүний NotBefore…NotAfter дотор (хүчингүй үедээ зурсан хариу биш; дараа нь хугацаа нь
//     дууссан responder-ийн хуучин хариу хүчинтэй хэвээр — LTV).
func OCSPResponderOK(resp *ocsp.Response, issuer *x509.Certificate) bool {
	rc := resp.Certificate
	if rc == nil || bytes.Equal(rc.Raw, issuer.Raw) ||
		bytes.Equal(rc.RawSubject, issuer.RawSubject) && bytes.Equal(rc.RawSubjectPublicKeyInfo, issuer.RawSubjectPublicKeyInfo) {
		return true
	}
	if !bytes.Equal(rc.RawIssuer, issuer.RawSubject) || rc.CheckSignatureFrom(issuer) != nil ||
		!slices.Contains(rc.ExtKeyUsage, x509.ExtKeyUsageOCSPSigning) ||
		!slices.ContainsFunc(rc.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(oidOCSPNoCheck) }) {
		return false
	}
	return !resp.ProducedAt.IsZero() && !resp.ProducedAt.Before(rc.NotBefore) && !resp.ProducedAt.After(rc.NotAfter)
}

// Цуцлалтын нотолгооны (OCSP/CRL) шинэлэг байдал ба тохирлын нэг дүрэм — DSS (offline), онлайн OCSP/CRL, LTV
// хамралт, Complete-ийн DSS цуглуулалт бүгд үүгээр шийднэ (native SDK-ууд ижлээр давтана; golden validate/v4).
const (
	// RevocationMaxAge — nextUpdate-гүй (эсвэл шалгах цагийг хамраагүй) хариуны thisUpdate нь шалгах цагаас
	// хамгийн ихдээ ийм хугацаагаар өмнө байж болно (§8.3; LTV-д шалгах цаг = цагийн тэмдгийн цаг).
	RevocationMaxAge = 24 * time.Hour
	// RevocationClockSkew — responder ба шалгагчийн цагийн зөрүүний хүлцэл (thisUpdate «ирээдүйд», nextUpdate
	// саяхан өнгөрсөн).
	RevocationClockSkew = 5 * time.Minute
)

// FreshAt — thisUpdate/nextUpdate-тэй хариу (OCSP SingleResponse эсвэл CRL) at агшны «good» нотолгоо болох эсэх:
//   - thisUpdate тэг биш, now+skew-ээс хожуу биш (ирээдүйд гаргасан хариу биш);
//   - nextUpdate (байвал) at−skew-ээс өмнө биш (at-д хүчингүй болсон хариу биш);
//   - thisUpdate ≥ at − RevocationMaxAge (хангалттай шинэ), эсвэл [thisUpdate, nextUpdate] нь at-ийг хамарна.
//
// at — шалгах цаг (итгэмжлэгдсэн цагийн тэмдэгтэй бол түүний цаг, эс бөгөөс now); now — шалгагчийн «одоо»
// (ValidateOptions.Time эсвэл time.Now). «Revoked» нотолгоонд хамаарахгүй — цуцлалт буцахгүй тул хуучин ч хүчинтэй.
func FreshAt(thisUpdate, nextUpdate, at, now time.Time) bool {
	if thisUpdate.IsZero() || thisUpdate.After(now.Add(RevocationClockSkew)) {
		return false
	}
	if !nextUpdate.IsZero() && nextUpdate.Before(at.Add(-RevocationClockSkew)) {
		return false
	}
	if !thisUpdate.Before(at.Add(-RevocationMaxAge)) {
		return true
	}
	return !nextUpdate.IsZero() && !thisUpdate.After(at)
}

// CRLScope — CRL нь тухайн гэрчилгээний цуцлалтыг хэр хамрах вэ (RFC 5280 §5.2, §6.3.3; CRLScopeOf).
type CRLScope int

const (
	// CRLOutOfScope — энэ гэрчилгээнд хамаарахгүй: өөр олгогч/түлхүүр, гарын үсэг таарахгүй, олгогч cRLSign-гүй, IDP-ийн
	// хүрээнд ороогүй, indirect CRL, үл мэдэх critical өргөтгөл. Ямар ч нотолгоо (good ч, revoked ч) болохгүй.
	CRLOutOfScope CRLScope = iota
	// CRLComplete — олгогчийн бүрэн CRL бөгөөд хүрээ нь энэ гэрчилгээг агуулна: жагсаалтад байвал revoked, үгүй бол
	// (шинэлэг бол) good.
	CRLComplete
	// CRLPartial — хүрээ нь энэ гэрчилгээг агуулах боловч бүх шалтгааныг хамрахгүй (delta CRL, IDP onlySomeReasons):
	// зөвхөн цуцлалтын нотолгоо (жагсаалтад байвал revoked), хэзээ ч good биш.
	CRLPartial
)

var (
	oidExtAuthorityKeyID    = asn1.ObjectIdentifier{2, 5, 29, 35}
	oidExtCRLNumber         = asn1.ObjectIdentifier{2, 5, 29, 20}
	oidExtDeltaCRLIndicator = asn1.ObjectIdentifier{2, 5, 29, 27}
	oidExtIssuingDistPoint  = asn1.ObjectIdentifier{2, 5, 29, 28}
	oidExtFreshestCRL       = asn1.ObjectIdentifier{2, 5, 29, 46}
	oidExtAuthorityInfo     = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 1}
	oidExtCRLDistPoints     = asn1.ObjectIdentifier{2, 5, 29, 31}
	oidEntryReasonCode      = asn1.ObjectIdentifier{2, 5, 29, 21}
	oidEntryInvalidityDate  = asn1.ObjectIdentifier{2, 5, 29, 24}
	oidEntryCertIssuer      = asn1.ObjectIdentifier{2, 5, 29, 29}
)

// reasonRemoveFromCRL — CRLReason removeFromCRL (8): зөвхөн delta CRL-д, «цуцлалтаас гарсан» гэсэн утгатай.
const reasonRemoveFromCRL = 8

// CRLFor — crl нь cert-ийн бүрэн CRL бөгөөд хүрээ нь cert-ийг агуулна (CRLScopeOf == CRLComplete).
func CRLFor(crl *x509.RevocationList, cert, issuer *x509.Certificate) bool {
	return CRLScopeOf(crl, cert, issuer) == CRLComplete
}

// CRLScopeOf — RFC 5280 §6.3.3-ийн манай PKI-д (үндэсний root → Gerege/eID issuing CA → иргэн/байгууллага, шууд CRL,
// олгогч өөрөө зурдаг) хамаарах шалгалтууд:
//   - олгогч: crl.RawIssuer = cert.RawIssuer = issuer.RawSubject, AKI (хоёуланд байвал) = issuer-ийн SKI, гарын үсэг
//     issuer-ийн түлхүүрээр, issuer-ийн KeyUsage (байвал) cRLSign-тэй;
//   - CRL-ийн өргөтгөл: AKI, CRL Number, Freshest CRL, AIA — мэдэгдэх; Delta CRL Indicator → CRLPartial; Issuing
//     Distribution Point (IDP) — доорх; бусад critical өргөтгөл → CRLOutOfScope (§5.2: боловсруулж чадахгүй critical
//     өргөтгөлтэй CRL-ийг ашиглахгүй);
//   - IDP: indirectCRL эсвэл onlyContainsAttributeCerts → CRLOutOfScope (indirect CRL дэмжихгүй); onlyContainsUserCerts
//     ба cert нь CA (basicConstraints cA) → CRLOutOfScope; onlyContainsCACerts ба cert нь CA биш → CRLOutOfScope;
//     distributionPoint нэр байвал cert-ийн CRL Distribution Points-ийн (cRLIssuer-гүй) аль нэг DP-ийн нэртэй таарах ёстой
//     (fullName — GeneralName бүрийг DER-ээр; nameRelativeToCRLIssuer — DistributionPointName бүхэлдээ DER-ээр), cert-д
//     CDP алга бол CRLOutOfScope; onlySomeReasons → CRLPartial; IDP задрахгүй → CRLOutOfScope;
//   - CRL-ийн мөрийн өргөтгөл: reasonCode, invalidityDate — мэдэгдэх; certificateIssuer (indirect CRL) эсвэл бусад
//     critical → CRLOutOfScope.
func CRLScopeOf(crl *x509.RevocationList, cert, issuer *x509.Certificate) CRLScope {
	if !bytes.Equal(crl.RawIssuer, cert.RawIssuer) || !bytes.Equal(crl.RawIssuer, issuer.RawSubject) {
		return CRLOutOfScope
	}
	if len(crl.AuthorityKeyId) > 0 && len(issuer.SubjectKeyId) > 0 && !bytes.Equal(crl.AuthorityKeyId, issuer.SubjectKeyId) {
		return CRLOutOfScope
	}
	if issuer.KeyUsage != 0 && issuer.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return CRLOutOfScope
	}
	scope := CRLComplete
	hasIDP := false
	for _, e := range crl.Extensions {
		switch {
		case e.Id.Equal(oidExtAuthorityKeyID), e.Id.Equal(oidExtCRLNumber), e.Id.Equal(oidExtFreshestCRL), e.Id.Equal(oidExtAuthorityInfo):
		case e.Id.Equal(oidExtDeltaCRLIndicator):
			scope = CRLPartial
		case e.Id.Equal(oidExtIssuingDistPoint):
			hasIDP = true
			idp, ok := parseIDP(e.Value)
			if !ok {
				return CRLOutOfScope
			}
			switch idp.covers(cert) {
			case CRLOutOfScope:
				return CRLOutOfScope
			case CRLPartial:
				scope = CRLPartial
			}
		default:
			if e.Critical {
				return CRLOutOfScope
			}
		}
	}
	for _, rc := range crl.RevokedCertificateEntries {
		for _, e := range rc.Extensions {
			switch {
			case e.Id.Equal(oidEntryReasonCode), e.Id.Equal(oidEntryInvalidityDate):
			case e.Id.Equal(oidEntryCertIssuer):
				return CRLOutOfScope
			default:
				if e.Critical {
					return CRLOutOfScope
				}
			}
		}
	}
	// IDP-гүй CRL: cert-ийн CDP-ийн бүх (cRLIssuer-гүй) DP нь reasons-аар хязгаарлагдсан бол CRL бүх шалтгааныг
	// хамрахгүй (§6.3.3 d) → хэсэгчилсэн.
	if !hasIDP && allDPsReasonLimited(cert) {
		scope = CRLPartial
	}
	if crl.CheckSignatureFrom(issuer) != nil {
		return CRLOutOfScope
	}
	return scope
}

// CRLListed — cert-ийн serial crl-д байвал цуцалсан цагийг буцаана.
func CRLListed(crl *x509.RevocationList, cert *x509.Certificate) (time.Time, bool) {
	for _, e := range crl.RevokedCertificateEntries {
		if e.SerialNumber.Cmp(cert.SerialNumber) == 0 {
			return e.RevocationTime, true
		}
	}
	return time.Time{}, false
}

// CRLRevokedIn — scope-той (CRLScopeOf) crl-ээс cert-ийн цуцлалт (цаг, CRLReason; reasonCode алга бол 0 = unspecified):
// CRLComplete — жагсаалтын мөр; CRLPartial — removeFromCRL-ээс бусад шалтгаантай мөр; CRLOutOfScope — хэзээ ч.
func CRLRevokedIn(crl *x509.RevocationList, cert *x509.Certificate, scope CRLScope) (time.Time, int, bool) {
	if scope == CRLOutOfScope {
		return time.Time{}, 0, false
	}
	for _, e := range crl.RevokedCertificateEntries {
		if e.SerialNumber.Cmp(cert.SerialNumber) != 0 || scope == CRLPartial && e.ReasonCode == reasonRemoveFromCRL {
			continue
		}
		return e.RevocationTime, e.ReasonCode, true
	}
	return time.Time{}, 0, false
}

// CRLReason-ууд (RFC 5280 §5.3.1): TSA-ийн гэрчилгээ эдгээр шалтгаанаар genTime-аас ХОЙШ цуцлагдвал цагийн тэмдэг
// хүчинтэй хэвээр (BenignTSARevocation).
const (
	ReasonAffiliationChanged   = 3
	ReasonSuperseded           = 4
	ReasonCessationOfOperation = 5
)

// benignReason — түлхүүр алдагдсаныг илэрхийлэхгүй шалтгаан (affiliationChanged, superseded, cessationOfOperation).
// unspecified (0, мөн reasonCode алга), keyCompromise, cACompromise г.м. — үгүй.
func benignReason(r int) bool {
	return r == ReasonAffiliationChanged || r == ReasonSuperseded || r == ReasonCessationOfOperation
}

// AddRevocation — нэг гэрчилгээний цуцалсан нотолгоог нэгтгэнэ (DSS, онлайн): RevokedAt = хамгийн эрт; Reason —
// бүх нотолгоо benignReason бол тэдгээрийн нэг, эс бөгөөс эхний benign бус шалтгаан (fail-closed).
func (s *CertStatus) AddRevocation(at time.Time, reason int) {
	if !s.Revoked {
		s.Issued, s.Revoked, s.RevokedAt, s.Reason = true, true, at, reason
		return
	}
	if at.Before(s.RevokedAt) {
		s.RevokedAt = at
	}
	if benignReason(s.Reason) && !benignReason(reason) {
		s.Reason = reason
	}
}

// BenignTSARevocation — цуцлагдсан TSA-ийн гэрчилгээтэй цагийн тэмдэг итгэмжлэгдсэн хэвээр эсэх (RFC 3161 §4, ETSI EN
// 319 102-1): цуцлалт genTime-аас хойш (тэнцүү биш) БА шалтгаан affiliationChanged / superseded / cessationOfOperation
// (түлхүүр алдагдаагүй — гэрчилгээг зүгээр л ашиглахаа больсон). keyCompromise, cACompromise, unspecified, шалтгаангүй,
// эсвэл genTime-д / өмнө цуцлагдсан → итгэхгүй.
func BenignTSARevocation(revokedAt time.Time, reason int, genTime time.Time) bool {
	return revokedAt.After(genTime) && benignReason(reason)
}

// issuingDistPoint — задалсан IDP (RFC 5280 §5.2.5). dpName — distributionPoint [0]-ийн доторх DistributionPointName
// (fullName [0] эсвэл nameRelativeToCRLIssuer [1]) элемент бүхэлдээ; хоосон бол нэргүй.
type issuingDistPoint struct {
	dpName                     []byte
	userOnly, caOnly, attrOnly bool
	someReasons, indirect      bool
}

func parseIDP(der []byte) (issuingDistPoint, bool) {
	var idp issuingDistPoint
	var seq cryptobyte.String
	in := cryptobyte.String(der)
	if !in.ReadASN1(&seq, cbasn1.SEQUENCE) || !in.Empty() {
		return idp, false
	}
	readBool := func(tag cbasn1.Tag, out *bool) bool {
		var v cryptobyte.String
		var present bool
		if !seq.ReadOptionalASN1(&v, &present, tag) {
			return false
		}
		if present {
			if len(v) != 1 || (v[0] != 0x00 && v[0] != 0xff) {
				return false
			}
			*out = v[0] == 0xff
		}
		return true
	}
	var dp cryptobyte.String
	var present bool
	if !seq.ReadOptionalASN1(&dp, &present, cbasn1.Tag(0).Constructed().ContextSpecific()) {
		return idp, false
	}
	if present {
		var name cryptobyte.String
		var tag cbasn1.Tag
		if !dp.ReadAnyASN1Element(&name, &tag) || !dp.Empty() ||
			(tag != cbasn1.Tag(0).Constructed().ContextSpecific() && tag != cbasn1.Tag(1).Constructed().ContextSpecific()) {
			return idp, false
		}
		idp.dpName = name
	}
	var reasons cryptobyte.String
	if !readBool(cbasn1.Tag(1).ContextSpecific(), &idp.userOnly) ||
		!readBool(cbasn1.Tag(2).ContextSpecific(), &idp.caOnly) ||
		!seq.ReadOptionalASN1(&reasons, &idp.someReasons, cbasn1.Tag(3).ContextSpecific()) ||
		!readBool(cbasn1.Tag(4).ContextSpecific(), &idp.indirect) ||
		!readBool(cbasn1.Tag(5).ContextSpecific(), &idp.attrOnly) || !seq.Empty() {
		return idp, false
	}
	if idp.userOnly && idp.caOnly {
		return idp, false
	}
	return idp, true
}

// covers — IDP-ийн хүрээ cert-ийг хэрхэн агуулах (§6.3.3 b.2, d): CRLOutOfScope; IDP onlySomeReasons эсвэл таарсан DP нь
// reasons-аар хязгаарлагдсан бол CRLPartial; эс бөгөөс CRLComplete.
func (idp issuingDistPoint) covers(cert *x509.Certificate) CRLScope {
	isCA := cert.BasicConstraintsValid && cert.IsCA
	if idp.indirect || idp.attrOnly || idp.userOnly && isCA || idp.caOnly && !isCA {
		return CRLOutOfScope
	}
	partial := CRLComplete
	if idp.someReasons {
		partial = CRLPartial
	}
	if len(idp.dpName) == 0 {
		if allDPsReasonLimited(cert) {
			return CRLPartial
		}
		return partial
	}
	dps, ok := certDPs(cert)
	if !ok {
		return CRLOutOfScope
	}
	want := generalNames(idp.dpName)
	best := CRLOutOfScope
	for _, dp := range dps {
		match := bytes.Equal(dp.name, idp.dpName)
		for _, g := range generalNames(dp.name) {
			match = match || slices.ContainsFunc(want, func(w []byte) bool { return bytes.Equal(w, g) })
		}
		switch {
		case !match:
		case dp.reasons:
			if best != CRLComplete {
				best = CRLPartial
			}
		default:
			best = CRLComplete
		}
	}
	if best == CRLComplete {
		return partial
	}
	return best
}

// certDP — cert-ийн CRL Distribution Point (cRLIssuer-гүй): name — DistributionPointName элемент (DER), reasons — DP нь
// reasons [1]-ээр хязгаарлагдсан (§6.3.3 d: бүх шалтгааныг хамрахгүй).
type certDP struct {
	name    []byte
	reasons bool
}

// certDPs — cert-ийн CRL Distribution Points-ийн нэртэй, cRLIssuer-гүй DP бүр. Өргөтгөл алга эсвэл задрахгүй бол false.
func certDPs(cert *x509.Certificate) ([]certDP, bool) {
	i := slices.IndexFunc(cert.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(oidExtCRLDistPoints) })
	if i < 0 {
		return nil, false
	}
	var seq cryptobyte.String
	in := cryptobyte.String(cert.Extensions[i].Value)
	if !in.ReadASN1(&seq, cbasn1.SEQUENCE) {
		return nil, false
	}
	var out []certDP
	for !seq.Empty() {
		var dp, dpName, name cryptobyte.String
		var hasName, hasReasons bool
		var tag cbasn1.Tag
		if !seq.ReadASN1(&dp, cbasn1.SEQUENCE) ||
			!dp.ReadOptionalASN1(&dpName, &hasName, cbasn1.Tag(0).Constructed().ContextSpecific()) {
			return nil, false
		}
		hasReasons = dp.PeekASN1Tag(cbasn1.Tag(1).ContextSpecific())
		if !dp.SkipOptionalASN1(cbasn1.Tag(1).ContextSpecific()) {
			return nil, false
		}
		// cRLIssuer [2] — өөр CRL олгогч (indirect): энэ DP-ийг тулгахгүй.
		if !hasName || dp.PeekASN1Tag(cbasn1.Tag(2).Constructed().ContextSpecific()) {
			continue
		}
		if !dpName.ReadAnyASN1Element(&name, &tag) {
			return nil, false
		}
		out = append(out, certDP{name: name, reasons: hasReasons})
	}
	return out, true
}

// allDPsReasonLimited — cert-ийн CDP-д нэртэй, cRLIssuer-гүй DP байгаа бөгөөд бүгд reasons-аар хязгаарлагдсан.
func allDPsReasonLimited(cert *x509.Certificate) bool {
	dps, ok := certDPs(cert)
	if !ok || len(dps) == 0 {
		return false
	}
	return !slices.ContainsFunc(dps, func(d certDP) bool { return !d.reasons })
}

// generalNames — DistributionPointName fullName [0] бол GeneralName элемент бүр (DER); nameRelativeToCRLIssuer бол nil.
func generalNames(dpName []byte) [][]byte {
	var names cryptobyte.String
	in := cryptobyte.String(dpName)
	if !in.ReadASN1(&names, cbasn1.Tag(0).Constructed().ContextSpecific()) {
		return nil
	}
	var out [][]byte
	for !names.Empty() {
		var g cryptobyte.String
		var tag cbasn1.Tag
		if !names.ReadAnyASN1Element(&g, &tag) {
			return nil
		}
		out = append(out, g)
	}
	return out
}

// OCSPCertIDMatches — OCSP хариуны (DER) cert.SerialNumber-тэй SingleResponse БҮР нь issuer-ийн CertID-тэй
// (issuerNameHash = H(issuer subject), issuerKeyHash = H(issuer subjectPublicKey); SHA-1/256/384/512) бөгөөд дор
// хаяж нэг нь байна. x/crypto/ocsp.ParseResponseForCert нь зөвхөн serial-аар сонгодог тул өөр олгогчийн ижил
// serial-ийн хариу (ижил responder зурсан ч) энэ гэрчилгээнд тооцогдохгүй.
func OCSPCertIDMatches(der []byte, cert, issuer *x509.Certificate) bool {
	keyBits, ok := spkiKeyBits(issuer.RawSubjectPublicKeyInfo)
	if !ok {
		return false
	}
	var resp, rb, basic, tbs, singles cryptobyte.String
	var status int
	var oid asn1.ObjectIdentifier
	var rid cryptobyte.String
	var ridTag cbasn1.Tag
	in := cryptobyte.String(der)
	if !in.ReadASN1(&resp, cbasn1.SEQUENCE) ||
		!resp.ReadASN1Enum(&status) || status != 0 ||
		!resp.ReadASN1(&rb, cbasn1.Tag(0).Constructed().ContextSpecific()) ||
		!rb.ReadASN1(&rb, cbasn1.SEQUENCE) ||
		!rb.ReadASN1ObjectIdentifier(&oid) ||
		!rb.ReadASN1(&basic, cbasn1.OCTET_STRING) ||
		!basic.ReadASN1(&basic, cbasn1.SEQUENCE) ||
		!basic.ReadASN1(&tbs, cbasn1.SEQUENCE) ||
		!tbs.SkipOptionalASN1(cbasn1.Tag(0).Constructed().ContextSpecific()) ||
		!tbs.ReadAnyASN1Element(&rid, &ridTag) || // responderID
		!tbs.SkipASN1(cbasn1.GeneralizedTime) || // producedAt
		!tbs.ReadASN1(&singles, cbasn1.SEQUENCE) {
		return false
	}
	found := false
	for !singles.Empty() {
		var single, certID, alg cryptobyte.String
		var hashOID asn1.ObjectIdentifier
		var nameHash, keyHash []byte
		serial := new(big.Int)
		if !singles.ReadASN1(&single, cbasn1.SEQUENCE) ||
			!single.ReadASN1(&certID, cbasn1.SEQUENCE) ||
			!certID.ReadASN1(&alg, cbasn1.SEQUENCE) ||
			!alg.ReadASN1ObjectIdentifier(&hashOID) ||
			!certID.ReadASN1Bytes(&nameHash, cbasn1.OCTET_STRING) ||
			!certID.ReadASN1Bytes(&keyHash, cbasn1.OCTET_STRING) ||
			!certID.ReadASN1Integer(serial) {
			return false
		}
		if serial.Cmp(cert.SerialNumber) != 0 {
			continue
		}
		h, ok := ocspHashes[hashOID.String()]
		if !ok || !h.Available() {
			return false
		}
		if !bytes.Equal(nameHash, hashOf(h, issuer.RawSubject)) || !bytes.Equal(keyHash, hashOf(h, keyBits)) {
			return false
		}
		found = true
	}
	return found
}

var ocspHashes = map[string]crypto.Hash{
	"1.3.14.3.2.26":          crypto.SHA1,
	"2.16.840.1.101.3.4.2.1": crypto.SHA256,
	"2.16.840.1.101.3.4.2.2": crypto.SHA384,
	"2.16.840.1.101.3.4.2.3": crypto.SHA512,
}

func hashOf(h crypto.Hash, b []byte) []byte {
	w := h.New()
	w.Write(b)
	return w.Sum(nil)
}

// spkiKeyBits — SubjectPublicKeyInfo-ийн subjectPublicKey BIT STRING-ийн байт (RFC 6960 issuerKeyHash-ийн оролт).
func spkiKeyBits(spki []byte) ([]byte, bool) {
	var seq cryptobyte.String
	var bits asn1.BitString
	in := cryptobyte.String(spki)
	if !in.ReadASN1(&seq, cbasn1.SEQUENCE) || !seq.SkipASN1(cbasn1.SEQUENCE) || !seq.ReadASN1BitString(&bits) {
		return nil, false
	}
	return bits.Bytes, true
}
