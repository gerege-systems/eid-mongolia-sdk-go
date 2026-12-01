package validate

import (
	"crypto/x509"
	"encoding/asn1"
	"sync"
	"time"

	"golang.org/x/crypto/ocsp"
)

// subFilterCAdES — PAdES baseline-ийн SubFilter (internal/pdfsign/pades).
const subFilterCAdES = "ETSI.CAdES.detached"

// oidOCSPNoCheck — id-pkix-ocsp-nocheck: delegated OCSP responder-ийн cert-д цуцлалт шалгахгүй (RFC 6960).
var oidOCSPNoCheck = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 5}

// ltvCoverage — гарын үсгийн гинж (leaf → root) ба TSA гинжийн root-оос бусад гэрчилгээ бүрд DSS-д
// олгогчоор (эсвэл түүний delegated responder-оор, id-pkix-ocsp-nocheck-тэй) зурагдсан, `good`, шинэлэг OCSP
// эсвэл олгогчийн зурсан, тэр гэрчилгээг агуулаагүй, at-ийг хамарсан CRL байх ёстой. Итгэлийн шийдвэр биш
// (indication-д нөлөөлөхгүй) — finalize-ийн self-check ба мэдээлэлд.
//
// Шинэлэг байдал = FreshAt (thisUpdate ≥ at − RevocationMaxAge, эсвэл thisUpdate…nextUpdate нь at-ийг хамарна — 03-ийн
// урьдчилан гаргасан OCSP, CRL); now — шалгагчийн одоо (ирээдүйн thisUpdate-ийг татгалзана).
//
// TSA-ийн гинжийн эхний гэрчилгээнд (tsChain[0]) at-аас хойш түлхүүр алдагдаагүй шалтгаантай цуцалсан нотолгоо
// (BenignTSARevocation) мөн хамралт: тэр нь at-д цуцлагдаагүйг батална (tsaRevocation-тэй ижил дүрэм).
func ltvCoverage(dss *RawDSS, at, now time.Time, chain, tsChain []*x509.Certificate) *LTVInfo {
	out := &LTVInfo{Missing: []string{}}
	seen := map[string]bool{}
	for ci, ch := range [][]*x509.Certificate{chain, tsChain} {
		for i := 0; i+1 < len(ch); i++ {
			cert, issuer := ch[i], ch[i+1]
			if seen[string(cert.Raw)] {
				continue
			}
			seen[string(cert.Raw)] = true
			if dss == nil || !covered(dss, cert, issuer, at, now, ci == 1 && i == 0) {
				out.Missing = append(out.Missing, cert.Subject.CommonName)
			}
		}
	}
	out.Complete = len(out.Missing) == 0 && len(seen) > 0
	return out
}

func covered(dss *RawDSS, cert, issuer *x509.Certificate, at, now time.Time, tsa bool) bool {
	for i, der := range dss.OCSPs {
		resp := dss.ocspPlain(i, cert, issuer)
		if resp == nil || !OCSPCertIDMatches(der, cert, issuer) {
			continue
		}
		benign := tsa && resp.Status == ocsp.Revoked && BenignTSARevocation(resp.RevokedAt, resp.RevocationReason, at)
		if resp.Status != ocsp.Good && !benign {
			continue
		}
		// Delegated responder: олгогчийн гаргасан, OCSPSigning, nocheck, producedAt-д хүчинтэй (OCSPResponderOK).
		if !OCSPResponderOK(resp, issuer) {
			continue
		}
		if FreshAt(resp.ThisUpdate, resp.NextUpdate, at, now) {
			return true
		}
	}
	for i := range dss.CRLs {
		// Зөвхөн хүрээ нь энэ гэрчилгээг бүрэн агуулсан CRL (CRLScopeOf; delta / onlySomeReasons «good» биш).
		if dss.CRLScope(i, cert, issuer) != CRLComplete {
			continue
		}
		crl := dss.CRL(i)
		if !FreshAt(crl.ThisUpdate, crl.NextUpdate, at, now) {
			continue
		}
		if t, reason, listed := CRLRevokedIn(crl, cert, CRLComplete); listed && !(tsa && BenignTSARevocation(t, reason, at)) {
			continue
		}
		return true
	}
	return false
}

// dssCache — RawDSS-ийн OCSP/CRL-ийг нэг шалгалтад нэг удаа задалж, (нотолгоо, гэрчилгээ, олгогч) бүрийн гарын үсгийн
// шалгалтыг нэг удаа хийнэ: олон гарын үсэг × гинж × DSS-ийн мөрийн давталтаар ажил өсөхгүй.
type dssCache struct {
	mu     sync.Mutex
	crls   []*x509.RevocationList // nil — задраагүй
	parsed bool
	ocsp   map[dssKey]*ocsp.Response
	scope  map[dssKey]CRLScope
}

type dssKey struct {
	i            int
	cert, issuer string
}

func (d *RawDSS) cacheFor() *dssCache {
	d.cacheOnce.Do(func() {
		d.cache = &dssCache{ocsp: map[dssKey]*ocsp.Response{}, scope: map[dssKey]CRLScope{}}
	})
	return d.cache
}

// CRL — CRLs[i]-ийн задалсан хэлбэр (нэг удаа); задрахгүй бол nil.
func (d *RawDSS) CRL(i int) *x509.RevocationList {
	c := d.cacheFor()
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.parsed {
		c.crls = make([]*x509.RevocationList, len(d.CRLs))
		for k, der := range d.CRLs {
			if l, err := x509.ParseRevocationList(der); err == nil {
				c.crls[k] = l
			}
		}
		c.parsed = true
	}
	return c.crls[i]
}

// CRLScope — CRLScopeOf(CRL(i), cert, issuer) (олгогчийн гарын үсгийн шалгалт) нэг удаа; задрахгүй бол CRLOutOfScope.
func (d *RawDSS) CRLScope(i int, cert, issuer *x509.Certificate) CRLScope {
	crl := d.CRL(i)
	if crl == nil {
		return CRLOutOfScope
	}
	c := d.cacheFor()
	k := dssKey{i, string(cert.Raw), string(issuer.Raw)}
	c.mu.Lock()
	sc, hit := c.scope[k]
	c.mu.Unlock()
	if hit {
		return sc
	}
	sc = CRLScopeOf(crl, cert, issuer)
	c.mu.Lock()
	c.scope[k] = sc
	c.mu.Unlock()
	return sc
}

// ocspPlain — ocsp.ParseResponseForCert(OCSPs[i], cert, issuer) нэг удаа; алдаа бол nil.
func (d *RawDSS) ocspPlain(i int, cert, issuer *x509.Certificate) *ocsp.Response {
	c := d.cacheFor()
	k := dssKey{i, string(cert.Raw), string(issuer.Raw)}
	c.mu.Lock()
	r, hit := c.ocsp[k]
	c.mu.Unlock()
	if hit {
		return r
	}
	r, err := ocsp.ParseResponseForCert(d.OCSPs[i], cert, issuer)
	if err != nil {
		r = nil
	}
	c.mu.Lock()
	c.ocsp[k] = r
	c.mu.Unlock()
	return r
}
