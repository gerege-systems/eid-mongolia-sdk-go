package eid

import (
	"errors"
	"net/url"
	"strings"
)

// rpRoute — SDK-ийн дууддаг RP-API зам (method + {param}-тай template). Бүх зам ЗӨВХӨН энд тодорхойлогдоно:
// гэрээний тест (contract_test.go, `go test -tags contract`) энэ жагсаалтыг live /.well-known/eid-тэй тулгадаг.
type rpRoute struct {
	method string
	path   string
}

var (
	routeAuthNotificationEtsi     = rpRoute{"POST", "/authentication/notification/etsi/{semanticsIdentifier}"}
	routeAuthNotificationDocument = rpRoute{"POST", "/authentication/notification/document/{documentNumber}"}
	routeAuthDeviceLinkAnonymous  = rpRoute{"POST", "/authentication/device-link/anonymous"}
	routeAuthDeviceLinkEtsi       = rpRoute{"POST", "/authentication/device-link/etsi/{semanticsIdentifier}"}
	routeAuthQR                   = rpRoute{"POST", "/authentication/qr"}
	routeSignNotificationEtsi     = rpRoute{"POST", "/signature/notification/etsi/{semanticsIdentifier}"}
	routeSignNotificationDocument = rpRoute{"POST", "/signature/notification/document/{documentNumber}"}
	routeSignNotificationLinked   = rpRoute{"POST", "/signature/notification/linked/{documentNumber}"}
	routeSignDeviceLinkEtsi       = rpRoute{"POST", "/signature/device-link/etsi/{semanticsIdentifier}"}
	routeSignDeviceLinkDocument   = rpRoute{"POST", "/signature/device-link/document/{documentNumber}"}
	routeCertChoiceDeviceLink     = rpRoute{"POST", "/signature/certificate-choice/device-link/anonymous"}
	routeCertChoiceEtsi           = rpRoute{"POST", "/signature/certificate-choice/notification/etsi/{semanticsIdentifier}"}
	routePDFSignatures            = rpRoute{"POST", "/pdf/signatures"}
	routeOrgRepresentations       = rpRoute{"GET", "/organization/representations/etsi/{personEtsi}"}
	routeSession                  = rpRoute{"GET", "/session/{sessionId}"}
	routePersonCertificates       = rpRoute{"GET", "/certificates/etsi/{personEtsi}"}
	routePersonDevices            = rpRoute{"GET", "/devices/etsi/{personEtsi}"}
	routePersonActivity           = rpRoute{"GET", "/rp/activity/etsi/{personEtsi}"}
	routePersonSummary            = rpRoute{"GET", "/person/summary/etsi/{personEtsi}"}
	routePersonChildren           = rpRoute{"GET", "/person/children/etsi/{personEtsi}"}
	routeTokenCertificate         = rpRoute{"POST", "/token/certificate"}
	routeTokenCertificateResult   = rpRoute{"GET", "/token/certificate/{sessionID}"}
	routeTokenAuthChallenge       = rpRoute{"POST", "/token/auth/challenge"}
	routeTokenAuthVerify          = rpRoute{"POST", "/token/auth/verify"}
	routeSealCertificate          = rpRoute{"GET", "/seal/certificate/{orgEtsi}"}
	routeSealCertificateRequest   = rpRoute{"POST", "/seal/certificate/{orgEtsi}"}
	// routeSealCertificateRequestStatus — CA !483 (ORG_ONBOARDING §4.3); discovery: endpoints.seal.certificate_request.
	routeSealCertificateRequestStatus = rpRoute{"GET", "/seal/certificate/{orgEtsi}/requests/{requestId}"}
	routeSeal                         = rpRoute{"POST", "/seal/{orgEtsi}"}
	// routeSealRegistrations — тамганы PAdES бүртгэл (CA V158); discovery: endpoints.seal.registration.
	routeSealRegistrations = rpRoute{"POST", "/seal/{orgEtsi}/registrations"}
	// routeSealBatch — нэг хүсэлтээр 1…100 digest тамгалах; discovery: endpoints.seal.seal_batch.
	routeSealBatch = rpRoute{"POST", "/seal/{orgEtsi}/batch"}
	// RP-ийн санаачилсан тамганы эрхийн хүсэлт (CA V156); discovery: endpoints.seal.grants, organization.seal_grants.
	routeSealGrants      = rpRoute{"POST", "/seal/grants"}
	routeSealGrantStatus = rpRoute{"GET", "/seal/grants/{grantId}"}
	routeOrgSealGrants   = rpRoute{"GET", "/organization/seal-grants/etsi/{personEtsi}"}
)

// rpRoutes — SDK-ийн хамардаг бүх RP-API зам (гэрээний тестэд).
var rpRoutes = []rpRoute{
	routeAuthNotificationEtsi, routeAuthNotificationDocument, routeAuthDeviceLinkAnonymous, routeAuthDeviceLinkEtsi,
	routeAuthQR,
	routeSignNotificationEtsi, routeSignNotificationDocument, routeSignNotificationLinked,
	routeSignDeviceLinkEtsi, routeSignDeviceLinkDocument,
	routeCertChoiceDeviceLink, routeCertChoiceEtsi,
	routePDFSignatures,
	routeOrgRepresentations,
	routeSession,
	routePersonCertificates, routePersonDevices, routePersonActivity, routePersonSummary, routePersonChildren,
	routeTokenCertificate, routeTokenCertificateResult,
	routeTokenAuthChallenge, routeTokenAuthVerify,
	routeSealCertificate, routeSealCertificateRequest, routeSealCertificateRequestStatus, routeSeal, routeSealRegistrations, routeSealBatch,
	routeSealGrants, routeSealGrantStatus, routeOrgSealGrants,
}

// rpRoutesUndiscovered — CA-ийн гэрээнд (код + docs) байгаа ч live /.well-known/eid-д хараахан жагсаагдаагүй замууд.
// Гэрээний тест эдгээрийг WARN болгоно (fail биш); discovery-д нэмэгдмэгц rpRoutes руу шилжүүлнэ.
var rpRoutesUndiscovered = []rpRoute{}

// expand — template-ийн {param}-уудыг дарааллаар нь url.PathEscape хийсэн args-аар орлуулна.
func (r rpRoute) expand(args ...string) string {
	var b strings.Builder
	rest := r.path
	for _, a := range args {
		i := strings.IndexByte(rest, '{')
		j := strings.IndexByte(rest, '}')
		if i < 0 || j < i {
			panic("eid: route " + r.path + ": параметр илүү")
		}
		b.WriteString(rest[:i])
		b.WriteString(url.PathEscape(a))
		rest = rest[j+1:]
	}
	if strings.IndexByte(rest, '{') >= 0 {
		panic("eid: route " + r.path + ": параметр дутуу")
	}
	b.WriteString(rest)
	return b.String()
}

// ErrInvalidPathParameter — RP-API замын параметр (ETSI, documentNumber, sessionId г.м.) хоосон, "." эсвэл ".."
// (v0.32.0-аас). Ийм утга `/session/..`-ийг өөр endpoint болгож задрах тул хүсэлт илгээхгүй.
var ErrInvalidPathParameter = errors.New("eid: замын параметр хоосон, «.» эсвэл «..» байж болохгүй")

// checkPathParams — expand-аар угсарсан замын (query-гүй) сегмент бүр хоосон / "." / ".." биш. Template-д ийм сегмент
// байхгүй тул энэ нь параметрийн утгыг шалгана (url.PathEscape "." ба ".."-г хэвээр үлдээдэг).
func checkPathParams(path string) error {
	p, _, _ := strings.Cut(path, "?")
	for _, seg := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		if seg == "" || seg == "." || seg == ".." {
			return ErrInvalidPathParameter
		}
	}
	return nil
}

// discoveryPath — /.well-known/eid (RP-API action route биш; auth, token-ийн discovery уншилт).
const discoveryPath = "/.well-known/eid"
