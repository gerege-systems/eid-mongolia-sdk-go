package eid

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// SealBatchMax — SealBatch-ийн нэг хүсэлтэд орох digest-ийн дээд тоо (CA memory.SealBatchMax).
const SealBatchMax = 100

// CodeSealBatchTimeout — 503 (SealBatch): CA 60 секундэд дуусгаж чадсангүй; НЭГ ч digest тамгалагдаагүй. Бүх багцыг (эсвэл
// жижиг багцаар) дахин илгээнэ.
const CodeSealBatchTimeout = "SEAL_BATCH_TIMEOUT"

// SealBatchItem — SealBatch-ийн нэг digest. Hash: SHA256 | SHA384 | SHA512 ("" = SHA256). DocID / RevIndex — заавал биш
// QR нөөц (SealForDocument-тэй ижил): хоёулаа эсвэл аль нь ч үгүй; зөвхөн SHA256-тай.
type SealBatchItem struct {
	Digest   []byte
	Hash     HashAlgorithm
	DocID    string
	RevIndex int
}

// SealBatchSignature — нэг digest-ийн гарын үсэг (SealBatchResult.Signatures[i] ↔ items[i]).
type SealBatchSignature struct {
	// Signature — digest дээрх ECDSA гарын үсэг (ASN.1 DER).
	Signature []byte
	// SignatureAlgorithm — ж: ecdsa-with-SHA256.
	SignatureAlgorithm string
}

// SealBatchResult — POST /seal/{orgEtsi}/batch-ийн хариу (CA dto.SealBatchResponse).
type SealBatchResult struct {
	OrgEtsi string
	// Signatures — items-тэй ижил дараалал, ижил урттай.
	Signatures []SealBatchSignature
	// Certificate — тамганы гэрчилгээ (DER), нэг удаа бүх гарын үсэгт.
	Certificate      []byte
	CertificateLevel CertificateLevel
	SealedAt         time.Time
	// Raw — серверийн түүхий JSON.
	Raw json.RawMessage
}

type sealBatchItemWire struct {
	Digest   string `json:"digest"`
	HashType string `json:"hashType,omitempty"`
	DocID    string `json:"docId,omitempty"`
	RevIndex int    `json:"revIndex,omitempty"`
}

type sealBatchRequest struct {
	Items []sealBatchItemWire `json:"items"`
}

type sealBatchResponse struct {
	OrgEtsi    string `json:"orgEtsi"`
	Signatures []*struct {
		Value              string `json:"value"`
		SignatureAlgorithm string `json:"signatureAlgorithm"`
	} `json:"signatures"`
	Cert *struct {
		Value            string           `json:"value"`
		CertificateLevel CertificateLevel `json:"certificateLevel"`
	} `json:"cert"`
	SealedAt time.Time `json:"sealedAt"`
}

// SealBatch — POST /seal/{orgEtsi}/batch (SEAL:<orgEtsi> эрх): 1…SealBatchMax digest-ийг НЭГ хүсэлтээр тамгална; result.
// Signatures[i] нь items[i]-ийн гарын үсэг. Item бүрийг Seal-тэй ижил дүрмээр сүлжээнд гаргахын өмнө шалгана (hash, digest
// урт, docId/revIndex) — буруу бол *ValidationError "items[i]: …", юу ч илгээхгүй. Хариуны гарын үсэг бүрийг хариуны
// гэрчилгээгээр digest дээр шалгаж, e-Seal гэрчилгээ мөн эсэхийг тулгана — таарахгүй бол *ValidationError.
//
// Алдаа Seal-тэй ижил (403 *ForbiddenError, 409 ErrOrgNotActive / ErrSealNotIssued / ErrSealCertRevoked /
// ErrSealKeyUnavailable / ErrSealCertExpired / ErrSealCertNotYetValid, 503 ErrSealServiceDisabled) ба нэмж: 400
// REQUEST_INVALID "items[i]: …" (digest буруу/давхардсан, 0 эсвэл >100, бие >64 KiB) — бүгд эсвэл юу ч үгүй, юу ч
// тамгалагдахгүй; 503 CodeSealBatchTimeout (60 секундэд дуусаагүй, юу ч тамгалагдаагүй — бүхлээр нь эсвэл жижгээр дахин);
// 429 RATE_LIMITED + Retry-After (RP-д минутад 300 digest, digest тутамд тоолно; үлдсэн квотоос том багц бүхлээрээ
// татгалзагдана — *APIError.Retryable()).
func (s *SealService) SealBatch(ctx context.Context, orgEtsi string, items []SealBatchItem) (*SealBatchResult, error) {
	if len(items) < 1 || len(items) > SealBatchMax {
		return nil, invalid("seal batch: items 1…%d (өгсөн %d)", SealBatchMax, len(items))
	}
	wire := make([]sealBatchItemWire, len(items))
	for i, it := range items {
		w, err := sealBatchWire(it)
		if err != nil {
			return nil, invalid("items[%d]: %s", i, err.(*ValidationError).Reason)
		}
		wire[i] = w
	}
	var raw json.RawMessage
	if err := s.h.postJSON(ctx, routeSealBatch.expand(orgEtsi), sealBatchRequest{Items: wire}, &raw); err != nil {
		return nil, err
	}
	var r sealBatchResponse
	if err := decodeJSON(raw, "/seal/batch", &r); err != nil {
		return nil, err
	}
	if r.Cert == nil || r.Cert.Value == "" || len(r.Signatures) != len(items) {
		return nil, &ValidationError{Reason: "seal batch хариунд cert алга эсвэл signatures-ийн тоо items-тэй таарсангүй"}
	}
	certDER, err := base64.StdEncoding.DecodeString(r.Cert.Value)
	if err != nil {
		return nil, &ValidationError{Reason: "seal cert base64 биш", Cause: err}
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, &ValidationError{Reason: "seal cert задарсангүй", Cause: err}
	}
	if !IsSealCertificate(cert) {
		return nil, &ValidationError{Reason: "хариуны гэрчилгээ e-Seal биш (KeyUsage)"}
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, &ValidationError{Reason: "seal гэрчилгээний түлхүүр ECDSA биш"}
	}
	out := &SealBatchResult{OrgEtsi: r.OrgEtsi, Signatures: make([]SealBatchSignature, len(items)), Certificate: certDER,
		CertificateLevel: r.Cert.CertificateLevel, SealedAt: r.SealedAt, Raw: raw}
	for i, sg := range r.Signatures {
		if sg == nil || sg.Value == "" {
			return nil, &ValidationError{Reason: "seal batch signatures[" + strconv.Itoa(i) + "] алга"}
		}
		sig, err := base64.StdEncoding.DecodeString(sg.Value)
		if err != nil {
			return nil, &ValidationError{Reason: "seal batch signatures[" + strconv.Itoa(i) + "] base64 биш", Cause: err}
		}
		if !ecdsa.VerifyASN1(pub, items[i].Digest, sig) {
			return nil, &ValidationError{Reason: "seal batch signatures[" + strconv.Itoa(i) + "] digest-тэй таарсангүй"}
		}
		out.Signatures[i] = SealBatchSignature{Signature: sig, SignatureAlgorithm: sg.SignatureAlgorithm}
	}
	return out, nil
}

// sealBatchWire — нэг item-ийн Seal / SealForDocument-тэй ижил шалгалт ба wire хэлбэр (алдаа нь *ValidationError).
func sealBatchWire(it SealBatchItem) (sealBatchItemWire, error) {
	hash := it.Hash
	if hash == "" {
		hash = SHA256
	}
	ch, err := cryptoHash(string(hash))
	if err != nil {
		return sealBatchItemWire{}, err
	}
	if len(it.Digest) != ch.Size() {
		return sealBatchItemWire{}, invalid("digest нь %s-ийн урт (%d байт) байх ёстой", hash, ch.Size())
	}
	w := sealBatchItemWire{Digest: base64.StdEncoding.EncodeToString(it.Digest), HashType: strings.ReplaceAll(string(hash), "-", "")}
	if it.DocID != "" || it.RevIndex != 0 {
		if !sealDocIDRe.MatchString(it.DocID) || it.RevIndex < 1 || it.RevIndex > 16 {
			return sealBatchItemWire{}, invalid("docId жижиг үсгийн UUID, revIndex 1–16 (хоёулаа эсвэл аль нь ч үгүй)")
		}
		if hash != SHA256 {
			return sealBatchItemWire{}, invalid("docId/revIndex нөөц зөвхөн SHA256-тай")
		}
		w.DocID, w.RevIndex = it.DocID, it.RevIndex
	}
	return w, nil
}
