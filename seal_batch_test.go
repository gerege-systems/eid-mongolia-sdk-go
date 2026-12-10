package eid

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// sealBatchReply — CA dto.SealBatchRequest (DisallowUnknownFields) → signatures[i] = items[i]-ийн гарын үсэг.
func sealBatchReply(t *testing.T, key *ecdsa.PrivateKey, certDER []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		var req sealBatchRequest
		if err := dec.Decode(&req); err != nil {
			w.WriteHeader(400)
			_, _ = fmt.Fprintf(w, `{"code":"REQUEST_INVALID","message":%q}`, err.Error())
			return
		}
		var sigs []string
		for _, it := range req.Items {
			digest, _ := base64.StdEncoding.DecodeString(it.Digest)
			sig, err := ecdsa.SignASN1(rand.Reader, key, digest)
			if err != nil {
				t.Error(err)
			}
			sigs = append(sigs, fmt.Sprintf(`{"value":%q,"signatureAlgorithm":"ecdsa-with-SHA256"}`, base64.StdEncoding.EncodeToString(sig)))
		}
		_, _ = fmt.Fprintf(w, `{"orgEtsi":%q,"signatures":[%s],"cert":{"value":%q,"certificateLevel":"QUALIFIED"},"sealedAt":"2026-12-10T04:05:06Z"}`,
			testSealOrg, strings.Join(sigs, ","), base64.StdEncoding.EncodeToString(certDER))
	}
}

func TestSealBatch_OrderAndVerify(t *testing.T) {
	key, certDER := sealTestCert(t, x509.KeyUsageContentCommitment)
	c, rc := server(t, sealBatchReply(t, key, certDER))
	var items []SealBatchItem
	for i := range 5 {
		d := sha256.Sum256([]byte{byte(i)})
		items = append(items, SealBatchItem{Digest: d[:]})
	}
	items[3] = SealBatchItem{Digest: make([]byte, 48), Hash: SHA384}
	items[4].DocID, items[4].RevIndex = testSealDocID, 2
	r, err := c.Seal.SealBatch(context.Background(), testSealOrg, items)
	if err != nil {
		t.Fatal(err)
	}
	req, body := rc.last()
	if req.Method != http.MethodPost || req.URL.Path != "/seal/"+testSealOrg+"/batch" || req.Header.Get("Authorization") != "Bearer "+creds.APISecret {
		t.Fatal(req.Method, req.URL.Path)
	}
	var wire struct {
		Items []map[string]any `json:"items"`
	}
	_ = json.Unmarshal(body, &wire)
	if len(wire.Items) != 5 || wire.Items[3]["hashType"] != "SHA384" || wire.Items[0]["hashType"] != "SHA256" ||
		wire.Items[4]["docId"] != testSealDocID || wire.Items[4]["revIndex"] != float64(2) || wire.Items[0]["docId"] != nil {
		t.Fatalf("body %s", body)
	}
	if r.OrgEtsi != testSealOrg || len(r.Signatures) != 5 || string(r.Certificate) != string(certDER) || r.CertificateLevel != LevelQualified ||
		!r.SealedAt.Equal(time.Date(2026, 12, 10, 4, 5, 6, 0, time.UTC)) || len(r.Raw) == 0 {
		t.Fatalf("%+v", r)
	}
	for i, s := range r.Signatures {
		if s.SignatureAlgorithm != "ecdsa-with-SHA256" || !ecdsa.VerifyASN1(&key.PublicKey, items[i].Digest, s.Signature) {
			t.Fatalf("signature %d", i)
		}
	}
}

func TestSealBatch_RejectsResponse(t *testing.T) {
	key, certDER := sealTestCert(t, x509.KeyUsageContentCommitment)
	d := sha256.Sum256([]byte("a"))
	d2 := sha256.Sum256([]byte("b"))
	items := []SealBatchItem{{Digest: d[:]}, {Digest: d2[:]}}
	var ve *ValidationError

	// Гарын үсгийн дараалал солигдсон → шалгалт унана.
	c, _ := server(t, func(w http.ResponseWriter, r *http.Request) {
		sealBatchReply(t, key, certDER)(&swapWriter{ResponseWriter: w}, r)
	})
	if _, err := c.Seal.SealBatch(context.Background(), testSealOrg, items); !errors.As(err, &ve) {
		t.Fatalf("swapped: %v", err)
	}
	// Тоо таарахгүй.
	c, _ = server(t, jsonReply(200, `{"orgEtsi":"x","signatures":[],"cert":{"value":"AA=="}}`))
	if _, err := c.Seal.SealBatch(context.Background(), testSealOrg, items); !errors.As(err, &ve) {
		t.Fatalf("count: %v", err)
	}
	// Буруу түлхүүр.
	other, _ := ecdsa.GenerateKey(key.Curve, rand.Reader)
	c, _ = server(t, sealBatchReply(t, other, certDER))
	if _, err := c.Seal.SealBatch(context.Background(), testSealOrg, items); !errors.As(err, &ve) {
		t.Fatalf("wrong key: %v", err)
	}
	// Seal биш гэрчилгээ.
	sk, sd := sealTestCert(t, x509.KeyUsageContentCommitment|x509.KeyUsageDigitalSignature)
	c, _ = server(t, sealBatchReply(t, sk, sd))
	if _, err := c.Seal.SealBatch(context.Background(), testSealOrg, items); !errors.As(err, &ve) {
		t.Fatalf("non-seal cert: %v", err)
	}
}

// swapWriter — хариуны signatures-ийн эхний хоёрыг сольж бичнэ.
type swapWriter struct{ http.ResponseWriter }

func (s *swapWriter) Write(b []byte) (int, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return s.ResponseWriter.Write(b)
	}
	var sigs []json.RawMessage
	_ = json.Unmarshal(m["signatures"], &sigs)
	sigs[0], sigs[1] = sigs[1], sigs[0]
	m["signatures"], _ = json.Marshal(sigs)
	out, _ := json.Marshal(m)
	_, err := s.ResponseWriter.Write(out)
	return len(b), err
}

func TestSealBatch_ClientValidation(t *testing.T) {
	c, rc := server(t, jsonReply(200, `{}`))
	d := sha256.Sum256([]byte("a"))
	ok := SealBatchItem{Digest: d[:]}
	over := make([]SealBatchItem, SealBatchMax+1)
	for i := range over {
		over[i] = ok
	}
	for name, items := range map[string][]SealBatchItem{
		"0 item":           nil,
		">100":             over,
		"урт таарахгүй":    {ok, {Digest: d[:], Hash: SHA384}},
		"hash танигдаагүй": {{Digest: d[:], Hash: "MD5"}},
		"docId том үсэг":   {{Digest: d[:], DocID: strings.ToUpper(testSealDocID), RevIndex: 1}},
		"docId-гүй revIdx": {{Digest: d[:], RevIndex: 2}},
		"revIndex 17":      {{Digest: d[:], DocID: testSealDocID, RevIndex: 17}},
		"нөөц + SHA384":    {{Digest: make([]byte, 48), Hash: SHA384, DocID: testSealDocID, RevIndex: 1}},
	} {
		var ve *ValidationError
		if _, err := c.Seal.SealBatch(context.Background(), testSealOrg, items); !errors.As(err, &ve) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if rc.count() != 0 {
		t.Fatal("буруу багц сүлжээнд гарсан")
	}
	_, err := c.Seal.SealBatch(context.Background(), testSealOrg, []SealBatchItem{ok, {Digest: d[:], Hash: SHA384}})
	if err == nil || !strings.Contains(err.Error(), "items[1]") {
		t.Fatalf("items[i] угтвар: %v", err)
	}
}

func TestSealBatch_Errors(t *testing.T) {
	d := sha256.Sum256([]byte("a"))
	items := []SealBatchItem{{Digest: d[:]}}
	var ae *APIError
	c, _ := server(t, jsonReply(400, `{"code":"REQUEST_INVALID","message":"items[0]: digest давхардсан"}`))
	if _, err := c.Seal.SealBatch(context.Background(), testSealOrg, items); !errors.As(err, &ae) || ae.Status != 400 ||
		!errors.Is(err, ErrRequestInvalid) || !strings.Contains(ae.Message, "items[0]") {
		t.Fatalf("400: %v", err)
	}
	c, _ = server(t, jsonReply(503, `{"code":"SEAL_BATCH_TIMEOUT","message":"60 секунд"}`))
	if _, err := c.Seal.SealBatch(context.Background(), testSealOrg, items); !errors.As(err, &ae) || ae.Code != CodeSealBatchTimeout {
		t.Fatalf("503: %v", err)
	}
	c, _ = server(t, jsonReply(409, `{"code":"SEAL_NOT_ISSUED","message":"x"}`))
	if _, err := c.Seal.SealBatch(context.Background(), testSealOrg, items); !errors.Is(err, ErrSealNotIssued) {
		t.Fatalf("409: %v", err)
	}
	c, _ = server(t, jsonReply(403, `{"code":"FORBIDDEN","message":"SEAL permission алга"}`))
	var fe *ForbiddenError
	if _, err := c.Seal.SealBatch(context.Background(), testSealOrg, items); !errors.As(err, &fe) {
		t.Fatalf("403: %v", err)
	}
	c, _ = server(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "9")
		w.WriteHeader(429)
		_, _ = w.Write([]byte(`{"code":"RATE_LIMITED","message":"квот"}`))
	})
	if _, err := c.Seal.SealBatch(context.Background(), testSealOrg, items); !errors.As(err, &ae) || !ae.Retryable() || ae.RetryAfter != 9*time.Second {
		t.Fatalf("429: %v", err)
	}
}
