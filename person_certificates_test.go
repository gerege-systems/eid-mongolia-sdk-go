package eid

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// /person/certificates-ийн issuedAt/revokedAt/revocationReason, tokenSerial (хуучнаар share_test.go-д).

func personClient(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c, err := NewClient(Config{BaseURL: srv.URL, Credentials: Credentials{RPUUID: "u", RPName: "n", APISecret: "rp_sk_x"},
		Trust: TrustConfig{AllowUntrusted: true}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestPersonCertificateRevocationFields(t *testing.T) {
	c := personClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"personEtsi":"PNOMN-1","counts":{"revoked":1,"suspended":1,"total":2},"certificates":[
			{"type":"SIGN","status":"REVOKED","issuedAt":"2026-01-02T03:04:05+08:00","revokedAt":"2026-02-01T00:00:00+08:00","revocationReason":"keyCompromise"},
			{"type":"SIGN","status":"SUSPENDED","issuedAt":"2025-01-02T03:04:05+08:00","revocationReason":"superseded"}]}`)
	})
	pc, err := c.Person.Certificates(context.Background(), "PNOMN-1")
	if err != nil {
		t.Fatal(err)
	}
	a, b := pc.Certificates[0], pc.Certificates[1]
	if a.IssuedAt == nil || a.IssuedAt.Year() != 2026 || a.RevokedAt == nil || a.RevokedAt.Month() != time.February ||
		a.RevocationReason != "keyCompromise" {
		t.Fatalf("%+v", a)
	}
	if b.RevokedAt != nil || b.RevocationReason != "superseded" || b.IssuedAt == nil {
		t.Fatalf("%+v", b)
	}
}

func TestPersonCertificateTokenSerial(t *testing.T) {
	c := personClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"personEtsi":"PNOMN-1","counts":{"valid":2,"total":2},"certificates":[
			{"type":"AUTH","keyMedium":"TOKEN","status":"VALID","tokenSerial":"EP2003-0042A1","organization":{"etsi":"NTRMN-1","name":"Тест ХХК"}},
			{"type":"SIGN","keyMedium":"MOBILE","status":"VALID"}]}`)
	})
	pc, err := c.Person.Certificates(context.Background(), "PNOMN-1")
	if err != nil {
		t.Fatal(err)
	}
	if tok, mob := pc.Certificates[0], pc.Certificates[1]; tok.TokenSerial != "EP2003-0042A1" || mob.TokenSerial != "" {
		t.Fatalf("%+v %+v", tok, mob)
	}
}
