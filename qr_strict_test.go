package eid

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// TestQRStrictJSON — «Миний QR»-ийн хатуу JSON (Swift / Kotlin / Java / .NET SDK-тэй ижил): хос үүсгээгүй surrogate escape
// хаана ч хүлээн авагдахгүй (уншсан байрлалын код, үл мэдэх claim-д QR_JWS_MALFORMED), гүн ≤ 64 (гадна объект орно),
// fields-ийн түлхүүр CA-ийн checkMyQRKey-тэй ижил (U+FFFD хориотой).
func TestQRStrictJSON(t *testing.T) {
	p := testQRPKI(t)
	ctx := context.Background()
	good := p.trust(stubRevocation(map[string]string{p.sign.cert.SerialNumber.Text(16): "good"}))
	x5c, _ := json.Marshal(x5cOf(p.sign, p.ca))
	hdr := `{"alg":"PS256","typ":"` + QRJWSType + `","x5c":` + string(x5c) + `}`
	pl := string(mustJSON(t, mqPay()))
	verify := func(h, payload string) (*QRPresentation, error) {
		return VerifyQRPresentation(ctx, mqSign(t, p.sign.key, json.RawMessage(h), []byte(payload), false), mqExpect(), good)
	}
	code := func(h, payload string) string {
		t.Helper()
		_, err := verify(h, payload)
		if err == nil {
			return "OK"
		}
		qe, ok := err.(*QRError)
		if !ok {
			t.Fatalf("QRError биш: %v", err)
		}
		return qe.Code
	}
	rep := func(s, old, repl string) string {
		t.Helper()
		if !strings.Contains(s, old) {
			t.Fatalf("%q алга", old)
		}
		return strings.Replace(s, old, repl, 1)
	}
	with := func(extra string) string { return pl[:len(pl)-1] + extra + "}" }

	if c := code(hdr, pl); c != "OK" {
		t.Fatalf("үйлдвэрийн хэлбэрийн payload: %s", c)
	}

	t.Run("lone_surrogates", func(t *testing.T) {
		for _, tc := range []struct{ name, hdr, payload, want string }{
			{"fields_value", hdr, rep(pl, `"Бат"`, `"\ud800x"`), CodeQRDataInvalid},
			{"fields_key", hdr, rep(pl, `"reg_no"`, `"\udc00"`), CodeQRDataInvalid},
			{"data_member", hdr, rep(pl, `"source":`, `"\udc00":1,"source":`), CodeQRDataInvalid},
			{"source", hdr, rep(pl, `"citizenid"`, `"\udc00"`), CodeQRDataInvalid},
			{"claim", hdr, rep(pl, `"iss":"`+DefaultQRIssuer+`"`, `"iss":"\udc00"`), CodeQRClaimsInvalid},
			{"header_typ", rep(hdr, QRJWSType, `\ud800`), pl, CodeQRHeaderInvalid},
			{"unknown_claim_name", hdr, `{"\udc00":1,` + pl[1:], CodeQRJWSMalformed},
			{"unknown_claim_nested", hdr, with(`,"ext":[{"a":"\ud800"}]`), CodeQRJWSMalformed},
			{"high_then_other", hdr, with(`,"ext":"\ud800\u0041"`), CodeQRJWSMalformed},
			{"low_then_high", hdr, with(`,"ext":"\ude00\ud83d"`), CodeQRJWSMalformed},
		} {
			if got := code(tc.hdr, tc.payload); got != tc.want {
				t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
			}
		}
		// Зөв хос, escape хийсэн backslash-ийн дараах "u", утга дахь шууд U+FFFD — хүлээн авна.
		res, err := verify(hdr, rep(with(`,"ext":"\\ud800"`), `"Бат"`, `"\ud83d\ude00`+"\uFFFD"+`"`))
		if err != nil {
			t.Fatalf("зөв хос: %v", err)
		}
		if res.Data["given_name"] != "😀\uFFFD" {
			t.Fatalf("зөв хос: %q", res.Data["given_name"])
		}
	})

	t.Run("field_keys_ca_rule", func(t *testing.T) {
		for _, k := range []string{`\uFFFD`, "a\uFFFDb", "a\u0085", `a\u001f`, "", strings.Repeat("к", 65)} {
			if got := code(hdr, rep(pl, `"reg_no"`, `"`+k+`"`)); got != CodeQRDataInvalid {
				t.Errorf("түлхүүр %q: %s", k, got)
			}
		}
		if got := code(hdr, rep(pl, `"reg_no"`, `"`+strings.Repeat("к", 63)+`😀"`)); got != "OK" {
			t.Errorf("64 code point түлхүүр: %s", got)
		}
	})

	t.Run("depth_64", func(t *testing.T) {
		inner := qrMaxJSONDepth - 1
		depth := strings.Repeat("[", inner) + strings.Repeat("]", inner)
		if got := code(hdr, with(`,"ext":`+depth)); got != "OK" {
			t.Errorf("64 үүр: %s", got)
		}
		if got := code(hdr, with(`,"ext":[`+depth+`]`)); got != CodeQRJWSMalformed {
			t.Errorf("65 үүр: %s", got)
		}
		if got := code(rep(hdr, `"PS256"`, `[`+depth+`]`), pl); got != CodeQRHeaderInvalid {
			t.Errorf("header 65 үүр: %s", got)
		}
	})

	t.Run("helpers", func(t *testing.T) {
		for in, want := range map[string]bool{
			`"\ud83d\ude00"`: false, `"\\ud800"`: false, `"\ud800"`: true, `"\udc00"`: true, `"\ud800\ud800"`: true,
			`"a\ud800\\udc00"`: true, `{"\udfff":1}`: true, `"\u0041"`: false,
		} {
			if got := jsonLoneSurrogate([]byte(in)); got != want {
				t.Errorf("jsonLoneSurrogate(%s) = %v", in, got)
			}
		}
		if !jsonDepthOK([]byte(`{"a":"[[[[","b":[[]]}`), 3) || jsonDepthOK([]byte(`{"a":[[[]]]}`), 3) {
			t.Error("jsonDepthOK")
		}
		if _, ok := jsonString(json.RawMessage(`"\ud800"`)); ok {
			t.Error("jsonString хос үүсгээгүй surrogate-ийг хүлээн авав")
		}
	})
}
