package tools

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func mkJWT(head, claims string) string {
	e := base64.RawURLEncoding.EncodeToString
	return e([]byte(head)) + "." + e([]byte(claims)) + ".c2ln"
}

func TestJWTLeads(t *testing.T) {
	now := time.Now().Unix()
	none := mkJWT(`{"alg":"none","typ":"JWT"}`, `{"sub":"1","role":"user"}`)
	hs := mkJWT(`{"alg":"HS256","kid":"k1","jku":"https://acme.test/jwks"}`, `{"sub":"1","iat":1000,"exp":9999999999,"isAdmin":false,"email":"a@acme.test"}`)
	good := mkJWT(`{"alg":"RS256","typ":"JWT"}`, `{"sub":"1","iat":`+itoa(now)+`,"exp":`+itoa(now+3600)+`}`)
	note := jwtNote(
		jwtSource{"answer", `{"token":"` + none + `"}`},
		jwtSource{"login header Authorization", "Bearer " + hs},
		jwtSource{"answer", "Set-Cookie: session=" + good + "; Path=/\n{}"},
		jwtSource{"address", "https://acme.test/x?q=shoes"},
	)
	for _, want := range []string{"alg none", "no exp", "claims role", "HS256", "header kid", "header jku", "lifetime over 30 days", "claims email,isAdmin", "cookie session holds a JWT without HttpOnly/Secure/SameSite", "alg RS256"} {
		if !strings.Contains(note, want) {
			t.Errorf("missing %q in:\n%s", want, note)
		}
	}
	for _, secret := range []string{none, hs, good, "a@acme.test"} {
		if strings.Contains(note, secret) {
			t.Errorf("leaked %q in:\n%s", secret, note)
		}
	}
	if jwtNote(jwtSource{"answer", "no tokens here"}) != "" {
		t.Error("quiet when nothing")
	}
	if jwtNote(jwtSource{"answer", "eyJhbGciOiJIUzI1NiJ9.notjson.sig"}) != "" {
		t.Error("undecodable candidate must stay quiet")
	}
}

func itoa(v int64) string {
	if v == 0 {
		return "0"
	}
	var b []byte
	for v > 0 {
		b = append([]byte{byte('0' + v%10)}, b...)
		v /= 10
	}
	return string(b)
}
