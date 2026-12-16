package httpapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/nidhalom/go-jwt-auth/internal/auth"
	"github.com/nidhalom/go-jwt-auth/jwt"
)

type env struct {
	ts     *httptest.Server
	signer *jwt.Signer
	offset *atomic.Int64
}

func setup(t *testing.T) env {
	t.Helper()
	var offset atomic.Int64
	now := func() time.Time {
		return time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC).Add(time.Duration(offset.Load()) * time.Second)
	}
	signer, _ := jwt.NewSigner([]byte("0123456789abcdef0123456789abcdef"))
	signer.Now = now
	svc, err := auth.NewService(auth.Config{Signer: signer, Store: auth.NewMemoryStore(), BcryptCost: bcrypt.MinCost, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(New(svc, signer))
	t.Cleanup(ts.Close)
	return env{ts, signer, &offset}
}

func (e env) do(t *testing.T, method, path, token string, body any) (*http.Response, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		json.NewEncoder(&buf).Encode(body)
	}
	req, _ := http.NewRequest(method, e.ts.URL+path, &buf)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	json.NewDecoder(resp.Body).Decode(&out)
	return resp, out
}

func (e env) login(t *testing.T) map[string]any {
	t.Helper()
	cred := map[string]string{"email": "n@example.com", "password": "correct horse"}
	if r, _ := e.do(t, "POST", "/register", "", cred); r.StatusCode != 201 {
		t.Fatalf("register: %d", r.StatusCode)
	}
	r, out := e.do(t, "POST", "/login", "", cred)
	if r.StatusCode != 200 {
		t.Fatalf("login: %d", r.StatusCode)
	}
	return out
}

func TestFullFlow(t *testing.T) {
	e := setup(t)
	pair := e.login(t)
	access := pair["access_token"].(string)

	r, me := e.do(t, "GET", "/me", access, nil)
	if r.StatusCode != 200 || me["email"] != "n@example.com" {
		t.Fatalf("/me: %d %v", r.StatusCode, me)
	}

	r, pair2 := e.do(t, "POST", "/refresh", "", map[string]string{"refresh_token": pair["refresh_token"].(string)})
	if r.StatusCode != 200 || pair2["access_token"] == "" {
		t.Fatalf("refresh: %d", r.StatusCode)
	}
	r, _ = e.do(t, "POST", "/refresh", "", map[string]string{"refresh_token": pair["refresh_token"].(string)})
	if r.StatusCode != 401 {
		t.Errorf("reused refresh token: %d, want 401", r.StatusCode)
	}

	r, _ = e.do(t, "POST", "/logout", "", map[string]string{"refresh_token": pair2["refresh_token"].(string)})
	if r.StatusCode != 204 {
		t.Errorf("logout: %d", r.StatusCode)
	}
	r, _ = e.do(t, "POST", "/refresh", "", map[string]string{"refresh_token": pair2["refresh_token"].(string)})
	if r.StatusCode != 401 {
		t.Errorf("refresh after logout: %d, want 401", r.StatusCode)
	}
}

func TestMiddlewareRejections(t *testing.T) {
	e := setup(t)
	access := e.login(t)["access_token"].(string)

	parts := strings.Split(access, ".")
	forgedPayload := jwtB64(`{"sub":"someone-else","exp":9999999999}`)
	noExp, _ := e.signer.Sign(jwt.Claims{Subject: "x"})

	cases := map[string]string{
		"no token":      "",
		"garbage":       "not.a.token",
		"tampered":      parts[0] + "." + forgedPayload + "." + parts[2],
		"no exp claim":  noExp,
		"truncated sig": access[:len(access)-6],
	}
	for name, tok := range cases {
		r, _ := e.do(t, "GET", "/me", tok, nil)
		if r.StatusCode != 401 {
			t.Errorf("%s: status %d, want 401", name, r.StatusCode)
		}
		if r.Header.Get("WWW-Authenticate") == "" {
			t.Errorf("%s: missing WWW-Authenticate", name)
		}
	}
}

func TestExpiredAccessToken(t *testing.T) {
	e := setup(t)
	access := e.login(t)["access_token"].(string)
	e.offset.Store(int64((16 * time.Minute).Seconds()))
	r, out := e.do(t, "GET", "/me", access, nil)
	if r.StatusCode != 401 || out["error"] != "token expired" {
		t.Fatalf("got %d %v", r.StatusCode, out)
	}
}

func TestRegisterErrors(t *testing.T) {
	e := setup(t)
	if r, _ := e.do(t, "POST", "/register", "", map[string]string{"email": "bad", "password": "correct horse"}); r.StatusCode != 400 {
		t.Errorf("bad email: %d", r.StatusCode)
	}
	cred := map[string]string{"email": "a@example.com", "password": "correct horse"}
	e.do(t, "POST", "/register", "", cred)
	if r, _ := e.do(t, "POST", "/register", "", cred); r.StatusCode != 409 {
		t.Errorf("duplicate: %d", r.StatusCode)
	}
	if r, _ := e.do(t, "POST", "/login", "", map[string]string{"email": "a@example.com", "password": "nope nope"}); r.StatusCode != 401 {
		t.Errorf("bad login: %d", r.StatusCode)
	}
}

func jwtB64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
