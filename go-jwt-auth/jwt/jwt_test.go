package jwt

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

var secret = []byte("0123456789abcdef0123456789abcdef")

func newSigner(t *testing.T, now *time.Time) *Signer {
	t.Helper()
	s, err := NewSigner(secret)
	if err != nil {
		t.Fatal(err)
	}
	s.Now = func() time.Time { return *now }
	return s
}

func TestRoundTrip(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := newSigner(t, &now)
	tok, err := s.SignFor(Claims{Issuer: "auth", Subject: "u1", Extra: map[string]any{"role": "admin"}}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.Verify(tok)
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject != "u1" || c.Issuer != "auth" || c.Extra["role"] != "admin" {
		t.Errorf("claims mismatch: %+v", c)
	}
	if c.ExpiresAt != now.Add(time.Hour).Unix() || c.IssuedAt != now.Unix() {
		t.Errorf("time claims mismatch: %+v", c)
	}
}

// RFC 7515 style check: our output must match an independently computed HS256 value.
func TestKnownVector(t *testing.T) {
	now := time.Unix(1, 0)
	s := newSigner(t, &now)
	tok, _ := s.Sign(Claims{Subject: "x", IssuedAt: 1})
	parts := strings.Split(tok, ".")
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(parts[0] + "." + parts[1]))
	if parts[2] != enc.EncodeToString(m.Sum(nil)) {
		t.Error("signature does not match reference HMAC-SHA256")
	}
	hb, _ := enc.DecodeString(parts[0])
	if string(hb) != `{"alg":"HS256","typ":"JWT"}` {
		t.Errorf("header = %s", hb)
	}
}

func TestTamperedPayload(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := newSigner(t, &now)
	tok, _ := s.SignFor(Claims{Subject: "user"}, time.Hour)
	parts := strings.Split(tok, ".")
	evil, _ := json.Marshal(map[string]any{"sub": "admin", "exp": now.Add(time.Hour).Unix()})
	forged := parts[0] + "." + enc.EncodeToString(evil) + "." + parts[2]
	if _, err := s.Verify(forged); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("want ErrInvalidSignature, got %v", err)
	}
}

func TestTamperedSignature(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := newSigner(t, &now)
	tok, _ := s.SignFor(Claims{Subject: "user"}, time.Hour)
	// Flip the first signature character (the last one carries padding bits
	// that base64 decoding ignores, so changing it would not alter the bytes).
	i := strings.LastIndexByte(tok, '.') + 1
	repl := byte('A')
	if tok[i] == 'A' {
		repl = 'B'
	}
	if _, err := s.Verify(tok[:i] + string(repl) + tok[i+1:]); err == nil {
		t.Fatal("tampered signature accepted")
	}
}

func TestWrongSecret(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	a := newSigner(t, &now)
	b, _ := NewSigner([]byte("another-secret-another-secret-xx"))
	b.Now = a.Now
	tok, _ := a.SignFor(Claims{Subject: "u"}, time.Hour)
	if _, err := b.Verify(tok); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("want ErrInvalidSignature, got %v", err)
	}
}

func TestAlgNoneAndOtherAlgsRejected(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := newSigner(t, &now)
	payload := enc.EncodeToString([]byte(`{"sub":"admin"}`))
	for _, alg := range []string{"none", "HS512", "RS256", "hs256"} {
		h := enc.EncodeToString([]byte(`{"alg":"` + alg + `","typ":"JWT"}`))
		for _, sig := range []string{"", "AAAA"} {
			if _, err := s.Verify(h + "." + payload + "." + sig); !errors.Is(err, ErrAlgorithm) {
				t.Errorf("alg %q sig %q: want ErrAlgorithm, got %v", alg, sig, err)
			}
		}
	}
}

func TestExpiry(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := newSigner(t, &now)
	tok, _ := s.SignFor(Claims{Subject: "u"}, time.Minute)

	now = now.Add(59 * time.Second)
	if _, err := s.Verify(tok); err != nil {
		t.Fatalf("still valid, got %v", err)
	}
	now = now.Add(time.Second) // exactly exp
	if _, err := s.Verify(tok); !errors.Is(err, ErrExpired) {
		t.Fatalf("want ErrExpired, got %v", err)
	}
	s.Leeway = 5 * time.Second
	if _, err := s.Verify(tok); err != nil {
		t.Fatalf("leeway should allow, got %v", err)
	}
}

func TestNotBefore(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := newSigner(t, &now)
	tok, _ := s.Sign(Claims{Subject: "u", NotBefore: now.Add(time.Minute).Unix()})
	if _, err := s.Verify(tok); !errors.Is(err, ErrNotYetValid) {
		t.Fatalf("want ErrNotYetValid, got %v", err)
	}
	now = now.Add(time.Minute)
	if _, err := s.Verify(tok); err != nil {
		t.Fatal(err)
	}
}

func TestMalformed(t *testing.T) {
	now := time.Unix(1, 0)
	s := newSigner(t, &now)
	for _, tok := range []string{"", "a.b", "a.b.c.d", "!!!.###.$$$", "e30.e30.", strings.Repeat("x", 10)} {
		if _, err := s.Verify(tok); err == nil {
			t.Errorf("Verify(%q) should fail", tok)
		}
	}
}

func TestShortSecretRejected(t *testing.T) {
	if _, err := NewSigner([]byte("short")); !errors.Is(err, ErrShortSecret) {
		t.Fatalf("got %v", err)
	}
}

func TestExtraCannotOverrideRegistered(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := newSigner(t, &now)
	tok, _ := s.Sign(Claims{Subject: "real", Extra: map[string]any{"sub": "fake", "exp": 99999999999}})
	c, err := s.Verify(tok)
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject != "real" || c.ExpiresAt != 0 {
		t.Errorf("registered claims overridden: %+v", c)
	}
}
