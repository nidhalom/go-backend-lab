// Package jwt implements JSON Web Tokens signed with HMAC-SHA256 (HS256)
// using only the standard library.
//
// Only HS256 is accepted on verification: tokens declaring any other
// algorithm (including "none") are rejected before the signature is checked.
package jwt

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrMalformed        = errors.New("jwt: malformed token")
	ErrAlgorithm        = errors.New("jwt: unsupported algorithm")
	ErrInvalidSignature = errors.New("jwt: invalid signature")
	ErrExpired          = errors.New("jwt: token expired")
	ErrNotYetValid      = errors.New("jwt: token not valid yet")
	ErrShortSecret      = errors.New("jwt: secret must be at least 32 bytes")
)

var enc = base64.RawURLEncoding

// Claims holds the registered claims plus arbitrary extra claims.
// Times are Unix seconds; zero means "not set".
type Claims struct {
	Issuer    string
	Subject   string
	Audience  string
	ExpiresAt int64
	NotBefore int64
	IssuedAt  int64
	ID        string
	Extra     map[string]any
}

type registered struct {
	Issuer    string `json:"iss,omitempty"`
	Subject   string `json:"sub,omitempty"`
	Audience  string `json:"aud,omitempty"`
	ExpiresAt int64  `json:"exp,omitempty"`
	NotBefore int64  `json:"nbf,omitempty"`
	IssuedAt  int64  `json:"iat,omitempty"`
	ID        string `json:"jti,omitempty"`
}

var registeredNames = []string{"iss", "sub", "aud", "exp", "nbf", "iat", "jti"}

// MarshalJSON flattens Extra next to the registered claims. Extra entries can
// never override registered claim names.
func (c Claims) MarshalJSON() ([]byte, error) {
	b, err := json.Marshal(registered{c.Issuer, c.Subject, c.Audience, c.ExpiresAt, c.NotBefore, c.IssuedAt, c.ID})
	if err != nil {
		return nil, err
	}
	if len(c.Extra) == 0 {
		return b, nil
	}
	m := map[string]any{}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	for k, v := range c.Extra {
		if _, taken := m[k]; taken || isRegistered(k) {
			continue
		}
		m[k] = v
	}
	return json.Marshal(m)
}

// UnmarshalJSON splits registered claims from extra ones.
func (c *Claims) UnmarshalJSON(b []byte) error {
	var r registered
	if err := json.Unmarshal(b, &r); err != nil {
		return err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	for _, k := range registeredNames {
		delete(m, k)
	}
	*c = Claims{r.Issuer, r.Subject, r.Audience, r.ExpiresAt, r.NotBefore, r.IssuedAt, r.ID, nil}
	if len(m) > 0 {
		c.Extra = m
	}
	return nil
}

func isRegistered(k string) bool {
	for _, n := range registeredNames {
		if n == k {
			return true
		}
	}
	return false
}

// Signer signs and verifies HS256 tokens with a shared secret.
type Signer struct {
	secret []byte
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// Leeway is tolerated clock skew when checking exp and nbf.
	Leeway time.Duration
}

// NewSigner returns a Signer. Secrets shorter than 32 bytes are rejected.
func NewSigner(secret []byte) (*Signer, error) {
	if len(secret) < 32 {
		return nil, ErrShortSecret
	}
	return &Signer{secret: append([]byte(nil), secret...)}, nil
}

func (s *Signer) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

type header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

// Sign encodes and signs the claims. If IssuedAt is zero it is set to now.
func (s *Signer) Sign(c Claims) (string, error) {
	if c.IssuedAt == 0 {
		c.IssuedAt = s.now().Unix()
	}
	h, err := json.Marshal(header{Alg: "HS256", Typ: "JWT"})
	if err != nil {
		return "", err
	}
	p, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	signingInput := enc.EncodeToString(h) + "." + enc.EncodeToString(p)
	return signingInput + "." + enc.EncodeToString(s.mac(signingInput)), nil
}

// SignFor is a convenience that signs claims valid for ttl from now.
func (s *Signer) SignFor(c Claims, ttl time.Duration) (string, error) {
	now := s.now()
	c.IssuedAt = now.Unix()
	c.ExpiresAt = now.Add(ttl).Unix()
	return s.Sign(c)
}

// Verify checks structure, algorithm, signature and time claims.
// A token without exp never expires; callers that require expiry should check
// Claims.ExpiresAt != 0.
func (s *Signer) Verify(token string) (Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Claims{}, ErrMalformed
	}
	hb, err := enc.DecodeString(parts[0])
	if err != nil {
		return Claims{}, fmt.Errorf("%w: header encoding", ErrMalformed)
	}
	var h header
	if err := json.Unmarshal(hb, &h); err != nil {
		return Claims{}, fmt.Errorf("%w: header json", ErrMalformed)
	}
	if h.Alg != "HS256" {
		return Claims{}, ErrAlgorithm
	}
	sig, err := enc.DecodeString(parts[2])
	if err != nil {
		return Claims{}, fmt.Errorf("%w: signature encoding", ErrMalformed)
	}
	if !hmac.Equal(sig, s.mac(parts[0]+"."+parts[1])) {
		return Claims{}, ErrInvalidSignature
	}
	pb, err := enc.DecodeString(parts[1])
	if err != nil {
		return Claims{}, fmt.Errorf("%w: payload encoding", ErrMalformed)
	}
	var c Claims
	if err := json.Unmarshal(pb, &c); err != nil {
		return Claims{}, fmt.Errorf("%w: payload json", ErrMalformed)
	}
	now := s.now()
	if c.ExpiresAt != 0 && !now.Add(-s.Leeway).Before(time.Unix(c.ExpiresAt, 0)) {
		return c, ErrExpired
	}
	if c.NotBefore != 0 && now.Add(s.Leeway).Before(time.Unix(c.NotBefore, 0)) {
		return c, ErrNotYetValid
	}
	return c, nil
}

func (s *Signer) mac(input string) []byte {
	m := hmac.New(sha256.New, s.secret)
	m.Write([]byte(input))
	return m.Sum(nil)
}
