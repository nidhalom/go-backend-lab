package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/nidhalom/go-jwt-auth/jwt"
)

var (
	ErrInvalidEmail       = errors.New("auth: invalid email")
	ErrWeakPassword       = errors.New("auth: password must be 8 to 72 bytes")
	ErrInvalidCredentials = errors.New("auth: invalid email or password")
	ErrInvalidRefresh     = errors.New("auth: invalid refresh token")
)

// TokenPair is returned by Login and Refresh.
type TokenPair struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"` // seconds until the access token expires
}

// Config tunes the service. Zero values get defaults.
type Config struct {
	Signer     *jwt.Signer
	Store      Store
	Issuer     string
	AccessTTL  time.Duration // default 15m
	RefreshTTL time.Duration // default 7d
	BcryptCost int           // default bcrypt.DefaultCost
	Now        func() time.Time
}

// Service implements the account flows.
type Service struct {
	cfg       Config
	dummyHash []byte // compared against when the user does not exist, to even out timing
}

func NewService(cfg Config) (*Service, error) {
	if cfg.Signer == nil || cfg.Store == nil {
		return nil, errors.New("auth: Signer and Store are required")
	}
	if cfg.AccessTTL == 0 {
		cfg.AccessTTL = 15 * time.Minute
	}
	if cfg.RefreshTTL == 0 {
		cfg.RefreshTTL = 7 * 24 * time.Hour
	}
	if cfg.BcryptCost == 0 {
		cfg.BcryptCost = bcrypt.DefaultCost
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	dummy, err := bcrypt.GenerateFromPassword([]byte("dummy-password"), cfg.BcryptCost)
	if err != nil {
		return nil, err
	}
	return &Service{cfg: cfg, dummyHash: dummy}, nil
}

// Register creates an account. Emails are normalised to lower case.
func (s *Service) Register(email, password string) (User, error) {
	addr, err := normaliseEmail(email)
	if err != nil {
		return User{}, err
	}
	if len(password) < 8 || len(password) > 72 { // bcrypt ignores bytes beyond 72
		return User{}, ErrWeakPassword
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), s.cfg.BcryptCost)
	if err != nil {
		return User{}, err
	}
	u := User{ID: randomHex(16), Email: addr, PasswordHash: hash, CreatedAt: s.cfg.Now().UTC()}
	if err := s.cfg.Store.CreateUser(u); err != nil {
		return User{}, err
	}
	return u, nil
}

// Login verifies credentials and issues a token pair.
func (s *Service) Login(email, password string) (TokenPair, error) {
	addr, err := normaliseEmail(email)
	if err != nil {
		return TokenPair{}, ErrInvalidCredentials
	}
	u, err := s.cfg.Store.UserByEmail(addr)
	if errors.Is(err, ErrUserNotFound) {
		bcrypt.CompareHashAndPassword(s.dummyHash, []byte(password))
		return TokenPair{}, ErrInvalidCredentials
	} else if err != nil {
		return TokenPair{}, err
	}
	if bcrypt.CompareHashAndPassword(u.PasswordHash, []byte(password)) != nil {
		return TokenPair{}, ErrInvalidCredentials
	}
	return s.issue(u)
}

// Refresh exchanges a refresh token for a new pair. The presented token is
// consumed; presenting it again fails. Presenting an unknown token that was
// once valid (reuse) is indistinguishable here, so it simply fails.
func (s *Service) Refresh(refreshToken string) (TokenPair, error) {
	rec, err := s.cfg.Store.TakeRefresh(hashToken(refreshToken))
	if err != nil {
		return TokenPair{}, ErrInvalidRefresh
	}
	if !s.cfg.Now().Before(rec.ExpiresAt) {
		return TokenPair{}, ErrInvalidRefresh
	}
	u, err := s.cfg.Store.UserByID(rec.UserID)
	if err != nil {
		return TokenPair{}, ErrInvalidRefresh
	}
	return s.issue(u)
}

// Logout revokes one refresh token. Unknown tokens are ignored.
func (s *Service) Logout(refreshToken string) {
	s.cfg.Store.TakeRefresh(hashToken(refreshToken))
}

// User returns an account by ID.
func (s *Service) User(id string) (User, error) { return s.cfg.Store.UserByID(id) }

func (s *Service) issue(u User) (TokenPair, error) {
	now := s.cfg.Now()
	claims := jwt.Claims{
		Issuer:    s.cfg.Issuer,
		Subject:   u.ID,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(s.cfg.AccessTTL).Unix(),
		ID:        randomHex(8),
		Extra:     map[string]any{"email": u.Email},
	}
	access, err := s.cfg.Signer.Sign(claims)
	if err != nil {
		return TokenPair{}, err
	}
	refresh := randomToken(32)
	err = s.cfg.Store.SaveRefresh(hashToken(refresh), RefreshRecord{UserID: u.ID, ExpiresAt: now.Add(s.cfg.RefreshTTL)})
	if err != nil {
		return TokenPair{}, err
	}
	return TokenPair{AccessToken: access, RefreshToken: refresh, TokenType: "Bearer", ExpiresIn: int64(s.cfg.AccessTTL.Seconds())}, nil
}

func normaliseEmail(email string) (string, error) {
	email = strings.TrimSpace(email)
	a, err := mail.ParseAddress(email)
	if err != nil || a.Address != email || len(email) > 254 {
		return "", fmt.Errorf("%w", ErrInvalidEmail)
	}
	return strings.ToLower(email), nil
}

func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand failing is unrecoverable
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}
