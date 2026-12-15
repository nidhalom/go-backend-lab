package auth

import (
	"errors"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/nidhalom/go-jwt-auth/jwt"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

func newService(t *testing.T) (*Service, *clock, *jwt.Signer) {
	t.Helper()
	clk := &clock{t: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}
	signer, err := jwt.NewSigner([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	signer.Now = clk.Now
	svc, err := NewService(Config{Signer: signer, Store: NewMemoryStore(), Issuer: "test", BcryptCost: bcrypt.MinCost, Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	return svc, clk, signer
}

func TestRegisterAndLogin(t *testing.T) {
	svc, _, signer := newService(t)
	if _, err := svc.Register("Nidhal@Example.com", "correct horse"); err != nil {
		t.Fatal(err)
	}
	pair, err := svc.Login("nidhal@example.com", "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	c, err := signer.Verify(pair.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if c.Issuer != "test" || c.Extra["email"] != "nidhal@example.com" || pair.ExpiresIn != 900 {
		t.Errorf("unexpected claims/pair: %+v %+v", c, pair)
	}
}

func TestPasswordIsHashed(t *testing.T) {
	svc, _, _ := newService(t)
	u, _ := svc.Register("a@example.com", "correct horse")
	if string(u.PasswordHash) == "correct horse" || bcrypt.CompareHashAndPassword(u.PasswordHash, []byte("correct horse")) != nil {
		t.Error("password must be stored as a valid bcrypt hash")
	}
}

func TestRegisterValidation(t *testing.T) {
	svc, _, _ := newService(t)
	if _, err := svc.Register("not-an-email", "correct horse"); !errors.Is(err, ErrInvalidEmail) {
		t.Errorf("email: %v", err)
	}
	if _, err := svc.Register("a@example.com", "short"); !errors.Is(err, ErrWeakPassword) {
		t.Errorf("short pw: %v", err)
	}
	long := make([]byte, 73)
	for i := range long {
		long[i] = 'x'
	}
	if _, err := svc.Register("a@example.com", string(long)); !errors.Is(err, ErrWeakPassword) {
		t.Errorf("long pw: %v", err)
	}
	svc.Register("dup@example.com", "correct horse")
	if _, err := svc.Register("DUP@example.com", "correct horse"); !errors.Is(err, ErrEmailTaken) {
		t.Errorf("duplicate: %v", err)
	}
}

func TestLoginFailures(t *testing.T) {
	svc, _, _ := newService(t)
	svc.Register("a@example.com", "correct horse")
	for _, c := range [][2]string{{"a@example.com", "wrong password"}, {"nobody@example.com", "correct horse"}, {"bad", "x"}} {
		if _, err := svc.Login(c[0], c[1]); !errors.Is(err, ErrInvalidCredentials) {
			t.Errorf("%v: got %v, want ErrInvalidCredentials", c, err)
		}
	}
}

func TestAccessTokenExpires(t *testing.T) {
	svc, clk, signer := newService(t)
	svc.Register("a@example.com", "correct horse")
	pair, _ := svc.Login("a@example.com", "correct horse")
	clk.Add(16 * time.Minute)
	if _, err := signer.Verify(pair.AccessToken); !errors.Is(err, jwt.ErrExpired) {
		t.Fatalf("want ErrExpired, got %v", err)
	}
}

func TestRefreshRotation(t *testing.T) {
	svc, clk, signer := newService(t)
	svc.Register("a@example.com", "correct horse")
	p1, _ := svc.Login("a@example.com", "correct horse")

	clk.Add(time.Minute)
	p2, err := svc.Refresh(p1.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	if p2.RefreshToken == p1.RefreshToken || p2.AccessToken == p1.AccessToken {
		t.Error("tokens must rotate")
	}
	if _, err := signer.Verify(p2.AccessToken); err != nil {
		t.Error(err)
	}
	if _, err := svc.Refresh(p1.RefreshToken); !errors.Is(err, ErrInvalidRefresh) {
		t.Errorf("old refresh token must be single use, got %v", err)
	}
	if _, err := svc.Refresh(p2.RefreshToken); err != nil {
		t.Errorf("new refresh token should work: %v", err)
	}
}

func TestRefreshExpiredAndUnknown(t *testing.T) {
	svc, clk, _ := newService(t)
	svc.Register("a@example.com", "correct horse")
	p, _ := svc.Login("a@example.com", "correct horse")
	if _, err := svc.Refresh("garbage"); !errors.Is(err, ErrInvalidRefresh) {
		t.Errorf("unknown: %v", err)
	}
	clk.Add(8 * 24 * time.Hour)
	if _, err := svc.Refresh(p.RefreshToken); !errors.Is(err, ErrInvalidRefresh) {
		t.Errorf("expired: %v", err)
	}
}

func TestLogoutRevokes(t *testing.T) {
	svc, _, _ := newService(t)
	svc.Register("a@example.com", "correct horse")
	p, _ := svc.Login("a@example.com", "correct horse")
	svc.Logout(p.RefreshToken)
	if _, err := svc.Refresh(p.RefreshToken); !errors.Is(err, ErrInvalidRefresh) {
		t.Errorf("got %v", err)
	}
}

func TestConcurrentRefreshOnlyOneWins(t *testing.T) {
	svc, _, _ := newService(t)
	svc.Register("a@example.com", "correct horse")
	p, _ := svc.Login("a@example.com", "correct horse")
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := svc.Refresh(p.RefreshToken); err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Errorf("wins = %d, want 1", wins)
	}
}
