// Package auth contains the account service: registration, login and
// refresh-token rotation on top of the jwt package.
package auth

import (
	"errors"
	"sync"
	"time"
)

var (
	ErrEmailTaken   = errors.New("auth: email already registered")
	ErrUserNotFound = errors.New("auth: user not found")
	ErrTokenUnknown = errors.New("auth: refresh token unknown or already used")
)

// User is a registered account. PasswordHash is a bcrypt hash.
type User struct {
	ID           string
	Email        string
	PasswordHash []byte
	CreatedAt    time.Time
}

// RefreshRecord is the server-side state of a refresh token. Only the SHA-256
// of the token is stored.
type RefreshRecord struct {
	UserID    string
	ExpiresAt time.Time
}

// Store abstracts persistence. Implementations must be safe for concurrent use.
type Store interface {
	CreateUser(u User) error // ErrEmailTaken if the email exists
	UserByEmail(email string) (User, error)
	UserByID(id string) (User, error)
	SaveRefresh(hash string, rec RefreshRecord) error
	// TakeRefresh atomically returns and deletes the record (single use).
	TakeRefresh(hash string) (RefreshRecord, error)
	// DeleteRefreshForUser revokes every refresh token of a user.
	DeleteRefreshForUser(userID string) error
}

// MemoryStore is an in-memory Store.
type MemoryStore struct {
	mu      sync.Mutex
	byID    map[string]User
	byEmail map[string]string
	refresh map[string]RefreshRecord
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{byID: map[string]User{}, byEmail: map[string]string{}, refresh: map[string]RefreshRecord{}}
}

func (m *MemoryStore) CreateUser(u User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.byEmail[u.Email]; ok {
		return ErrEmailTaken
	}
	m.byID[u.ID] = u
	m.byEmail[u.Email] = u.ID
	return nil
}

func (m *MemoryStore) UserByEmail(email string) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.byEmail[email]
	if !ok {
		return User{}, ErrUserNotFound
	}
	return m.byID[id], nil
}

func (m *MemoryStore) UserByID(id string) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.byID[id]
	if !ok {
		return User{}, ErrUserNotFound
	}
	return u, nil
}

func (m *MemoryStore) SaveRefresh(hash string, rec RefreshRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.refresh[hash] = rec
	return nil
}

func (m *MemoryStore) TakeRefresh(hash string) (RefreshRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.refresh[hash]
	if !ok {
		return RefreshRecord{}, ErrTokenUnknown
	}
	delete(m.refresh, hash)
	return rec, nil
}

func (m *MemoryStore) DeleteRefreshForUser(userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for h, r := range m.refresh {
		if r.UserID == userID {
			delete(m.refresh, h)
		}
	}
	return nil
}
