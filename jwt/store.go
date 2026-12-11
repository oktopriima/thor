package jwt

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"
)

var ErrRefreshTokenNotFound = errors.New("jwt: refresh token not found")

// RefreshRecord is what is stored for each issued refresh token.
type RefreshRecord struct {
	Subject string
	Obj     json.RawMessage
	// FamilyID is shared by every refresh token issued from one login, so the
	// whole session can be revoked at once.
	FamilyID string
	// ExpiresAt is the end of the session. Stores may delete the record after it.
	ExpiresAt time.Time
	Used      bool
}

// RefreshStore keeps refresh tokens server-side. Keys are SHA-256 hashes of
// the refresh tokens; raw tokens are never passed to the store.
type RefreshStore interface {
	Save(ctx context.Context, key string, rec RefreshRecord) error
	// Consume marks the record under key as used and returns it as it was
	// before the call. It must be atomic: two concurrent calls for the same key
	// must not both see Used == false. Returns ErrRefreshTokenNotFound if
	// there is no record.
	Consume(ctx context.Context, key string) (RefreshRecord, error)
	// RevokeFamily deletes every record of a session.
	RevokeFamily(ctx context.Context, familyID string) error
	// RevokeSubject deletes every record of a subject.
	RevokeSubject(ctx context.Context, subject string) error
}

const minPruneSize = 1024

// MemoryStore is an in-process RefreshStore. It is safe for concurrent use but
// is not shared between processes, and its contents are lost on restart.
type MemoryStore struct {
	mu      sync.Mutex
	records map[string]RefreshRecord
	now     func() time.Time
	pruneAt int
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		records: make(map[string]RefreshRecord),
		now:     time.Now,
		pruneAt: minPruneSize,
	}
}

func (m *MemoryStore) Save(ctx context.Context, key string, rec RefreshRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.records) >= m.pruneAt {
		m.pruneExpired()
		m.pruneAt = max(minPruneSize, 2*len(m.records))
	}
	m.records[key] = rec
	return nil
}

func (m *MemoryStore) Consume(ctx context.Context, key string) (RefreshRecord, error) {
	if err := ctx.Err(); err != nil {
		return RefreshRecord{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	rec, ok := m.records[key]
	if !ok {
		return RefreshRecord{}, ErrRefreshTokenNotFound
	}
	used := rec
	used.Used = true
	m.records[key] = used
	return rec, nil
}

func (m *MemoryStore) RevokeFamily(ctx context.Context, familyID string) error {
	return m.deleteWhere(ctx, func(r RefreshRecord) bool { return r.FamilyID == familyID })
}

func (m *MemoryStore) RevokeSubject(ctx context.Context, subject string) error {
	return m.deleteWhere(ctx, func(r RefreshRecord) bool { return r.Subject == subject })
}

func (m *MemoryStore) deleteWhere(ctx context.Context, match func(RefreshRecord) bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	for k, r := range m.records {
		if match(r) {
			delete(m.records, k)
		}
	}
	return nil
}

// pruneExpired drops records past their session expiry. Caller holds m.mu.
func (m *MemoryStore) pruneExpired() {
	now := m.now()
	for k, r := range m.records {
		if !now.Before(r.ExpiresAt) {
			delete(m.records, k)
		}
	}
}
