package jwt

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
)

const (
	// DefaultAccessDuration is how long an access token is valid.
	DefaultAccessDuration = time.Hour
	// DefaultRefreshDuration is the maximum lifetime of a login session. Rotating
	// the refresh token does not extend it: the user must log in again after this.
	DefaultRefreshDuration = 30 * 24 * time.Hour
	// MinSignatureKeyLength is the minimum HS256 key size (256 bits).
	MinSignatureKeyLength = 32

	signingAlg = "HS256"
)

var (
	ErrInvalidConfig       = errors.New("jwt: invalid configuration")
	ErrInvalidParams       = errors.New("jwt: invalid params")
	ErrInvalidToken        = errors.New("jwt: invalid token")
	ErrInvalidRefreshToken = errors.New("jwt: invalid refresh token")
	ErrRefreshTokenExpired = errors.New("jwt: refresh token expired")
	// ErrRefreshTokenReused is returned when an already-used refresh token is
	// presented again. This means it was stolen or replayed, so the whole
	// session (every token issued from the same login) is revoked.
	ErrRefreshTokenReused = errors.New("jwt: refresh token reused, session revoked")
)

type AccessToken interface {
	// GenerateToken starts a new session: an access token plus a refresh token.
	GenerateToken(ctx context.Context, params Params) (TokenResponse, error)
	// Refresh exchanges a refresh token for a new access token and a new
	// refresh token. Each refresh token works exactly once.
	Refresh(ctx context.Context, refreshToken string) (TokenResponse, error)
	// Validate fully verifies an access token (signature, algorithm, expiry,
	// issuer, audience) and returns its claims.
	Validate(token string) (*Claims, error)
	// Revoke ends the session the refresh token belongs to (logout).
	Revoke(ctx context.Context, refreshToken string) error
	// RevokeAll ends every session of a subject (e.g. after a password change).
	RevokeAll(ctx context.Context, subject string) error
}

type Option func(*accessToken)

// WithAccessDuration sets how long access tokens are valid.
func WithAccessDuration(d time.Duration) Option {
	return func(a *accessToken) { a.accessDuration = d }
}

// WithRefreshDuration sets the maximum session lifetime.
func WithRefreshDuration(d time.Duration) Option {
	return func(a *accessToken) { a.refreshDuration = d }
}

// WithStore sets where refresh tokens are kept. The default is an in-memory
// store, which only works for a single process; use a shared store (Redis,
// SQL, ...) when running more than one instance.
func WithStore(s RefreshStore) Option {
	return func(a *accessToken) { a.store = s }
}

// WithClock overrides the time source (mainly for tests).
func WithClock(now func() time.Time) Option {
	return func(a *accessToken) { a.now = now }
}

type accessToken struct {
	key             []byte
	issuer          string
	audience        string
	accessDuration  time.Duration
	refreshDuration time.Duration
	store           RefreshStore
	now             func() time.Time
	parser          *gojwt.Parser
}

func NewAccessToken(req Request, opts ...Option) (AccessToken, error) {
	a := &accessToken{
		key:             []byte(req.SignatureKey),
		issuer:          req.Issuer,
		audience:        req.Audience,
		accessDuration:  DefaultAccessDuration,
		refreshDuration: DefaultRefreshDuration,
		now:             time.Now,
	}
	for _, opt := range opts {
		opt(a)
	}

	switch {
	case len(a.key) < MinSignatureKeyLength:
		return nil, fmt.Errorf("%w: signature key must be at least %d bytes", ErrInvalidConfig, MinSignatureKeyLength)
	case a.issuer == "":
		return nil, fmt.Errorf("%w: issuer is required", ErrInvalidConfig)
	case a.audience == "":
		return nil, fmt.Errorf("%w: audience is required", ErrInvalidConfig)
	case a.accessDuration <= 0:
		return nil, fmt.Errorf("%w: access duration must be positive", ErrInvalidConfig)
	case a.refreshDuration <= 0:
		return nil, fmt.Errorf("%w: refresh duration must be positive", ErrInvalidConfig)
	case a.now == nil:
		return nil, fmt.Errorf("%w: clock must not be nil", ErrInvalidConfig)
	}

	if a.store == nil {
		ms := NewMemoryStore()
		ms.now = a.now
		a.store = ms
	}

	a.parser = gojwt.NewParser(
		gojwt.WithValidMethods([]string{signingAlg}),
		gojwt.WithIssuer(a.issuer),
		gojwt.WithAudience(a.audience),
		gojwt.WithExpirationRequired(),
		gojwt.WithIssuedAt(),
		gojwt.WithTimeFunc(a.now),
	)
	return a, nil
}

func (a *accessToken) GenerateToken(ctx context.Context, params Params) (TokenResponse, error) {
	if params.ID == "" {
		return nil, fmt.Errorf("%w: ID is required", ErrInvalidParams)
	}

	var obj json.RawMessage
	if params.Obj != nil {
		b, err := json.Marshal(params.Obj)
		if err != nil {
			return nil, fmt.Errorf("%w: encode Obj: %w", ErrInvalidParams, err)
		}
		obj = b
	}

	family, err := randomToken(16)
	if err != nil {
		return nil, err
	}

	now := a.now()
	return a.issue(ctx, params.ID, obj, family, now.Add(a.refreshDuration), now)
}

func (a *accessToken) Refresh(ctx context.Context, refreshToken string) (TokenResponse, error) {
	if refreshToken == "" {
		return nil, ErrInvalidRefreshToken
	}

	rec, err := a.store.Consume(ctx, hashToken(refreshToken))
	if errors.Is(err, ErrRefreshTokenNotFound) {
		return nil, ErrInvalidRefreshToken
	}
	if err != nil {
		return nil, err
	}

	if rec.Used {
		if err := a.store.RevokeFamily(ctx, rec.FamilyID); err != nil {
			return nil, errors.Join(ErrRefreshTokenReused, err)
		}
		return nil, ErrRefreshTokenReused
	}

	now := a.now()
	if !now.Before(rec.ExpiresAt) {
		return nil, ErrRefreshTokenExpired
	}

	// The new refresh token keeps the session's original expiry, so rotation
	// can't be used to stay logged in forever.
	return a.issue(ctx, rec.Subject, rec.Obj, rec.FamilyID, rec.ExpiresAt, now)
}

func (a *accessToken) Validate(token string) (*Claims, error) {
	claims := new(Claims)
	_, err := a.parser.ParseWithClaims(token, claims, func(*gojwt.Token) (interface{}, error) {
		return a.key, nil
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}
	if claims.Subject == "" {
		return nil, fmt.Errorf("%w: missing subject", ErrInvalidToken)
	}
	return claims, nil
}

func (a *accessToken) Revoke(ctx context.Context, refreshToken string) error {
	if refreshToken == "" {
		return nil
	}
	rec, err := a.store.Consume(ctx, hashToken(refreshToken))
	if errors.Is(err, ErrRefreshTokenNotFound) {
		return nil // already gone: logout is idempotent
	}
	if err != nil {
		return err
	}
	return a.store.RevokeFamily(ctx, rec.FamilyID)
}

func (a *accessToken) RevokeAll(ctx context.Context, subject string) error {
	if subject == "" {
		return fmt.Errorf("%w: subject is required", ErrInvalidParams)
	}
	return a.store.RevokeSubject(ctx, subject)
}

func (a *accessToken) issue(ctx context.Context, subject string, obj json.RawMessage, family string, sessionExpiresAt, now time.Time) (TokenResponse, error) {
	jti, err := randomToken(16)
	if err != nil {
		return nil, err
	}

	claims := Claims{
		RegisteredClaims: gojwt.RegisteredClaims{
			ID:        jti,
			Subject:   subject,
			Issuer:    a.issuer,
			Audience:  gojwt.ClaimStrings{a.audience},
			IssuedAt:  gojwt.NewNumericDate(now),
			ExpiresAt: gojwt.NewNumericDate(now.Add(a.accessDuration)),
		},
		Obj: obj,
	}

	signed, err := gojwt.NewWithClaims(gojwt.SigningMethodHS256, claims).SignedString(a.key)
	if err != nil {
		return nil, fmt.Errorf("jwt: sign token: %w", err)
	}

	refresh, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	rec := RefreshRecord{
		Subject:   subject,
		Obj:       obj,
		FamilyID:  family,
		ExpiresAt: sessionExpiresAt,
	}
	if err := a.store.Save(ctx, hashToken(refresh), rec); err != nil {
		return nil, fmt.Errorf("jwt: save refresh token: %w", err)
	}

	return &Response{
		Token:            signed,
		RefreshToken:     refresh,
		ExpiredAt:        claims.ExpiresAt.Unix(),
		CreatedAt:        claims.IssuedAt.Unix(),
		RefreshExpiredAt: sessionExpiresAt.Unix(),
		Audience:         a.audience,
		Issuer:           a.issuer,
	}, nil
}

// randomToken returns n random bytes, base64url-encoded.
func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("jwt: generate random token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// hashToken is the store key for a refresh token, so a leaked store does not
// leak usable refresh tokens.
func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
