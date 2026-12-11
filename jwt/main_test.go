package jwt_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/oktopriima/thor/jwt"
	. "gopkg.in/check.v1"
)

func Test(t *testing.T) {
	TestingT(t)
}

type S struct {
	clock *fakeClock
	ctx   context.Context
}

var _ = Suite(&S{})

var request = jwt.Request{
	SignatureKey: "7ox5zXu3IykaNg2psGLu6VRzwcRNmHQcVCMhoFlLvpqdtb5C8GK6lbAZtWp2nIFb",
	Audience:     "http://localhost:8000",
	Issuer:       "http://localhost:8080",
}

var params = jwt.Params{ID: "101"}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (f *fakeClock) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.t
}

func (f *fakeClock) Advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.t = f.t.Add(d)
}

func (s *S) SetUpTest(c *C) {
	s.clock = &fakeClock{t: time.Now()}
	s.ctx = context.Background()
}

func (s *S) newAccessToken(c *C, opts ...jwt.Option) jwt.AccessToken {
	opts = append([]jwt.Option{jwt.WithClock(s.clock.Now)}, opts...)
	a, err := jwt.NewAccessToken(request, opts...)
	c.Assert(err, IsNil)
	return a
}

func isErr(err, target error) bool { return errors.Is(err, target) }

// --- configuration ---------------------------------------------------------

func (s *S) TestNewAccessTokenRejectsBadConfig(c *C) {
	cases := []struct {
		req  jwt.Request
		opts []jwt.Option
	}{
		{jwt.Request{SignatureKey: "", Audience: "a", Issuer: "i"}, nil},
		{jwt.Request{SignatureKey: "too-short", Audience: "a", Issuer: "i"}, nil},
		{jwt.Request{SignatureKey: request.SignatureKey, Audience: "", Issuer: "i"}, nil},
		{jwt.Request{SignatureKey: request.SignatureKey, Audience: "a", Issuer: ""}, nil},
		{request, []jwt.Option{jwt.WithAccessDuration(0)}},
		{request, []jwt.Option{jwt.WithAccessDuration(-time.Hour)}},
		{request, []jwt.Option{jwt.WithRefreshDuration(-time.Hour)}},
		{request, []jwt.Option{jwt.WithClock(nil)}},
	}
	for i, tc := range cases {
		a, err := jwt.NewAccessToken(tc.req, tc.opts...)
		c.Check(isErr(err, jwt.ErrInvalidConfig), Equals, true, Commentf("case %d: %v", i, err))
		c.Check(a, IsNil, Commentf("case %d", i))
	}
}

func (s *S) TestGenerateTokenRejectsEmptyID(c *C) {
	a := s.newAccessToken(c)
	_, err := a.GenerateToken(s.ctx, jwt.Params{})
	c.Assert(isErr(err, jwt.ErrInvalidParams), Equals, true)
}

func (s *S) TestGenerateTokenAcceptsLongID(c *C) {
	a := s.newAccessToken(c)
	id := strings.Repeat("x", 500)
	tok, err := a.GenerateToken(s.ctx, jwt.Params{ID: id})
	c.Assert(err, IsNil)

	claims, err := a.Validate(tok.GetStringToken())
	c.Assert(err, IsNil)
	c.Assert(claims.Subject, Equals, id)

	_, err = a.Refresh(s.ctx, tok.GetStringRefreshToken())
	c.Assert(err, IsNil)
}

// --- access tokens ---------------------------------------------------------

func (s *S) TestValidAccessToken(c *C) {
	a := s.newAccessToken(c)
	tok, err := a.GenerateToken(s.ctx, params)
	c.Assert(err, IsNil)

	claims, err := a.Validate(tok.GetStringToken())
	c.Assert(err, IsNil)
	c.Assert(claims.Subject, Equals, params.ID)
	c.Assert(claims.Issuer, Equals, request.Issuer)
	c.Assert([]string(claims.Audience), DeepEquals, []string{request.Audience})
	c.Assert(claims.ID, Not(Equals), "")
	c.Assert(claims.ExpiresAt.Sub(claims.IssuedAt.Time), Equals, jwt.DefaultAccessDuration)

	c.Assert(tok.GetIssuer(), Equals, request.Issuer)
	c.Assert(tok.GetAudience(), Equals, request.Audience)
	c.Assert(tok.GetTimeExpiredAt().Equal(claims.ExpiresAt.Time), Equals, true)
	c.Assert(tok.GetTimeCreatedAt().Equal(claims.IssuedAt.Time), Equals, true)
}

func (s *S) TestExpIsInSecondsForStandardVerifiers(c *C) {
	a, err := jwt.NewAccessToken(request) // real clock
	c.Assert(err, IsNil)
	tok, err := a.GenerateToken(s.ctx, params)
	c.Assert(err, IsNil)

	// A plain golang-jwt parse, as another service would do it.
	parsed, err := gojwt.Parse(tok.GetStringToken(), func(*gojwt.Token) (interface{}, error) {
		return []byte(request.SignatureKey), nil
	})
	c.Assert(err, IsNil)
	exp, err := parsed.Claims.GetExpirationTime()
	c.Assert(err, IsNil)
	c.Assert(time.Until(exp.Time) <= jwt.DefaultAccessDuration, Equals, true)
	c.Assert(time.Until(exp.Time) > jwt.DefaultAccessDuration-time.Minute, Equals, true)
}

func (s *S) TestValidateRejectsExpiredToken(c *C) {
	a := s.newAccessToken(c)
	tok, err := a.GenerateToken(s.ctx, params)
	c.Assert(err, IsNil)

	s.clock.Advance(jwt.DefaultAccessDuration + time.Second)

	claims, err := a.Validate(tok.GetStringToken())
	c.Assert(claims, IsNil)
	c.Assert(isErr(err, jwt.ErrInvalidToken), Equals, true)
	c.Assert(isErr(err, gojwt.ErrTokenExpired), Equals, true)
}

func (s *S) TestValidateRejectsWrongSignatureKey(c *C) {
	a := s.newAccessToken(c)
	tok, err := a.GenerateToken(s.ctx, params)
	c.Assert(err, IsNil)

	other := request
	other.SignatureKey = strings.Repeat("k", 64)
	b, err := jwt.NewAccessToken(other, jwt.WithClock(s.clock.Now))
	c.Assert(err, IsNil)

	_, err = b.Validate(tok.GetStringToken())
	c.Assert(isErr(err, gojwt.ErrTokenSignatureInvalid), Equals, true)
}

func (s *S) TestValidateRejectsWrongAudienceAndIssuer(c *C) {
	a := s.newAccessToken(c)
	tok, err := a.GenerateToken(s.ctx, params)
	c.Assert(err, IsNil)

	otherAud := request
	otherAud.Audience = "http://other-service"
	b, err := jwt.NewAccessToken(otherAud, jwt.WithClock(s.clock.Now))
	c.Assert(err, IsNil)
	_, err = b.Validate(tok.GetStringToken())
	c.Assert(isErr(err, gojwt.ErrTokenInvalidAudience), Equals, true)

	otherIss := request
	otherIss.Issuer = "http://other-issuer"
	d, err := jwt.NewAccessToken(otherIss, jwt.WithClock(s.clock.Now))
	c.Assert(err, IsNil)
	_, err = d.Validate(tok.GetStringToken())
	c.Assert(isErr(err, gojwt.ErrTokenInvalidIssuer), Equals, true)
}

func (s *S) TestValidateRejectsOtherAlgorithms(c *C) {
	a := s.newAccessToken(c)
	now := s.clock.Now()
	claims := gojwt.RegisteredClaims{
		Subject:   "101",
		Issuer:    request.Issuer,
		Audience:  gojwt.ClaimStrings{request.Audience},
		IssuedAt:  gojwt.NewNumericDate(now),
		ExpiresAt: gojwt.NewNumericDate(now.Add(time.Hour)),
	}

	hs512, err := gojwt.NewWithClaims(gojwt.SigningMethodHS512, claims).SignedString([]byte(request.SignatureKey))
	c.Assert(err, IsNil)
	_, err = a.Validate(hs512)
	c.Assert(isErr(err, gojwt.ErrTokenSignatureInvalid), Equals, true)

	none, err := gojwt.NewWithClaims(gojwt.SigningMethodNone, claims).SignedString(gojwt.UnsafeAllowNoneSignatureType)
	c.Assert(err, IsNil)
	_, err = a.Validate(none)
	c.Assert(isErr(err, jwt.ErrInvalidToken), Equals, true)
}

func (s *S) TestValidateRejectsTokenWithoutExpiry(c *C) {
	a := s.newAccessToken(c)
	claims := gojwt.RegisteredClaims{
		Subject:  "101",
		Issuer:   request.Issuer,
		Audience: gojwt.ClaimStrings{request.Audience},
	}
	t, err := gojwt.NewWithClaims(gojwt.SigningMethodHS256, claims).SignedString([]byte(request.SignatureKey))
	c.Assert(err, IsNil)

	_, err = a.Validate(t)
	c.Assert(isErr(err, gojwt.ErrTokenRequiredClaimMissing), Equals, true)
}

func (s *S) TestValidateRejectsGarbage(c *C) {
	a := s.newAccessToken(c)
	for _, t := range []string{"", "not-a-jwt", "a.b.c"} {
		_, err := a.Validate(t)
		c.Check(isErr(err, jwt.ErrInvalidToken), Equals, true, Commentf("token %q", t))
	}
}

// --- obj claim -------------------------------------------------------------

func (s *S) TestObjKeepsPrecision(c *C) {
	type payload struct {
		UID  int64  `json:"uid"`
		Role string `json:"role"`
	}
	in := payload{UID: 9007199254740993, Role: "admin"} // 2^53 + 1

	a := s.newAccessToken(c)
	tok, err := a.GenerateToken(s.ctx, jwt.Params{ID: "101", Obj: in})
	c.Assert(err, IsNil)

	claims, err := a.Validate(tok.GetStringToken())
	c.Assert(err, IsNil)

	var typed payload
	c.Assert(claims.DecodeObj(&typed), IsNil)
	c.Assert(typed, Equals, in)

	var generic map[string]interface{}
	c.Assert(claims.DecodeObj(&generic), IsNil)
	c.Assert(generic["uid"], Equals, json.Number("9007199254740993"))

	// Obj survives a refresh unchanged.
	next, err := a.Refresh(s.ctx, tok.GetStringRefreshToken())
	c.Assert(err, IsNil)
	claims, err = a.Validate(next.GetStringToken())
	c.Assert(err, IsNil)
	typed = payload{}
	c.Assert(claims.DecodeObj(&typed), IsNil)
	c.Assert(typed, Equals, in)
}

func (s *S) TestNoObj(c *C) {
	a := s.newAccessToken(c)
	tok, err := a.GenerateToken(s.ctx, params)
	c.Assert(err, IsNil)
	claims, err := a.Validate(tok.GetStringToken())
	c.Assert(err, IsNil)
	c.Assert(len(claims.Obj), Equals, 0)
}

// --- refresh tokens --------------------------------------------------------

func (s *S) TestRefreshAfterAccessTokenExpired(c *C) {
	a := s.newAccessToken(c)
	tok, err := a.GenerateToken(s.ctx, params)
	c.Assert(err, IsNil)

	s.clock.Advance(3 * time.Hour)
	_, err = a.Validate(tok.GetStringToken())
	c.Assert(err, NotNil)

	next, err := a.Refresh(s.ctx, tok.GetStringRefreshToken())
	c.Assert(err, IsNil)
	c.Assert(next.GetStringRefreshToken(), Not(Equals), tok.GetStringRefreshToken())

	claims, err := a.Validate(next.GetStringToken())
	c.Assert(err, IsNil)
	c.Assert(claims.Subject, Equals, params.ID)
}

func (s *S) TestRefreshChain(c *C) {
	a := s.newAccessToken(c)
	tok, err := a.GenerateToken(s.ctx, params)
	c.Assert(err, IsNil)

	for i := 0; i < 5; i++ {
		s.clock.Advance(2 * time.Hour)
		tok, err = a.Refresh(s.ctx, tok.GetStringRefreshToken())
		c.Assert(err, IsNil, Commentf("refresh %d", i))
		_, err = a.Validate(tok.GetStringToken())
		c.Assert(err, IsNil)
	}
}

func (s *S) TestRefreshTokenReuseRevokesSession(c *C) {
	a := s.newAccessToken(c)
	orig, err := a.GenerateToken(s.ctx, params)
	c.Assert(err, IsNil)

	next, err := a.Refresh(s.ctx, orig.GetStringRefreshToken())
	c.Assert(err, IsNil)

	// Replaying the old refresh token is detected...
	_, err = a.Refresh(s.ctx, orig.GetStringRefreshToken())
	c.Assert(isErr(err, jwt.ErrRefreshTokenReused), Equals, true)

	// ...and kills the rest of the session, including the legitimate new token.
	_, err = a.Refresh(s.ctx, next.GetStringRefreshToken())
	c.Assert(isErr(err, jwt.ErrInvalidRefreshToken), Equals, true)
	_, err = a.Refresh(s.ctx, orig.GetStringRefreshToken())
	c.Assert(isErr(err, jwt.ErrInvalidRefreshToken), Equals, true)
}

func (s *S) TestRefreshExpires(c *C) {
	a := s.newAccessToken(c)
	tok, err := a.GenerateToken(s.ctx, params)
	c.Assert(err, IsNil)
	c.Assert(tok.GetTimeRefreshExpiredAt().Unix(), Equals, s.clock.Now().Add(jwt.DefaultRefreshDuration).Unix())

	s.clock.Advance(jwt.DefaultRefreshDuration + time.Second)
	_, err = a.Refresh(s.ctx, tok.GetStringRefreshToken())
	c.Assert(isErr(err, jwt.ErrRefreshTokenExpired), Equals, true)
}

func (s *S) TestRotationDoesNotExtendSession(c *C) {
	a := s.newAccessToken(c, jwt.WithRefreshDuration(30*24*time.Hour))
	tok, err := a.GenerateToken(s.ctx, params)
	c.Assert(err, IsNil)

	s.clock.Advance(20 * 24 * time.Hour)
	tok, err = a.Refresh(s.ctx, tok.GetStringRefreshToken())
	c.Assert(err, IsNil)

	s.clock.Advance(11 * 24 * time.Hour) // 31 days after login
	_, err = a.Refresh(s.ctx, tok.GetStringRefreshToken())
	c.Assert(isErr(err, jwt.ErrRefreshTokenExpired), Equals, true)
}

func (s *S) TestRefreshRejectsUnknownToken(c *C) {
	a := s.newAccessToken(c)
	for _, t := range []string{"", "made-up-token"} {
		_, err := a.Refresh(s.ctx, t)
		c.Check(isErr(err, jwt.ErrInvalidRefreshToken), Equals, true, Commentf("token %q", t))
	}
}

func (s *S) TestRefreshTokenIsOpaqueAndNotStoredRaw(c *C) {
	store := &recordingStore{MemoryStore: jwt.NewMemoryStore()}
	a := s.newAccessToken(c, jwt.WithStore(store))
	tok, err := a.GenerateToken(s.ctx, params)
	c.Assert(err, IsNil)

	rt := tok.GetStringRefreshToken()
	c.Assert(strings.HasPrefix(rt, "$2"), Equals, false) // not bcrypt
	c.Assert(len(store.keys), Equals, 1)
	c.Assert(store.keys[0], Not(Equals), rt)
}

func (s *S) TestConcurrentRefreshOnlyOneWins(c *C) {
	a := s.newAccessToken(c)
	tok, err := a.GenerateToken(s.ctx, params)
	c.Assert(err, IsNil)

	var ok int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := a.Refresh(s.ctx, tok.GetStringRefreshToken()); err == nil {
				atomic.AddInt32(&ok, 1)
			}
		}()
	}
	wg.Wait()
	c.Assert(atomic.LoadInt32(&ok), Equals, int32(1))
}

// --- revocation ------------------------------------------------------------

func (s *S) TestRevokeEndsSession(c *C) {
	a := s.newAccessToken(c)
	tok, err := a.GenerateToken(s.ctx, params)
	c.Assert(err, IsNil)
	next, err := a.Refresh(s.ctx, tok.GetStringRefreshToken())
	c.Assert(err, IsNil)

	c.Assert(a.Revoke(s.ctx, next.GetStringRefreshToken()), IsNil)
	_, err = a.Refresh(s.ctx, next.GetStringRefreshToken())
	c.Assert(isErr(err, jwt.ErrInvalidRefreshToken), Equals, true)

	// Idempotent.
	c.Assert(a.Revoke(s.ctx, next.GetStringRefreshToken()), IsNil)
	c.Assert(a.Revoke(s.ctx, ""), IsNil)
}

func (s *S) TestRevokeAllEndsEverySessionOfSubject(c *C) {
	a := s.newAccessToken(c)
	phone, err := a.GenerateToken(s.ctx, jwt.Params{ID: "alice"})
	c.Assert(err, IsNil)
	laptop, err := a.GenerateToken(s.ctx, jwt.Params{ID: "alice"})
	c.Assert(err, IsNil)
	bob, err := a.GenerateToken(s.ctx, jwt.Params{ID: "bob"})
	c.Assert(err, IsNil)

	c.Assert(a.RevokeAll(s.ctx, "alice"), IsNil)

	_, err = a.Refresh(s.ctx, phone.GetStringRefreshToken())
	c.Assert(isErr(err, jwt.ErrInvalidRefreshToken), Equals, true)
	_, err = a.Refresh(s.ctx, laptop.GetStringRefreshToken())
	c.Assert(isErr(err, jwt.ErrInvalidRefreshToken), Equals, true)
	_, err = a.Refresh(s.ctx, bob.GetStringRefreshToken())
	c.Assert(err, IsNil)

	c.Assert(isErr(a.RevokeAll(s.ctx, ""), jwt.ErrInvalidParams), Equals, true)
}

// recordingStore records the keys passed to Save.
type recordingStore struct {
	*jwt.MemoryStore
	keys []string
}

func (r *recordingStore) Save(ctx context.Context, key string, rec jwt.RefreshRecord) error {
	r.keys = append(r.keys, key)
	return r.MemoryStore.Save(ctx, key, rec)
}
