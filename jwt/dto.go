package jwt

import (
	"bytes"
	"encoding/json"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
)

type Params struct {
	// ID becomes the token's subject ("sub"). Required.
	ID string
	// Obj is optional extra data, stored as JSON in the "obj" claim.
	Obj interface{}
}

type Request struct {
	SignatureKey string
	Audience     string
	Issuer       string
}

// Claims are the verified claims of an access token. Times use the standard
// JWT representation (seconds), so any JWT library reads them correctly.
type Claims struct {
	gojwt.RegisteredClaims
	Obj json.RawMessage `json:"obj,omitempty"`
}

// DecodeObj decodes the "obj" claim into v. Decode into a typed struct to keep
// exact types; when decoding into interface{}, numbers become json.Number so
// large integers keep their precision. If there is no obj claim, v is untouched.
func (c *Claims) DecodeObj(v interface{}) error {
	if len(c.Obj) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(c.Obj))
	dec.UseNumber()
	return dec.Decode(v)
}

type Response struct {
	Token            string `json:"token"`
	RefreshToken     string `json:"refresh_token"`
	ExpiredAt        int64  `json:"expired_at"`         // unix seconds
	CreatedAt        int64  `json:"created_at"`         // unix seconds
	RefreshExpiredAt int64  `json:"refresh_expired_at"` // unix seconds
	Audience         string `json:"audience"`
	Issuer           string `json:"issuer"`
}

func (r *Response) GetIssuer() string {
	return r.Issuer
}

func (r *Response) GetAudience() string {
	return r.Audience
}

func (r *Response) GetResponseObject() Response {
	return *r
}

func (r *Response) GetStringToken() string {
	return r.Token
}

func (r *Response) GetStringRefreshToken() string {
	return r.RefreshToken
}

func (r *Response) GetTimeExpiredAt() time.Time {
	return time.Unix(r.ExpiredAt, 0)
}

func (r *Response) GetTimeCreatedAt() time.Time {
	return time.Unix(r.CreatedAt, 0)
}

func (r *Response) GetTimeRefreshExpiredAt() time.Time {
	return time.Unix(r.RefreshExpiredAt, 0)
}

type TokenResponse interface {
	GetObject
	GetToken
	GetTime
	GetString
}

type GetToken interface {
	GetStringToken() string
	GetStringRefreshToken() string
}

type GetTime interface {
	GetTimeExpiredAt() time.Time
	GetTimeCreatedAt() time.Time
	GetTimeRefreshExpiredAt() time.Time
}

type GetObject interface {
	GetResponseObject() Response
}

type GetString interface {
	GetIssuer() string
	GetAudience() string
}
