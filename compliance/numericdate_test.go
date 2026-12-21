package compliance

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"math"
	"testing"
	"time"
)

func TestNumericDateClaimRejectsInvalidFloat64Values(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value float64
	}{
		{"positive overflow", 1e19},
		{"negative overflow", -1e19},
		{"fractional", 1700000000.5},
		{"NaN", math.NaN()},
		{"positive infinity", math.Inf(1)},
		{"negative infinity", math.Inf(-1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := numericDateClaim(map[string]any{"iat": tc.value}, "iat"); !errors.Is(err, ErrSDJWTMalformed) {
				t.Errorf("want ErrSDJWTMalformed, got %v", err)
			}
		})
	}
}

func TestNumericDateInt64BoundaryValues(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value float64
		want  int64
	}{
		{"minimum int64", -math.Ldexp(1, 63), math.MinInt64},
		{"largest float64 below upper bound", math.Nextafter(math.Ldexp(1, 63), 0), 9223372036854774784},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := numericDateInt64(tc.value)
			if !ok || got != tc.want {
				t.Errorf("numericDateInt64(%v) = (%d, %v), want (%d, true)", tc.value, got, ok, tc.want)
			}
		})
	}

	for _, tc := range []struct {
		name  string
		value float64
	}{
		{"upper bound", math.Ldexp(1, 63)},
		{"below minimum", math.Nextafter(-math.Ldexp(1, 63), math.Inf(-1))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, ok := numericDateInt64(tc.value); ok {
				t.Errorf("numericDateInt64(%v) = (%d, true), want rejection", tc.value, got)
			}
		})
	}
}

func TestVerifySDJWTRejectsInvalidNumericDates(t *testing.T) {
	iss, _ := NewIssuer("did:web:numericdate-range.test")
	for _, key := range []string{"iat", "exp", "nbf"} {
		for _, tc := range []struct {
			name  string
			value float64
		}{
			{"positive overflow", 1e19},
			{"negative overflow", -1e19},
			{"fractional", 1700000000.5},
		} {
			t.Run(key+"/"+tc.name, func(t *testing.T) {
				payload := baseSDPayload(iss)
				payload[key] = tc.value
				sdjwt := craftSignedJWT(iss.privateKey, payload) + "~"
				if _, err := VerifySDJWTWithBinding(sdjwt, iss.PublicKey(), VerifyOptions{}); !errors.Is(err, ErrSDJWTMalformed) {
					t.Errorf("want ErrSDJWTMalformed, got %v", err)
				}
			})
		}
	}
}

func TestVerifySDJWTAcceptsIntegerNumericDates(t *testing.T) {
	iss, _ := NewIssuer("did:web:numericdate-valid.test")
	now := time.Now().Unix()
	payload := baseSDPayload(iss)
	payload["iat"] = float64(now)
	payload["exp"] = float64(now + 3600)
	payload["nbf"] = float64(now - 60)
	sdjwt := craftSignedJWT(iss.privateKey, payload) + "~"
	if _, err := VerifySDJWTWithBinding(sdjwt, iss.PublicKey(), VerifyOptions{Now: time.Unix(now, 0)}); err != nil {
		t.Errorf("integer NumericDates should verify, got %v", err)
	}

	payload["iat"] = float64(0)
	payload["exp"] = float64(0)
	payload["nbf"] = float64(0)
	sdjwt = craftSignedJWT(iss.privateKey, payload) + "~"
	if _, err := VerifySDJWTWithBinding(sdjwt, iss.PublicKey(), VerifyOptions{Now: time.Unix(now, 0)}); err != nil {
		t.Errorf("zero NumericDates should retain existing acceptance behavior, got %v", err)
	}
}

func TestKeyBindingRejectsInvalidNumericIat(t *testing.T) {
	iss, _ := NewIssuer("did:web:kb-numericdate.test")
	holderPub, holderPriv, _ := ed25519.GenerateKey(rand.Reader)
	sdjwt, _, err := iss.IssueSDJWTBound("h", map[string]any{"a": 1}, nil, holderPub, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	base, err := Present(sdjwt, []string{"a"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, tc := range []struct {
		name  string
		value float64
	}{
		{"positive overflow", 1e19},
		{"negative overflow", -1e19},
		{"fractional", float64(now.Unix()) + 0.5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kb := craftKBJWT(t, holderPriv, map[string]any{
				"iat":     tc.value,
				"nonce":   "n",
				"aud":     "aud",
				"sd_hash": sdHashFor(base),
			})
			if _, err := VerifySDJWTWithBinding(base+kb, iss.PublicKey(), VerifyOptions{
				ExpectedNonce:    "n",
				ExpectedAudience: "aud",
				Now:              now,
			}); !errors.Is(err, ErrKeyBindingInvalid) {
				t.Errorf("want ErrKeyBindingInvalid, got %v", err)
			}
		})
	}
}

func TestKeyBindingAcceptsIntegerIat(t *testing.T) {
	iss, _ := NewIssuer("did:web:kb-numericdate-valid.test")
	holderPub, holderPriv, _ := ed25519.GenerateKey(rand.Reader)
	sdjwt, _, err := iss.IssueSDJWTBound("h", map[string]any{"a": 1}, nil, holderPub, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	base, err := Present(sdjwt, []string{"a"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	kb := craftKBJWT(t, holderPriv, map[string]any{
		"iat":     float64(now.Unix()),
		"nonce":   "n",
		"aud":     "aud",
		"sd_hash": sdHashFor(base),
	})
	if _, err := VerifySDJWTWithBinding(base+kb, iss.PublicKey(), VerifyOptions{
		ExpectedNonce:    "n",
		ExpectedAudience: "aud",
		Now:              now,
	}); err != nil {
		t.Errorf("integer KB-JWT iat should verify, got %v", err)
	}
}
