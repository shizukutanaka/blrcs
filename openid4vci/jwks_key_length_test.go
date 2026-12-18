package openid4vci

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func jwksServer(t *testing.T, keys []map[string]any) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewEncoder(w).Encode(map[string]any{"keys": keys}); err != nil {
			t.Errorf("encode JWKS: %v", err)
		}
	}))
}

func ed25519JWK(x []byte) map[string]any {
	return map[string]any{
		"kty": "OKP",
		"crv": "Ed25519",
		"x":   base64.RawURLEncoding.EncodeToString(x),
	}
}

func TestFetchJWKSCtxRejectsWrongLengthEd25519Keys(t *testing.T) {
	tests := []struct {
		name string
		x    []byte
	}{
		{name: "empty", x: []byte{}},
		{name: "short", x: make([]byte, 3)},
		{name: "long", x: make([]byte, 64)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := jwksServer(t, []map[string]any{ed25519JWK(tt.x)})
			defer ts.Close()

			_, err := NewWalletClient(ts.URL).FetchJWKSCtx(context.Background())
			if err == nil {
				t.Fatalf("wrong-length Ed25519 key (%d bytes) should error", len(tt.x))
			}
			if !strings.Contains(err.Error(), "no valid Ed25519 key in JWKS") {
				t.Fatalf("wrong-length key should report absence of a valid key, got %q", err.Error())
			}
		})
	}
}

func TestFetchJWKSCtxSkipsBrokenEntryAndReturnsValidKey(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	ts := jwksServer(t, []map[string]any{
		ed25519JWK(make([]byte, 3)),
		ed25519JWK(pub),
	})
	defer ts.Close()

	got, err := NewWalletClient(ts.URL).FetchJWKSCtx(context.Background())
	if err != nil {
		t.Fatalf("valid key after broken entry should be returned: %v", err)
	}
	if !got.Equal(pub) {
		t.Fatal("returned key does not match the valid JWKS entry")
	}
}

func TestFetchJWKSCtxAccepts32ByteEd25519Key(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	ts := jwksServer(t, []map[string]any{ed25519JWK(pub)})
	defer ts.Close()

	got, err := NewWalletClient(ts.URL).FetchJWKSCtx(context.Background())
	if err != nil {
		t.Fatalf("valid 32-byte Ed25519 key should be accepted: %v", err)
	}
	if !got.Equal(pub) {
		t.Fatal("returned key does not match JWKS entry")
	}
}

func TestFetchJWKSCtxSkipsUndecodableEntryAndReturnsValidKey(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	ts := jwksServer(t, []map[string]any{
		{"kty": "OKP", "crv": "Ed25519", "x": "!!!not-base64url!!!"},
		ed25519JWK(pub),
	})
	defer ts.Close()

	got, err := NewWalletClient(ts.URL).FetchJWKSCtx(context.Background())
	if err != nil {
		t.Fatalf("valid key after undecodable entry should be returned: %v", err)
	}
	if !got.Equal(pub) {
		t.Fatal("returned key does not match the valid JWKS entry")
	}
}
