package openid4vci

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func requireTrailingJSONError(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("response with trailing JSON data should error")
	}
	if !strings.Contains(err.Error(), "unexpected trailing JSON data") {
		t.Fatalf("error should identify trailing JSON data, got %q", err.Error())
	}
}

func TestFetchCredentialCtxRejectsTokenTrailingJSON(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/token" {
			t.Errorf("unexpected path %q before token decode failure", r.URL.Path)
			return
		}
		fmt.Fprint(w, `{"access_token":"tok","token_type":"Bearer","expires_in":300} {"evil":true}`)
	}))
	defer ts.Close()

	_, err := NewWalletClient(ts.URL).FetchCredentialCtx(context.Background(), "code")
	requireTrailingJSONError(t, err)
	if !strings.Contains(err.Error(), "wallet: token decode:") {
		t.Fatalf("token error should keep decode wrapper, got %q", err.Error())
	}
}

func TestFetchCredentialCtxRejectsCredentialTrailingGarbage(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			fmt.Fprint(w, `{"access_token":"tok","token_type":"Bearer","expires_in":300}`)
		case "/credential":
			fmt.Fprint(w, `{"credential":"cred"}garbage`)
		default:
			t.Errorf("unexpected path %q", r.URL.Path)
		}
	}))
	defer ts.Close()

	_, err := NewWalletClient(ts.URL).FetchCredentialCtx(context.Background(), "code")
	requireTrailingJSONError(t, err)
	if !strings.Contains(err.Error(), "wallet: credential decode:") {
		t.Fatalf("credential error should keep decode wrapper, got %q", err.Error())
	}
}

func TestFetchMetadataCtxRejectsTrailingJSON(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"issuer":"https://issuer.example"} {"evil":true}`)
	}))
	defer ts.Close()

	_, err := NewWalletClient(ts.URL).FetchMetadataCtx(context.Background())
	requireTrailingJSONError(t, err)
}

func TestFetchJWKSCtxRejectsTrailingGarbage(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"keys":[]} garbage`)
	}))
	defer ts.Close()

	_, err := NewWalletClient(ts.URL).FetchJWKSCtx(context.Background())
	requireTrailingJSONError(t, err)
	if strings.Contains(err.Error(), "no Ed25519 key in JWKS") {
		t.Fatalf("trailing garbage should fail during decode before key selection, got %q", err.Error())
	}
}

func TestFetchMetadataCtxAcceptsWhitespaceOnlyTail(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "{\"issuer\":\"https://issuer.example\"} \t\r\n")
	}))
	defer ts.Close()

	metadata, err := NewWalletClient(ts.URL).FetchMetadataCtx(context.Background())
	if err != nil {
		t.Fatalf("whitespace-only tail should be accepted: %v", err)
	}
	if metadata["issuer"] != "https://issuer.example" {
		t.Fatalf("unexpected metadata: %#v", metadata)
	}
}
