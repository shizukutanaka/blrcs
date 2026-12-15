package openid4vci

import (
	"strings"
	"testing"
)

func TestDecodeWalletJSONAcceptsExactlyCappedWhitespaceTail(t *testing.T) {
	first := `{"issuer":"https://issuer.example"}`
	input := first + strings.Repeat(" ", walletMaxResponseBytes-len(first))
	if len(input) != walletMaxResponseBytes {
		t.Fatalf("test input should be exactly at cap: got %d, want %d", len(input), walletMaxResponseBytes)
	}

	var out map[string]any
	if err := decodeWalletJSON(strings.NewReader(input), &out); err != nil {
		t.Fatalf("response exactly at cap with whitespace tail should be accepted: %v", err)
	}
	if out["issuer"] != "https://issuer.example" {
		t.Fatalf("unexpected decoded response: %#v", out)
	}
}

func TestDecodeWalletJSONRejectsOneByteOverCap(t *testing.T) {
	first := `{"issuer":"https://issuer.example"}`
	input := first + strings.Repeat(" ", walletMaxResponseBytes-len(first)+1)

	var out map[string]any
	err := decodeWalletJSON(strings.NewReader(input), &out)
	if err == nil {
		t.Fatal("response one byte over cap should be rejected")
	}
	if !strings.Contains(err.Error(), "exceeds maximum size") {
		t.Fatalf("error should state the size limit reason, got %q", err.Error())
	}
}

func TestDecodeWalletJSONRejectsSecondJSONBeyondCap(t *testing.T) {
	first := `{"issuer":"https://issuer.example"}`
	input := first + strings.Repeat(" ", walletMaxResponseBytes-len(first)+16) + `{"evil":true}`

	var out map[string]any
	err := decodeWalletJSON(strings.NewReader(input), &out)
	if err == nil {
		t.Fatal("response with second JSON beyond cap should be rejected")
	}
	if !strings.Contains(err.Error(), "exceeds maximum size") {
		t.Fatalf("error should state the size limit reason, got %q", err.Error())
	}
}
