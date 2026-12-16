package openid4vci

import (
	"io"
	"strings"
	"testing"
	"time"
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

func TestDecodeWalletJSONAcceptsOneByteUnderCap(t *testing.T) {
	first := `{"issuer":"https://issuer.example"}`
	input := first + strings.Repeat(" ", walletMaxResponseBytes-len(first)-1)
	if len(input) != walletMaxResponseBytes-1 {
		t.Fatalf("test input should be one byte under cap: got %d, want %d", len(input), walletMaxResponseBytes-1)
	}

	var out map[string]any
	if err := decodeWalletJSON(strings.NewReader(input), &out); err != nil {
		t.Fatalf("response one byte under cap should be accepted: %v", err)
	}
	if out["issuer"] != "https://issuer.example" {
		t.Fatalf("unexpected decoded response: %#v", out)
	}
}

type delayedTailChunkReader struct {
	rest      string
	chunkSize int
	tailDelay time.Duration
}

func (r *delayedTailChunkReader) Read(p []byte) (int, error) {
	if len(r.rest) == 0 {
		return 0, io.EOF
	}
	if len(r.rest) == 1 {
		time.Sleep(r.tailDelay)
	}
	n := len(p)
	if n > r.chunkSize {
		n = r.chunkSize
	}
	if n > len(r.rest) {
		n = len(r.rest)
	}
	if len(r.rest) > 1 && n == len(r.rest) {
		n--
	}
	copy(p, r.rest[:n])
	r.rest = r.rest[n:]
	return n, nil
}

func TestDecodeWalletJSONBoundaryWithDelayedTailChunk(t *testing.T) {
	first := `{"issuer":"https://issuer.example"}`
	tests := []struct {
		name    string
		padding int
		wantErr bool
	}{
		{name: "exactly at cap is accepted", padding: walletMaxResponseBytes - len(first)},
		{name: "one byte over cap is rejected", padding: walletMaxResponseBytes - len(first) + 1, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := first + strings.Repeat(" ", tt.padding)
			reader := &delayedTailChunkReader{
				rest:      input,
				chunkSize: 32749,
				tailDelay: 5 * time.Millisecond,
			}

			var out map[string]any
			err := decodeWalletJSON(reader, &out)
			if tt.wantErr {
				if err == nil {
					t.Fatal("over-cap response with delayed tail chunk should be rejected")
				}
				if !strings.Contains(err.Error(), "exceeds maximum size") {
					t.Fatalf("error should state the size limit reason, got %q", err.Error())
				}
				return
			}
			if err != nil {
				t.Fatalf("at-cap response with delayed tail chunk should be accepted: %v", err)
			}
			if out["issuer"] != "https://issuer.example" {
				t.Fatalf("unexpected decoded response: %#v", out)
			}
		})
	}
}
