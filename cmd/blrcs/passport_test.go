package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/shizukutanaka/blrcs/compliance"
	"github.com/shizukutanaka/blrcs/didresolver"
)

const testClaim = `{"productId":"04012345678901","category":"battery/ev","originCountry":"JP","carbonKgCO2e":48.5,"recyclability":0.82,"phase":"manufacture"}`

func issueForTest(t *testing.T, keyPath string) []byte {
	t.Helper()
	var out, errOut bytes.Buffer
	if code := runIO([]string{"issue", "--key", keyPath, "-"}, strings.NewReader(testClaim), &out, &errOut); code != 0 {
		t.Fatalf("issue exit %d: %s", code, errOut.String())
	}
	return out.Bytes()
}

func TestIssueVerifyRoundTripOffline(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "issuer.key")
	credJSON := issueForTest(t, keyPath)

	if runtime.GOOS != "windows" {
		st, err := os.Stat(keyPath)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Errorf("key file mode = %v, want 0600", st.Mode().Perm())
		}
	}

	var cred compliance.Credential
	if err := json.Unmarshal(credJSON, &cred); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(cred.Issuer, "did:key:z6Mk") {
		t.Fatalf("issuer = %q, want did:key", cred.Issuer)
	}
	if cred.Subject.Manufacturer != cred.Issuer {
		t.Errorf("manufacturer = %q, want issuer DID", cred.Subject.Manufacturer)
	}
	// The issuer DID alone is enough for any third party to verify.
	pub, err := didresolver.New().Resolve(context.Background(), cred.Issuer)
	if err != nil {
		t.Fatal(err)
	}
	if err := compliance.Verify(&cred, pub); err != nil {
		t.Fatalf("library verify: %v", err)
	}

	var out, errOut bytes.Buffer
	if code := runIO([]string{"verify", "-"}, bytes.NewReader(credJSON), &out, &errOut); code != 0 {
		t.Fatalf("verify exit %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "VALID: 04012345678901 issued by "+cred.Issuer) {
		t.Errorf("verify output: %q", out.String())
	}
}

func TestIssueReusesExistingKey(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "issuer.key")
	var a, b compliance.Credential
	if err := json.Unmarshal(issueForTest(t, keyPath), &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(issueForTest(t, keyPath), &b); err != nil {
		t.Fatal(err)
	}
	if a.Issuer != b.Issuer {
		t.Fatalf("issuer changed across runs: %s vs %s", a.Issuer, b.Issuer)
	}
}

func TestVerifyRejectsTamperedCredential(t *testing.T) {
	credJSON := issueForTest(t, filepath.Join(t.TempDir(), "issuer.key"))
	tampered := bytes.Replace(credJSON, []byte(`"carbonKgCO2e": 48.5`), []byte(`"carbonKgCO2e": 1.5`), 1)
	if bytes.Equal(tampered, credJSON) {
		t.Fatal("tamper did not change the credential")
	}
	var out, errOut bytes.Buffer
	if code := runIO([]string{"verify", "-"}, bytes.NewReader(tampered), &out, &errOut); code != 1 {
		t.Fatalf("tampered credential: exit %d, want 1", code)
	}
	if !strings.Contains(errOut.String(), "INVALID") || out.Len() != 0 {
		t.Errorf("stdout=%q stderr=%q", out.String(), errOut.String())
	}
}

func TestVerifyRejectsIssuerSwap(t *testing.T) {
	dir := t.TempDir()
	var a, b map[string]any
	if err := json.Unmarshal(issueForTest(t, filepath.Join(dir, "a.key")), &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(issueForTest(t, filepath.Join(dir, "b.key")), &b); err != nil {
		t.Fatal(err)
	}
	a["issuer"] = b["issuer"]
	swapped, _ := json.Marshal(a)
	var out, errOut bytes.Buffer
	if code := runIO([]string{"verify", "-"}, bytes.NewReader(swapped), &out, &errOut); code != 1 {
		t.Fatalf("issuer-swapped credential: exit %d, want 1", code)
	}
}

func TestIssueRejectsUnknownClaimField(t *testing.T) {
	var out, errOut bytes.Buffer
	claim := `{"productId":"04012345678901","carbonKgC02e":48.5}`
	code := runIO([]string{"issue", "--key", filepath.Join(t.TempDir(), "k"), "-"}, strings.NewReader(claim), &out, &errOut)
	if code != 1 || !strings.Contains(errOut.String(), "carbonKgC02e") {
		t.Fatalf("exit %d stderr=%q", code, errOut.String())
	}
}

func TestIssueRejectsTrailingClaimData(t *testing.T) {
	for _, tc := range []struct {
		name      string
		input     string
		wantParse bool
	}{
		{name: "extra JSON value", input: testClaim + ` {"extra":1}`, wantParse: true},
		{name: "garbage", input: testClaim + ` garbage`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			code := runIO([]string{"issue", "--key", filepath.Join(t.TempDir(), "k"), "-"}, strings.NewReader(tc.input), &out, &errOut)
			if code != 1 {
				t.Fatalf("exit %d, want 1 (stdout=%q stderr=%q)", code, out.String(), errOut.String())
			}
			if tc.wantParse && !strings.Contains(errOut.String(), "parse claim") {
				t.Fatalf("stderr=%q, want parse claim", errOut.String())
			}
		})
	}
}

func TestIssueRejectsNullClaim(t *testing.T) {
	var out, errOut bytes.Buffer
	code := runIO([]string{"issue", "--key", filepath.Join(t.TempDir(), "k"), "-"}, strings.NewReader(`null`), &out, &errOut)
	if code != 1 || !strings.Contains(errOut.String(), "parse claim") {
		t.Fatalf("exit %d stderr=%q, want exit 1 with parse claim", code, errOut.String())
	}
}

func TestIssueRejectsMalformedKeyFile(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "issuer.key")
	if err := os.WriteFile(keyPath, []byte("not-hex\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := runIO([]string{"issue", "--key", keyPath, "-"}, strings.NewReader(testClaim), &out, &errOut); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	b, _ := os.ReadFile(keyPath)
	if string(b) != "not-hex\n" {
		t.Error("malformed key file was overwritten")
	}
}

func TestIssueWithExplicitDID(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "issuer.key")
	var out, errOut bytes.Buffer
	if code := runIO([]string{"issue", "--key", keyPath, "--did", "did:web:factory.example", "-"}, strings.NewReader(testClaim), &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	var cred compliance.Credential
	if err := json.Unmarshal(out.Bytes(), &cred); err != nil {
		t.Fatal(err)
	}
	if cred.Issuer != "did:web:factory.example" {
		t.Fatalf("issuer = %q", cred.Issuer)
	}
	priv, err := loadOrCreateKey(keyPath, &errOut)
	if err != nil {
		t.Fatal(err)
	}
	if err := compliance.Verify(&cred, priv.Public().(ed25519.PublicKey)); err != nil {
		t.Fatalf("verify with local key: %v", err)
	}
}

func TestIssueVerifyUsage(t *testing.T) {
	for _, args := range [][]string{{"issue"}, {"verify"}, {"issue", "a", "b"}} {
		var out, errOut bytes.Buffer
		if code := runIO(args, strings.NewReader(""), &out, &errOut); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}

var errReadPastCap = errors.New("test reader read past cap")

type failAfterCapReader struct {
	remaining int
}

func (r *failAfterCapReader) Read(p []byte) (int, error) {
	if r.remaining == 0 {
		return 0, errReadPastCap
	}
	if len(p) > r.remaining {
		p = p[:r.remaining]
	}
	for i := range p {
		p[i] = ' '
	}
	r.remaining -= len(p)
	return len(p), nil
}

func paddedObjectAtCapOffset(offset int) string {
	first := `{}`
	return first + strings.Repeat(" ", maxInputDocumentBytes-len(first)+offset)
}

func TestReadInputNormalSize(t *testing.T) {
	got, err := readInput("-", strings.NewReader(testClaim))
	if err != nil {
		t.Fatalf("normal stdin input should be accepted: %v", err)
	}
	if string(got) != testClaim {
		t.Fatalf("readInput changed normal input: got %q", string(got))
	}
}

func TestReadInputAcceptsExactlyAtCap(t *testing.T) {
	input := paddedObjectAtCapOffset(0)
	if len(input) != maxInputDocumentBytes {
		t.Fatalf("test input should be exactly at cap: got %d, want %d", len(input), maxInputDocumentBytes)
	}
	got, err := readInput("-", strings.NewReader(input))
	if err != nil {
		t.Fatalf("input exactly at cap should be accepted: %v", err)
	}
	if len(got) != maxInputDocumentBytes {
		t.Fatalf("read length = %d, want %d", len(got), maxInputDocumentBytes)
	}
}

func TestReadInputRejectsOneByteOverCap(t *testing.T) {
	reader := &failAfterCapReader{remaining: maxInputDocumentBytes + 1}
	_, err := readInput("-", reader)
	if err == nil {
		t.Fatal("stdin input one byte over cap should be rejected")
	}
	if errors.Is(err, errReadPastCap) {
		t.Fatal("reader was asked for bytes beyond the cap; the cap must stop the read")
	}
	if !strings.Contains(err.Error(), "exceeds maximum size") {
		t.Fatalf("error should state the size limit reason, got %q", err.Error())
	}
}

func TestReadInputRejectsOversizedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oversized.json")
	input := paddedObjectAtCapOffset(1)
	if err := os.WriteFile(path, []byte(input), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := readInput(path, strings.NewReader(""))
	if err == nil {
		t.Fatal("file input one byte over cap should be rejected")
	}
	if !strings.Contains(err.Error(), "exceeds maximum size") {
		t.Fatalf("error should state the size limit reason, got %q", err.Error())
	}
}

func TestVerifyOversizedStdinSurfacesSizeReason(t *testing.T) {
	input := paddedObjectAtCapOffset(1)
	var out, errOut bytes.Buffer
	code := runIO([]string{"verify", "-"}, strings.NewReader(input), &out, &errOut)
	if code != 1 {
		t.Fatalf("oversized credential input: exit %d, want 1", code)
	}
	if !strings.Contains(errOut.String(), "read credential: input exceeds maximum size") {
		t.Fatalf("stderr should surface the size limit reason, got %q", errOut.String())
	}
	if out.Len() != 0 {
		t.Fatalf("stdout should stay empty, got %q", out.String())
	}
}
