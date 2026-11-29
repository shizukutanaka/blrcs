// Package vctmeta — SD-JWT-VC Type Metadata の解決と整合性検証
// (draft-ietf-oauth-sd-jwt-vc §Type Metadata)。
//
// credential の `vct` が https URL の場合、そこから Type Metadata (JSON) を取得し、
// credential の `vct#integrity` claim (W3C Subresource Integrity 形式) で真正性を
// 検証できる。integrity が一致すれば metadata は静的とみなし安全にキャッシュ可能。
//
// 注: JSON Schema 検証 (schema / schema_uri) は本パッケージの対象外
// (zero-dependency 方針のため別途バリデータが必要)。ここでは取得・整合性・
// メタデータ構造の取り出しまでを提供する。
package vctmeta

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/shizukutanaka/blrcs/jsonschema"
)

var (
	ErrNotHTTPS            = errors.New("vctmeta: vct is not an https URL")
	ErrIntegrityFormat     = errors.New("vctmeta: malformed integrity metadata")
	ErrIntegrityMismatch   = errors.New("vctmeta: type metadata integrity mismatch")
	ErrTooLarge            = errors.New("vctmeta: type metadata too large")
	ErrNoSchema            = errors.New("vctmeta: type metadata has no embedded schema")
	ErrExtendsChainTooDeep = errors.New("vctmeta: extends chain exceeds maximum depth")
	ErrExtendsCycle        = errors.New("vctmeta: extends chain contains a cycle")
	// ErrExtendsIntegrityRequired is returned by ResolveChain when an `extends`
	// link is present but `extends#integrity` is absent. Without this binding,
	// each parent node is fetched on trust — a CDN misconfiguration, DNS cache
	// poisoning, or MITM can swap any intermediate node for a different schema or
	// display claims without breaking the leaf's vct#integrity pin. Requiring
	// integrity at every hop closes the chain fully: the credential's
	// vct#integrity pins the leaf; the leaf's extends#integrity pins its parent;
	// and so on back to the root.
	ErrExtendsIntegrityRequired = errors.New("vctmeta: extends link is missing extends#integrity (full chain must be pinned)")
	// ErrVCTMismatch — the fetched metadata's vct claim does not match the requested URL.
	// IETF SD-JWT-VC §5: "the value of the vct claim in the metadata MUST be
	// equal to the VC type identifier URL used to retrieve the metadata."
	// A mismatch means the server served metadata for a different credential type
	// (misconfigured CDN, wrong-object response, or type-confusion attack): the
	// wrong JSON Schema would then be applied to claim validation.
	ErrVCTMismatch = errors.New("vctmeta: metadata vct does not match requested URL")
	// ErrRedirectNotAllowed — the default HTTPFetcher refuses 3xx responses on
	// Type Metadata GETs. The fetched bytes are bound by a `vct#integrity`
	// SRI-style hash that pins the *URL → content* mapping, so a redirect
	// silently breaks the binding (the integrity then guards a different URL
	// than the one used at issuance), and worse, lets a malicious metadata host
	// bounce the verifier into a private/loopback/metadata-IP target — turning
	// metadata resolution into an SSRF primitive. A caller that genuinely needs
	// to follow redirects can pass their own *http.Client to HTTPFetcher.
	ErrRedirectNotAllowed = errors.New("vctmeta: type metadata fetch redirects are not permitted")
	// ErrBlockedTarget is returned when a vct/schema_uri/extends URL resolves
	// (directly, not just via redirect) to a private/loopback/link-local/
	// metadata address. vct is attacker-influenced input in exactly the
	// place this matters: a verifier resolving an untrusted credential's
	// type metadata does so before the credential has been fully evaluated,
	// so "fetch redirects are blocked" alone (see ErrRedirectNotAllowed)
	// does not stop a vct like "https://169.254.169.254/x" from making this
	// process issue a direct request to cloud metadata or an internal
	// service — no redirect is involved in that case.
	ErrBlockedTarget = errors.New("vctmeta: type metadata URL resolves to a non-public address")
)

const (
	maxMetadataBytes = 1 << 20 // 1 MiB
	maxExtendsDepth  = 8       // DoS guard on extends chain depth
)

// TypeMetadata — SD-JWT-VC Type Metadata ドキュメント。
type TypeMetadata struct {
	VCT                string          `json:"vct"`
	Name               string          `json:"name,omitempty"`
	Description        string          `json:"description,omitempty"`
	Extends            string          `json:"extends,omitempty"`
	ExtendsIntegrity   string          `json:"extends#integrity,omitempty"`
	Schema             json.RawMessage `json:"schema,omitempty"`
	SchemaURI          string          `json:"schema_uri,omitempty"`
	SchemaURIIntegrity string          `json:"schema_uri#integrity,omitempty"`
	Raw                []byte          `json:"-"` // 取得した生バイト (再ハッシュ/キャッシュ用)
}

// FetchFunc — URL から生バイトを取得する (HTTP / テスト差し替え)。
type FetchFunc func(ctx context.Context, url string) ([]byte, error)

// HTTPFetcher — https GET で Type Metadata を取得する FetchFunc。client が nil なら
// 10s タイムアウトの SSRF-resistant 既定クライアント (3xx 拒否) を使う。
// 呼び出し側が独自 *http.Client を渡した場合、その挙動 (redirect ポリシー含む) を尊重する。
func HTTPFetcher(client *http.Client) FetchFunc {
	if client == nil {
		client = &http.Client{
			Timeout: 10 * time.Second,
			// Refuse 3xx so a malicious metadata host cannot bounce the fetch into
			// a private/loopback target (SSRF), and so the vct#integrity SRI hash
			// keeps binding the requested URL to the fetched bytes — a redirect
			// would let the integrity hash guard a different URL than was issued.
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return ErrRedirectNotAllowed
			},
			// Transport's DialContext resolves the host once and validates the
			// IP before connecting (see safeDialContext), so a vct/schema_uri/
			// extends URL that points directly at a private/loopback/metadata
			// address is blocked on the initial request — CheckRedirect above
			// only stops a *redirect* from pivoting there, a different vector.
			Transport: &http.Transport{DialContext: safeDialContext},
		}
	}
	return func(ctx context.Context, url string) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("vctmeta: GET %s: status %d", url, resp.StatusCode)
		}
		return io.ReadAll(io.LimitReader(resp.Body, maxMetadataBytes+1))
	}
}

// isBlockedIP reports whether ip is a non-public address type metadata
// resolution must never be allowed to reach (mirrors didresolver.isBlockedIP
// and webhook.isBlockedIP's threat model — all three defend against SSRF via
// attacker-influenced outbound-URL resolution). Covers loopback, RFC 1918
// private, link-local (incl. the 169.254.169.254 cloud-metadata endpoint), the
// unspecified address, multicast, and special-purpose ranges not flagged by
// net.IP.IsPrivate: RFC 6598 carrier-grade-NAT / shared space, RFC 2544
// benchmarking space, RFC 5737 documentation space, RFC 6890 IANA
// special-purpose space, reserved IPv4 space, and RFC 3849 IPv6 documentation
// space.
func isBlockedIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip.IsMulticast() {
		return true // IPv4 224.0.0.0/4 and IPv6 ff00::/8 multicast (RFC 5771 / RFC 4291)
	}
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 100 && ip4[1]&0xc0 == 64 {
			return true // 100.64.0.0/10 (RFC 6598)
		}
		if ip4[0] == 198 && ip4[1]&0xfe == 18 {
			return true // 198.18.0.0/15 benchmarking (RFC 2544)
		}
		if ip4[0] == 192 && ip4[1] == 0 && ip4[2] == 0 {
			return true // 192.0.0.0/24 IANA special-purpose (RFC 6890)
		}
		if ip4[0] == 192 && ip4[1] == 0 && ip4[2] == 2 ||
			ip4[0] == 198 && ip4[1] == 51 && ip4[2] == 100 ||
			ip4[0] == 203 && ip4[1] == 0 && ip4[2] == 113 {
			return true // RFC 5737 documentation / TEST-NET ranges
		}
		if ip4[0]&0xf0 == 240 {
			return true // 240.0.0.0/4 reserved, including 255.255.255.255
		}
		return false
	}
	if ip16 := ip.To16(); ip16 != nil &&
		ip16[0] == 0x20 && ip16[1] == 0x01 && ip16[2] == 0x0d && ip16[3] == 0xb8 {
		return true // 2001:db8::/32 documentation (RFC 3849)
	}
	return false
}

// safeDialContext resolves the host once and connects only to a validated
// public IP, so the address the policy checked is the address actually
// dialed (defeats DNS rebinding). Used as the default HTTPFetcher client's
// Transport.DialContext; a caller-supplied *http.Client bypasses this
// entirely (documented: "the caller is in charge" of that client's policy).
func safeDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBlockedTarget, err)
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve %s: %v", ErrBlockedTarget, host, err)
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	var lastErr error
	for _, ip := range ips {
		if isBlockedIP(ip) {
			lastErr = fmt.Errorf("%w: %s resolves to non-public %s", ErrBlockedTarget, host, ip)
			continue
		}
		conn, derr := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if derr == nil {
			return conn, nil
		}
		lastErr = derr
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("%w: %s has no allowed address", ErrBlockedTarget, host)
	}
	return nil, lastErr
}

// VerifyIntegrity — data が integrity (W3C SRI: "sha256-<base64std>") に一致するか検証。
func VerifyIntegrity(data []byte, integrity string) error {
	alg, b64, found := strings.Cut(integrity, "-")
	if !found || alg != "sha256" || b64 == "" {
		return ErrIntegrityFormat
	}
	want, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return ErrIntegrityFormat
	}
	sum := sha256.Sum256(data)
	if subtle.ConstantTimeCompare(sum[:], want) != 1 {
		return ErrIntegrityMismatch
	}
	return nil
}

// Integrity — data に対する SRI 整合性文字列 ("sha256-<base64std>") を生成する。
// Type Metadata 発行者が vct#integrity 値を計算するのに使う。
func Integrity(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
}

// Resolve — vct (https URL) から Type Metadata を取得する。
//
// expectedIntegrity が非空なら取得バイトを検証する (credential の vct#integrity を渡す)。
// fetch は呼び出し側が注入 (本番は HTTPFetcher、テストはインメモリ)。
func Resolve(ctx context.Context, vct, expectedIntegrity string, fetch FetchFunc) (*TypeMetadata, error) {
	if !strings.HasPrefix(vct, "https://") {
		return nil, ErrNotHTTPS
	}
	data, err := fetch(ctx, vct)
	if err != nil {
		return nil, err
	}
	if len(data) > maxMetadataBytes {
		return nil, ErrTooLarge
	}
	if expectedIntegrity != "" {
		if err := VerifyIntegrity(data, expectedIntegrity); err != nil {
			return nil, err
		}
	}
	var tm TypeMetadata
	if err := json.Unmarshal(data, &tm); err != nil {
		return nil, fmt.Errorf("vctmeta: parse: %w", err)
	}
	// IETF SD-JWT-VC §5: the metadata document's vct claim MUST equal the URL
	// used to retrieve it. Without this check a misconfigured or hostile server
	// could return metadata for type B when fetched as type A, applying the wrong
	// JSON Schema to credential claim validation (type-confusion attack).
	if tm.VCT != vct {
		return nil, fmt.Errorf("%w: got %q, want %q", ErrVCTMismatch, tm.VCT, vct)
	}
	tm.Raw = data
	return &tm, nil
}

// HasSchema reports whether the Type Metadata carries an embedded `schema`.
func (tm *TypeMetadata) HasSchema() bool { return len(tm.Schema) > 0 }

// ValidateClaims validates a decoded SD-JWT-VC claim set against the Type
// Metadata's embedded `schema` (draft-ietf-oauth-sd-jwt-vc §Type Metadata).
//
// claims is the verified claim set (e.g. compliance.VerifiedClaims.Claims, a
// map[string]any). Reserved SD-JWT claims that the verifier already strips
// (`_sd`, `cnf`, …) are not the schema's concern. Returns ErrNoSchema when no
// embedded schema is present (callers that require one should check HasSchema).
//
// Note: only the embedded `schema` is validated here. `schema_uri` is a remote
// reference; fetch it with the resolver and pass it to ValidateClaimsWithSchema.
func (tm *TypeMetadata) ValidateClaims(claims map[string]any) error {
	if !tm.HasSchema() {
		return ErrNoSchema
	}
	return ValidateClaimsWithSchema(tm.Schema, claims)
}

// ValidateClaimsWithSchema validates a claim set against a JSON Schema document.
func ValidateClaimsWithSchema(schema json.RawMessage, claims map[string]any) error {
	s, err := jsonschema.Compile(schema)
	if err != nil {
		return fmt.Errorf("vctmeta: compile schema: %w", err)
	}
	return s.Validate(claims)
}

// ResolveSchema returns the JSON Schema document for this Type Metadata,
// preferring the embedded `schema` and otherwise fetching `schema_uri`.
//
// When `schema_uri` is used it MUST be an https URL; if `schema_uri#integrity`
// is present the fetched bytes are verified against it (W3C SRI) before use, so
// the schema can be trusted and cached. Returns ErrNoSchema when neither a
// `schema` nor a `schema_uri` is present.
func (tm *TypeMetadata) ResolveSchema(ctx context.Context, fetch FetchFunc) (json.RawMessage, error) {
	if tm.HasSchema() {
		return tm.Schema, nil
	}
	if tm.SchemaURI == "" {
		return nil, ErrNoSchema
	}
	if !strings.HasPrefix(tm.SchemaURI, "https://") {
		return nil, ErrNotHTTPS
	}
	data, err := fetch(ctx, tm.SchemaURI)
	if err != nil {
		return nil, err
	}
	if len(data) > maxMetadataBytes {
		return nil, ErrTooLarge
	}
	if tm.SchemaURIIntegrity != "" {
		if err := VerifyIntegrity(data, tm.SchemaURIIntegrity); err != nil {
			return nil, err
		}
	}
	return json.RawMessage(data), nil
}

// ResolveAndValidate resolves the schema (embedded or via `schema_uri`) and
// validates the claim set against it. It is the one-call path for verifiers that
// hold Type Metadata and a verified claim set.
func (tm *TypeMetadata) ResolveAndValidate(ctx context.Context, claims map[string]any, fetch FetchFunc) error {
	schema, err := tm.ResolveSchema(ctx, fetch)
	if err != nil {
		return err
	}
	return ValidateClaimsWithSchema(schema, claims)
}

// ResolveChain follows the `extends` links of a Type Metadata document and
// returns the full inheritance chain from the root (most-base type) to the
// leaf (the type requested by vct), in that order.
//
// Guards:
//   - ErrExtendsChainTooDeep if the chain exceeds maxExtendsDepth (DoS defense)
//   - ErrExtendsCycle if a URL appears twice (cycle detection)
//   - ErrNotHTTPS if any link in the chain is a non-https URL
//   - ErrTooLarge, ErrIntegrityMismatch from each Resolve call
//
// If vct has no `extends` the result is a single-element slice.
func ResolveChain(ctx context.Context, vct, expectedIntegrity string, fetch FetchFunc) ([]TypeMetadata, error) {
	seen := make(map[string]struct{})
	var chain []TypeMetadata
	cur, curIntegrity := vct, expectedIntegrity

	for {
		if len(chain) >= maxExtendsDepth {
			return nil, ErrExtendsChainTooDeep
		}
		if _, dup := seen[cur]; dup {
			return nil, ErrExtendsCycle
		}
		seen[cur] = struct{}{}

		tm, err := Resolve(ctx, cur, curIntegrity, fetch)
		if err != nil {
			return nil, err
		}
		chain = append(chain, *tm)

		if tm.Extends == "" {
			break
		}
		// Require an integrity hash on every extends hop. Without it the parent
		// node is fetched without cryptographic verification — the leaf's
		// vct#integrity would only protect the leaf, not the full chain.
		if tm.ExtendsIntegrity == "" {
			return nil, fmt.Errorf("%w: node %q extends %q without integrity binding",
				ErrExtendsIntegrityRequired, tm.VCT, tm.Extends)
		}
		cur, curIntegrity = tm.Extends, tm.ExtendsIntegrity
	}

	// Reverse so index 0 is the most-base (root) type.
	for i, j := 0, len(chain)-1; i < j; i, j = i+1, j-1 {
		chain[i], chain[j] = chain[j], chain[i]
	}
	return chain, nil
}
