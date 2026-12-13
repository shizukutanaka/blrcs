# BLRCS FEATURE-MAP

この地図は、曖昧な報告から実装箇所と再現手順へ辿り着くための索引である。対象は `ac99d5dc9f827cb3fb5dea510ab0f4e5fc14b047`（この地図追加直前の `origin/main`）のコード。識別子はこのツリー内で grep 確認したものだけを載せる。

値の区別:

- **実測**: 2026-12-14 にこの clone から build して実行した値。Go は `go1.27.4 linux/amd64`、OS は linux/amd64、4 CPU。
- **設計上の値**: 現行コードに書かれた既定値・上限。実行時環境で上書きできるものは、その旨も書く。
- **未確認**: 実ブラウザ・実 wallet・外部ネットワークが必要で、この作業では実行していないもの。

## 1. 機能一覧

### 1.1 実行ファイル・CLI

| 機能 | 到達方法 | 識別子 | 備考 |
|---|---|---|---|
| 自己診断 | `blrcs doctor [--json] [--timeout N]` | `cmdDoctor`, `doctor.Run`, `doctor.DefaultChecks` | 設計上の timeout は 30 秒。実測では 16/16 pass、内部合計 16.5 ms、プロセス wall time 30 ms。 |
| DPP 発行 | `blrcs issue [--key FILE] [--did DID] [--valid-days N] <claim.json\|->` | `cmdIssue`, `loadOrCreateKey`, `compliance.NewIssuerFromKey`, `Issuer.Issue` | `--key` 既定 `issuer.key`（無ければ mode 0600 で生成）、`--valid-days` 既定 3650、`0` は期限なし。DID 省略時は鍵から `did:key` を作る。未知 JSON field と trailing JSON を拒否する。 |
| DPP 検証 | `blrcs verify [--timeout N] <credential.json\|->` | `cmdVerify`, `didresolver.New().ResolveAll`, `compliance.Verify` | `did:key` はオフライン、`did:web` は DID 解決を行う。設計上の timeout は 10 秒。 |
| 版表示 | `blrcs version` | `version` | 現行値は `1.0.0`。 |
| shell completion | `blrcs completion <bash\|zsh\|fish>` | `cmdCompletion` | completion 文字列を stdout へ出す。 |
| MCP stdio server | `blrcs-mcp` | `mcp.NewServer`, `mcp.NewServerWithStorage`, `Server.Serve` | `BLRCS_DATA_DIR` 未設定なら揮発、設定時は永続。`BLRCS_ENCRYPTION_KEY` は 32 byte を hex 64 文字で指定。 |
| MCP HTTP daemon | `blrcs-mcpd` | `mcp.NewHTTPHandler`, `httpmw.Default` | `BLRCS_LISTEN` 既定 `:8080`。Bearer auth、rate limit、TLS、VCI、VP、trust anchor、diag は環境変数を設定した時だけ有効。 |
| ブラウザ demo | `blrcs-demo` → `http://localhost:8090/demo` | `dcapi.DemoHandler` | Safari 26 / Chrome 141 と wallet が必要な E2E は**未確認**。`BLRCS_DEMO_LISTEN` で listen 変更。 |

### 1.2 MCP ツール

到達方法は全て JSON-RPC `tools/call`（stdio は `blrcs-mcp`、HTTP は `POST /mcp`）で、`params.name` に表のツール名を入れる。実装は `mcp/mcp.go` の `Server.dispatch` から辿れる。37 個あることを `toolDefs()` で確認した。

| ツール | 実装識別子 | 機能と備考 |
|---|---|---|
| `issue_passport` | `toolIssuePassport` | EU DPP を発行。`issuerId`,`productId` 必須。`validForDays` 省略/0 は 365 日。status list index を埋め込む。 |
| `issue_battery_passport` | `toolIssueBatteryPassport` | EU Battery Passport を発行。EV/2 kWh 超 industrial では `dueDiligenceReportUrl` が必要。 |
| `verify_passport` | `toolVerifyPassport` | credential JSON と base64 Ed25519 公開鍵で署名・期限を検証。 |
| `attest_range` | `toolAttestRange` | センサー値が範囲内であることを値非開示で証明。 |
| `verify_range` | `toolVerifyRange` | range proof を attester 公開鍵で検証。 |
| `register_scitt` | `toolRegisterSCITT` | 署名 statement を transparency ledger に登録し receipt を返す。 |
| `get_scitt_receipt` | `toolGetSCITTReceipt` | leaf index から statement と receipt を取得。 |
| `ledger_checkpoint` | `toolCheckpoint` | 署名済み tree head を返す。 |
| `search_passports` | `toolSearchPassports` | subject / issuer の二次 index で ledger を検索。 |
| `build_dpp_bundle` | `toolBuildDPPBundle` | オフライン検証用の自己完結 DPP bundle を作る。 |
| `anchor_dpp_bundle` | `toolAnchorDPPBundle` | bundle に archive timestamp を付与・更新。 |
| `verify_dpp_bundle` | `toolVerifyDPPBundle` | bundle を network 無しで検証。 |
| `issue_sdjwt` | `toolIssueSDJWT` | SD-JWT VC を発行。選択開示 claim、holder binding、status を扱う。 |
| `verify_sdjwt` | `toolVerifySDJWT` | SD-JWT VC を署名・期限・KB-JWT込みで検証。 |
| `verify_passport_by_did` | `toolVerifyPassportByDID` | issuer DID から鍵を解決して DPP を検証。trust anchor 設定時は制限される。 |
| `verify_sdjwt_by_did` | `toolVerifySDJWTByDID` | issuer DID から鍵を解決して SD-JWT を検証。 |
| `create_did_webvh` | `toolCreateDIDWebVH` | did:webvh genesis log entry を作成。pre-rotation、witness、portable、watchers を扱う。 |
| `update_did_webvh` | `toolUpdateDIDWebVH` | did:webvh log に更新・鍵ローテーション・失効・移転 entry を追加。 |
| `verify_did_webvh_log` | `toolVerifyDIDWebVHLog` | did:webvh log 全体を検証し DID document を解決。 |
| `sign_witness_proof` | `toolSignWitnessProof` | did:webvh witness の Data Integrity proof を発行。 |
| `resolve_vct_metadata` | `toolResolveVCTMetadata` | SD-JWT-VC `vct` から Type Metadata を解決。 |
| `validate_claims_against_vct` | `toolValidateClaimsAgainstVCT` | Type Metadata の JSON Schema で claims を検証。 |
| `check_revocation` | `toolCheckRevocation` | W3C Bitstring Status List token と index で失効 bit を確認。 |
| `revoke_passport` | `toolRevokePassport` | status list index を失効状態にする。冪等。 |
| `get_revocation_list` | `toolGetRevocationList` | 現在の署名済み status list token と issuer key を返す。 |
| `get_server_capabilities` | `toolServerCapabilities` | VCI/VP/永続化など、実際に有効な機能を返す。 |
| `create_credential_offer` | `toolCreateCredentialOffer` | OpenID4VCI pre-authorized offer を発行。`RegisterVCIIssuer` が必要。 |
| `issue_mdoc` | `toolIssueMdoc` | ISO 18013-5 mdoc/mDL（IssuerSigned + MSO）を発行。 |
| `verify_mdoc` | `toolVerifyMdoc` | mdoc の IssuerSigned/MSO 署名を検証。 |
| `build_gs1_link` | `toolBuildGS1Link` | domain + GTIN(+serial/batch) から GS1 Digital Link URI を作る。 |
| `parse_gs1_link` | `toolParseGS1Link` | GS1 Digital Link URI を domain/GTIN/serial/batch に分解。 |
| `build_gs1_linkset` | `toolBuildGS1Linkset` | RFC 9264 `application/linkset+json` を構築。 |
| `parse_gs1_linkset` | `toolParseGS1Linkset` | linkset JSON を anchor と link map に分解。 |
| `resolve_did` | `toolResolveDID` | `did:web` / `did:webvh` / `did:key` / `did:jwk` を公開鍵へ解決。 |
| `discover_did_services` | `toolDiscoverDIDServices` | DID Document の service endpoint を列挙。 |
| `create_presentation_request` | `toolCreatePresentationRequest` | OpenID4VP authorization request を発行。`RegisterVPVerifier` が必要。 |
| `get_presentation_result` | `toolGetPresentationResult` | state で提示結果を poll。未応答は `{"status":"pending"}`。 |

状態を変え成功した呼出は SCITT ledger に自動監査記録される。対象は `auditableTool` に列挙された 12 ツール: `issue_passport`, `issue_battery_passport`, `attest_range`, `register_scitt`, `issue_sdjwt`, `revoke_passport`, `create_credential_offer`, `issue_mdoc`, `create_presentation_request`, `create_did_webvh`, `update_did_webvh`, `sign_witness_proof`。

### 1.3 HTTP エンドポイント

| 機能 | 到達方法 | 識別子 | 備考 |
|---|---|---|---|
| MCP JSON-RPC / SSE / session close | `POST /mcp`, `GET /mcp`, `DELETE /mcp` | `mcp.NewHTTPHandler` | daemon 常時。`Mcp-Session-Id` header で session を管理。 |
| liveness | `GET /healthz` | `healthprobe.New`, `Probe.Liveness` | 実測 200。 |
| readiness | `GET /readyz` | `Probe.Readiness` | 実測 200。ledger/storage を確認。 |
| Prometheus metrics | `GET /metrics` | `metrics.NewExporter` | 実測 200。 |
| 機能検出 | `GET /.well-known/blrcs-capabilities.json` | `Server.CapabilitiesSnapshot`, `capability.Snapshot` | 実測 200。env 未設定では `protocol.openid4vci=false`, `protocol.openid4vp=false` だった。 |
| privacy manifest | `GET /.well-known/privacy.json` | `privacy.BLRCSDefaultManifest` | 実測 200。 |
| 診断 snapshot | `GET /diag/snapshot.json`, `GET /diag/snapshot.txt` | `diag.NewGenerator`, `Generator.Handler` | `BLRCS_DIAG=1` の時だけ。runtime internals を出すため既定 off。 |
| VCI metadata | `GET /.well-known/openid-credential-issuer` | `openid4vci.Issuer.Handler`, `Issuer.Metadata` | `BLRCS_VCI_URL` 設定時だけ。実 wallet との E2E は**未確認**。 |
| VCI JWKS | `GET /.well-known/jwks.json` | `Issuer.JWKS` | 同上。 |
| VCI token | `POST /token` | `Issuer.handleToken`, `Issuer.ExchangeCodeWithTxCode` | 同上。 |
| VCI nonce | `POST /nonce` | `Issuer.handleNonce`, `Issuer.IssueNonce` | 同上。 |
| VCI credential | `POST /credential` | `Issuer.handleCredential`, `Issuer.IssueCredentialWithProof` | 同上。batch は `IssueBatchWithProofs`。 |
| VCI notification | `POST /notification` | `Issuer.handleNotification`, `Issuer.HandleNotification` | 同上。 |
| VCI PAR | `POST /par` | `Issuer.handlePAR`, `Issuer.PushAuthorizationRequest` | 同上。 |
| VP request 生成 | `POST /openid4vp/authorize` | `openid4vp.Verifier.AuthorizeHandler` | `BLRCS_VP_CLIENT_ID` 設定時だけ。実 wallet E2E は**未確認**。 |
| VP callback | `POST /openid4vp/callback` | `openid4vp.Verifier.CallbackHandler` | 同上。 |
| DC-API demo page | `GET /demo` | `dcapi.DemoHandler` | `blrcs-demo`。実ブラウザ操作は**未確認**。 |
| DC-API demo authorize | `POST /demo/authorize` | `dcapi.DemoHandler` | 同上。 |
| DC-API demo callback | `POST /demo/callback` | `dcapi.DemoHandler` | 同上。 |

### 1.4 Go library の公開機能

UI が無い library 機能は、公開入口のモジュール・関数を識別子として使う。

| 機能 | 入口・識別子 | 備考 |
|---|---|---|
| W3C VC DPP 発行/検証 | `compliance.NewIssuer`, `Issuer.Issue`, `Issuer.IssueWithStatus`, `compliance.Verify`, `compliance.VerifyAt` | 既定 proof は `DataIntegrityProof` / `eddsa-jcs-2022`。`Issuer.LegacyProofSuite` で旧 suite を選べる。 |
| Battery Passport | `compliance.BatteryPassportClaim`, `Issuer.IssueBatteryPassport`, `Issuer.IssueBatteryPassportWithStatus` | Reg 2023/1542 Annex XIII 向け。 |
| SD-JWT VC 発行 | `Issuer.IssueSDJWTVC`, `Issuer.IssueSDJWTVCBound`, `Issuer.IssueSDJWTVCStatus` | 選択開示、holder binding、status reference。ES256 用は `NewES256Issuer`。 |
| SD-JWT VC 検証/提示 | `compliance.VerifySDJWT`, `VerifySDJWTAt`, `VerifySDJWTWithBinding`, `Present`, `PresentPaths`, `PresentPathsWithKeyBinding` | `PresentPaths` はネスト・配列要素を path で開示。 |
| ESPR 3-tier access | `compliance.NewTieredClaims`, `TieredClaims.Set`, `TieredClaims.SplitForSDJWT`, `Issuer.IssueSDJWTTiered` | `public` / `restricted` / `authority`。未知 tier は `authority` へ倒す。 |
| sensor range proof | `compliance.NewSensorAttester`, `Commit`, `SensorAttester.Attest`, `VerifyRange` | 値自体ではなく範囲内であることを示す。 |
| GS1 Digital Link | `compliance.BuildDLURI`, `ParseDLURI`, `ComputeGTINCheckDigit` | GTIN は 8/12/13/14 桁入力を 14 桁へ正規化。 |
| GS1 Linkset | `compliance.NewLinkset`, `Linkset.Add`, `ParseLinkset` | DPP discovery 用の RFC 9264 linkset。 |
| SCITT transparency log | `scitt.NewLedger`, `NewLedgerWithStorage`, `SignStatement`, `Ledger.Register`, `VerifyReceipt`, `Ledger.SignedCheckpoint`, `VerifyCheckpoint`, `Ledger.FindBySubject`, `Ledger.FindByIssuer` | Merkle inclusion proof。COSE receipt は `IssueCOSEReceipt`, `VerifyCOSEReceipt`。 |
| offline DPP bundle | `bundle.Build`, `Bundle.Anchor`, `Bundle.Renew`, `bundle.Parse`, `bundle.Verify` | bundle format version は `blrcs-dpp-bundle/1`。 |
| revocation/status list | `revocation.NewBitstringStatusList`, `BitstringStatusList.SetStatus`, `IssueToken`, `VerifyStatusListToken`, `NewIndexAllocator`, `compliance.CheckRevokedToken` | index は privacy のためランダム割当可能。 |
| DID 解決と trust anchor | `didresolver.New`, `Resolver.ResolveAll`, `NewTrustAnchor`, `ResolveAndVerify` | `did:web`, `did:key`, `did:jwk`, `did:webvh`。 |
| algorithm-tagged key resolution | `Resolver.ResolveAllKeys`, `didresolver.PublicKey`, `AlgEdDSA`, `AlgES256` | Ed25519 と P-256 を型を混同しない形で返す。 |
| issuer trust list | `didresolver.SignTrustList`, `VerifyTrustList`, `TrustList.ToTrustAnchor`, `NewTrustListVerifier` | authority 署名・期限・monotonic version 付きの issuer allowlist。revoked/suspended は trust anchor に入らない。 |
| did:webvh | `didwebvh.Create`, `didwebvh.Update`, `didwebvh.Verify`, `VerifyWithWitnesses`, `SignWitnessProof` | SCID、hash chain、pre-rotation、witness threshold、portability。 |
| SD-JWT-VC Type Metadata | `vctmeta.Resolve`, `ResolveChain`, `TypeMetadata.ValidateClaims`, `ValidateClaimsWithSchema` | integrity pin は SRI 形式。 |
| JSON Schema subset | `jsonschema.Compile`, `Schema.Validate` | draft 2020-12 subset。 |
| ISO mdoc/mDL | `mdoc.Issue`, `mdoc.Verify`, `Present`, `SignDeviceAuth`, `VerifyDeviceAuth`, `VerifyDocument`, `VerifyChain` | CBOR/COSE_Sign1、device binding、X.509 chain。 |
| OpenID4VCI issuer | `openid4vci.NewIssuer`, `RegisterConfiguration`, `CreateOfferWithOptions`, `ExchangeCodeWithTxCode`, `IssueCredentialWithProof`, `IssueBatchWithProofs`, `IssueNonce`, `Handler` | pre-authorized / authorization code / PAR / PKCE / nonce / notification。 |
| OpenID4VCI wallet client | `openid4vci.NewWalletClient`, `WalletClient.FetchCredential`, `FetchMetadata`, `FetchJWKS` | wallet 側の参照実装。 |
| OpenID4VP verifier | `openid4vp.NewVerifier`, `CreateRequest`, `CreateRequestDCQL`, `ProcessResponse`, `AuthorizeHandler`, `CallbackHandler` | key binding 既定必須、state は one-time consume。 |
| OpenID4VP request_uri | `Verifier.CreateRequestByRef`, `CreateRequestDCQLByRef`, `Verifier.RequestHandler` | large/signed request を reference 経由で配る。 |
| DCQL trusted_authorities / client_id | `TrustedAuthorityChecker`, `AuthorityTypeAKI`, `ValidateClientID` | trusted authority 未評価なら fail-closed。client id prefix を入口検証。 |
| mock wallet / offer URL | `openid4vp.NewMockWallet`, `MockWallet.Present`, `BuildCredentialOfferURL` | テスト・demo 用 wallet 側参照実装。 |
| DCQL | `DCQLQuery.Validate`, `DCQLFromPresentationDefinition`, `MarshalDCQL`, `ParseDCQL` | OpenID4VP 1.0 の照会言語。 |
| JAR / response encryption | `openid4vp.VerifyRequestObject`, `Verifier.DecryptResponse`, `EncryptAuthorizationResponse` | request object 署名と ECDH-ES+A128GCM response。 |
| Digital Credentials API | `dcapi.BuildForVerifier`, `BuildForVerifierDCQL`, `DetectUserAgent`, `DemoHandler` | browser 側 API 呼出し payload を作る。 |
| CAS/provenance | `cas.NewMemoryStore`, `ComputeHash`, `GetVerified`, `NewProvenance` | SHA-256 content addressing と external ID 対応付け。 |
| 永続化と暗号化 | `storage.NewMemoryStorage`, `NewFileStorage`, `NewEncryptedStorage`, `atrest.NewCipher`, `atrest.GenerateKey` | statement log を AES-256-GCM envelope で暗号化。 |
| CBOR/COSE/JWE/multiformats | `cbor.Marshal`, `cbor.Unmarshal`, `cbor.Sign1`, `cbor.Sign1ES256`, `jwe.Encrypt`, `jwe.Decrypt`, `multiformats.EncodeEd25519Multikey`, `CanonicalizeJSON` | 下位の encoding/crypto primitive。 |
| conformance vectors | `conformance.ReferenceSuite`, `RunSuite`, `ExportJSON` | 第三者実装との比較用 vector。 |
| 設定と機能検出 | `config.Default`, `FromEnv`, `FromJSON`, `Config.Validate`, `capability.New`, `CapabilitySet.Snapshot` | `config` の default と daemon 実効値が違うものは §3 に書く。 |
| privacy manifest/access tracking | `privacy.BLRCSDefaultManifest`, `Record`, `NewGuard` | GDPR Art.30 相当の宣言とデータアクセス記録。 |
| 観測性 | `doctor.DefaultChecks`, `telemetry.New`, `metrics.NewExporter`, `healthprobe.New`, `diag.NewGenerator` | 診断・metrics・probe・snapshot。 |
| HTTP hardening | `httpmw.Default`, `Recovery`, `MaxBodyBytes`, `NewRateLimiter`, `tlsharden.HardenedServer`, `tlsharden.Modern` | panic recovery、request id、security headers、access log、rate limit、TLS。 |
| webhook | `webhook.NewBus`, `SubscribeSecure`, `Bus.Publish`, `VerifyRequest` | HMAC-SHA256、timestamp、retry、SSRF guard。 |
| 型付き primitive / error | `types.NewDID`, `NewGTIN`, `NewCountryCode`, `NewCarbonFootprint`, `NewPercent`, `errkit.E`, `errkit.CodeOf` | 不正状態を生成時に拒否する値型と公開エラー。 |
| panic recovery helper | `recovery.Wrap`, `recovery.Go`, `recovery.Safe` | HTTP handler と goroutine の panic を計測付きで回収。 |

## 2. 核の流れ（最初の成功まで）

### 2.1 CLI: ローカル鍵で DPP を発行し、オフライン検証する（実測）

前提: build 済み `blrcs` binary があること。binary の install/build は操作数に入れない。入力 JSON は README と同じ値を使った。

| # | 操作 | 識別子 | 実測結果 |
|---|---|---|---|
| 1 | `claim.json` を作る | `compliance.PassportClaim` の JSON | 138 byte。 |
| 2 | `blrcs issue claim.json > passport.json` | `cmdIssue` | 111 ms。`issuer.key`（65 byte, mode 0600）と `passport.json`（1012 byte）ができた。 |
| 3 | `blrcs verify passport.json` | `cmdVerify` | 15 ms。stdout は `VALID: 04012345678901 issued by did:key:...`。 |

**合計: 3 操作**。発行と検証だけなら 2 コマンドだが、初回成功には入力ファイル作成が必要なので 3 と数えた。`did:key` だったため検証に network は要らなかった。

### 2.2 CLI: 自己診断（実測）

| # | 操作 | 実測結果 |
|---|---|---|
| 1 | `blrcs doctor` | 16/16 passed。内部合計 16.5 ms、プロセス wall time 30 ms。 |

`doctor.DefaultChecks` は 16 件: `crypto.ed25519.keygen`, `compliance.IssueDPP`, `compliance.VerifyDPP`, `compliance.TamperDetection`, `compliance.SDJWTRoundTrip`, `compliance.SDJWTSelectiveDisclosure`, `compliance.RangeProof`, `compliance.GS1DigitalLink`, `compliance.BatteryPassport`, `scitt.RegisterAndVerify`, `scitt.InclusionProofGrowth`, `revocation.SignedListRoundTrip`, `revocation.BitstringStatusList`, `mdoc.DeviceAuthRoundTrip`, `storage.MemoryRoundTrip`, `telemetry.SnapshotEmpty`。

### 2.3 MCP stdio: agent が最初の DPP を発行する（実測）

前提: build 済み `blrcs-mcp` があること。揮発モードで起動し、改行区切り JSON-RPC を stdin へ送った。

| # | 操作 | 識別子 | 実測結果 |
|---|---|---|---|
| 1 | `initialize` | MCP protocol `2024-11-05` | server info `blrcs-mcp` / `1.0.0` が返った。 |
| 2 | `tools/call` で `issue_passport` | `toolIssuePassport` | `isError:false`。`DigitalProductPassport` credential、`credentialStatus`、`eddsa-jcs-2022` proof が返った。 |

**合計: 2 JSON-RPC 操作**。プロセス起動から 2 応答完了まで 103 ms。デモ issuer は `did:web:localhost/mcp-issuer`。この流れは発行までであり、DID 解決を伴う検証は含まない。

### 2.4 HTTP daemon: 起動確認（実測）

| # | 操作 | 実測結果 |
|---|---|---|
| 1 | `BLRCS_LISTEN=127.0.0.1:18090 blrcs-mcpd` | `persist=false tls=false`, `ledger_size=0` で起動。 |
| 2 | `GET /healthz`, `/readyz`, `/metrics`, `/.well-known/blrcs-capabilities.json`, `/.well-known/privacy.json` | 全て HTTP 200。capabilities は `protocol.openid4vci=false`, `protocol.openid4vp=false`。 |

### 2.5 ブラウザ + wallet E2E（未確認）

`blrcs-demo` の `/demo` → `/demo/authorize` → `/demo/callback` の設計上の流れは `dcapi.DemoHandler` にあるが、Safari 26 / Chrome 141 と実 wallet が必要なため、この作業では操作数を実測していない。**未確認**。

## 3. 上限と定数

「設計上の値」はコード中の定数・既定値。特に断りがない限り、この作業で限界入力を送って再測定したものではない。

### 3.1 credential・入力値

| 項目 | 設計上の値 | 識別子 | 備考 |
|---|---:|---|---|
| CLI `issue --valid-days` | 3650 日 | `cmdIssue` | `0` は期限なし。MCP の既定とは違う。 |
| MCP `validForDays` | 365 日 | `toolIssuePassport`, `toolIssueBatteryPassport`, `toolIssueMdoc`, `toolIssueSDJWT` | 省略/0 で 365 日。 |
| DPP `recyclability` | 0.0–1.0 | `compliance.PassportClaim`, `toolIssuePassport` | MCP は範囲外を拒否。 |
| `carbonKgCO2e` | 非負 | `toolIssuePassport` | `types.NewCarbonFootprint` はさらに finite で `1e12` 以下を要求。 |
| GTIN | 8/12/13/14 桁 → 14 桁正規化 | `types.NewGTIN` | Mod-10 check digit 検証。 |
| CountryCode | alpha-2 | `types.NewCountryCode` | 大文字化するが `validCountries` は主要国の限定的リストであり、ISO 全件ではない。 |
| disclosure nesting | 32 段 | `maxDisclosureDepth` | SD-JWT selective disclosure。 |
| SD-JWT clock skew | 60 秒 | `defaultLeeway`, `VerifySDJWTWithBinding` | `VerifyOptions.Leeway` で上書き可。今回は限界再測定なし。 |
| SD-JWT segments | 256 | `maxSDJWTSegments` | `~` 区切り数の上限。超過は `ErrSDJWTTooManyDisclosures`。 |
| mdoc salt | 16 byte | `randomLen` | ISO 要件の下限に一致。 |

### 3.2 transparency log / revocation

| 項目 | 設計上の値 | 識別子 | 備考 |
|---|---:|---|---|
| SCITT statement payload | 1 MiB | `maxStatementPayloadBytes` | 超過は `ErrPayloadTooLarge`。 |
| status list 最小 | 131,072 bit（16 KiB） | `revocation.MinBitstringSize` | 小さい指定は切り上げ。 |
| status list 最大 | 536,870,912 bit（64 MiB） | `maxBitstringBits` | 超過なら `NewBitstringStatusList` は nil。 |
| encodedList 入力 | 8 MiB | `maxEncodedListBytes` | decompression-bomb 防御。 |
| decoded list 出力 | 64 MiB | `maxDecodedListBytes` | 同上。 |
| status bit width | 1 bit/entry | `VerifyStatusListToken` | それ以外は拒否。 |
| index allocator 試行 | 64 回 | `NewIndexAllocator` 内部 `maxTries` | ランダム index 衝突時の再試行。 |

### 3.3 MCP / HTTP

| 項目 | 設計上の値 | 識別子 | 備考 |
|---|---:|---|---|
| MCP HTTP body | 16 MiB | `defaultMaxBodyBytes` | `mcp.NewHTTPHandler` 既定。 |
| MCP session idle timeout | 30 分 | `sessionIdleTimeout` | 設計値。 |
| MCP session 数 | 16,384 | `defaultMaxSessions` | 上限で LRU eviction。 |
| SSE heartbeat | 25 秒 | `sseHeartbeatPeriod` | 設計値。 |
| SSE write timeout | 10 秒 | `sseWriteTimeout` | 各 write ごと。 |
| MCP rate-limit bucket 数 | 100,000 | `defaultMaxBuckets` | HTTP daemon の principal ごと bucket。 |
| presentation result cache | 10,000 件 / 15 分 | `maxPresentationResults`, `presentationResultTTL` | 成功した VP 検証結果だけを cache。 |
| daemon listen | `:8080` | `cmd/blrcs-mcpd` | `BLRCS_LISTEN` で変更。 |
| daemon read header timeout | 5 秒 | `cmd/blrcs-mcpd` | SSE のため WriteTimeout は 0。 |
| daemon idle timeout | 5 分 | `cmd/blrcs-mcpd` | 設計値。 |
| `config.Default().RateLimitRPS` | 100 rps | `config.Default` | **看板と実効が違う**: `blrcs-mcpd` は `BLRCS_RATE_LIMIT_RPS` 未設定なら limiter を作らないので実効は無制限。設定時は burst `rps*2`。 |
| `config.Default().SessionTTL` | 30 分 | `config.Default` | MCP HTTP session idle timeout と同じ値だが、daemon は `config.FromEnv` 経由ではなく `mcp/http.go` 側の定数を使う。 |
| hardened server header/body timeouts | 5/15/30/120 秒 | `tlsharden.DefaultTimeouts` | 順に ReadHeader/Read/Write/Idle。MaxHeaderBytes は 1 MiB。 |

### 3.4 OpenID4VCI / OpenID4VP / DCQL

| 項目 | 設計上の値 | 識別子 | 備考 |
|---|---:|---|---|
| pre-authorized code TTL | 10 分 | `preAuthTTL` | 設計値。 |
| access token / c_nonce TTL | 5 分 | `tokenTTL` | 設計値。 |
| authorization code TTL | 2 分 | `authCodeTTL` | 設計値。 |
| PAR request TTL | 5 分 | `parRequestTTL` | 設計値。 |
| notification_id TTL | 24 時間 | `defaultNotificationTTL` | `Issuer.NotificationTTL` で上書き可。 |
| tx_code 失敗上限 | 5 回 | `defaultMaxTxCodeAttempts` | 超過で code 無効化。 |
| batch proofs | 32 件 | `maxBatchProofs` | 超過拒否。 |
| nonce store | 50,000 件 | `maxNonces` | 上限で新規 nonce を拒否。 |
| wallet HTTP response | 4 MiB | `walletMaxResponseBytes` | metadata/JWKS/credential 応答の読取上限。 |
| VCI token request body | 64 KiB | `handleToken` | 設計値。 |
| VCI credential request body | 1 MiB | `handleCredential` | 設計値。 |
| VCI notification body | 4 KiB | `handleNotification` | 設計値。 |
| PKCE verifier | 43–128 文字 | `ValidateCodeVerifier` | method は `S256` のみ。 |
| VP authorization request TTL | 10 分 | `Verifier.DefaultTTL` | `NewVerifier` 既定。 |
| VP session store | 50,000 件 | `defaultMemStoreMax` | 超過は保存拒否。 |
| VP authorize request body | 1 MiB | `AuthorizeHandler` | 設計値。 |
| VP callback body | 4 MiB | `CallbackHandler` | 設計値。 |
| DCQL credentials | 32 件 | `dcqlMaxCredentials` | 1 query あたり。 |
| DCQL claims | 64 件/credential | `dcqlMaxClaims` | 設計値。 |
| DCQL claim path depth | 16 段 | `dcqlMaxPathDepth` | 設計値。 |
| DCQL values | 32 件/claim | `dcqlMaxValuesPerClaim` | 設計値。 |

### 3.5 encoding / resolver / crypto

| 項目 | 設計上の値 | 識別子 | 備考 |
|---|---:|---|---|
| CBOR nesting depth | 64 | `maxDepth` | decoder 防御。 |
| CBOR items | 16,777,216 | `maxItems` | `1 << 24`。 |
| JSON Schema validation ops | 1,000,000 | `maxValidateOps` | DoS 防御。 |
| JSON Schema `$ref` depth | 64 | `maxRefDepth` | 設計値。 |
| JSON Schema combinator branches | 32 | `maxCombinatorBranches` | 設計値。 |
| JCS canonicalize depth | 512 段 | `maxCanonicalizeDepth` | 設計値。 |
| Base58 input | 8192 文字 | `maxBase58Input` | O(n²) decode 防御。 |
| vct metadata | 1 MiB | `maxMetadataBytes` | 設計値。 |
| vct `extends` chain | 8 | `maxExtendsDepth` | 設計値。 |
| DID resolver cache | 4096 entry | `defaultMaxCacheSize` | `MaxCacheSize=0` でこの既定。 |
| AES-GCM key | 32 byte | `atrest.KeySize` | AES-256。env は hex 64 文字。 |
| AES-GCM nonce | 12 byte | `nonceSize` | 標準 nonce。 |
| 1 key の暗号化回数 | 2^32 | `maxEncryptionsPerKey` | 超過時は `ErrKeyExhausted`。`NewCipher` の counter は process 内で、再起動またぎは `NewCipherWithCount` / `EncryptionCount` の永続化が必要。 |
| encryption envelope | version 1 | `atrest.EnvelopeVersion` | 現行形式。 |
| webhook timeout/retry | 5 秒 / 4 回 | `webhook.Subscribe` | subscriber で 0 指定時の既定。再送間隔は 1,2,4,8,16 秒。 |
| webhook receiver timestamp window | 呼び出し側指定 | `VerifyRequest` | 固定値なし。 |

## 4. 確かめ方

この clone では `go` が PATH に無かったため、計測時はリポジトリ外の `/home/hatch/workspace/tmp-work/go-toolchain/go/bin/go`（`go1.27.4 linux/amd64`）を使い、`GOCACHE` と `GOTMPDIR` もリポジトリ外へ置いた。通常環境では PATH 上の `go` でよい。

### 4.1 CLI 実測のやり直し

```bash
go build -o /tmp/blrcs ./cmd/blrcs
work=$(mktemp -d)
cd "$work"
printf '%s' '{"productId":"04012345678901","category":"battery/ev","originCountry":"JP","carbonKgCO2e":48.5,"recyclability":0.82,"phase":"manufacture"}' > claim.json
time /tmp/blrcs issue claim.json > passport.json
time /tmp/blrcs verify passport.json
time /tmp/blrcs doctor
```

数え直すもの: 入力作成 1 回、issue 1 回、verify 1 回、doctor の pass 数 16 件。

### 4.2 MCP stdio 実測のやり直し

```bash
go build -o /tmp/blrcs-mcp ./cmd/blrcs-mcp
cat > /tmp/mcp-input.ndjson <<'JSON'
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","clientInfo":{"name":"measure","version":"1"},"capabilities":{}}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"issue_passport","arguments":{"issuerId":"did:web:localhost/mcp-issuer","productId":"04012345678901","category":"battery/ev","originCountry":"JP","carbonKgCO2e":48.5,"recyclability":0.82}}}
JSON
/tmp/blrcs-mcp < /tmp/mcp-input.ndjson
```

数え直すもの: `initialize` と `issue_passport` の 2 JSON-RPC 操作。`isError:false` と credential の有無を見る。

### 4.3 HTTP endpoint 実測のやり直し

```bash
go build -o /tmp/blrcs-mcpd ./cmd/blrcs-mcpd
BLRCS_LISTEN=127.0.0.1:18090 /tmp/blrcs-mcpd &
for path in /healthz /readyz /metrics /.well-known/blrcs-capabilities.json /.well-known/privacy.json; do
  curl -fsS -o /dev/null -w "$path %{http_code}\n" "http://127.0.0.1:18090$path"
done
```

VCI/VP は `BLRCS_VCI_URL` / `BLRCS_VP_CLIENT_ID` を付けて起動し直し、`/.well-known/openid-credential-issuer` や `/openid4vp/authorize` を確認する。実 wallet 側の完了は別途実機が必要。

### 4.4 テストと個数の数え直し

```bash
go test -race -count=1 ./...    # repo の full test
go list ./... | wc -l           # package 数
rg '^func Test[A-Za-z0-9_]*' --glob '*_test.go' . | wc -l
rg '^func Fuzz[A-Za-z0-9_]*' --glob '*_test.go' . | wc -l
```

2026-12-14 の source scan では、44 packages、2,080 個の `Test*` function、21 個の `Fuzz*` function、14 個の `Example*` function、1 個の `Benchmark*` functionだった。`make verify` の `fuzz-smoke` は `./fuzz/` だけを discovery するため、そこでは 20 target が数えられる。`openid4vci/fuzz_test.go` の `FuzzVerifyProofJWT` は `./fuzz/` の外にある。

### 4.5 識別子の検査

```bash
rg 'toolIssuePassport|toolDefs|auditableTool' mcp/mcp.go
rg 'func cmdIssue|func cmdVerify|func cmdDoctor' cmd/blrcs
rg 'maxStatementPayloadBytes|MinBitstringSize|defaultMaxSessions' scitt revocation mcp
```

この地図に載せた関数名・ツール名・環境変数が変わったら、まず上記のように grep で存在確認し、実測表と定数表を同じ commit で更新する。
