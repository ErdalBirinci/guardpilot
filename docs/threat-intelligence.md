# Threat intelligence and signed feeds

GuardPilot verifies and stores intelligence locally. There is no downloader or automatic update endpoint in this build: a user imports a signed JSON package from a file or pasted text in Settings → Intelligence feeds and trust key, or in the Vulnerabilities page.

## Package format `guardpilot-feed-v1`

```json
{
  "format": "guardpilot-feed-v1",
  "version": "2026.12.0",
  "generatedAt": 1798675200000,
  "source": "my-intel-provider",
  "payload": { "kind": "threat-intel", "items": [ ... ] },
  "signature": "<base64 Ed25519 signature>"
}
```

- `format` must be exactly `guardpilot-feed-v1`.
- `generatedAt` is Unix epoch milliseconds.
- `signature` is an Ed25519 signature (64 bytes) over the canonical byte string described in `scripts/sign-feed.mjs`:
  `guardpilot-feed-v1\n<version>\n<generatedAt>\n<sha256(canonicalPayload)>` where canonical JSON sorts object keys recursively and removes insignificant whitespace.
- Maximum 25 MB; size, JSON shape, payload kind, field validation and expiry are checked before import. On any failure nothing is imported and the UI states the exact reason (for example "The feed signature must be 64 bytes. Nothing was imported.").

### Threat-intel payload

`payload.kind = "threat-intel"`, `items` each with: `kind` (`ip`, `domain`, `sha256`), `value`, `label`, `verdict` (`malicious` / `suspicious` / `benign`), `severity`, `source`, `description`, optional `expires_at` (epoch ms). IP values must parse as an IP address, SHA-256 values must be 64 hex characters.

### Vulnerability payload

`payload.kind = "vulnerability"`, `items` each with: `cve_id`, `vendor`, `product`, `aliases`, `affected` version ranges (`exact_version`, `introduced_including`, `introduced_excluding`, `fixed_in`, `last_affected`), `cvss`, `severity`, `summary`, `recommendation`, `source`.

Matching requires the product/vendor condition **and** the installed version to fall inside a listed range (unless an explicit exact version is given). A product-name-only match is never reported as a vulnerability; publisher mismatch blocks a name match. This is covered by unit tests (`product_name_alone_does_not_match_without_version`, `unrelated_publisher_blocks_name_match`, `version_ranges_are_respected`).

## Keys

- Built-in signing public key hex: `e17c89ebba07fe09f1fb1233cc416c9b31e0991b86d582c01fe135b34a574214` (fingerprint shown in Settings; built from `rules/trust/feed-public-key.txt`).
- Settings can store an alternate 32-byte hex public key in `settings.intel_public_key`; only packages signed by the active key are accepted. Saving a key updates the active fingerprint in the UI.
- Key generation: `node scripts/feed-keygen.mjs <outside-repo-key.pem>` writes a PKCS#8 Ed25519 private key and prints the public key hex. Never commit the private key. Do not ship a production private key in the repository or installer.
- Signing: `node scripts/sign-feed.mjs <payload.json> <version> <private-key.pem> <output.json> [generatedAtMs] [source]`.

## Verification and rejection tests

`crates/core/src/intel.rs` tests cover: valid signature accepted; tampered payload rejected; wrong key rejected; payload kind mismatch rejected. An invalid or missing key, wrong format, bad fields, expired package or size overflow all fail closed.

## Staleness and coverage

- Threat-intel package is stale after 14 days; vulnerability package after 30 days. The UI shows "Fresh"/"Stale" with generated time and age.
- The bundled starter packages are signed and contain **0 items**. They verify successfully and produce "verified but empty — no coverage" messages. This is deliberate: no invented indicators or CVEs.
- With an empty vulnerability feed, Security Health marks Vulnerability exposure inactive (score 0) and the assistant refuses to invent vulnerabilities.
- Importing a feed replaces the active set for that kind, then recomputes vulnerability findings and reloads the in-memory indicator set.

## Rollback limitation

Earlier feed versions are **not** kept in the database for one-click rollback. To return to a previously trusted version, keep its signed package file and import it again. The Settings UI states this limitation next to the import controls. Re-importing an old but still signed package passes verification again as long as its key is trusted; expiry rules still apply if the package itself has expired.

## Intended compatible ecosystems

The local package format can carry indicators derived from MISP/OpenCTI style exports, file hashes from YARA/Sigma-adjacent workflows, and NVD-style advisory fields. Conversion tooling is not included in v0.1.0; import accepts only `guardpilot-feed-v1` packages signed by a trusted key.
