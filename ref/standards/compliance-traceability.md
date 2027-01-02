# Machine-Readable Compliance Traceability & Evidence Schema

Code-grounded specification of the machine-readable compliance JSON schemas, truthful verification-status semantics, canonical **OWASP ASVS 5.0** control mappings, **NIST SP 800-53 Rev. 5** / **NIST SSDF (SP 800-218 v1.1)** / **ISO/IEC/IEEE 29119** traceability, and automated guardrail checks in `mustafa-phd/mh`.

This is the 5th required standards reference document enforced by `scripts/verify_guardrails.sh` and `scripts/_compliance_common.sh` (`mh_check_standards_docs`).

---

## 1. Compliance JSON Emitters & CLI Contracts

All three workspace verification/conformance entry points emit structured, schema-versioned (`"schema_version": 1`) JSON compliance evidence with strict separation between verified, skipped, and failed checks:

| Emitter | Exact Source Path | CLI Flags | Frameworks Emitted | Self-Test / Verification Gate |
|---|---|---|---|---|
| **Static & Formal Guardrails** | `scripts/verify_guardrails.sh` (`emit_compliance_report`) | `--json`, `--report-json <path>` | `rfcs`, `cwes`, `owasp_asvs_5`, `nist_800_53`, `nist_ssdf`, `iso_29119` + `compliance_metadata` (`framework_versions`, `check_totals`) + `control_status` | `bash scripts/verify_guardrails.sh --skip-rattle-diff --skip-offline-tests --json` |
| **RFC & Corpora Conformance** | `bench/src/bin/rfc_conformance.rs` (`ConformanceReport::to_json`) | `--json`, `--corpora-dir <path>`, `--strict`, `--require-external` | `rfcs`, `cwes`, `owasp_asvs_5`, `nist_800_53`, `nist_ssdf`, `iso_29119` + `external_oracles` (`h2spec`, `quic_h3`, `httpbin_py`, `wire_diff_h1_qpack`) | `cargo test --release -p bench --bin rfc_conformance` |
| **End-to-End Security Suite** | `bench/verify/run_security_verify.sh` (`emit_json_report`) | `--json`, `--report-json <path>`, `--strict`, `--self-test` | `rfcs`, `cwes`, `owasp_asvs_5`, `nist_800_53`, `nist_ssdf`, `iso_29119` + `control_status` | `bash bench/verify/run_security_verify.sh --self-test` |

---

## 2. Truthful Verification Semantics (Zero False-Positive Reporting)

Every compliance JSON emitter enforces the following non-negotiable invariants:

1. **Top-level `compliance_summary.<framework>` contains ONLY verified controls**:
   - A check/suite contributes to top-level `compliance_summary.{rfcs,cwes,owasp_asvs_5,nist_800_53,nist_ssdf,iso_29119}` **if and only if** its execution status is `pass` / `PASS` / `verified` (with `failed == 0` and `passed > 0` for `rfc_conformance`).
   - Skipped checks (`skip` / `SKIP` / `DETECTED` / `skipped`) and failed checks (`fail` / `FAIL` / `failed`) MUST NEVER populate top-level verified `compliance_summary` arrays.
2. **Explicit `compliance_summary.by_status` partitioning**:
   - Every emitter partitions aggregated controls into `by_status.verified`, `by_status.skipped`, and `by_status.failed` (with highest-severity precedence `failed > skipped > verified` recorded in `control_status` so a failed or skipped check sharing a control never gets masked as `verified`).
   - Every individual check/suite object carries its own `compliance_status` (`"verified" | "skipped" | "failed"`) or `status` (`"verified" | "skipped" | "failed"`) alongside its `compliance` mapping so auditors can trace every control directly to the check that executed or was skipped.
3. **Hollow-run refusal (Kani, Rattle differential, offline self-tests)**:
   - `scripts/verify_guardrails.sh` refuses 0-harness Kani runs (`cargo kani -p bench` / `-p marbhttp-header`), 0-test `rattle_differential`, 0-test `kani_proof_helpers_smoke_test`, and 0-test `rfc_conformance` offline unit self-tests, marking the check `fail` and exiting non-zero.
4. **Stdout purity under `--json`**:
   - When `--json` is passed to `scripts/verify_guardrails.sh`, `bench/src/bin/rfc_conformance.rs`, or `bench/verify/run_security_verify.sh`, human-readable diagnostics are routed to `stderr` so `stdout` is strictly valid JSON parseable by `json.load` / `jq`.
5. **Metadata provenance (`compliance_metadata`)**:
   - `scripts/verify_guardrails.sh` includes `"compliance_metadata"` recording `"framework_versions"` (`owasp_asvs: "5.0"`, `nist_sp_800_53: "Rev. 5"`, `nist_ssdf: "SP 800-218 v1.1"`, `iso_29119: "ISO/IEC/IEEE 29119-2 / 29119-4"`) and `"check_totals"` (`verified`, `skipped`, `failed`).

---

## 3. Canonical OWASP ASVS 5.0 Identifier Registry

Legacy OWASP ASVS 4.0.3 identifiers (which used pre-5.0 section numbering) are **explicitly banned** from `owasp_asvs_5` fields and asserted absent by both `bench/src/bin/rfc_conformance.rs` unit tests and `bench/verify/run_security_verify.sh --self-test`.

| OWASP ASVS 5.0 ID | Control Domain & Scope in `mustafa-phd/mh` | Primary Code & Gate Traceability |
|---|---|---|
| **`V1.2.6`** | Output encoding / CRLF & header-injection neutralization | `marbhttp-header-secure/src/{validate.rs, header_map.rs, http1_encode.rs}`, `bench/src/bin/rfc_conformance.rs`, `bench/src/bin/sec_diff.rs` |
| **`V2.2.1`** | Strict input validation against protocol grammar & ABNF allowlists | `marbhttp-header-secure/src/{validate.rs, uri.rs}`, `marbhttp-body-secure/src/lib.rs`, `scripts/verify_guardrails.sh`, `bench/src/bin/rfc_conformance.rs` |
| **`V3.3.1` / `V3.3.2`** | Cookie security attributes (`Secure`, `HttpOnly`, `SameSite`, `__Host-`/`__Secure-`, CHIPS `Partitioned`) | `marbhttp-header-secure/src/cookie.rs`, `marbhttp-header-secure/tests/cases/cookie_jar.rs`, `bench/src/bin/rfc_conformance.rs` (`wpt-cookies`) |
| **`V3.4.1` / `V3.4.2`** | Browser security & CORS / MIME-sniffing response header enforcement | `marbhttp-header-secure/src/{cors.rs, origin.rs, browser_sec.rs, media.rs}` (`media` re-exported by `marbhttp-header/src/media.rs`), `bench/src/bin/rfc_conformance.rs` (`wpt-cors`, `wpt-mimesniff`) |
| **`V4.1.1` / `V4.2.1` / `V4.2.2`** | HTTP message framing, anti-smuggling (`CL`/`TE`, `obs-fold`), structured fields & integrity headers | `marbhttp-header-secure/src/{validate.rs, priority.rs, digest.rs, http_sig.rs}`, `marbhttp-body-secure/src/lib.rs`, `marbhttp-h2/src/conn/inbound.rs`, `marbhttp-h3/src/conn.rs` |
| **`V11.4.1` / `V11.5.1`** | Cryptographic hashing & signature verification hygiene (constant-time SHA-256/512, HMAC, Ed25519) | `marbhttp-header-secure/src/sig_crypto.rs`, `marbhttp-body/src/digest.rs`, `marbhttp-body-secure/src/digest.rs` |
| **`V13.4.1`** | SSRF-resistant strict RFC 3986 URI/authority parsing & redirect validation | `marbhttp-header-secure/src/{uri.rs, redirect.rs}`, `bench/src/bin/rfc_conformance.rs` (`wpt-url`) |
| **`V14.2.2`** | HTTP cache-control & shared-cache freshness / privacy directives (RFC 9111 / RFC 9213) | `marbhttp-header-secure/src/{cache.rs, cdn_cache.rs}` (`cache` re-exported by `marbhttp-header/src/cache.rs`), `bench/src/bin/rfc_conformance.rs` (`cache-tests`) |
| **`V15.2.3` / `V15.3.1`** | Memory safety, zero-UB strict provenance, panic-freedom, DoS resource bounds & formal verification | `#![forbid(unsafe_code)]` (5/6 crates), `scripts/miri_verify.sh`, `bench/src/kani_proofs.rs`, `marbhttp-header/src/kani_proofs.rs`, `verification/antt/src/Lib.antt`, `verification/rattle/BUILD.bazel` |

---

## 4. Guardrail Synchronization Checks (`scripts/verify_guardrails.sh`)

`scripts/verify_guardrails.sh` enforces continuous synchronization between standards documentation, upstream corpora, formal proofs, and live Rust symbols:

1. **5-Document Standards Suite Gate**: Verifies all 5 required files under `ref/standards/` exist and are non-empty (`README.md`, `certifications-and-security.md`, `compliance-traceability.md`, `perf-and-simd-tech.md`, `test-suites-and-corpora.md`), mirrored in `scripts/_compliance_common.sh` (`mh_check_standards_docs`).
2. **Path, Symbol & Test-Target Resolution**: Verifies every backticked source/test/fuzz/bench/script/verification/ref path, brace-expanded path, `::symbol` reference, and `cargo test -p <crate> --test <target>` citation across all `ref/standards/*.md` files resolves on disk, and validates `TECH_AND_STANDARDS.md` paths, Rust symbols, `**Used**`/`**Not Used**` statuses, and live key counts.
3. **Official Corpora Synchronization (`fetch_official_corpora.sh` <-> `rfc_conformance.rs`)**: Extracts all `34` pinned fetches from `bench/verify/fetch_official_corpora.sh` (expanding `wpt-cookies-cors` into `wpt-cookies` + `wpt-cors` -> `35` synchronized suites) and verifies 1:1 parity with `run_official_corpora` in `bench/src/bin/rfc_conformance.rs`.
4. **Formal Proof & Citation Sweep**: Verifies all `18` Stage 2 Rattle crates (`3,020` specs, `2,842` kernels), 0 proof shortcuts/holes, valid AnTT contract syntax, 100% live Rust symbol citations across `verification/` (`4,940` verified by `verify_guardrails.sh` and `4,496` via `verification/rattle/verify_live_diff.py`), and all `142` Kani harnesses (`102` in `bench/src/kani_proofs.rs` + `40` in `marbhttp-header/src/kani_proofs.rs`), plus offline self-tests (`kani_proof_helpers_smoke_test`, `perf_stat_gate.sh --self-test`, `pgo_bolt_gate.sh --self-test`, `run_security_verify.sh --self-test`, `rfc_conformance` unit tests, and `bench/rattle-benchmark/tools` unittests).

---

## 5. Verification Commands

```bash
# Emit guardrail compliance JSON (stdout pure JSON, stderr summary)
bash scripts/verify_guardrails.sh --skip-rattle-diff --skip-offline-tests --json

# Write guardrail compliance report to file
bash scripts/verify_guardrails.sh --report-json /tmp/guardrails_compliance.json

# Emit RFC conformance compliance JSON
cargo run --release -p bench --bin rfc_conformance -- --json

# Run offline compliance JSON & oracle-gating self-test
bash bench/verify/run_security_verify.sh --self-test
```
