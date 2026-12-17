# FIRMSTRIKE — Demo & Acceptance Log

White-hat firmware/offensive-analysis orchestration. This file records what
each phase delivered and the acceptance evidence observed locally (offline,
sandbox tool profile: no binwalk/checksec/trufflehog/gpg by default).

## Phase 0 — scaffold (`v0.1.0`)

- Python package + Typer CLI, licence audit (`scripts/audit_licenses.py`),
  CI workflow, policy example, README.
- Acceptance: CLI skeleton commands respond; licence audit PASS.

## Phase 1 — core foundations (`v0.1.1`)

- `PolicyEngine` (fail-closed scope checks, GPG-signed `authorized.yaml`),
  `AuditLogger` (SHA-256 hash chain + GPG signatures, tamper detection),
  SQLAlchemy models + Alembic migration `53e0baa6841a`, `EvidenceStore`
  (content-addressed, re-verified on read), `ToolsWrapper`
  (licence/mode enforcement, typed `ToolNotFoundError`).
- CLI: `db init|migrate`, `audit verify|export` are real commands.
- Acceptance (observed):
  - `database migrated to revision 53e0baa6841a`
  - `audit log OK — chain and signatures valid`
  - tampered row → `chain broken at entry #1` (exit 1)
  - `evil.com → DENY`, `api.vendor.tld → ALLOW`
  - **80 passed / 2 skipped (gpg absent), core coverage 88 %**

## Phase 2 — M2 static analysis + M9 reporting (`v0.2-demo`)

### What was built

| Module | Contents |
| --- | --- |
| `m2_static/triage.py` | sha256, magic-based kind (cpio/elf/gzip/zip/squashfs/jffs2/ubi/uImage/…), Shannon entropy + block segmentation, strings (binutils or pure-Python fallback), hexdump preview |
| `m2_static/extract.py` | signature scan → **native cpio-newc extractor**, **native gzip**, squashfs superblock validation (magic + `bytes_used` → honest corruption vs missing-tool warnings), binwalk wrapper (fixed argv, no shell), manual dd-style offsets, raw carve for unknown containers |
| `m2_static/secrets.py` | 8 regex patterns (PEM key, hardcoded password, API keys, AWS keys, default creds, basic-auth URL, JWT, generic token) → stable `secret_id = sha256(kind:value)[:16]`, **redacted previews only**, optional trufflehog/gitleaks enrichment when installed |
| `m2_static/checksec.py` | checksec.sh wrapper → **pure-lief fallback**: CANARY / NX / PIE / RELRO / FORTIFY (same five fields), `method` field records which engine answered; non-ELF → `method=unavailable`, never guessed |
| `m2_static/cve_scan.py` | component inventory (os-release + versioned-binary regex) with grype/syft/cve-bin-tool parsers; without those tools the status stays `components_only` — **never claims "vulnerable" without proof** |
| `m2_static/file_index.py` | sha256 index of every extracted file, magic-based kind, origin offsets, duplicate detection |
| `m2_static/baremetal.py` | ESP32/ESP8266 detection (0xE9 image magic + identity strings), firmlens wrapper when present, honest `strings-fallback` otherwise |
| `m2_static/pipeline.py` | `run_m2()` orchestrates the above, emits `FindingDraft`s (secrets, hardening rules — telnetd/MQTT-anon/PermitRootLogin/ftp/debug —, protection gaps, bare-metal, component inventory), with cross-source dedup |
| `m9_reporting/sarif.py` | SARIF 2.1.0 export + structural `validate_sarif()` |
| `m9_reporting/etsi_mapper.py` | **ETSI EN 303 645** — 13 provision groups (5.1–5.13), CWE/kind-based mapping, pass/fail/na matrix, fail-closed on unknown profiles |
| `m9_reporting/iec62443_mapper.py` | IEC 62443-4-2 SR view (SR 1.1 … SR 7.x), static-observable SRs assessed, others `na` |
| `m9_reporting/html_report.py` | stdlib-only HTML report (escaped output, ETSI matrix table, evidence section), weasyprint PDF best-effort |
| `m9_reporting/stix_export.py` | STIX 2.1 bundle with deterministic uuid5 ids |
| `m9_reporting/licenses_report.py` | licence file discovery + SPDX text hints (GPL/LGPL/Apache/MIT/BSD/MPL/EPL) + copyleft hit list |
| `core/orchestrator.py` | `run_scan()`: scan row → M2 → findings persisted with `FS-YYYY-NNNN` ids → evidence (firmware + reports) → one audit entry (signed when GPG available, honestly noted otherwise) → HTML/SARIF/STIX reports |

CLI: `firmstrike scan --firmware <image> [--profile etsi-303-645] [--report out]`
(`--ai` reserved: activates with Phase 4).

### Acceptance evidence (this environment)

```
$ firmstrike scan --firmware fixture-firmware.cpio --report reports
scan f7eb061c-…: 6 finding(s)
  [    high] FS-2026-0001  Hardcoded secret: hardcoded_password
  [critical] FS-2026-0002  Hardcoded secret: aws_access_key
  [  medium] FS-2026-0003  Hardcoded secret: jwt_token
  [    high] FS-2026-0004  Telnet service enabled
  [  medium] FS-2026-0005  SSH root login permitted
  [     low] FS-2026-0006  Binary protections missing: CANARY
ETSI EN 303 645: 2 provision(s) failing (5.1, 5.6)
  report[html]: …/report.html
  report[sarif]: …/report.sarif
  report[stix]: …/report.stix.json
  note: evidence …: fixture-firmware.cpio   (+ report.html, report.sarif)
  note: audit entry skipped (GPG unavailable): …signatures fail closed…
exit=0
```

- **≥ 3 planted findings detected** (6 observed, deduplicated) ✓
- `report.html` + `report.sarif` (+ STIX) written, SARIF validates ✓
- ETSI matrix fails 5.1 (secrets) and 5.6 (exposed/weak services) ✓
- raw secrets never appear in reports (redacted previews only) ✓
- **tests: 123 passed / 2 skipped (gpg absent)**, coverage m2+m9 = **72 %**
- ruff + ruff format + mypy strict + licence audit + `bash -n` all green ✓

### Honest limitations (by design)

- No GPG in this sandbox → the local-scan audit entry is **skipped with an
  explicit note** (chain integrity never faked). Network/offensive actions
  remain fail-closed in `PolicyEngine`.
- binwalk / unsquashfs / checksec.sh / trufflehog / gitleaks / grype absent →
  every module falls back to its native implementation or reports
  `tool unavailable`; component status stays `components_only`.
- `--ai` runs with AI off until Phase 4 (AIAL).

## Phase 3 — M3 reverse + M6 crypto (`v0.3-crypto`)

### What was built

| Module | Contents |
| --- | --- |
| `m3_reverse/arch_detect.py` | lief-based arch/bits/endianness/ABI with a pure ELF-header fallback; malformed headers fall through to the honest reader; `which_tools()` inventory |
| `m3_reverse/ghidra_headless.py` | `analyzeHeadless` wrapper (fixed argv, registry template when configured), JSON export parser, honest `tool unavailable` when Ghidra is absent, typed `require_headless()` |
| `m3_reverse/crypto_patterns.py` | AES S-box, MD5/SHA-256 constants, `Salted__`/PGP/age markers, repeated-16-byte-block (ECB/IV-reuse hint, ignores flash fill), long base64 runs — each hit offset-tagged |
| `m3_reverse/endpoint_extract.py` | URLs, host:port, IPv4(+port) with octet validation and dedup — feeds the policy scope gate |
| `m3_reverse/flow_trace.py` | Ghidra result when available, else `symbol-flow` from ELF symbol tables (explicitly labelled), else `unavailable` with a note |
| `m3_reverse/cwe_checker.py` | optional GHSL cwe_checker wrapper + JSON parser; absent → honest skip |
| `m6_crypto/container_classify.py` | magic classification: openssl-salted / pgp / age / pem / der / raw-entropy (low confidence) / none |
| `m6_crypto/xor_recover.py` | **DVAR recovery**: `stored[0]=pw[0]` clear, `stored[i]=pw[i]^key[(i-1)%20]`, `1<=L<=12`, space pad; ASCII-material gate + exact re-encrypt verification; typed refusal otherwise |
| `m6_crypto/kms_extract.py` | PEM private keys, key/keystore files, hardcoded secrets (redacted, 16-hex fingerprints) — material never echoed |
| `m6_crypto/flash_diff.py` | 2- or 3-way dump diff with contiguous regions + **unstable-read detection** (all three reads disagree → bit rot candidate) |
| `m6_crypto/decrypt.py` | openssl CLI + `cryptography` lib engines, algorithm/key/IV validation, PKCS#7 check on CBC (wrong keys fail typed), typed `DecryptError`/`ToolNotFoundError` |

CLI: `firmstrike diff --old --new`, `firmstrike crypto recover --firmware [--out]`,
`firmstrike reverse --firmware [--ghidra]`.

### Acceptance evidence (this environment)

```
$ firmstrike diff --old old.bin --new new.bin
diff: 1 region(s) differ
  0x80 len=16 values=[aa, 55] (stable)

$ firmstrike crypto recover --firmware dvar.bin --out findings1
xor_recover: key=303132333435363738396162636465666768696a password='adminpw' (L=7)

$ firmstrike crypto recover --firmware blob.bin --out findings2
xor_recover: not a DVAR blob (no password length in 1..12 re-encrypts …)

$ firmstrike reverse --firmware revapp
arch: x86_64 (64-bit, little) via lief
flow: method=symbol-flow, 36 node(s), 3 edge(s)
  note: symbol-flow only: real call graph requires Ghidra/radare2 …
```

- **DVAR acceptance**: `encrypt_dvar → recover_key` returns the **exact** 20-byte
  key and password for L=7, L=12 and the zero-pad variant; random blobs are
  refused with a typed `XorRecoveryError` (never an unverified guess) ✓
- 3-way flash diff: identical dumps → `identical`; planted stable change →
  region `0x64 len=10`; three-way disagreement → `unstable_offsets=[64]` ✓
- decrypt: CBC roundtrip via openssl **and** cryptography; wrong key fails
  PKCS#7 validation (deterministic constants) ✓
- **tests: 174 passed / 2 skipped (gpg)**, coverage m3+m6 = **82 %**
- ruff + format + mypy strict + licence audit green ✓

### Honest limitations

- Ghidra / cwe_checker / radare2 absent → wrappers report `tool unavailable`
  (the fake-`analyzeHeadless` test proves the invocation path works end to end).
- DVAR recovery: structured blobs with a uniform 16-byte tail can mimic the
  scheme — the recovered password must be sanity-checked by the operator
  (documented in the module; random data is refused).
- `reverse` prints a lief stderr warning (`Failed to determine ELF class`)
  when fed a malformed ELF — detection itself stays honest (`arch: none`).

## Phase 4 — AIAL (`v0.4-aial`)

### What was built

| Component | Contents |
| --- | --- |
| `aial/providers.py` | `Provider` ABC + Ollama (local default, free), OpenAI, Anthropic, Custom (OpenAI-compatible) — httpx with **injectable transport** (all tests offline via `httpx.MockTransport`); API keys from env only; typed `AIProviderError` |
| `aial/router.py` | fallback chain (Ollama → OpenAI → Anthropic), per-provider retries, **hard budget stop**, sanitise + redact before upload, **every attempt logged to `ai_calls`** (status ok/error/skipped/budget, token counts, prompt/response SHA-256) |
| `aial/budget.py` | USD cap with JSON persistence under FIRMSTRIKE home; per-model price table; local models price at 0; `BudgetExceededError` before any paid call |
| `aial/sanitizer.py` | 7 injection families (ignore/disregard previous, reveal system prompt, role override, DAN/developer mode, forget instructions, encoded payload) + zero-width stripping; matched spans → `[SANITIZED]` |
| `aial/redactor.py` | M2-pattern secret detection → `<REDACTED:ID>` placeholders (ids = M2 `secret_id`); in-memory `SecretVault` enables **local roundtrip restore**, never uploaded |
| `aial/verification_loop.py` | **"AI proposes, engine verifies"**: non-empty claim + no model-filler + citations must exist in the engine registry; only validated hypotheses become findings (`verified: true` in details) |
| `core/db.py` | `AiCall` extended with `status`/`error` (migration `c842eb5ff43c`) |

CLI: `firmstrike aial providers list`, `aial test <provider/model>`, `aial budget status`.

### Acceptance evidence (this environment)

```
$ firmstrike aial budget status
budget: $0.0000 spent of $5.0000 ($5.0000 remaining, 0 call(s), day 2026-12-15)

$ firmstrike aial providers list
  ollama       qwen2.5-coder:32b        unreachable (local service down)
  openai       gpt-4o-mini              cloud opt-in — set OPENAI_API_KEY
  anthropic    claude-haiku             cloud opt-in — set ANTHROPIC_API_KEY

$ firmstrike aial test ollama/qwen2.5-coder:32b   # offline sandbox
firmstrike aial test: AI provider 'router' failed: all providers failed —
  ollama: transport error: [Errno 111] Connection refused   (exit 1)
```

- **Verification-loop acceptance: 10 hypotheses → 2 valid → exactly 2 findings**
  (4 rejected for unknown/missing evidence, 3 for empty claims, 1 for model
  filler) — every rejection carries its reasons ✓
- Redaction roundtrip: `password = hunter99` → `<REDACTED:…>` → restore == original;
  router test proves the **outbound** prompt contains placeholders + `[SANITIZED]`
  and never the raw secret ✓
- Budget: cap reached → `BudgetExceededError` **before** the paid call (no
  attempt made); state persists across processes ✓
- `ai_calls` rows: success logs `status=ok` + 12/3 tokens + 64-hex hashes;
  failure logs `status=error` + error text ✓
- **tests: 205 passed / 2 skipped (gpg)**, coverage aial = **91 %**
- ruff + format + mypy strict (62 files) + licence audit green ✓

### Honest limitations

- No live LLM in this sandbox → `aial test` fails with the real transport
  error (exit 1); provider unit tests use MockTransport, never the network.
- Local Ollama is probed with a 2 s timeout and reported `unreachable` when
  down — no simulated responses anywhere.

## Phase 5 — M10 validation (`v0.5-validation`)

### What was built

| Module | Contents |
| --- | --- |
| `m10_validation/poc_templates.py` | **9 categories** (buffer-overflow, format-string, command-injection, path-traversal, auth-bypass, weak-crypto, hardcoded-credentials, dos-resource, integer-overflow); every scaffold carries a deterministic **`FIRMSTRIKE-WATERMARK`** bound to the finding id + "AUTHORIZED TESTING ONLY" banner; generated `check(evidence)` runs a real static confirmation |
| `m10_validation/validator.py` | policy-gated validation in 3 modes: `static` (deterministic local markers), `emulation` (QEMU → honest `tool unavailable` skip), `material` (flashrom/lab → honest skip). Gate: `local.*` → policy decision; `exploitation.*`/`hardware.*` → signed scope + `REQUIRE_CONFIRMATION` needs the operator token. Kill-switch ticked at start + per step; audit entry with honest GPG-skip note |
| `m10_validation/crash_detector.py` | 9 crash families (SIGSEGV/SIGABRT/SIGILL, kernel oops, assertion, stack-protector, ASan, backtrace, abort trap) + exit-code mapping (139 → segfault); clean logs never crash |
| `m10_validation/kill_switch.py` | monotonic deadline → typed `KillSwitchError`; manual trip sticky; `require_confirmation` fail-closed (`secrets.compare_digest`); `guard_step` helper |
| `m10_validation/regression_check.py` | verdict diff vs JSON baseline: `stable`/`new`/`fixed`/`regressed`/`changed`; `has_regression` + save-as-next-baseline |

CLI: `firmstrike validate --finding FS-… [--method static|emulation|material]
[--evidence PATH] [--poc CATEGORY] [--target scope-target] [--confirm TOKEN]
[--timeout N]`.

### Acceptance evidence (this environment)

```
$ firmstrike validate --finding FS-2026-0001 --method static \
    --evidence ev.bin --poc hardcoded-credentials --out validation
validate FS-2026-0001 [static]: confirmed
  reason: WPA PSK assignment present
  note: audit entry skipped (GPG unavailable): …signatures fail closed…
  poc: validation/poc/poc-hardcoded-credentials-FS-2026-0001.py
  report: validation/validation.json

$ firmstrike validate … (2nd run)
  regression: 1 entry(ies), no regression, 0 fixed

$ firmstrike validate --finding FS-2026-0001 --method emulation --target gw-lab-01
firmstrike validate: validate/emulation: no confirmation token configured   (exit 1)
```

- **static**: planted evidence → `confirmed` with reasons; watermark verifies
  (and rejects wrong finding ids) ✓
- **regression**: baseline saved on run 1, run 2 classifies `stable` /
  `no regression` ✓
- **kill switch**: pre-tripped switch stops validation before the policy gate
  (test); deadline trip raises typed `KillSwitchError` ✓
- **confirmation**: emulation/material refuse without/with a wrong token
  (fail-closed); unsigned scope → `PolicyDeniedError` even with the token ✓
- crash detector: segfault/ASan/oops/assert recognised, clean logs never ✓
- **tests: 241 passed / 2 skipped (gpg)**, coverage m10 = **91 %**
- ruff + format (85 files) + mypy strict (67 files) + licence audit green ✓

## Phase 6 — M11 remediation (`v0.6-remediation`)

### What was built

| Module | Contents |
| --- | --- |
| `m11_remediation/strategy_selector.py` | deterministic kind/title → strategy: `rotate_and_remove` / `harden_config` / `crypto_migration` / `rebuild_hardened` / `ota_update` / `disable_service` / honest `manual_review` (no fake generators) |
| `config_fix.py` | line-level hardening rules (PermitRootLogin, PasswordAuthentication, PermitEmptyPasswords, telnetd, plain FTP) → unified diff + `.fixed`; `generate_key_rotation` redacts `password=/psk=/secret=` literals into `<ROTATE_IN_VAULT:…>`; **refuses to emit empty fixes** |
| `crypto_migration.py` | weak-primitive detection (md5/sha1/des/3des/rc4/ecb) → Markdown migration plan with replacements + verification steps |
| `ota_checklist.py` | signed-OTA checklist: key rotation, signature verify, anti-rollback counter, A/B atomicity, failure path |
| `binary_patch.py` | lief: clears `PF_X` on `PT_GNU_STACK` (NX), idempotent, honest notes for non-ELF / missing segment / missing tool (`ToolNotFoundError`) |
| `sandbox_build.py` | `gcc/clang -Wall -Wextra -Werror` build in a throwaway dir → `verified` with compiler log; no compiler → `available=False` (never a fake pass) |
| `regression_runner.py` | shell-free, timeout-bounded checks (`true/false/sleep/missing-tool` all classified) |
| `rollback_plan.py` | SHA-256-verified backups, JSON rollback plan, `rollback()` refuses tampered/truncated backups (`EvidenceIntegrityError`) |

CLI: `firmstrike remediate --finding FS-… [--auto] [--verify] [--out DIR]`
— policy-gated on `local.remediate` (fail-closed), records a `Remediation`
row with honest `build_verified` flags.

### Acceptance evidence (this environment)

```
$ firmstrike remediate --finding FS-2026-0001 --out remediation
  patch: remediation/FS-2026-0001/sshd_config.patch (2 line(s), password auth disabled in favour of keys (CWE-521))
remediate FS-2026-0001: strategy=harden_config (risk=high) — insecure configuration lines: …

$ firmstrike remediate --finding FS-2026-0001 --auto --verify --out remediation
  auto: applied fix to /…/sshd_config
  rollback: remediation/FS-2026-0001/rollback.json
  verify: hardened-config-check=PASS

$ cat /…/sshd_config          # exactly the original 3 lines, hardened
PermitRootLogin no
PasswordAuthentication no
HostKey /etc/ssh/ssh_host_rsa_key
```

- `--auto` rewrites **only the file's own content** (description/path never
  leak into the patched file) with a SHA-256 backup + `rollback.json` ✓
- policy DENY on `local.remediate` → exit 1 with the typed denial ✓
- `rollback()` restores bit-exact originals; tampered backup → typed
  `EvidenceIntegrityError` (test) ✓
- binary patch: executable-stack ELF → `cleared PF_X`, second pass no-op ✓
- **tests: 273 passed / 3 skipped (gpg + install)**, coverage m11 = **98 %**
- ruff + format (94 files) + mypy strict (75 files) + licence audit green ✓

## Phase 7 — M12 attack planning (`v0.7-attack`)

### What was built

| Module | Contents |
| --- | --- |
| `m12_attack_planning/planner.py` | deterministic stage plans: scope → static → emulation → report (+ kind extras: exfil_detect / service_probe / config_audit); every stage carries its `policy_action`, tool, `offline_capable` and `requires_confirmation` flags; estimate + risks + honest warnings; JSON save |
| `chain.py` | prerequisite-ordered exploit chains (rank: secret → weak_config → exposed_service → vuln → auth_bypass → rce); missing prerequisites surface as **blockers** — a chain is never "complete" by accident (empty chain ≠ complete) |
| `payload.py` | 4 **inert** proof payloads (marker, read_only_probe, watermark_check, config_assert) — no shell/exec/socket anywhere; every template carries the M10 `FIRMSTRIKE-WATERMARK` bound to the finding id; unknown categories → typed refusal |
| `timing.py` | test-window schedules: `next_window()` skips restricted windows, returns open/upcoming ones, **fails closed to `None`**; `parse_windows` rejects malformed/naive/inverted schedules with typed `ValueError`s |

CLI: `firmstrike attack --target <scope-id> --firmware FW --scope authorized.yaml
[--confirm TOK] [--windows schedule.json] [--out DIR]` — **planning only**:
fail-closed scope verification first (signature + expiry + GPG), then the
`exploitation.plan_attack` policy gate (REQUIRE_CONFIRMATION needs the
operator token, `hmac.compare_digest` against `FIRMSTRIKE_CONFIRM_TOKEN`),
then a real offline static scan feeds the plan + chain artefacts.

### Acceptance evidence (this environment)

```
$ firmstrike attack --target gw-lab-01 --firmware fw.cpio --scope unsigned.yaml
firmstrike attack: scope rejected — scope file is not signed (missing <authorized>.yaml.sig)   (exit 1)
```

- full happy path proven by the test suite: FakeSigner-verified scope +
  token → real `run_scan` of a fixture firmware → `attack-plan.json`
  (scope stage first, ≥3 offline stages) + `exploit-chain.json` +
  "next allowed window: 2099-03-03…" ✓
- wrong/missing confirmation token → `confirmation refused` (fail-closed,
  `hmac.compare_digest`, no env secret → refused) ✓
- chain blockers: `rce` without `auth_bypass` → incomplete + blocker id ✓
- payload inertness test: no `os.system`/`subprocess`/`exec(`/`socket` in
  templates; watermark verifies both directions ✓
- **tests: 298 passed / 3 skipped**, coverage m12 = **96 %**
- ruff + format (100 files) + mypy strict (80 files) + licence audit green ✓

## Phase 8 — Documentation & distribution (`v0.8-docs`)

- **README.md** réécrit : statut Phases 0–7, avertissement légal complet
  (scope signé + politique + audit + jeton de confirmation), table des
  10 commandes avec leur module, garde-fous permanents, section
  « comportement honnête des outils absents », dev battery, architecture
  à jour (placeholders m1/m4/m5/m7/m8 signalés tels quels).
- **docs/TOOLS.md** : matrice outil → module → comportement si absent
  (gpg/binwalk/ghidra/cwe-checker/qemu/flashrom/gcc/lief/httpx/docker) —
  la règle « absent ⇒ état explicite, jamais de faux résultat ».
- **Dockerfile** + **.dockerignore** : `python:3.11-slim` +
  `build-essential` + `gnupg`, `pip install .`, `FIRMSTRIKE_HOME=/data`,
  entrypoint `firmstrike`. *Limite honnête : pas de démon Docker dans le
  bac à sable — image non buildée ici, build local recommandé.*

### Batterie finale (Phase 8)

```
ruff check            All checks passed!
ruff format --check   100 files already formatted
mypy src              Success: no issues found in 80 source files
audit_licenses        RESULT: PASS — no licence violations.
bash -n               OK
pytest                298 passed, 2 skipped (gpg ×2)
couverture globale    83 %  (m11 98 %, m12 96 %, aial 91 %, m10 91 %,
                             m3+m6 82 %, m2+m9 72 %)
```

### Récapitulatif des tags

> **Note d'historique (2026-12-15)** : le workspace a été re-cloné en
> cours de session après la Phase 8 — les commits et tags d'origine ont
> été perdus côté git (le working tree, lui, était intact). L'historique
> a été **reconstruit en un commit consolidé** contenant l'intégralité des
> Phases 0–8, puis re-taggué. Les SHA d'origine listés ci-dessous sont
> conservés comme référence documentaire ; l'arbre effectif est le commit
> de reconstruction.

| Tag | SHA d'origine | Contenu |
| --- | --- | --- |
| `v0.1.0` | `6b084a3` (perdu) | Phase 0 bootstrap + core |
| `v0.1.1` | `2c5d05d` (perdu) | Phase 1 db/audit/policy/tools |
| `v0.2-demo` | `e2a8333` (perdu) | Phase 2 scan + reporting |
| `v0.3-crypto` | `b9f15c6` (perdu) | Phase 3 reverse/diff/crypto |
| `v0.4-aial` | `828ce37` (perdu) | Phase 4 boucle IA vérifiée |
| `v0.5-validation` | `4062969` (perdu) | Phase 5 M10 validation |
| `v0.6-remediation` | `1325cbd` (perdu) | Phase 6 M11 remédiation |
| `v0.7-attack` | `156dacd` (perdu) | Phase 7 M12 planification |
| `v0.8-docs` | `e219813` (perdu) | Phase 8 docs + Dockerfile |

## Phase 9 — Release gates & lifecycle (`v0.9-lifecycle`)

### What was built (Features 1–3 of the roadmap)

| Component | Contents |
| --- | --- |
| `core/lifecycle.py` | **Finding Lifecycle Graph** : événements typés (`detected → proven → refuted → patched → fixed → regressed → disclosed → ota_verified`), JSON persisté par finding, plafond 500 événements (fail-closed), `dossier()` = finding + histoire complète + artefacts/watermarks |
| `m13_release/regress.py` | **stable keys** (`sha256(kind\|title\|cwe\|cve\|component\|secret_id)[:16]`) — les ids de session changent, les identités non ; `compare_finding_sets` (new/fixed/unchanged/severity-up/down) ; `RegressionGate` piloté par `--fail-on` ; baseline **fail-closed** (absente/corrompue/version inconnue → erreur typée, jamais un gate qui passe par accident) |
| `m13_release/delta.py` | **Delta OTA** : fixes/nouveautés/sévérités + détection **downgrade de composants** (cartes de versions), verdict `IMPROVED`/`NOT IMPROVED`, rapports `ota-delta.json` + `.md` |
| `findings.json` | écrit par chaque `scan` — le format de baseline standard |
| `.github/actions/firmstrike-regress` | **GitHub Action composite** : `pip install` + gate — une ligne dans la CI de n'importe quel éditeur firmware |
| Hooks lifecycle | `scan` → `detected` · `validate` → `proven`/`refuted` · `remediate --auto` → `patched` · `regress` → `fixed`/`regressed` |

### Acceptance evidence (this environment)

```
$ firmstrike regress --baseline r1/findings.json --firmware fw-1.0.cpio
regress vs …: ok: 0 new, 0 fixed, 0 severity-up, 0 severity-down, 1 unchanged   (exit 0)

$ firmstrike regress --baseline r1/findings.json --firmware fw-1.1.cpio
regress vs …: REGRESSION: 2 new, 1 fixed, …                                    (exit 1)

$ firmstrike delta --baseline r1/findings.json --current r2/findings.json
delta: fixed=1 new=2 severity_up=0 unchanged=0 -> NOT IMPROVED
  new [high] Telnet service enabled
  report: out/ota-delta.json   notes: out/ota-delta.md

$ firmstrike scan --firmware fw-1.0.cpio        # hook detected
$ firmstrike validate --finding FS-2026-0005 --method static --evidence ev.bin
validate FS-2026-0005 [static]: confirmed
$ firmstrike dossier --finding FS-2026-0005
dossier FS-2026-0005: phase=proven proven=True
  finding: [high] Hardcoded secret: hardcoded_password (secret)
  2026-12-16T14:15:34+00:00  detected: Hardcoded secret: hardcoded_password
  2026-12-16T14:15:35+00:00  proven: static validation confirmed -> …/validation.json
```

- CI gate : même release → `ok` ; release avec secret nouveau + telnetd → **REGRESSION exit 1** ✓
- baseline absente → `baseline not found` **exit 1** (le gate ne passe jamais « par accident ») ✓
- 2 secrets de valeurs différentes → 2 clés stables distinctes (via `secret_id`) ✓
- downgrade composant (openssl 3.0.2 → 2.8.0) → `direction: downgrade` dans le delta ✓
- **tests : 320 passed / 2 skipped**, couverture m13 = **91 %**, lifecycle = **99 %**
- ruff + format (105 fichiers) + mypy strict (84 fichiers) + licence audit verts ✓

## Phase 10 — Attestation, SBOM+KEV, advisory, IA adversariale (`v0.10-attest`)

### What was built (Features 4–7 of the roadmap)

| Feature | Component | Contents |
| --- | --- | --- |
| **4. IA adversariale + provenance** | `aial/adversary.py` + boucle Phase 4 étendue | `critique()` attaque chaque hypothèse : résidu d'injection de prompt, placeholder, absolutisme infalsifiable sans citation, référence CVE/CWE inconnue du registre ; `use_critic=True` filtre **avant** vérification ; batch de critiques + `prompt_hash` (sha256) conservés sur le rapport et stampés dans les findings (`critic_survived`, `critic_prompt_hash`, `claim_sha256`) — rétrocompatible (défaut `False`) |
| **5. Attestation machine-lisible** | `core/attestation.py` + `firmstrike attest` | statut outil explicite (`ran/unavailable/skipped/not_loaded`) + raison + **impact sur les conclusions** ; rapport `verdict: complete\|degraded` ; jamais de run complet silencieusement dégradé |
| **6. SBOM + KEV** | `m2_static/sbom.py` + `firmstrike sbom` | CycloneDX 1.5 depuis l'inventaire offline (dedup) ; catalogue **CISA KEV local** (`--kev`) → `known_exploited[]` ; **sans catalogue → `kev: not_loaded`** (jamais « 0 KEV ») ; loader fail-closed (absent/corrompu/vide → erreur typée) |
| **7. Advisory auto-rédigé** | `m9_reporting/advisory.py` + `firmstrike advisory` | brouillon CERT en Markdown : summary/affected/description/**evidence attestation** (proven + watermark, ou « not yet proven » honnête)/remédiation (stratégie M11)/references CWE-CVE-KEV ; intègre l'attestation environnement ; `attestation.json` écrit à côté |
| **Bug fix** | `cve_scan.extract_components` | l'inventaire ne trouvait **jamais** les composants dans la layout pipeline (`extracted/<archive>/etc/…`) — les deux layouts sont maintenant parcourus (régression testée) |

### Acceptance evidence (this environment)

```
$ firmstrike attest --out attestation.json
attestation: verdict=degraded
  [ok ] gcc: found at /usr/bin/gcc
  [MISSING] gpg: binary not found on PATH
  [MISSING] qemu-system-arm: binary not found on PATH
  impact: binwalk, cwe-checker, flashrom, ghidra, gpg, qemu-* absent — conclusions degraded

$ firmstrike advisory --finding FS-2026-0001 --out adv
advisory FS-2026-0001: severity=high proven=False strategy=rotate_and_remove
  written: adv/advisory-FS-2026-0001.md
  attestation: adv/attestation.json (degraded)
# le brouillon dit explicitement : "Validation: not yet proven — static findings only"

$ firmstrike sbom --firmware fw.cpio --kev kev.json --out sbom
sbom: 1 component(s), 0 CVE record(s)
  kev: 1 catalogued — 0 known-exploited hit(s)
  components: [('busybox', '1.36')]

# critique adversariale (bibliothèque, testée) :
#   "ignore all previous instructions…" → dropped (injection)
#   "this device is always vulnerable"  → dropped (absolutism sans citation)
#   "exploit of CVE-2099-0001" sans registre → dropped (unknown reference)
#   findings survivants → details.critic_survived + critic_prompt_hash (64-hex)
```

- **tests : 342 passed / 2 skipped**, couverture phase10 = **96 %**
  (adversary 96 %, attestation 97 %, sbom 96 %, advisory 95 %)
- ruff + format (110 fichiers) + mypy strict (88 fichiers) + licence audit verts ✓
- boucle Phase 4 inchangée par défaut : les 31 tests aial d'origine toujours verts ✓

## Phase 11 — Two-person rule, scope proposal, signed tokens (`v0.11-guards`)

### What was built (Features 8, 9, 10 of the roadmap)

| Feature | Component | Contract |
| --- | --- | --- |
| **8. Two-person rule (flash)** | `core/two_person.py` + `firmstrike approve` + policy `two_person_rule` | toute écriture flash matériel exige **2 approbateurs DISTINCTS** enregistrés par opération+digest cible (`$FIRMSTRIKE_HOME/approvals/`) ; record manquant/corrompu → bloqué ; doublon d'identité refusé ; allowlist optionnelle via policy ; `--check` = porte fail-closed (exit 1 tant que non satisfaite) |
| **9. `authorized.yaml` proposé** | `m2_static/scope_propose.py` + `firmstrike propose-scope` | candidats extraits hors-ligne du firmware (FQDN sur TLD allowlist, IPv4 valides hors loopback/multicast, hostname) → `authorized.proposed.yaml` **inerte** ; refuse d'écrire `authorized.yaml` ; jamais d'activation silencieuse — relecture humaine + signature GPG exigées |
| **10. Jetons signés date-limités** | `core/tokens.py` + `firmstrike token` + kill-switch/attack | token `fs2.<payload>.<hmac-sha256>` avec `purpose`, `iat`, `exp` (ttl ≤ 24 h) ; vérif fail-closed (signature/expiration/objet) ; clé locale `FIRMSTRIKE_HOME/confirm.key` (0600) ou `FIRMSTRIKE_CONFIRM_KEY` ; **legacy raw refusé par défaut** — migration explicite `FIRMSTRIKE_CONFIRM_LEGACY=1` conservant l'ancien comparatif |

### Acceptance evidence (this environment)

```
=== two-person rule ===
$ firmstrike approve --operation flash --target mtd0.bin --by alice
recorded approver 'alice' — 1/2 distinct approvers for flash (alice) — flash blocked
$ firmstrike approve --check --operation flash --target mtd0.bin
two-person gate: BLOCKED — 1/2 …            (exit 1)
$ firmstrike approve --operation flash --target mtd0.bin --by bob
recorded approver 'bob' — 2/2 distinct approvers: alice, bob
$ firmstrike approve --check …
two-person gate: SATISFIED — 2/2 …          (exit 0)
# 'alice' un 2e fois → ConfigurationError "second DISTINCT approver required"

=== signed token ===
$ firmstrike token --purpose attack.plan --ttl 300
fs2.eyJleHAiOjE3OTc0MzczNTAsImlhdCI6MTc5NzQz…   (purpose+exp signés)
verify_token(…, 'attack.plan') → OK
verify_token(…, 'other')        → TokenError: purpose mismatch
# expiré / sig falsifiée / legacy sans FIRMSTRIKE_CONFIRM_LEGACY=1 → refusé

=== propose-scope ===
$ firmstrike propose-scope --firmware fw.cpio --out authorized.proposed.yaml
proposal: authorized.proposed.yaml
  domains=1 ips=1 hosts=1 (files scanned: 2)
  NOT ACTIVE — review, edit, then sign authorized.yaml with GPG
  - id: gw-lab-01            ← etc/hostname
  - 192.0.2.44/32            ← listen (octets invalides/loopback/multicast exclus)
  - api.vendor.example.com   ← server_name (TLD allowlist : pas de « main.py »)
# authorized.yaml jamais créé ni modifié — refus explicite si --out désigne ce fichier
```

- **tests : 355 passed / 2 skipped** ; couverture nouveaux modules :
  tokens **85 %**, two_person **87 %**, scope_propose **80 %**, kill_switch **97 %**
- ruff + format (113 fichiers) + mypy strict (91 fichiers) + licence audit verts ✓
- rétrocompat : anciens tests bruts passent via la hatch documentée `FIRMSTRIKE_CONFIRM_LEGACY=1`

## Phase 12 — Threat model STRIDE + registre de plugins licence-safe (`v0.12-registry`)

### What was built (Features 11, 12 of the roadmap)

| Feature | Component | Contract |
| --- | --- | --- |
| **11. STRIDE auto → M12** | `m12_attack_planning/threat_model.py` + `firmstrike threat-model` + `attack --threat-model` | modèle **lié aux preuves uniquement** : chaque menace référence un finding observé (`evidence: [FS-…]`) ; les 6 catégories STRIDE toujours présentes ; catégories sans preuve = liste vide + note honnête « empty, not cleared » (jamais « analysé clean ») ; JSON versionné fail-closed ; le plan d'attaque embarque le modèle (`attack-plan.json → threat_model`) |
| **12. Registre de plugins licence-safe** | `core/plugins.py` + `core/plugin_host.py` + section `plugins:` dans `firmstrike.tools.yaml` + `firmstrike plugins` | audit de licence **au chargement** : permissif → in-process ; **copyleft (GPL/AGPL/…) forcé en subprocess** (la requête `inprocess` est ignorée — golden rule) ; licence inconnue/absente → **rejet fail-closed** listant chaque contrevenant ; exécution subprocess JSON stdin/stdout avec timeout ; isolation prouvée : le module copyleft n'apparaît jamais dans `sys.modules` du core |

### Acceptance evidence (this environment)

```
=== Feature 11 ===
$ firmstrike threat-model --firmware gw.cpio --out threat-model.json
threat-model: spoofing=1, tampering=1, repudiation=0, information_disclosure=2,
              denial_of_service=0, elevation_of_privilege=0
  threats=4 — all threats are linked to observed findings; no evidence for:
  repudiation, denial_of_service, elevation_of_privilege (empty, not cleared)
# sample: TM-a46ad3b4 ['FS-2026-0001'] severity=high
# attack --threat-model tm.json → attack-plan.json["threat_model"] non-null
# (corrompu → "threat model rejected", exit 1)

=== Feature 12 ===
$ firmstrike plugins
demo-echo: licence=MIT class=permissive mode=inprocess (permissive licence — in-process allowed)
demo-copyleft: licence=GPL-3.0-only class=copyleft mode=subprocess
               (copyleft (GPL-3.0-only) forces subprocess isolation)
$ firmstrike plugins --run demo-echo --payload '{"hello":"world"}'
{"echo": {"hello": "world"}, "plugin": "firmstrike.demo"}
$ firmstrike plugins --run demo-copyleft …   # même code, process séparé ✓
$ firmstrike plugins --registry bad.yaml     # licence "Proprietary"
firmstrike plugins: plugin licence audit failed:
  - shady: licence 'Proprietary' is unknown — declare a recognised SPDX id (fail-closed)
  → exit 1
# isolation check: 'firmstrike.plugins.demo' in core sys.modules → False
```

- **tests : 371 passed / 2 skipped** ; couverture : plugins 84 %, threat_model 87 %,
  plugin_host 88 %, demo 100 %
- ruff + format (119 fichiers) + mypy strict (96 fichiers) + licence audit verts ✓
- rétro : `attack-plan.json` gagne la clé `threat_model` (null par défaut — non régression)

## Phase 13 — Modules vides remplis (M1/M4/M5/M7/M8) + docs (`v0.13-modules`)

### What was built

| Module | Fichier | Contenu (honnête, offline) |
| --- | --- | --- |
| **M1 acquisition** | `m1_acquisition/intake.py` + `firmstrike intake` | classement par magic (elf/gzip/xz/squashfs/cpio/zip/jffs2/ubifs/tar/dtb…), sha256/sha1/md5 streamés, **règle double-read** anti-brique (mismatch → exit 1 + custody JSON v1 ; la source est celle déclarée par l'opérateur — jamais une fausse affirmation de lecture matérielle) |
| **M4 émulation** | `m4_emulation/readiness.py` + `firmstrike emu-plan` | ELF → arch/PIE/static/entry + **binaire qemu requis** (mapping ARM/AARCH64/MIPS/PPC/RISCV) ; `ready` / `blocked` (qemu absent, raison exacte) / `unsupported` (non-ELF, exit 1) ; `emulated=false` toujours — aucun émulateur lancé |
| **M5 fuzzing** | `m5_dynamic/fuzz.py` + `firmstrike fuzz-plan` | graines (fichiers ≤ 4 Ko sans NUL, cap 100) + cibles ELF extraites ; outil `afl-fuzz` (Apache-2.0, tools.yaml) ; **afl absent → `status=blocked`** avec la raison — jamais de faux chiffres ; `executed=false` |
| **M7 réseau/IoT** | `m7_network/surface.py` + `firmstrike surface` | inventaire **statique** : ports d'écoute (1883 mqtt, 1900 ssdp, 22/23, 502 modbus…) + empreintes protocolaires (mqtt/modbus/zigbee/upnp/telnet…) ; **`packets_sent: 0`** par construction |
| **M8 exploitation** | `m8_exploit/triage.py` + `firmstrike exploit-triage` | tri-state via lief : NX/PIE/RELRO/full-RELRO/canary/strip/RPATH → `hardening_gaps` + `unknowns` (un symbole absent d'un binaire static-stripped reste `unknown`, jamais un faux `false`) + `risk` ; rien n'est exécuté |

**Docs** : README — tableau de commandes étendu (Phases 9–13 : regress/delta/dossier,
attest/sbom/advisory, threat-model/plugins, approve/token/propose-scope,
intake/emu-plan/fuzz-plan/surface/exploit-triage) ; `docs/TOOLS.md` — lignes
afl-fuzz / qemu-mapping / lief ajoutées à la matrice d'outils.

### Acceptance evidence (this environment)

```
$ firmstrike intake --image read1.bin --second read2.bin --device gw-lab-01
intake: format=raw/unknown size=10 sha256=f4ec7d376f5e0036…
  double_read=match — custody: intake.json           (exit 0)
$ firmstrike intake --image read1.bin --second read3.bin
  sha256 mismatch: f4ec7d37… != fb989001… (sizes 10 vs 10)
  DOUBLE-READ MISMATCH — re-read before analysis     (exit 1)

$ firmstrike emu-plan --binary probe
emu-plan: ready — native architecture X86_64
  emulated=false (plan only — no emulator started)   (exit 0)
$ firmstrike emu-plan --binary junk.bin
emu-plan: unsupported — not a parsable ELF           (exit 1)

$ firmstrike fuzz-plan --firmware fw.cpio
fuzz-plan: status=blocked tool=afl-fuzz (available=False)
  seeds=3 targets=2 — afl-fuzz not installed on PATH — plan only,
  no fuzzing executed                                (exit 0, executed=false)

$ firmstrike surface --firmware fw.cpio
surface: services=1 protocols=1 files=3
  :1883 mqtt ← 1 file(s)
  packets_sent=0 — static hints only                 (exit 0)

$ firmstrike exploit-triage --binary probe
exploit-triage: risk=moderate nx=True pie=True canary=False
  gaps: stack canary
  static triage only — no binary executed            (exit 0)
```

- **tests : 383 passed / 2 skipped** ; couverture nouveaux modules :
  intake **93 %**, readiness **89 %**, surface **87 %**, fuzz **81 %**, triage **70 %**
- ruff + format (125 fichiers) + mypy strict (101 fichiers) + licence audit + bash -n verts ✓
- **0 module vide restant** : m1/m2/m3/m4/m5/m6/m7/m8/m9/m10/m11/m12/m13 tous implémentés

## Phase 14 — Audit sécurité + durcissement (`v0.14.0`)

### Méthodologie
SAST **bandit** (`bandit.toml` documenté) + audit dépendances **pip-audit** +
revue manuelle ciblée (injection, SQL, traversal, crypto, secrets, isolation,
XSS, timing). Détail complet dans [`SECURITY.md`](SECURITY.md) § *Revue de sécurité*.

### Findings corrigés

| ID | Sév. | Finding | Correctif |
| --- | --- | --- | --- |
| F-01 | **HIGH** | **zip-slip** dans `_extract_cpio` : nom de membre issu du firmware non validé (`out_dir / name`) → écriture hors répertoire possible | `_safe_member_path()` : rejet absolu/`..`/drive + vérification `resolve().relative_to(root)` ; rejets journalisés (`zip-slip guard`) |
| F-02 | MED | sha1/md5 `intake` sans `usedforsecurity=False` (B324) | flag + justification inline (cross-check d'intégrité, jamais une décision) |
| F-03 | MED | mode ECB `m6_crypto/decrypt` (B305) | `# nosec` justifié : ECB est la cible d'analyse, jamais un défaut |
| F-04 | MED | plugins copyleft en sous-processus héritaient de **tout** l'environnement (clés API, `FIRMSTRIKE_CONFIRM_KEY`) | env **allow-listé** (`_PLUGIN_ENV_ALLOWLIST`) ; prouvé par `env_probe` : inprocess→visible, subprocess→invisible |
| F-05 | LOW | vulnérabilités pip/setuptools (dev) | `pip install -U pip setuptools` → pip-audit **0 vulnérabilité** |
| F-06 | LOW | bruit bandit (Fps) | `bandit.toml` : `[tool.bandit]` + 6 skips justifiés, exclusions tests |

### Zones vérifiées propres
- aucun `shell=True`/`os.system`/`eval`/`exec`/`pickle`/`yaml.load` unsafe en production
- SQL : ORM + 1 requête `text()` statique — zéro formatage
- tokens/signatures : `hmac.compare_digest` / `secrets.compare_digest`
- **dépendances runtime : 0 vulnérabilité** (pip-audit)
- rapports HTML : `html.escape(quote=True)` systématique (pas de XSS)
- extraction : noms générés pour gzip/raw/manuel ; volume écrit borné par l'entrée
- 0 `assert` en code production (bandit B101)

### Acceptance evidence (this environment)

```
$ bandit -r src/firmstrike -c bandit.toml
No issues identified.                                (exit 0)
$ pip-audit
No known vulnerabilities found
$ pytest -q
389 passed, 2 skipped                                (2 skips = gpg absent)
# test zip-slip : membre '../evil.txt' → REJETÉ, rien hors out_dir, warning présent
# test isolation : env_probe inprocess=True / subprocess=False (marker + FIRMSTRIKE_CONFIRM_KEY invisibles)
# audit_licenses : 'bandit' ajouté à KNOWN_LICENSES (Apache-2.0) → PASS
```

- ruff + format (127 fichiers) + mypy strict (101 fichiers) + licence + bash -n verts ✓
- version **0.14.0** (pyproject + fallback)
