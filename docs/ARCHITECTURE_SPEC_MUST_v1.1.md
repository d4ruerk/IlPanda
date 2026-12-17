# IlPanda · Must Architecture Spec v1.1.0 (AI-SSoT — Revised)

```yaml
project: d4ruerk/IlPanda
owner_ip: d4ruerk
license: GNU GPL-3.0-or-later
version: 1.1.0
updated: 2026-12-15
normative: RFC 2119 (MUST, MUST NOT, SHOULD, MAY)
compliance: [GDPR EU 2016/679, ePrivacy 2002/58/EC, D.Lgs. 196/2003, EU CRA 2024/2847, EU EAA 2019/882, L. 4/2004, L. 633/1941, GitHub ToS]
```

---

## 1. Core Architectural Rules (`R1..R9` — Refined)
- **R1 (Clean-room strict):** Every component in IlPanda is original Rust/HTML/CSS authored for `d4ruerk/IlPanda` from public standards (WHATWG, W3C, RFC 8439, Public Suffix List Format) and conceptual UX inspiration only. Zero third-party browser code, stylesheets, or localized strings are copied.
- **R2 (Design-first):** Every new crate (`must-sys`, `must-render-api`, `must-backend-webkit`, `must-ipc`) and major subsystem change is backed by a `docs/design-notes/<area>.md` note before implementation.
- **R3 (Evidence-only claims):** Comparative performance/security claims MUST reference committed JSON under `docs/benchmarks/`.
- **R4 (Honest status):** `WebKit2GTK` is explicitly declared as *backend di rendering transitorio* in `README.md`, `panda://about`, `panda://adblock`, and `metainfo.xml`; internal custom crypto is labeled *non ancora sottoposta ad audit esterno* (**CRY-6**).
- **R5 (Zero silent stubs):** No `todo!()` or silent weak fallbacks in security/crypto paths.
- **R6 (Verify before done):** Workspace builds (`cargo check --workspace --all-targets`) and full test suites (`cargo test --workspace`) MUST pass cleanly.
- **R7 (`unsafe` confinement):** All `unsafe` and `extern "C"` for OS syscalls, WebKit2GTK FFI, Landlock/seccomp, `mlock`, `malloc_trim`, and CSPRNG MUST reside in `must-sys`. All library/engine/security/UI/backend crates MUST enforce `#![forbid(unsafe_code)]`. Residual GTK3 widget pointer calls in `ilpanda-app/src/gui.rs` are explicitly inventoried in `docs/UNSAFE_AUDIT.md` until the native Must shell replaces GTK3.
- **R8 (Crypto & TLS):** OS CSPRNG everywhere (**CRY-1**), RFC/NIST test vectors verified (**CRY-2**), constant-time comparison (**CRY-4**), zero custom TLS.
- **R9 (No regressions):** Performance/RAM budgets tracked locally via `./scripts/bench.sh`.

## 2. Crate Topology (v1.1.0 — 13 Workspace Crates)
- `must-sys`: Sole OS/WebKit FFI crate (mem, random, sandbox, vault, webkit).
- `must-render-api` (`#![forbid(unsafe_code)]`): `Surface`, `ContentBackend`, `NullBackend`, `compat` (`Verdict`, `probe`, `LfrTracker`), `dom` (`NodeId`, `Node` <= 32B).
- `must-backend-webkit` (`#![forbid(unsafe_code)]`, feature `legacy-webkit`): Transitory WebKit2GTK adapter & sandbox verification report.
- `must-ipc` (`#![forbid(unsafe_code)]`): Versioned, length-bounded binary IPC framing (`MAX_FRAME_BYTES = 4 MiB`).
- `ilpanda-core` (`#![forbid(unsafe_code)]`): Config, RFC 8439 ChaCha20-Poly1305 + PBKDF2-HMAC-SHA256, GDPR export/shredding, Android-style 4-state permissions, workspaces, downloads.
- `ilpanda-engine` (`#![forbid(unsafe_code)]`): Clean-room PSL (`public_suffix_list.dat`), `OriginSiteIsolator` (schemeful **PSL-1..4**), `MustShieldEngine`, `MustAntiFingerprintEngine`, `MustProcessScheduler`, `MustMemoryManager`.
- `ilpanda-sandbox` (`#![forbid(unsafe_code)]`): Per-tab Landlock/namespace supervisor & `inotify` honeypot traps backed by `must-sys`.
- `ilpanda-vaultd` (`#![forbid(unsafe_code)]`): Out-of-process hardened vault daemon (`mlock`, `PR_SET_DUMPABLE=0`, peer UID check, Landlock confinement).
- `ilpanda-mcp` (`#![forbid(unsafe_code)]`): Local MCP server with daemon confinement.
- `ilpanda-ui` (`#![forbid(unsafe_code)]`): Serene adaptive/static WCAG AA themes, GTK3 CSS generator, and accessible `panda://` internal pages (zero external egress by default).
- `ilpanda-updater`, `ilpanda-webapp`, `must-extensions` (`#![forbid(unsafe_code)]`).
- `ilpanda-app`: Desktop shell coordinating `must-backend-webkit`, `must-render-api::compat`, `ilpanda-ui`, and `ilpanda-engine`.

## 3. Privacy, Accessibility & Compliance Upgrades (v1.1.0)
- **GDPR / Zero Egress Default (`INV-6`):** `panda://newtab` renders a 100% local atmospheric CSS backdrop by default (`remote_newtab_wallpaper: false`). Remote wallpapers require explicit opt-in in `panda://settings`.
- **EU Accessibility Act (2019/882) & Legge Stanca (L. 4/2004):** `reduced_motion` preference, `@media (prefers-reduced-motion: reduce)`, keyboard `:focus-visible` rings, semantic landmarks, and WCAG AA (`>= 4.5:1`) contrast checks.
- **EU CRA (2024/2847):** Committed `Cargo.lock` SBOM, explicit vulnerability disclosure in `SECURITY.md`, secure-by-default permissions/sandboxing, and automated CI checks.
