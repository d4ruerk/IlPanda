# Changelog

Tutte le modifiche rilevanti a **IlPanda** sono documentate in questo file in formato [Keep a Changelog](https://keepachangelog.com/it/1.1.0/) e seguono il versionamento semantico [SemVer](https://semver.org/lang/it/).

## [1.1.0] - 2026-12-15

### Added
- **Confinamento FFI (`crates/must-sys`):** Centralizzati syscall OS, `getrandom`/CSPRNG, Landlock LSM, `mlock`, `malloc_trim`, `inotify`, `dlopen`/`dlsym` e wrapper opachi WebKit2GTK; aggiunto `#![forbid(unsafe_code)]` su `ilpanda-core`, `ilpanda-engine`, `ilpanda-sandbox`, `ilpanda-vaultd`, `ilpanda-mcp`, `ilpanda-ui`, `ilpanda-updater`, `ilpanda-webapp`, `must-extensions`, `must-render-api`, `must-backend-webkit`, `must-ipc`.
- **Astrazione Rendering & Router Strangler:** Nuovi crate `must-render-api` (`Surface`, `ContentBackend`, `NullBackend`, `compat` con `probe` & `LfrTracker`, `dom::Node <= 32B`), `must-backend-webkit` (`WebKitAdapter`, `WebKitSandboxReport`) e `must-ipc` (framing binario versionato con cap `4 MiB`).
- **Site Isolation Schemeful (`PSL-1..4`):** Integrati `public_suffix_list.dat` canonico (MPL-2.0, ICANN + PRIVATE), `test_psl.txt` (CC0) e parser clean-room `crates/ilpanda-engine/src/psl.rs` (78/78 vettori ufficiali verdi).
- **Documentazione & Governance:** Aggiunti `docs/design-notes/*.md`, `docs/SPEC_CRITIQUE_AND_IMPROVEMENTS.md`, `docs/ARCHITECTURE_SPEC_MUST_v1.1.md`, `docs/THREAT_MODEL.md`, `docs/UNSAFE_AUDIT.md`, `docs/DEPENDENCIES.md`, `docs/EXCEPTIONS.md`, `docs/ARCHITECTURE.md`, `docs/IP_PROVENANCE.md`, `docs/extensions-compat.md`, `NOTICE`, `scripts/bench.sh` e `.github/workflows/ci.yml`.
- **Impostazioni UI & Accessibilità v1.1.0:** Aggiunti `compact_mode`, `ambient_gradient`, `remote_newtab_wallpaper` (opt-in, `false` di default) e `reduced_motion` (EAA / Legge Stanca L. 4/2004).

### Changed
- **Nuova Scheda Zero-Egress di Default (GDPR / INV-6):** `panda://newtab` usa ora uno sfondo gradiente CSS 100% locale; gli sfondi remoti (`images.unsplash.com`) sono disattivati di default e attivabili solo esplicitamente in `panda://settings`.
- **Shell `ilpanda-app/src/gui.rs`:** Consolidati i 29 puntatori statici `AtomicPtr` in `UiShellHandles`, unificati i punti di montaggio del viewport (`mount_viewport_widget`), rimossi tutti i simboli `webkit_` da `ilpanda-app` e rimossi `libc` e `tempfile` dalle dipendenze release.
- **Ottimizzazione Hot-Path (`ilpanda-engine`):** Sostituito il loop $O(N)$ con `format!` in `MustEngine::should_block_request` con lookup suffissi zero-alloc unificato e fast-path in `strip_tracking_parameters` e `MustShieldEngine::should_block`.
- **Schermate Interne (`ilpanda-ui`):** Rinnovate `panda://newtab`, `panda://settings`, `panda://shield` e `panda://about` con stato sandbox live, LFR locale, disclosure CRY-6 e migliore ergonomia tastiera.

### Security
- **CRY-1..6:** Rimossa la fallback debole (`SystemTime` + indirizzo stack) in `crypto.rs::generate_random_bytes`; ora usa esclusivamente il CSPRNG del sistema operativo (`getrandom` / `/dev/urandom` / `SecRandomCopyBytes` / `BCryptGenRandom`). Aggiunta suite `crypto_vectors_tests.rs`.
- **Daemon Confinement & Sandbox Verification:** Applicato `Landlock` + `PR_SET_NO_NEW_PRIVS` in `ilpanda-vaultd` e `ilpanda-mcp`; verificato `webkit_web_context_get_sandbox_enabled` + `bwrap` fuori da Flatpak e segnalato chiaramente in `panda://shield`.
- **Anti-Fingerprinting (`T4`):** Esteso `MustAntiFingerprintEngine` con protezione `CanvasRenderingContext2D.prototype.getImageData` e mascheramento `Function.prototype.toString`.

## [1.0.0] - 2026-12-12
- Rilascio iniziale di IlPanda Browser con architettura Must, UI adattiva e runtime estensioni `.crx`/`.xpi`.
