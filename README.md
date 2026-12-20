<div align="center">
  <img src="assets/icons/ilpanda-128x128.png" alt="IlPanda Logo" width="128" height="128" />
  <h1>IlPanda</h1>
  <p><strong>Browser web originale in Rust sviluppato da <code>d4ruerk</code> sull'architettura <em>Must</em>, barra laterale adattiva, isolamento per sito schemeful (PSL), player video avanzato, supporto estensioni Chrome &amp; Firefox e sicurezza Zero-Trust.</strong></p>

  <p>
    <a href="https://github.com/d4ruerk/IlPanda/releases"><img src="https://img.shields.io/badge/version-1.1.6-2ecc71?style=flat-square" alt="Version 1.1.6" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL_3.0-blue.svg?style=flat-square" alt="License: GNU GPL-3.0" /></a>
    <a href="https://ko-fi.com/d4ruerk"><img src="https://img.shields.io/badge/Donate-Ko--fi-ff5e5b.svg?style=flat-square&logo=kofi&logoColor=white" alt="Support on Ko-fi" /></a>
    <a href="#compilazione-e-test"><img src="https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS-4a90e2?style=flat-square" alt="Cross Platform" /></a>
  </p>
</div>

---

## 👤 Autore & Supporto
* **Autore e Titolare IP:** `d4ruerk`
* **Repository:** [https://github.com/d4ruerk/IlPanda](https://github.com/d4ruerk/IlPanda)
* **Supporta lo Sviluppo:** [https://ko-fi.com/d4ruerk](https://ko-fi.com/d4ruerk)

---

## ⚠️ Stato Attuale e Limiti Dichiarati (Trasparenza `R4`)
* **Backend di rendering transitorio:** Su Linux, IlPanda v1.1.6 utilizza **WebKit2GTK 4.1** come backend di rendering transitorio tramite `crates/must-backend-webkit` con schede separate (`WebKitWebView` per tab, distrutte su sospensione), regole `WebKitUserContentFilterStore`, script isolati (`ilpanda_ext`, `ilpanda_ctx`, `ilpanda_media`), interfaccia **Liquid Glass** (sfocatura live con opzione Colore Statico o Dinamico dal sito), **Modalità Lettura** (`F9` / `Ctrl+Alt+R`), traduzione in-place avanzata, Modalità Notte Adattiva potenziata, controllo aggiornamenti GitHub integrato e player video avanzato (`0.25x`–`5.0x`, volume boost `0%`–`500%` con limiter Web Audio, download diretto `http(s)` e sottotitoli locali `.vtt`/`.srt`/CC). Su Windows e macOS è presente un ponte applicativo TCP locale transitorio (`127.0.0.1:0`). Supporto nativo HTTP/1.1, HTTP/2, HTTP/3 (QUIC), IPv4/IPv6 e formati multimediali completi.
* **Crittografia Vault (`CRY-6`):** La crittografia applicativa (`ChaCha20-Poly1305` + `PBKDF2-HMAC-SHA256`) utilizza il CSPRNG di sistema (`CRY-1`) e supera i vettori ufficiali RFC/NIST (`CRY-2`), ma è un'**implementazione propria non ancora sottoposta ad audit di sicurezza esterno**.
* **Estensioni WebExtension:** Il runtime `must-extensions` supporta il caricamento `.crx`/`.xpi`, match URL e injection di content script / CSS con shim `chrome.*` / `browser.*` (supporto parziale rispetto alle API complete dei browser monolitici; vedere [docs/extensions-compat.md](docs/extensions-compat.md)).
* **Confinamento `unsafe` (`R7`):** Tutte le syscall OS e gli accessi WebKit FFI sono confinati in `crates/must-sys`, mentre 12 crate applicativi/engine applicano `#![forbid(unsafe_code)]`; i residui binding widget GTK3 di `ilpanda-app/src/gui.rs` sono inventariati in [docs/UNSAFE_AUDIT.md](docs/UNSAFE_AUDIT.md).

---

## 🗂️ Struttura del Repository
* `crates/must-sys`: Unico crate per syscall OS (`getrandom`, Landlock, `mlock`, `malloc_trim`, `inotify`) e FFI WebKit2GTK transitorio.
* `crates/must-render-api`: Contratti `Surface`, `ContentBackend`, `NullBackend`, router `compat` + LFR locale e nodi DOM arena (`<= 32B`).
* `crates/must-backend-webkit`: Adattatore transitorio WebKit2GTK (`legacy-webkit`) con verifica sandbox `bwrap`/Flatpak.
* `crates/must-ipc`: Framing binario versionato e limitato in lunghezza per comunicazione multi-processo.
* `crates/ilpanda-core`: Configurazione, crittografia RFC 8439 + PBKDF2-HMAC-SHA256, gestione profili, permessi a 4 stati, export/shredding GDPR (`#![forbid(unsafe_code)]`).
* `crates/ilpanda-engine`: Architettura originale **Must** (`psl.rs` con `public_suffix_list.dat` canonico, `OriginSiteIsolator` schemeful **PSL-1..4**, `MustShieldEngine` zero-alloc, `MustAntiFingerprintEngine`, `MustMemoryManager`) (`#![forbid(unsafe_code)]`).
* `crates/ilpanda-sandbox`: Container sandbox per scheda con Landlock LSM, `PR_SET_NO_NEW_PRIVS`, `rlimit`, namespace e canary honeypot `inotify` (`#![forbid(unsafe_code)]`).
* `crates/ilpanda-vaultd` & `crates/ilpanda-mcp`: Demoni out-of-process confinati con Landlock/`PR_SET_NO_NEW_PRIVS` (`#![forbid(unsafe_code)]`).
* `crates/ilpanda-ui`: Tema adattivo/statico WCAG AA e pagine interne accessibili `panda://newtab` (Zero-Egress locale di default), `panda://settings`, `panda://adblock` (alias `panda://shield`), `panda://webapps`, `panda://about`, `panda://extensions`, `panda://permissions`, `panda://vault`, `panda://downloads` (`#![forbid(unsafe_code)]`).
* `crates/ilpanda-app`: Shell desktop GTK3 coordinata con `must-backend-webkit`.
* `crates/must-extensions`, `crates/ilpanda-updater`, `crates/ilpanda-webapp`: Runtime estensioni `.crx`/`.xpi`, updater SHA-256 e gestore WebApp (`#![forbid(unsafe_code)]`).
* **Conformità UE / Italia / GitHub:** `LICENSE` (GNU GPL-3.0-or-later), `NOTICE`, `PRIVACY_POLICY.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `Cargo.lock` (SBOM EU CRA).

---

## 🛠️ Compilazione e Test

```bash
# Verifica completa del workspace e di tutti i target
cargo check --workspace --all-targets

# Esegui tutte le suite di test (PSL, Crypto RFC/NIST, Sandbox, UI WCAG, Sicurezza Adversarial)
cargo test --workspace

# Benchmark locali riproducibili (zero telemetria, output in docs/benchmarks/)
./scripts/bench.sh

# Rigenera bundle Flatpak (richiede flatpak-builder)
./scripts/update_and_build.sh
```

Altri target:
* **Arch Linux / CachyOS nativo:** `cd scripts && makepkg -si` (`scripts/PKGBUILD`)
* **Windows 10/11:** `scripts/build_windows.ps1` + `scripts/installer_windows.iss`
* **macOS:** `scripts/build_macos.sh`
