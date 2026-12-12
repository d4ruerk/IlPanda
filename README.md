<div align="center">
  <img src="assets/icons/ilpanda-128x128.png" alt="IlPanda Logo" width="128" height="128" />
  <h1>🐼 IlPanda Browser (v1.0.0)</h1>
  <p><strong>Browser web originale in Rust basato sull'architettura <em>Must</em>, barra laterale a scomparsa animata, supporto estensioni Chrome &amp; Firefox e sicurezza Zero-Trust.</strong></p>

  <p>
    <a href="https://github.com/d4ruerk/IlPanda/releases"><img src="https://img.shields.io/badge/version-1.0.0-2ecc71?style=flat-square" alt="Version 1.0.0" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL_3.0-blue.svg?style=flat-square" alt="License: GNU GPL-3.0" /></a>
    <a href="https://ko-fi.com/d4ruerk"><img src="https://img.shields.io/badge/Donate-Ko--fi-ff5e5b.svg?style=flat-square&logo=kofi&logoColor=white" alt="Support on Ko-fi" /></a>
    <a href="#flatpak"><img src="https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS-4a90e2?style=flat-square" alt="Cross Platform" /></a>
  </p>
</div>

---

## 👤 Autore & Supporto
* **Autore e Titolare IP:** `d4ruerk`
* **Repository:** [https://github.com/d4ruerk/IlPanda](https://github.com/d4ruerk/IlPanda)
* **Supporta lo Sviluppo:** [https://ko-fi.com/d4ruerk](https://ko-fi.com/d4ruerk)

---

## 🗂️ Struttura del Progetto
* **`IlPanda 1.0.0.flatpak`:** Bundle standalone Flatpak (v1.0.0) rigenerato automaticamente ad ogni aggiornamento tramite `./scripts/update_and_build.sh`.
* **`source/`:** Codice sorgente originale 100% Rust:
  * `crates/ilpanda-core`: Configurazione, crittografia RFC 8439 ChaCha20-Poly1305 + PBKDF2-HMAC-SHA256, isolamento profili, gestore permessi stile Android a 4 stati, export/shredding GDPR.
  * `crates/ilpanda-engine`: Architettura originale **Must** (`MustEngine`, `OriginSiteIsolator`, `MustAntiFingerprintEngine`, `MustMemoryManager`) e circuito first-party **Must Shield**.
  * `crates/ilpanda-sandbox`: Container sandbox per scheda con Landlock LSM, `PR_SET_NO_NEW_PRIVS`, `rlimit`, Linux namespaces e canary honeypot `inotify`.
  * `crates/must-extensions`: Runtime puro Rust per estensioni **Chrome (`.crx` MV2/MV3)** e **Firefox (`.xpi` WebExtensions)** con shim unificato `chrome.*` / `browser.*` e protezione anti ZIP-slip / ZIP-bomb.
  * `crates/ilpanda-vaultd`: Demone cassaforte out-of-process con `mlock` e `PR_SET_DUMPABLE=0`.
  * `crates/ilpanda-ui`: Tema adattivo dinamico WCAG AA + temi statici e pagine interne `panda://newtab`, `panda://settings`, `panda://extensions`, `panda://permissions`, `panda://vault`, `panda://shield`, `panda://about`.
  * `crates/ilpanda-app`: Interfaccia desktop Must (GTK3 + WebKit2GTK 4.1 su Linux/CachyOS, ponte app su Windows 10/11 e macOS).
  * `crates/ilpanda-mcp` & `crates/ilpanda-updater` & `crates/ilpanda-webapp`: Server MCP, updater con verifica SHA-256 e gestore WebApp.
* **Documentazione Legale & Community (GitHub / UE / Italia):** `LICENSE` (GNU GPL v3.0), `PRIVACY_POLICY.md` (GDPR UE 2016/679 & Codice Privacy italiano D.Lgs. 196/2003), `SECURITY.md`, `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`.

---

## 🚀 Caratteristiche Principali

1. **Interfaccia Must Adattiva a Scomparsa:**
   * Tema dinamico **Adattivo** predefinito (cambia colore in base al sito visitato) o personalizzabile in `panda://settings` con preset statici e selettore colore libero.
   * Barra laterale con controlli di navigazione, URL pill, griglia Essentials, Spazi (`Personal` / `Work`), gestione multi-scheda reale e compattazione RAM.
2. **Circuito First-Party Must Shield & Scudo Fortezza:**
   * Blocco nativo di annunci, tracker e parametri URL di tracciamento senza dipendenze esterne.
   * Difesa contro fingerprinting avanzato: normalizzazione User-Agent & Client Hints, scudo contro AudioContext silente (vettore AliExpress), Canvas 2D, WebGL, SpeechSynthesis, Battery API e WebRTC IP leak.
3. **Permessi Stile Android a 4 Stati (`panda://permissions`):**
   * *Consenti sempre*, *Consenti solo una volta*, *Non consentire*, *Simula (dati falsi coerenti per non rompere siti o estensioni)*.
4. **Estensioni Chrome (`.crx`) & Firefox (`.xpi`):**
   * Caricamento e unpacker nativo in Rust con controllo anti path-traversal e anti ZIP-bomb.
5. **Cassaforte Password Cifrata (`panda://vault`):**
   * Cifrata con **ChaCha20-Poly1305 (RFC 8439)** e **PBKDF2-HMAC-SHA256**, sbloccabile con Master Password o autorizzazione esplicita dell'utente.

---

## 🛠️ Compilazione, Test e Aggiornamento Automatico Flatpak

```bash
cd source

# Esegui tutti i test, la suite master e rigenera automaticamente ../IlPanda 1.0.0.flatpak
./scripts/update_and_build.sh
```

Altri target:
* **Arch Linux / CachyOS nativo:** `cd source/scripts && makepkg -si` (usa `scripts/PKGBUILD`)
* **Windows 10/11:** `source/scripts/build_windows.ps1` + `source/scripts/installer_windows.iss`
* **macOS (13+ Apple Silicon & Intel):** `source/scripts/build_macos.sh`

---

## 📄 Licenza
Rilasciato sotto **[GNU General Public License v3.0 (GPL-3.0-or-later)](LICENSE)** &copy; 2026 **d4ruerk**.
