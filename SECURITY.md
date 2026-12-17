# Politica di Sicurezza / Security Policy — IlPanda (v1.1.0)

## Versioni Supportate / Supported Versions

| Versione | Supportata |
| -------- | ---------- |
| 1.1.x    | ✅ Sì      |
| 1.0.x    | ⚠️ Aggiornare a 1.1.0 (risolve isolamento PSL e CSPRNG non-Unix) |
| < 1.0    | ❌ No      |

---

## 🛡️ Architettura di Sicurezza Zero-Trust & Trasparenza (v1.1.0)

1. **Confinamento `unsafe` e FFI (`must-sys`):** Tutte le chiamate FFI di sistema (`getrandom`, `prctl`, Landlock LSM, `mlock`, `malloc_trim`, `inotify`, simboli transitori WebKit2GTK) sono confinate in `crates/must-sys`. I crate di libreria, crittografia, engine, sandbox, vault, estensioni, UI, IPC e backend applicano `#![forbid(unsafe_code)]`. I residui binding GTK3 della shell grafica in `ilpanda-app/src/gui.rs` sono tracciati in `docs/UNSAFE_AUDIT.md`.
2. **Site Isolation Schemeful (`PSL-1..4`):** Isolamento per `(space_id, scheme, eTLD+1)` mediante Public Suffix List canonica (`public_suffix_list.dat`, sezioni ICANN + PRIVATE), distinzione trailing-dot e origini opache univoche.
3. **Out-of-Process Vault (`ilpanda-vaultd`) & Daemon Confinement:** `mlock()`, `PR_SET_DUMPABLE=0`, verifica UID socket (`SO_PEERCRED`/`getpeereid`) e confinamento Landlock/`PR_SET_NO_NEW_PRIVS` sui demoni `ilpanda-vaultd` e `ilpanda-mcp`.
4. **Honeypot Canary Traps (`ilpanda-sandbox`):** File esca per scheda monitorati via `inotify` con terminazione immediata `SIGKILL` sul gruppo di processi compromesso.
5. **Crittografia Locale (CRY-1..6):** `ChaCha20-Poly1305` (RFC 8439) + `PBKDF2-HMAC-SHA256` con CSPRNG di sistema operativo (`getrandom` / `/dev/urandom` / `SecRandomCopyBytes` / `BCryptGenRandom`) senza fallback deboli. **Nota (CRY-6):** *implementazione crittografica propria non ancora sottoposta ad audit esterno*.
6. **Stato Backend Transitorio:** WebKit2GTK è utilizzato come backend di rendering transitorio su Linux (con verifica attiva di `webkit_web_context_get_sandbox_enabled` e `bwrap` fuori da Flatpak, visibile in `panda://shield`).

---

## 📋 Conformità UE & Italia (EU CRA 2024/2847 / GDPR / ACN / EAA)

* **EU Cyber Resilience Act (Regolamento (UE) 2024/2847):** SBOM verificabile tramite `Cargo.lock` incluso nel repository, nessuna credenziale predefinita, configurazione *Secure by Default* (sfondi remoti opt-in, zero telemetria), confinamento `unsafe` e suite test automatizzate in CI.
* **GDPR (UE 2016/679) & D.Lgs. 196/2003:** Zero telemetria, permessi file `0700`/`0600`, portabilità e distruzione sicura su richiesta.
* **EU Accessibility Act (Dir. 2019/882) & L. 4/2004:** Contrasto WCAG AA, `reduced_motion` e navigazione da tastiera.

---

## Segnalazione di Vulnerabilità / Reporting a Vulnerability

1. **NON** aprire una issue pubblica su GitHub per bug di sicurezza attivi.
2. Apri una *Security Advisory* privata su GitHub:
   [https://github.com/d4ruerk/IlPanda/security/advisories/new](https://github.com/d4ruerk/IlPanda/security/advisories/new)
3. Includi un PoC riproducibile, ambiente (es. Arch/CachyOS, Flatpak, kernel) e versione. Risposta iniziale entro 48 ore.
