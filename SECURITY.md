# Politica di Sicurezza / Security Policy — IlPanda (v1.1.3)

## Versioni Supportate / Supported Versions

| Versione | Supportata |
| -------- | ---------- |
| 1.1.x    | ✅ Sì      |
| 1.0.x    | ⚠️ Aggiornare a 1.1.0 (risolve isolamento PSL e CSPRNG non-Unix) |
| < 1.0    | ❌ No      |

---

## 🛡️ Architettura di Sicurezza Zero-Trust & Trasparenza (v1.1.3)

1. **Confinamento `unsafe` e FFI (`must-sys`):** Tutte le chiamate FFI di sistema (`getrandom`, `prctl`, Landlock LSM, `mlock`, `malloc_trim`, `inotify`, simboli transitori WebKit2GTK 4.1) sono confinate in `crates/must-sys`. I crate di libreria, crittografia, engine, sandbox, vault, estensioni, UI, IPC e backend applicano `#![forbid(unsafe_code)]`. I residui binding GTK3 della shell grafica in `ilpanda-app/src/gui.rs` sono tracciati in `docs/UNSAFE_AUDIT.md`.
2. **Site Isolation Schemeful (`PSL-1..4`) & World Isolation:** Isolamento per `(space_id, scheme, eTLD+1)` mediante Public Suffix List canonica (`public_suffix_list.dat`, sezioni ICANN + PRIVATE), schede con `WebKitWebView` separati e distruzione reale su sospensione, script di terze parti confinati nel mondo isolato `ilpanda_ext`, player video isolato in `ilpanda_media` (closed Shadow DOM) e regole AdBlock/DNR compilate nativamente con `WebKitUserContentFilterStore`.
3. **Vault Integrato (`MVLT3`) & Demone Opzionale (`ilpanda-vaultd`):** La cassaforte GUI cifra localmente con formato `MVLT3` (header autenticato in AAD) tramite `ChaCha20-Poly1305` + `PBKDF2-HMAC-SHA256` (600.000 iterazioni) e IPC nativo `ilpandaVault` privo di password in chiaro nel DOM. Il demone di libreria/test `ilpanda-vaultd` adotta chiave di sessione `VLT2` derivata solo in RAM (nessun file `.key` su disco), `mlock()`, `PR_SET_DUMPABLE=0`, verifica UID socket (`SO_PEERCRED`/`getpeereid`) e confinamento Landlock/`PR_SET_NO_NEW_PRIVS` (nota trasparente: nessun filtro seccomp-BPF attivo in questa versione).
4. **Honeypot Canary Traps (`ilpanda-sandbox`):** File esca per scheda monitorati via `inotify` (su handle `tokio` catturato correttamente prima dello spawn del thread) con terminazione `SIGKILL` limitata al gruppo di processi validato.
5. **Crittografia Locale (CRY-1..6):** `ChaCha20-Poly1305` (RFC 8439) + `PBKDF2-HMAC-SHA256` con CSPRNG di sistema operativo (`getrandom` / `/dev/urandom` / `SecRandomCopyBytes` / `BCryptGenRandom`) senza fallback deboli. **Nota (CRY-6):** *implementazione crittografica propria non ancora sottoposta ad audit esterno*.
6. **Stato Backend Transitorio & Sandbox Flatpak:** WebKit2GTK 4.1 è utilizzato come backend di rendering transitorio su Linux (con verifica attiva di `webkit_web_context_get_sandbox_enabled`, TLS strict `WEBKIT_TLS_ERRORS_POLICY_FAIL`, blocco WebRTC di default, policy permessi per singola capability con cooldown anti-spam e profilo opzionale **Must Lockdown No-JIT** `JSC_useJIT=0`). Il manifest Flatpak rimuove `--allow=devel` e le eccezioni `--filesystem` su `~/.local/share/ilpanda` / `xdg-config/ilpanda`.
7. **Protezione Anti-Drive-By Download & SSRF:** I link diretti verso eseguibili e script (`.exe`, `.msi`, `.sh`, `.bat`, `.ps1`, `.appimage`, `.dmg`, ecc.) vengono intercettati prima del salvataggio automatico; i file scaricati su Unix vengono salvati con permessi `0644` privi di bit di esecuzione; il download manager applica blocco SSRF IPv4/IPv6 e DNS pinning (`--resolve`, `--max-redirs 0`).

---

## 📋 Conformità UE & Italia (EU CRA 2024/2847 / GDPR / ACN / EAA)

* **EU Cyber Resilience Act (Regolamento (UE) 2024/2847):** Inventario dipendenze riproducibile (`Cargo.lock` tracciato nel repository; generabile localmente via `cargo metadata --format-version=1 --locked`), nessuna credenziale predefinita, configurazione *Secure by Default* (Zero-Egress, WebRTC off, TLS Strict), confinamento `unsafe` e processo CVD con notifica vulnerabilità attive entro 24 ore verso ENISA / CSIRT Italia (ACN) in coerenza con il calendario CRA.
* **GDPR (UE 2016/679) & D.Lgs. 196/2003:** Zero telemetria, permessi file `0700`/`0600`, portabilità e distruzione sicura su richiesta.
* **EU Accessibility Act (Dir. 2019/882) & L. 4/2004:** Contrasto WCAG AA, `reduced_motion` e navigazione da tastiera.

---

## Segnalazione di Vulnerabilità / Reporting a Vulnerability

1. **NON** aprire una issue pubblica su GitHub per bug di sicurezza attivi.
2. Apri una *Security Advisory* privata su GitHub:
   [https://github.com/d4ruerk/IlPanda/security/advisories/new](https://github.com/d4ruerk/IlPanda/security/advisories/new)
3. Includi un PoC riproducibile, ambiente (es. Arch/CachyOS, Flatpak, kernel) e versione. Risposta iniziale entro 48 ore.
