# Informativa sulla Privacy e Conformità Legale / Privacy Policy — IlPanda (v1.1.8)

*Ultimo aggiornamento / Last updated: 2026-12-20*

---

## 🇮🇹 Versione Italiana (GDPR UE 2016/679, D.Lgs. 196/2003, EU CRA, Legge Stanca)

### 1. Titolare del Software e Proprietà Intellettuale
**IlPanda** (`io.github.d4ruerk.IlPanda`) è un software originale sviluppato da **d4ruerk** e distribuito sotto licenza **GNU General Public License v3.0 o successiva (GPL-3.0-or-later)**. Il progetto è sviluppato in conformità con:
* **Regolamento (UE) 2016/679 (GDPR)** e **Direttiva 2002/58/CE (ePrivacy)**;
* **Codice in materia di protezione dei dati personali (D.Lgs. 196/2003, come modificato dal D.Lgs. 101/2018)**;
* **Regolamento (UE) 2024/2847 — EU Cyber Resilience Act (CRA)** (configurazione *Secure by Default*, assenza di credenziali predefinite, SBOM tracciabile tramite `Cargo.lock`, gestione coordinata delle vulnerabilità);
* **Direttiva (UE) 2019/882 (European Accessibility Act)** & **Legge 9 gennaio 2004, n. 4 (Legge Stanca)** (supporto a riduzione animazioni `reduced_motion`, `@media (prefers-reduced-motion: reduce)`, anelli di focus da tastiera `:focus-visible`, contrasto WCAG AA `>= 4.5:1`);
* **Legge 22 aprile 1941, n. 633** (protezione del diritto d'autore su software originale *clean-room* di `d4ruerk`);
* **Termini di Servizio e Policy della Community GitHub**.

### 2. Zero Telemetria & Default Zero-Egress (`INV-6`)
* **Nessuna telemetria:** IlPanda non raccoglie né trasmette dati diagnostici, telemetria d'uso, GUID o crash dump a server esterni. Le statistiche di blocco, il tasso locale LFR (*Legacy Fallback Rate*) e i benchmark rimangono esclusivamente sul dispositivo dell'utente.
* **Nuova Scheda (`panda://newtab`) senza traffico esterno di default:** Dalla versione `1.1.0`, `panda://newtab` utilizza uno sfondo atmosferico CSS 100% locale (`remote_newtab_wallpaper = false` per impostazione predefinita). Nessuna richiesta verso CDN esterne viene effettuata all'apertura di una nuova scheda, salvo consenso esplicito (*opt-in*) attivato dall'utente in `panda://settings`.
* **Motori di ricerca:** L'utente sceglie liberamente in `panda://settings` tra DuckDuckGo (predefinito), Startpage, Qwant, Brave Search, Ecosia, Google o un motore personalizzato.
* **Connessioni Esterne Esclusivamente su Richiesta (Art. 13 GDPR):**
  * *Sfondo fotografico opzionale (`panda://newtab`):* solo se esplicitamente attivato dall'utente in `panda://settings` (`remote_newtab_wallpaper = true`), carica una fotografia gratuita per categoria da `images.unsplash.com` con attribuzione autore cliccabile in basso a sinistra.
  * *Personalizzazione locale delle notizie (`news_interest_scores`):* il punteggio degli interessi per ordinare le notizie RSS avviene esclusivamente in locale nel profilo dell'utente; nessun profilo comportamentale viene mai inviato a server esterni.
  * *Installazione Estensioni (`panda://extensions`):* solo su azione esplicita dell'utente verso Chrome Web Store o Mozilla Add-ons (AMO).
  * *Download HTTP / Magnet (`panda://downloads`):* eseguiti esclusivamente su URL avviati dall'utente.

### 3. Sicurezza dei Dati Locali e Trasparenza Crittografica (Art. 32 GDPR)
* **Crittografia Autenticata AEAD:** Profili e cassaforte password (`vault.enc`) sono cifrati localmente con **ChaCha20-Poly1305 (RFC 8439)** e derivazione chiave **PBKDF2-HMAC-SHA256**, utilizzando esclusivamente il CSPRNG del sistema operativo (`getrandom` / `/dev/urandom` / `SecRandomCopyBytes` / `BCryptGenRandom`, senza fallback deboli).
* **Nota di Trasparenza (CRY-6):** La componente crittografica applicativa è un'implementazione propria non ancora sottoposta ad audit di sicurezza esterno.
* **Isolamento dei Siti e Sandbox:** Le schede sono isolate per `(space_id, scheme, eTLD+1)` mediante Public Suffix List canonica e protette da Landlock LSM, `PR_SET_NO_NEW_PRIVS`, `rlimit`, `inotify` canary e verifica della sandbox WebKitGTK.

### 4. Diritti dell'Interessato (Art. 15-22 GDPR)
* **Portabilità (Art. 20 GDPR):** Esportazione locale in formati aperti (JSON, HTML, CSV).
* **Cancellazione / Oblio (Art. 17 GDPR):** Distruzione sicura e irreversibile dei dati locali del profilo su richiesta dell'utente.

### 5. Contatti
* Autore e Titolare IP: **d4ruerk** — [https://github.com/d4ruerk/IlPanda](https://github.com/d4ruerk/IlPanda)
* Segnalazioni di Sicurezza: [SECURITY.md](SECURITY.md)

---

## 🇬🇧 English Summary (GDPR, ePrivacy, EU CRA, EU Accessibility Act)
* **Zero Telemetry & Zero-Egress Default:** No analytics, telemetry, or external New Tab requests by default (`remote_newtab_wallpaper = false` opt-in only).
* **EU CRA (Reg. 2024/2847):** Secure-by-default permissions, no default credentials, committed `Cargo.lock` SBOM, OS CSPRNG enforcement, and coordinated vulnerability reporting.
* **EU Accessibility Act (Dir. 2019/882) & Italian Legge Stanca (L. 4/2004):** WCAG AA contrast, `:focus-visible` keyboard navigation, semantic landmarks, and `reduced_motion` support.
* **Local Crypto Disclosure (CRY-6):** Custom ChaCha20-Poly1305 / PBKDF2-HMAC-SHA256 implementation has not yet undergone an independent external security audit.
