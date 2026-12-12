# Informativa sulla Privacy e Conformità Legale / Privacy Policy — IlPanda

*Ultimo aggiornamento / Last Updated: Dicembre 2026*

---

## 🇮🇹 Versione Italiana (GDPR UE 2016/679, Codice Privacy D.Lgs. 196/2003 & D.Lgs. 101/2018, Direttiva ePrivacy)

### 1. Titolarità, Proprietà Intellettuale e Conformità Normativa
**IlPanda** (`io.github.d4ruerk.IlPanda`) è un software originale progettato e sviluppato da **d4ruerk** in conformità con:
* **Regolamento (UE) 2016/679 (GDPR)** e **Direttiva 2002/58/CE (ePrivacy)** dell'Unione Europea;
* **Codice in materia di protezione dei dati personali italiano** (**D.Lgs. 30 giugno 2003, n. 196**, come modificato dal **D.Lgs. 10 agosto 2018, n. 101**) e provvedimenti del **Garante per la Protezione dei Dati Personali**;
* **Legge 22 aprile 1941, n. 633** (protezione del diritto d'autore e del software originale) e licenza **GNU General Public License v3.0 (GPL-3.0-or-later)**;
* **GitHub Acceptable Use Policies, Terms of Service e Open Source Community Standards**.

La nostra promessa fondamentale è semplice: **i tuoi dati restano esclusivamente sul tuo dispositivo**. Il browser opera secondo i principi di *Privacy by Design*, *Privacy by Default* (Art. 25 GDPR) e *Zero-Telemetry*.

### 2. Trattamento Dati e Assenza di Telemetria
* **Nessuna Telemetria:** IlPanda non raccoglie né trasmette metriche d'uso, identificativi univoci (GUID), indirizzi IP o report di crash verso server di terze parti o dello sviluppatore.
* **Circuito First-Party Must Shield:** Il blocco di pubblicità e traccianti avviene interamente in locale tramite il motore originale in Rust **Must Shield**, senza inviare gli URL visitati a servizi esterni.
* **Scudo Anti-Fingerprinting Fortezza:** Protezione locale attiva contro la profilazione passiva (normalizzazione User-Agent/Client Hints, micro-perturbazione AudioContext silente, Canvas 2D, WebGL, SpeechSynthesis, Battery API e isolamento cookie di terze parti).
* **Motori di Ricerca:** L'utente può scegliere liberamente in `panda://settings` tra DuckDuckGo (predefinito), Startpage, Qwant, Brave Search, Ecosia, Google o un motore personalizzato.
* **Connessioni Esterne Opzionali (Art. 13 GDPR):**
  * *Sfondo Nuova Scheda (`panda://newtab`):* carica una fotografia naturalistica giornaliera da CDN pubblica (`images.unsplash.com`, senza cookie né parametri di tracciamento); se offline, viene mostrato automaticamente uno sfondo CSS locale.
  * *Installazione Estensioni su Richiesta (`panda://extensions`):* solo su azione esplicita dell'utente verso Chrome Web Store o Mozilla Add-ons (AMO).
  * *Download HTTP & BitTorrent/Magnet (`panda://downloads`):* eseguiti esclusivamente su URL/magnet/torrent avviati dall'utente verso la propria cartella di download.
* **EU Cyber Resilience Act (Reg. UE 2024/2847):** Nessuna credenziale predefinita o profilo preconfigurato all'installazione; separazione dei dati per profilo con permessi file `0700`/`0600`.

### 3. Sicurezza dei Dati Locali e Crittografia (Art. 32 GDPR)
* **Crittografia Autenticata AEAD:** Profili e cassaforte password (`vault.enc`) sono cifrati localmente in puro Rust tramite **ChaCha20-Poly1305 (RFC 8439)** con derivazione chiave **PBKDF2-HMAC-SHA256 (RFC 2898)**, sale e nonce casuali generati dal CSPRNG di sistema (`/dev/urandom`) e azzeramento immediato delle chiavi in RAM (`zeroize`).
* **Sblocco Autorizzato:** Le password cifrate vengono sbloccate solo previa immissione della Master Password o autorizzazione esplicita dell'utente secondo la modalità scelta in `panda://settings`.
* **Isolamento Sandbox:** Le schede vengono isolate per origine con container dedicati, Linux Landlock LSM, `PR_SET_NO_NEW_PRIVS`, limiti `rlimit` e monitoraggio `inotify` su trappole canary.

### 4. Diritti dell'Interessato (Art. 15-22 GDPR)
* **Diritto alla Portabilità (Art. 20 GDPR):** È possibile esportare segnalibri, cronologia e preferenze in formati aperti (JSON, HTML, CSV) tramite le funzioni di esportazione GDPR del profilo.
* **Diritto alla Cancellazione / Oblio (Art. 17 GDPR):** La funzione di distruzione sicura consente l'eliminazione irreversibile di tutti i dati locali del profilo.
* **Gestione Granulare dei Permessi:** Siti web ed estensioni sono soggetti a permessi in stile Android a 4 stati (*Consenti sempre*, *Solo una volta*, *Non consentire*, *Simula con dati falsi*).

### 5. Contatti
* Autore e Titolare del Software: **d4ruerk**
* Repository GitHub: [https://github.com/d4ruerk/IlPanda](https://github.com/d4ruerk/IlPanda)
* Segnalazioni di Sicurezza: vedere [SECURITY.md](SECURITY.md)

---

## 🇬🇧 English Version (EU GDPR 2016/679, Italian Privacy Code & ePrivacy)

### 1. Ownership, Intellectual Property & Legal Compliance
**IlPanda** (`io.github.d4ruerk.IlPanda`) is an original software browser engineered in Rust by **d4ruerk** in compliance with:
* **EU General Data Protection Regulation (Regulation (EU) 2016/679 — GDPR)** and **ePrivacy Directive 2002/58/EC**;
* **Italian Personal Data Protection Code (Legislative Decree 196/2003 as amended by Legislative Decree 101/2018)**;
* **Italian Copyright Law (Law 633/1941)** and the **GNU General Public License v3.0 (GPL-3.0-or-later)**;
* **GitHub Terms of Service, Acceptable Use Policies, and Open Source Community Guidelines**.

### 2. Zero-Telemetry & Local Processing
* **Zero Telemetry:** IlPanda collects no telemetry, no unique installation identifiers (GUIDs), and sends no automated crash dumps to external servers.
* **First-Party Must Shield:** Ad, tracker, and telemetry blocking is performed locally by the original Rust **Must Shield** circuit without transmitting visited URLs externally.
* **Fortress Anti-Fingerprinting:** Defends locally against passive tracking (normalized User-Agent & Client Hints, silent AudioContext perturbation, Canvas/WebGL masking, SpeechSynthesis, Battery API, and WebRTC relay policy).

### 3. Local Cryptographic Security (GDPR Art. 32)
* **RFC 8439 ChaCha20-Poly1305 AEAD & PBKDF2-HMAC-SHA256:** Profiles and saved passwords (`vault.enc`) are encrypted locally with OS CSPRNG random salts/nonces and automatic memory key wiping (`zeroize`).
* **User-Gated Unlock:** Credentials remain locked at rest until unlocked with the user's Master Password or explicit approval configured in `panda://settings`.
* **Container Isolation:** Tabs are isolated per origin via WebKit multi-process sandboxing, Linux Landlock LSM, `PR_SET_NO_NEW_PRIVS`, `rlimit` caps, and `inotify` canary tripwires.

### 4. Data Subject Rights (GDPR Art. 15-22)
* **Data Portability (Art. 20 GDPR):** Export browsing data in open JSON, HTML, and CSV formats.
* **Right to Erasure (Art. 17 GDPR):** Permanently shred local profile storage on demand.

### 5. Contact
* Author & Copyright Holder: **d4ruerk**
* GitHub Repository: [https://github.com/d4ruerk/IlPanda](https://github.com/d4ruerk/IlPanda)
