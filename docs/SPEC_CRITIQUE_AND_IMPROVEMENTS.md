# Analisi Critica e Miglioramenti della Specifica Architetturale Must (`v1.0.0` → `v1.1.0`)

**Autore / Titolare IP:** `d4ruerk`  
**Documento di riferimento analizzato:** `specifica_unificata_architettura_must.md` (baseline v1.0.0)

---

## 1. Punti di Forza della Specifica Originale
La specifica `specifica_unificata_architettura_must.md` centra quasi tutti i problemi strutturali reali del codebase v1.0.0:
1. **Isolamento origini rotto (`extract_origin_key`):** identifica esattamente la collisione `.co.uk`, `.github.io` e IPv4 (`10.0.1.5` vs `192.168.1.5`), proponendo il modello corretto *schemeful* (`PSL-1..4`).
2. **Bug critico CSPRNG in `crypto.rs`:** individua il fallback insicuro basato su `SystemTime` + indirizzo stack + SHA-256 sui target non-Unix e impone i gate **CRY-1..6**.
3. **Pattern Strangler (`must-compat`) + `must-render-api`:** separazione pulita tra shell UI e backend transitorio WebKit2GTK con metrica LFR locale.
4. **Onestà tecnica (R3/R4/R5):** elimina affermazioni comparative prive di benchmark e dichiara esplicitamente lo stato transitorio di WebKit2GTK e la natura sperimentale/non-auditata della crittografia interna.

---

## 2. Criticità Rilevate e Correzioni Applicate in v1.1.0

| # | Criticità nella Specifica v1.0.0 | Impatto / Contraddizione | Correzione in `Must Architecture Spec v1.1.0` |
|---|---|---|---|
| **C1** | **Versionamento SemVer incoerente (`1.0.1`)** | D0 introduce 4 nuovi crate (`must-sys`, `must-render-api`, `must-backend-webkit`, `must-ipc`), cambia il formato chiave di `OriginSiteIsolator` (breaking per i container ID esistenti) e rinnova UI/impostazioni. Questo non è una patch `1.0.1`. | Promosso a **v1.1.0** (minor release architetturale e UI). |
| **C2** | **Violazione GDPR / INV-6 non rilevata in `panda://newtab`** | La specifica vieta telemetria/egress non richiesto (**INV-6**), ma v1.0.0 caricava automaticamente sfondi remoti da `images.unsplash.com` ad ogni apertura di `panda://newtab` esponendo IP e User-Agent senza consenso esplicito. | Sfondi remoti resi **strictly opt-in** (`remote_newtab_wallpaper = false` di default). Default 100% locale con gradiente atmosferico CSS. |
| **C3** | **Regola `R7` (`0 unsafe` ovunque tranne `must-sys`) troppo rigida per `gui.rs`** | `ilpanda-app/src/gui.rs` usa puntatori grezzi GTK3/GDK/GIO via `dlopen` (~100 call site per widget, signal handler C, `GdkEventKeyHeader`). Imporre `#![forbid(unsafe_code)]` su `ilpanda-app` senza riscrivere tutta la shell GTK in `must-sys` rischia di generare wrapper `unsafe` fittizi. | **Confinamento pragmatico:** `12/13` crate (inclusi tutti i parser, engine, crypto, sandbox, vault, UI, backend WebKit, IPC, render-api) hanno `#![forbid(unsafe_code)]`. Tutto WebKit, libc, Landlock, seccomp, `mlock`, `malloc_trim`, CSPRNG va in `must-sys`. I soli callback GTK3 residui in `gui.rs` sono tracciati esplicitamente in `docs/UNSAFE_AUDIT.md` ed `EXCEPTIONS.md`. |
| **C4** | **Contradizione `ADR-5` vs `§6.1` sulla rimozione immediata delle dipendenze** | `§6.1` punta a 0 crate terzi e spinge per sostituire `zeroize`/`sha2`/`serde` rapidamente, ma **R8/CRY-1..6** vietano crittografia non verificata e l'ecosistema richiede `Cargo.lock` riproducibile. | Rimozione reale di `libc` fuori da `must-sys`, rimozione `tempfile` dalle dipendenze release e trim di `tokio`. Mantenimento documentato in `docs/EXCEPTIONS.md` di `serde`/`serde_json`/`toml`/`sha2`/`zeroize`/`url` finché `must-codec`/`must-url` non supereranno le suite WPT/differential. |
| **C5** | **Mancanza di conformità EU Accessibility Act & Legge Stanca** | La specifica copre WCAG AA nei test colore, ma ignora navigazione da tastiera (`:focus-visible`), `prefers-reduced-motion` e accessibilità semantica richiesta da **Dir. (UE) 2019/882** e **L. 4/2004**. | Aggiunti `reduced_motion` in `AppearanceConfig`, media query `@media (prefers-reduced-motion: reduce)`, anelli `:focus-visible`, landmark ARIA e documentazione dedicata. |
| **C6** | **Lacune su Provenienza IP (L. 633/1941) & EU CRA (Reg. 2024/2847)** | Mancavano `NOTICE` unificato, traccia esplicita SBOM (`Cargo.lock`), e workflow CI GitHub (`.github/workflows/ci.yml`) per far rispettare automaticamente `R7` e i test ad ogni PR. | Aggiunti `NOTICE`, `docs/IP_PROVENANCE.md`, `Cargo.lock` in archivio, aggiornamento `PRIVACY_POLICY.md` / `SECURITY.md` e `.github/workflows/ci.yml`. |
| **C7** | **Microbenchmark `should_block_request` vs `MustShieldEngine::should_block`** | Esistevano due path duplicati per il blocco tracker in `ilpanda-engine` (`MustEngine::should_block_request` $O(N)$ con `format!` vs `MustShieldEngine::should_block`). | Unificati su lookup zero-alloc per suffisso dominio da destra a sinistra, eliminando le allocazioni superflue sul path caldo. |
