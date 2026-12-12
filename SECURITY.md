# Politica di Sicurezza / Security Policy - IlPanda

## Versioni Supportate / Supported Versions

| Versione | Supportata |
| -------- | ---------- |
| 1.0.x    | ✅ Sì      |
| < 1.0    | ❌ No      |

---

## 🛡️ Modello di Minaccia e Architettura di Sicurezza (Zero-Trust)

IlPanda implementa una difesa in profondità a strati:
1. **Out-of-Process Vault (`ilpanda-vaultd`):** Password e credenziali non risiedono nei processi di rendering web. Sono isolate in un demone dedicato protetto da `mlock()` e `prctl(PR_SET_DUMPABLE, 0)`.
2. **Isolamento Per-Profilo & Modalità Ospite Ephemeral:** Ogni profilo utilizza un contesto WebKit separato con directory private (`0700`/`0600`) per dati/cache, mentre la modalità Ospite esegue in puro contesto effimero in RAM (`webkit_web_context_new_ephemeral()`).
3. **Honeypot Canary Traps:** Directory effimere per scheda (`/tmp/panda-tab-<uuid>`) con finti file esca (`Login Data`, `cookies.sqlite`, `.panda_master_key`) monitorati da watcher `inotify`. Ogni tentativo di lettura attiva `SIGKILL` sul processo compromesso in $< 1\text{ ms}$.
4. **Crittografia Autenticata Per-Profilo:** Cifratura `ChaCha20-Poly1305` (RFC 8439) con derivazione chiave `PBKDF2-HMAC-SHA256` e azzeramento RAM `zeroize` per le chiavi inattive.
5. **Permessi Android-Style a 4 Stati:** Interceptor granulare per siti ed estensioni (*Consenti sempre*, *Consenti solo una volta*, *Non consentire*, *Simula con dati falsi coerenti*).

---

## 📋 Conformità UE & Italia (CRA / GDPR / ACN)

* **EU Cyber Resilience Act (Regolamento (UE) 2024/2847 — CRA):** Gestione strutturata delle vulnerabilità, SBOM verificabile via `Cargo.lock`, assenza di credenziali predefinite, configurazione sicura per impostazione predefinita (*Secure by Default*) e aggiornamenti firmati/verificati con SHA-256.
* **GDPR (UE 2016/679) & D.Lgs. 196/2003 (Italia):** Zero telemetria, nessun invio di dati personali a terzi e permessi stretti `0700`/`0600` sui file locali dell'utente.

---

## Segnalazione di Vulnerabilità / Reporting a Vulnerability

Prendiamo molto sul serio la sicurezza. Se riscontri una vulnerabilità:
1. **NON** aprire una issue pubblica su GitHub.
2. Segnala la vulnerabilità aprendo una *Security Advisory* riservata su GitHub:
   [https://github.com/d4ruerk/IlPanda/security/advisories/new](https://github.com/d4ruerk/IlPanda/security/advisories/new)
3. Fornisci un Proof-of-Concept (PoC) riproducibile, l'ambiente di test (Flatpak runtime, kernel Linux) e una descrizione dettagliata.
4. Il team risponderà entro 48 ore per confermare la ricezione e concordare i tempi di rilascio del fix coordinato.
