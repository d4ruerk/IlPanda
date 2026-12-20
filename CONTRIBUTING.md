# Guida ai Contributi / Contributing Guide - IlPanda

Benvenuto nel progetto **IlPanda**!

## Linee Guida Architetturali Fondamentali
1. **Rust-First:** Tutta la logica di controllo, gestione della memoria, sicurezza, IPC, permessi, profili e UI bridge deve essere implementata al 100% in Rust.
2. **Zero-Trust Security:** Ogni scheda è considerata potenzialmente ostile. Password, configurazioni e token non devono mai transitare all'interno dei processi di rendering web.
3. **Zero-Bloat:** Non sono ammessi componenti crypto, wallet, token ads, o telemetrie esterne.
4. **Qualità del Codice:** Tutti i contributi devono superare `cargo test` e `cargo clippy --all-targets` con zero warning.

## Flusso di Lavoro Git
1. Crea un fork del repository: `https://github.com/d4ruerk/IlPanda`.
2. Crea un branch descrittivo: `git checkout -b feature/nome-funzionalita` o `fix/descrizione-bug`.
3. Assicurati che i test passino: `cargo test`.
4. Apri una Pull Request descrivendo accuratamente le modifiche apportate.

Grazie per aiutare a rendere il web più sicuro e privato! 🐼

## Contributori
- **d4ruerk** (autore)
- **Claude** (collaborazione allo sviluppo)
