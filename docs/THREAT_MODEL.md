# Threat Model — IlPanda v1.1.3 (Must Architecture)

## 1. Trust Boundaries
1. **Browser Shell (Trusted):** `ilpanda-app` + `ilpanda-core` + `ilpanda-engine` (`OriginSiteIsolator`, `MustShieldEngine`, `must-render-api::compat`). Holds user config, profile workspace metadata, integrated `MVLT3` vault, and policy enforcement.
2. **Untrusted Web Content / Renderer (`must-backend-webkit` transitory):** Runs in per-tab isolated WebKit2GTK 4.1 WebProcesses (destroyed on tab suspension/close) with `bwrap` sandbox outside Flatpak or hardened Flatpak outer container (no `--allow=devel`, no host-home data overrides), plus Landlock ABI v1..v3/`rlimit`/`inotify` canary traps in `ilpanda-sandbox`.
3. **Out-of-Process Vault (`ilpanda-vaultd`):** Hardened library/daemon crate with `PR_SET_DUMPABLE=0` / `PT_DENY_ATTACH`, `mlock()`/`VirtualLock`, `VLT2` RAM-only session key, Landlock confinement, and kernel `SO_PEERCRED`/`getpeereid` UID verification (no seccomp-BPF filter claimed).
4. **Local MCP Server (`ilpanda-mcp`):** Confined with Landlock + `PR_SET_NO_NEW_PRIVS` at startup and bounded 64 KiB JSON-RPC reads.
5. **Extensions (`must-extensions`):** Unpacks `.crx`/`.xpi` archives with strict CRC32 verification, ZIP64/symlink rejection, path-traversal blocking, CRX public-key pinning, and injects scripts in the isolated `ilpanda_ext` JS world.

## 2. Key Mitigations Verified in v1.1.3
- **Schemeful Site Isolation (`PSL-1..4`) & Content Blocker:** Canonical Public Suffix List (`ICANN` + `PRIVATE`), scheme separation (`http` != `https`), trailing dot distinction, native `WebKitUserContentFilterStore` ruleset compilation, and isolated worlds (`ilpanda_ext`, `ilpanda_media`).
- **OS CSPRNG & `MVLT3` Vault (`CRY-1..6`):** Weak timestamp/stack fallback eliminated; uses `getrandom`/`/dev/urandom`/`SecRandomCopyBytes`/`BCryptGenRandom` with header-authenticated `MVLT3` AAD and native `ilpandaVault` IPC.
- **Zero-Egress Default (`INV-6`):** No external requests on `panda://newtab` unless explicitly opted in via `remote_newtab_wallpaper`.
- **Hostile IPC Framing (`must-ipc`):** `MIPC` header + flags/trailing-byte validation + `MAX_FRAME_BYTES` (4 MiB) enforced before allocation.
- **SSRF & Navigation Guard:** Full IPv4/IPv6 reserved range blocking with DNS pinning (`--resolve`, `--max-redirs 0`), subframe scheme/hijack blocking, and per-capability permission checks with 5s prompt cooldown.
