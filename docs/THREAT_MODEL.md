# Threat Model — IlPanda v1.1.0 (Must Architecture)

## 1. Trust Boundaries
1. **Browser Shell (Trusted):** `ilpanda-app` + `ilpanda-core` + `ilpanda-engine` (`OriginSiteIsolator`, `MustShieldEngine`, `must-render-api::compat`). Holds user config, profile workspace metadata, and policy enforcement.
2. **Untrusted Web Content / Renderer (`must-backend-webkit` transitory):** Runs in isolated WebKit2GTK WebProcesses (`PROCESS_MODEL_MULTIPLE_SECONDARY_PROCESSES`) with `bwrap` sandbox outside Flatpak or Flatpak outer container, plus Landlock/`rlimit`/`inotify` canary traps in `ilpanda-sandbox`.
3. **Out-of-Process Vault (`ilpanda-vaultd`):** Hardened with `PR_SET_DUMPABLE=0` / `PT_DENY_ATTACH`, `mlock()`/`VirtualLock`, Landlock confinement, and kernel `SO_PEERCRED`/`getpeereid` UID verification.
4. **Local MCP Server (`ilpanda-mcp`):** Confined with Landlock + `PR_SET_NO_NEW_PRIVS` at startup.
5. **Extensions (`must-extensions`):** Unpacks `.crx`/`.xpi` archives with strict path-traversal rejection, symlink blocking, and pre-decompression ZIP-bomb size caps.

## 2. Key Mitigations Verified in v1.1.0
- **Schemeful Site Isolation (`PSL-1..4`):** Canonical Public Suffix List (`ICANN` + `PRIVATE`), scheme separation (`http` != `https`), trailing dot distinction, IPv4/IPv6 integrity, and unique per-instance opaque origin IDs (`opaque-<u64>`).
- **OS CSPRNG (`CRY-1..6`):** Weak timestamp/stack fallback eliminated; uses `getrandom`/`/dev/urandom`/`SecRandomCopyBytes`/`BCryptGenRandom`.
- **Zero-Egress Default (`INV-6`):** No external requests on `panda://newtab` unless explicitly opted in via `remote_newtab_wallpaper`.
- **Hostile IPC Framing (`must-ipc`):** `MIPC` header + `MAX_FRAME_BYTES` (4 MiB) enforced before allocation.
