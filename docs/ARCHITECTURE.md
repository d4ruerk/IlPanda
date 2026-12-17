# IlPanda Must Architecture Overview (v1.1.0)

IlPanda is structured around the **Must** clean-room architecture authored by `d4ruerk`:

```text
+-------------------------------------------------------------------+
| ilpanda-app (GTK3 Shell, UiShellHandles, single mount_viewport)   |
+-------------------+-------------------------+---------------------+
                    |                         |
                    v                         v
+-------------------+--------+    +-----------+---------------------+
| ilpanda-ui (#![forbid])    |    | must-render-api (#![forbid])    |
| Adaptive WCAG AA + Zero-   |    | Surface, ContentBackend,        |
| Egress panda:// Pages      |    | NullBackend, compat + LFR       |
+----------------------------+    +-----------+---------------------+
                                              |
                    +-------------------------+
                    v
+-------------------+--------+    +-----------+---------------------+
| must-backend-webkit        |    | ilpanda-engine (#![forbid])     |
| (#![forbid], transitory)   |    | psl.rs, OriginSiteIsolator,     |
+-------------------+--------+    | MustShield, AntiFingerprint     |
                    |             +-----------+---------------------+
                    v                         |
+-------------------+-------------------------+---------------------+
| must-sys (Sole OS/CSPRNG/Landlock/mlock/WebKit FFI crate)         |
+-------------------------------------------------------------------+
```

For the full multi-phase specification and design rationale, see:
- [docs/ARCHITECTURE_SPEC_MUST_v1.1.md](ARCHITECTURE_SPEC_MUST_v1.1.md)
- [docs/SPEC_CRITIQUE_AND_IMPROVEMENTS.md](SPEC_CRITIQUE_AND_IMPROVEMENTS.md)
- [docs/design-notes/](design-notes/)
