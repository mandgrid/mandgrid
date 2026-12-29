# Platform isolation matrix — macOS / Windows / Linux

Mandgrid's mandate semantics are platform-independent; the OS
boundary underneath them is not. This document records, per
platform, which mechanisms can express a mandate
(read roots / write roots / secret invisibility / protected
read-only / egress host restriction), what is implemented, and
what is honestly unverified.

**Strategic direction:** the long-term core is a **VM**
(microVM-class). A Linux guest under a hypervisor lets the exact
same bubblewrap/Landlock backend, egress relay, and receipt stack
run on every host OS, with a hardware boundary under it — that is
the VirtualBox/Cloudflare-scale asset: one guest image, one
compatibility corpus, every host. Native per-OS backends
(Seatbelt now, MXC ProcessContainer on Windows) are the low-friction on-ramp
(zero install, native agent binaries, native filesystem speed);
the VM is where hosted and high-assurance local execution converge.

## macOS

| Mechanism | read/write roots | secret subtree under a read root | protected read-only | egress host restriction | Arbitrary CLI/agent | Status |
|---|---|---|---|---|---|---|
| **Seatbelt** (`/usr/bin/sandbox-exec`, generated SBPL) | ✅ path rules (`file-read-data`/`file-write*` subpath) | ⚠️ denied (EPERM), not invisible; deny-after-grant precedence must be verified per release; hardlink aliases are path-invisible → kernel refuses shell when a secret hardlink exists in granted trees | ✅ `deny file-write*` after grants | ✅ outbound only to localhost forwarder ports; DNS not granted, relay resolves; direct egress denied | ✅ any binary; children inherit profile | **Implemented, UNVERIFIED on hardware** (written/unit-tested on Linux). `tools/macos_verify.py` must pass on a real Mac. Deprecated/undocumented interface, still shipped; major coding agents build on it [1][2] |
| **App Sandbox** (entitlements) | ⚠️ container + user-selected files via Powerbox/security-scoped bookmarks; no arbitrary mandate path sets | ✅ by construction (outside container = unreachable) | ⚠️ coarse | ❌ direction only (`network.client`/`server`), no host allowlist | ❌ confines *your signed app*, not an arbitrary agent CLI the user already has | Not usable as the agent boundary; relevant only if Mandgrid ships a signed Mac app [3] |
| **Virtualization.framework Linux VM** | ✅ virtiofs shares = exactly the granted roots; inside guest, bubblewrap as on Linux | ✅ not shared = does not exist in guest; hardlink/mask semantics identical to Linux | ✅ ro share / bubblewrap ro-bind | ✅ no NIC or vsock-only; egress relay on host, same as Linux | ⚠️ Linux binaries/agents in guest (Rosetta for x86_64 Linux on Apple silicon); native macOS agent binaries do not run in a Linux guest | **Long-term core.** Needs a signed helper app with `com.apple.security.virtualization` entitlement, guest image distribution, virtiofs performance work [4][5] |
| **Docker / Colima** (Linux VM + containers) | ✅ bind mounts | ✅ not mounted = absent | ✅ `:ro` mounts | ⚠️ container network is coarse; needs relay-only routing inside VM | ⚠️ Linux containers only; extra install (Docker Desktop licensing / Colima), VM always-on cost, bind-mount perf | Viable fallback for users who already run it; not zero-friction, not ours to control [6] |
| plain | ❌ env scrub only | ❌ | ❌ | ❌ proxy env best-effort | ✅ | Explicit opt-in only on macOS; `best_runner()` **fails closed** on darwin when seatbelt is unavailable instead of silently degrading |

Seatbelt implementation notes (`src/mandgrid/isolation.py`):
deny-default profile generated from compiled capabilities; every
path passed as a `-D` parameter (no SBPL text interpolation, so
hostile path names cannot inject rules); system roots read-only;
metadata restricted to system/granted roots + ancestors; egress
and MCP forwarders run host-side (no net namespace on macOS) and
the profile allows outbound to exactly those localhost ports;
MCP stdio servers spawn under the same sub-mandate profile;
secret-stdin sessions get read-only write trees (no tee
laundering); ephemeral `TMPDIR` + ephemeral agent-config home.

Known Seatbelt gaps vs bubblewrap: secret paths are *denied*, not
*absent* (existence/metadata of ancestors still observable within
granted roots); no mount namespace, so no overlay tricks (MCP
sanitized config is read from its host path and the real config
path is denied instead); SBPL is undocumented and can drift per
macOS release — the empirical probe in `available_backends()`
exists so a broken profile reports unavailable, and on darwin
that means fail-closed, not plain.

## Windows

**Selected native backend: MXC ProcessContainer** (Microsoft
eXecution Container, GA 2026-10, MIT SDKs + `wxc-exec.exe` raw
JSON config, schema `1.0.0`). MXC is a policy layer over
AppContainer on Windows (Seatbelt on macOS, bubblewrap on
Linux) -- the same shape as Mandgrid's own backend split, which
is exactly why generating its config is the right seam: the
mandate compiler stays ours, the OS boundary is Microsoft's.
Decisive feature: filesystem policy has `deniedPaths`, so a
secret subtree inside a broader grant (`read=["."]`,
`secrets=["secrets"]`) subtracts declaratively -- the case
plain ACL grants cannot express without stamping deny ACEs on
user files, and the documented MXC pattern for credentials
inside a granted tree [9][10].

| Mechanism | read/write roots | secret subtree under a read root | protected read-only | egress exact-host | Arbitrary CLI/agent | Status |
|---|---|---|---|---|---|---|
| **MXC ProcessContainer** (AppContainer + BFS/ACL policy, JSON) | ✅ `readonlyPaths`/`readwritePaths` | ✅ `deniedPaths` inside a broader grant (documented pattern; overlap precedence must be verified per release) | ⚠️ `readonlyPaths` overlapping a write root -- same precedence question | ⚠️ egress deny-by-default; direct rules are CIDR/port only (cannot name a host, so Mandgrid does not encode hosts as CIDRs); exact-host via host-side relay as `runtimeConfig.networkProxy`, which on Windows requires the relay to have an AppContainer identity (`allowedProxyPeer`) and `ingress.default=allow` + `hostLoopback=deny` | ✅ native Win32 console agents; explicit env (`SystemRoot`+`LOCALAPPDATA` required), tool binaries granted deliberately | **Config generation implemented, UNVERIFIED on hardware** (written/unit-tested on Linux). `tools/windows_verify.py` must pass on Windows 11 + wxc-exec. Runner not wired yet; `best_runner()` never selects it [9][10][11] |
| **AppContainer / LPAC direct** (`CreateAppContainerProfile` + `SECURITY_CAPABILITIES`, or experimental `Experimental_CreateProcessInSandbox` FlatBuffer spec) | ✅ ACL/BFS grants per package SID | ⚠️ no ACL = unreachable, but subtracting a subtree from a recursive parent grant needs deny ACEs on user files (mutation + cleanup + inheritance risk); the experimental sandbox spec has `fs_read_only`/`fs_read_write` and no denied-path field | ✅ read-only ACL | ⚠️ capability-level (`internetClient` all-or-nothing, loopback exempt is per-profile and admin-set, all ports); host allowlist needs WFP (admin/broker) or the MXC proxy mapping | ⚠️ arbitrary Win32 processes can be launched in an AppContainer by a controller; Win32 app isolation packaging is the app-publisher route, preview, not a runtime switch for other people's agents | The boundary MXC wraps; hand-rolling it re-derives MXC worse. Experimental API is subject to change, no public header [12][13] |
| **Restricted token + synthetic SID + dedicated users + WFP** (Codex Windows sandbox composition) | ⚠️ write-restricted token AND-gate confines *writes* to ACE-stamped roots; reads follow the principal | ⚠️ only via dedicated-account ACL hollowing (`.ssh` etc.); `Everyone`-writable dirs silently weaken it | ⚠️ write side only | ⚠️ firewall/WFP rules match the dedicated principal (offline/online users), not a hostname; exact-host still needs a proxy | ✅ proven for coding agents (Codex, 2026-05) | Strong write confinement, weak read confinement -- mandate semantics need secret *invisibility*, so this alone is insufficient; needs one-time admin setup (users, firewall) [14] |
| **Job Object** | ❌ | ❌ | ❌ | ❌ | ✅ | Resource management (memory/process/time, kill-on-close, UI limits), **not a security boundary**; MXC/AppContainer already place the process in one [8] |
| **WSL2 / WSLC** (Linux VM) | ✅ drvfs/9p mounts (perf caveats) | ⚠️ not mounted = absent only if automount/interop disabled; Microsoft states WSL is **not a security sandbox** and a distro is not a boundary from the host/other distros | ✅ ro mounts | ⚠️ NAT/mirrored networking coarse; relay pattern applies | ⚠️ Linux agents in distro; Windows-native agents outside | Reuses the Linux backend; depends on user enabling WSL2; not claimable as the boundary per Microsoft's own security model [15] |
| **Windows Sandbox** | ⚠️ mapped folders ro/rw | ✅ not mapped = absent | ✅ ro mapping | ❌ networking on/off only | ❌ disposable desktop VM, one instance, Pro/Enterprise/Education only, guest user is admin | Wrong shape for per-agent-call execution [8] |
| **Hyper-V / microVM guest** (incl. MXC experimental microvm/Hyperlight) | ✅ shares as macOS VM row | ✅ | ✅ | ✅ vsock/relay | ⚠️ Linux guest | Long-term core on Windows too, same guest image as macOS/Linux hosted |
| plain | ❌ | ❌ | ❌ | ❌ | ✅ | Current runtime state on Windows; reported as `isolation="plain"`, never claimed as a boundary |

Windows implementation notes (`windows_mxc_config` in
`src/mandgrid/isolation.py`): mandate read roots ->
`readonlyPaths`, write roots -> `readwritePaths`, secret
subtrees + explicit deny paths -> `deniedPaths`, protected ->
`readonlyPaths` (a protected path that *is* a write root loses
the write grant; nested overlap is what the harness confirms),
secret-stdin sessions move write roots to read-only (no tee
laundering), egress always `default: deny` with ingress deny
unless a relay proxy is configured, UI disabled/clipboard
none/injection false, `SystemRoot`+`LOCALAPPDATA`+`TEMP`/`TMP`
supplied and non-removable, paths/env are JSON values (no text
interpolation), and the payload command line is quoted under
CommandLineToArgvW rules. The generator **refuses** a proxy
without `allowedProxyPeer`: the documented fallback for a plain
unpackaged proxy is a broader configuration, and emitting a
weaker config silently is worse than failing.

Known Windows gaps vs bubblewrap: secret paths are *denied*,
not absent (names/metadata under granted roots may be
observable); hardlink/junction alias behavior is ACL-per-file
in theory and harness-checked, not assumed; the relay needs an
AppContainer identity of its own before exact-host egress works
at all; MXC telemetry on Windows release builds (Required
diagnostic data) is a deployment consideration, not a policy
field; agent config home (`.claude` etc.), MCP stdio
sub-mandates, canary overlay, and fstrace have no Windows
wiring yet.

## Linux (reference, implemented + verified)

bubblewrap namespaces (primary; secret masked/invisible incl.
hardlink inode scan, empty net namespace, egress relay only) →
Landlock (fallback; additive grants expanded around secrets, TCP
denied, no relay) → plain (explicit/reportable degradation).
154+ tests on the dev VM. This is the backend the VM guest runs
on every platform.

## Sources

1. Seatbelt/sandbox-exec status, deprecation, coding-agent use:
   https://www.brig.sh/docs/brig-vs-seatbelt/ ·
   https://aggr.aymericbeaumet.com/items/openai-com/2026-11-18-inside-the-codex-sandbox.txt ·
   https://w.n14n.dev/process-sandboxing/
2. SBPL operations/profile shape:
   https://skills.yangsir.net/en/skill/sm-seatbelt-sandboxer
3. App Sandbox entitlements (Apple):
   https://developer.apple.com/documentation/xcode/configuring-the-macos-app-sandbox
4. Virtualization.framework (Apple):
   https://developer.apple.com/documentation/virtualization ·
   https://developer.apple.com/documentation/virtualization/vzvirtualmachineconfiguration?language=objc
5. Linux guests / Rosetta (Apple WWDC22):
   https://developer.apple.com/videos/play/wwdc2022/10002/
6. Colima (Linux VM container runtime on macOS):
   https://github.com/abiosoft/colima
7. AppContainer + Job Object practice:
   https://docs.getwayland.com/core/sandbox/ ·
   https://theafish.github.io/open-agent-world/security/
8. Windows boundary taxonomy (AppContainer vs Job Object vs
   Windows Sandbox):
   https://www.fenocx.com/2026/12/os-level-app-isolation-sandboxes.html
9. MXC overview, backends, schema, telemetry:
   https://github.com/microsoft/mxc
10. MXC policy authoring (filesystem/network/proxy rules,
    schema 1.0.0, fail-closed validation):
    https://learn.microsoft.com/en-us/windows/apps/develop/mxc/policy
11. MXC policy examples (deniedPaths inside a grant, proxy
    allowedProxyPeer mapping, SystemRoot/LOCALAPPDATA):
    https://learn.microsoft.com/en-us/windows/apps/develop/mxc/examples
12. Experimental_CreateProcessInSandbox (FlatBuffer spec,
    app_container/fs_read_write/fs_read_only/network_policy):
    https://learn.microsoft.com/en-us/windows/win32/secauthz/createprocessinsandbox
13. Win32 app isolation packaging (preview, publisher route):
    https://learn.microsoft.com/en-us/windows/win32/secauthz/app-isolation-packaging-with-vs
14. Codex Windows sandbox composition (restricted token,
    synthetic SID, dedicated users, firewall):
    https://www.agentpatterns.ai/security/windows-sandbox-primitives-coding-agents/
15. WSL security model (not a security sandbox):
    https://tech-stack.codeamanilabs.org/guide/sandbox
