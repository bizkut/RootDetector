# CIMB OCTO and Ryt Bank: detection-technique analysis

Scope: two Android banking-app bundles provided for research. This document records what was
found, how it was verified, what RootDetector adopted, and what was deliberately not adopted.

The bundles are third-party downloads (APKMirror / APKCube). They are **test-key-signed and
provenance-unverified**; see [Provenance](#provenance). Technique inventories are valid as
observed in these artifacts, not as a claim about the banks' official Play builds.

## Executive summary

**CIMB OCTO**
- RootBeer is integrated natively (`libtoolChecker.so` exports `RootBeerNative.checkForRoot`).
- Root detection is path-list driven: `su` in system/local locations, `test-keys`, BusyBox,
  root-manager packages, plus build/property checks.
- A Zimperium SDK is present but not fully reverse-engineered.
- Play Integrity / SafetyNet strings are present.

**Ryt Bank**
- Zoloz SDK ships independent, code-verified detectors: Magisk (files, packages, mounts, env,
  props, BusyBox), Frida (11 checks), Xposed (9 checks), debugger/tracer, and a local TEE
  attestation verifier.
- Frida coverage is the most aggressive: maps, ports, env, artifacts, thread names, `/proc/net/tcp`,
  memfd, socket probes, fd links, D-Bus AUTH.
- Emulator detection covers Nox, BlueStacks, MuMu, MEmu, Genymotion, Droid4X and TT VM.
- ThreatMetrix profiling is present but is a risk SDK, not a root check.

## Provenance

| Property | CIMB OCTO | Ryt Bank |
|---|---|---|
| Bundle | `com.cimb.cimbocto_1.12.2.apkm` (100 MB) | `Ryt-Bank-AI-Powered-Bank_1.50.apks` (116 MB) |
| Package | `com.cimb.cimbocto` | `my.rytbank.app` |
| Version | 1.12.2 (versionCode 1012002) | 1.50.0 (versionCode 280) |
| Base APK | 68.6 MB, 4 DEX, no native libs | 87.9 MB, 10 DEX, no native libs |
| ABI split | `arm64_v8a` 45.7 MB | `arm64_v8a` 110 MB |
| Signer certificate SHA-256 | `7a734c3b886e80b4ed98ce0f16c0cbf6feefc940c5404715d2dee49fe60ff26c` | `ef4b909599aa76f884311cf1118d38eb675a5eed31491cb97046299810e70271` |
| Signer DN | `CN=Android, OU=Android, O=Google Inc., L=Mountain View, ST=California, C=US` | same |

Both APKs carry the AOSP platform test-key DN. That is a strong provenance warning, but the
digests were **not** compared against official distribution signers, so re-signing is not proven.
Treat these as test-key-signed, likely repackaged, provenance-unverified samples.

## CIMB OCTO

### Packaging

React Native app. The `arm64_v8a` split ships React Native, Hermes, camera, PDF and SDK native
libraries, including `libtoolChecker.so` (37 KB) and `libendingengage.so` (engagement SDK).

### Verified findings

| Finding | Evidence | Status |
|---|---|---|
| RootBeer native checker | `libtoolChecker.so` exports `Java_com_scottyab_rootbeer_RootBeerNative_checkForRoot` and `..._setLogDebugMessages`; DEX contains `Lcom/scottyab/rootbeer/RootBeerNative;` | Verified in binary and DEX |
| Root path catalog | DEX strings include `/system/xbin/su`, `/system/bin/.ext/`, `/system/bin/failsafe/`, `/system/sd/xbin/`, `/system/usr/we-need-root/`, `/su/bin/`, `/system/app/Superuser.apk`, `/data/local/{bin,xbin}/` | Verified strings; call sites not traced |
| Build/property checks | `test-keys`, `ro.debuggable`, `ro.secure`, `ro.build.tags`-adjacent properties | Verified strings |
| Emulator/property probing | `ro.build.characteristics`, `ro.build.fingerprint`, `ro.product.*`, `/proc/cpuinfo`, `/proc/self/{cmdline,exe,fd}` | Verified strings; owner class not traced |
| SafetyNet / Play Integrity | `safetynet`, `Play Integrity`, `attestation` strings | Verified strings |
| Zimperium SDK | `com/zimperium/api/v5/react_native/RNEventBus` in DEX; 71 `zimperium` strings including `zdefendx.integrity.check`, `zdd.validate_certificate_chain`, `is_third_party_vpn_running`, `accessibility.changed`, `state.screen.capture`, `state.screen.recording`, `collect_system_apps` | Partially verified: SDK present and feature strings identified; internals obfuscated/partly native, not fully analyzed |

CIMB's RootBeer integration is native-first: the Java `RootBeer` class is not present as a normal
descriptor, so the app likely calls `RootBeerNative` directly with its own path list, or the
wrapper was removed/obfuscated. The path list above is the observable catalog.

## Ryt Bank

### Packaging

React Native app with 10 DEX files. Security-relevant native code includes
`libTMXProfiling-8.0-93-jni.so` (ThreatMetrix/LexisNexis device profiling), `libAPSE_J.so`,
`libcdk_auth.so`, `libda7a.so`, plus Zoloz identity SDK classes in DEX.

### Verified findings: Zoloz detectors

All of the following were read from decompiled classes under
`zoloz.ap.com.toolkit.utils`, not inferred from strings.

#### `MagiskDetector`

| Technique | Detail |
|---|---|
| File paths | 28 entries: `/sbin/magisk`, `/sbin/magiskhide`, `/sbin/magiskpolicy`, `/sbin/supolicy`, `/system/xbin/magisk`, `/system/bin/magisk`, `/data/adb/magisk{,.img,.db,_simple}`, `/data/adb/{modules,post-fs-data.d,service.d,system.prop}`, `/cache/magisk.log`, `/data/magisk{,.apk,.img,.db,_simple,mhide}`, `/data/magisk{,hide}.log`, `.bak` variants |
| Packages | `com.topjohnwu.magisk`, `.debug`, `.stub`, `.installer` |
| Legacy mount dirs | `/sbin/.magisk`, `/sbin/.core`, `/sbin/.core/{img,mirror,block}`, `/sbin/.core/img/{.core,busybox,magisk}` |
| Environment | `MAGISKTMP`, `MAGISK_VER`, `MAGISK_VER_CODE`, `ASH_STANDALONE` |
| Properties | `ro.magisk.{version,versioncode,full.version,config,busybox}` |
| BusyBox | `/sbin/busybox`, `/system/xbin/busybox`, `/system/bin/busybox`, `/data/adb/magisk/busybox`, `/data/adb/busybox` (must exist and be executable) |
| Mount-mtime heuristic | Compares last-modified times of `/proc/self/{mounts,mountinfo,mountstats}` |

#### `FridaDetector` (11 checks)

| Bit | Check | Detail |
|---|---|---|
| 0 | Libraries | `frida-gadget`, `frida-agent`, `libfrida-gadget`, `libfrida-agent` in maps |
| 1 | Ports | `netstat` output contains `27042`, `27043`, `23946` |
| 2 | Environment | `FRIDA_SERVER`, `FRIDA_AGENT`, `FRIDA_GADGET` |
| 3 | Maps | `frida`, `gum-js-loop`, `pool-frida`, `gadget` |
| 4 | Artifacts | `/data/local/tmp/{frida-server,frida,re.frida.server}`, `/system{,/bin,/xbin}/frida-server`, `/data/app/re.frida.server`, `/data/data/re.frida.server` |
| 5 | Threads | `frida`, `pool-frida`, `linjector`, `frida-helper`, `gum-js-loop`; GLib combos `gmain+gdbus`, `gmain+agent-thread`, ≥3 GLib threads |
| 6 | `/proc/net/tcp` | Listening/established ports matching the Frida port list |
| 7 | memfd | `memfd:` with `frida`/`gum`/`agent`, deleted executable `.so`, generic executable memfd (excluding `jit-cache`) |
| 8 | Socket probe | Connects to `127.0.0.1` on 27042/27043/23946 |
| 9 | fd links | `/proc/self/fd/*` canonical paths containing `frida`, `linjector`, or `memfd:...agent` |
| 10 | D-Bus AUTH | Reads localhost listening ports from `/proc/net/tcp` and probes D-Bus auth |

#### `XposedDetector` (9 checks)

| Check | Detail |
|---|---|
| Files | `app_process{,32,64}_xposed`, `libxposed_{art,dalvik}.so`, `XposedBridge.jar`, Xposed installer APKs |
| Packages | `de.robv.android.xposed.installer`, `org.meowcat.edxposed.manager`, `com.solohsu.android.edxp.manager`, `io.github.lsposed.manager`, `com.android.xposed.installer`, `com.xposed.installer`, `com.mhook.MR{,.v2,.v3}` |
| Environment | `XPRIVACY`, `XPOSED_BRIDGE`, `XPOSED_MODULE`, `XPOSED_ENABLED` |
| Properties | `ro.xposed.{bridge,enabled,version,installer}`, `persist.sys.xposed.installer` |
| Classes | `XposedBridge`, `XposedHelpers`, hook interfaces, `EdXposedBridge`, `LSPosedBridge`, `MRBridge` |
| Libraries | `libxposed_{art,dalvik}`, `libriru_{xposed,edxposed}`, `liblsposed`, `libzygisk_{lsposed,edxposed}` |
| Maps | `xposed`, `xposedbridge`, `edxp`, `sandhook`, `whale` |
| Stack trace | Frames whose class name contains a known hook class |
| Modules | `/data/data/.../conf/modules.list`, `/data/user_de/0/.../modules.list`, `/data/adb/modules`, `/data/adb/lspd`, `/data/adb/edxp` |

#### `DebugDetector`

`TracerPid` in `/proc/self/status`, per-task tracer PID, `FLAG_DEBUGGABLE`, `Debug.waitingForDebugger()`,
`Debug.isDebuggerConnected()`, plus a bitmask description API.

#### `TeeKeyAttestationVerifier`

Parses the key-attestation extension locally: security level, verified-boot state,
`deviceLocked`, OS/vendor/boot patch levels, challenge comparison, chain info. This is
attestation evidence; the code notes that challenge verification can legitimately fail when no
challenge is set. A device-side result is not authoritative.

### Other Ryt findings

| Finding | Evidence | Status |
|---|---|---|
| ThreatMetrix profiling | `libTMXProfiling-8.0-93-jni.so` | Verified presence; not traced to a root decision |
| Emulator/VM catalog | `DeviceInfoUtil.mEmulatorFolder`: Nox, BlueStacks, MuMu, MEmu, Genymotion, Droid4X, TT VM, microvirt and related props/files | Verified array in decompiled class |
| Play Integrity | `Play Integrity`, `attestation` strings | Verified strings |
| APSE / CDK auth native libs | `libAPSE_J.so`, `libcdk_auth.so`, `libda7a.so` | Presence only; not analyzed |

## SDK capability matrix

| SDK | Verified detection capabilities | Evidence | Limits |
|---|---|---|---|
| RootBeer (version unverified) | Available methods: root-management apps, potentially dangerous apps, root-cloaking apps, `test-keys`, `ro.debuggable` / `ro.secure`, BusyBox, `su` binary (Java and native), `which su`, read-write `/system`. Default `isRooted()` excludes the BusyBox and root-cloaking checks | Upstream README/source; CIMB exports `RootBeerNative.checkForRoot`. The README's `0.1.2` is a dependency example, not an observed app version; CIMB's invoked subset is not traced | Name/path driven; cloaking tools and renamed binaries defeat it; author states it is an indication, not proof |
| Zoloz (`zoloz.ap.com.toolkit.utils`) | Magisk: 28 paths, 4 packages, legacy mounts, env vars, `ro.magisk.*`, BusyBox. Frida: 11 checks. Xposed: 9 checks. Debugger/tracer: `TracerPid`, per-task tracer, debuggable, waiting-for-debugger. TEE attestation: security level, boot state, `deviceLocked`, patch levels. Emulator: Nox/BlueStacks/MuMu/MEmu/Genymotion/Droid4X/TT VM catalog | Decompiled classes | No kernel supercall; local attestation is untrusted; port/D-Bus checks need network access |
| Zimperium zDefend / zShield | Root/jailbreak, emulator, debugger, hooking/instrumentation, tampering and integrity checks, certificate-chain validation, third-party VPN, accessibility abuse, screen capture/recording, installed-system-app collection | Public Zimperium documentation plus DEX strings (`zdefendx.integrity.check`, `zdd.validate_certificate_chain`, `is_third_party_vpn_running`, `accessibility.changed`, `state.screen.capture`, `state.screen.recording`, `collect_system_apps`) | Proprietary and obfuscated; the exact runtime checks cannot be enumerated from the APK |

## Clean-device validation

Target: `Medium_Phone_API_37.0` (`google_apis_playstore`, `user`/`release-keys`), no `su` paths, no
`frida-server`, `/data/adb` inaccessible to apps.

| Result | Count | Rows |
|---|---|---|
| Detected | 1 | Emulator/VM environment (context only) |
| Inconclusive | 8 | `su` paths (parent unreadable), root-daemon sockets, Magisk files, KernelSU traces, APatch traces, KernelSU supercall (blocked by seccomp), Verified Boot, SELinux |
| Unavailable | 4 | mount namespace, Play Integrity, key attestation, root probe off |
| Errors | 0 | — |

No root, Magisk, KernelSU, APatch, hook or Frida finding appeared; the verdict was
"Suspicious configuration" from the emulator context row, not a root verdict.

The first run exposed a real defect: Android 16's app seccomp policy traps `reboot(2)` with
`SIGSYS` (signal 31), killing the process. The supercall probe now runs in a forked child and
reports "blocked by the platform (signal 31)" as **inconclusive** — the probe never executed, so
it cannot count as a negative. The scanner survives; unit tests cover the fd/errno/signal decoding.

## False-positive controls

- Confidence discipline: only direct uid 0 confirms root; strong artifacts stand alone; medium
  signals need a second family; manager APK/signer evidence alone is "suspicious".
- Evidence and limitations are shown per row; access denial is never reported as absence.
- Symlinks must resolve to an existing executable target before counting as `su`/BusyBox.
- Shared module paths (`/data/adb/modules`, `post-fs-data.d`, `service.d`) are family-neutral.
- Xposed API classes bundled inside the app's own APK are weak, not hook evidence.
- GLib thread names are weak; Frida-specific names, maps, memfd, sockets and fd links are strong.
- The seccomp-trapped supercall runs in a child process, cannot kill the scanner, and is
  reported inconclusive rather than as absence.

## Field observations (nubia NX789J, Android 16, API 36)

Device: `user`/`release-keys`, Verified Boot green and locked, SELinux enforcing, developer options
and ADB enabled. Root is provided by **ReSukiSU** (`com.resukisu.resukisu`): `/data/adb/ksu`,
`/data/adb/ksud`, `neozygisk`, and modules (`playintegrityfix`, `zygisksu`). `adb shell su` returns
uid 0 in `u:r:ksu:s0`; ordinary apps are not granted root.

| Observation | Result |
|---|---|
| RootDetector on device | 3 detected: KernelSU manager, ReSukiSU/BakaSU signing-key match, developer options/ADB. 7 inconclusive, 4 unavailable, 0 errors. Verdict: "Suspicious configuration" — no active-root proof |
| Why no root verdict | The scanner sees no visible `su` path (one parent is unreadable), `/data/adb` and kernel data are unreadable, and Android 16 seccomp blocks the KernelSU supercall (SIGSYS). App-side `su` hiding is not directly proven; only manager identity is visible |
| CIMB OCTO | Shows "Developer Mode detected … This reminder will appear until Developer Mode is turned off", then continues to language selection |
| `su` verification | `adb shell /system/bin/su -c id` returns uid 0 in `u:r:ksu:s0`, so the 318,592-byte binary is a working root grant for adb, not a decoy. The scanner reports no visible `su` and one unreadable parent; `run-as` with the app UID returns ENOENT, but that is not the app's mount namespace, so app-side visibility stays **inconclusive** |
| Ryt Bank | Crashes at startup: `ArithmeticException: divide by zero` in `getLayoutNodeWindowBounds`, an obfuscated layout-bounds method. The exact class/caller mapping is not conclusive, so the cause is **undetermined**; there is no evidence of a security block, but a benign layout bug is not proven |

The developer-mode row was added to RootDetector after this observation: context only, never a
root signal.

## What RootDetector adopted

| Bank technique | RootDetector check | Confidence discipline |
|---|---|---|
| RootBeer su path list | `SU_BINARY_PATHS` (17 paths) | executable target required; symlink must resolve |
| Magisk files/packages/env/props/BusyBox | `MAGISK_FILES`, `MAGISK_MANAGER` | Magisk-specific artifacts STRONG; env/props MEDIUM; BusyBox-only WEAK |
| Shared module dirs | `sharedModulePaths` | family-neutral MEDIUM; never attributed to Magisk |
| Xposed files/packages/classes/props/env/stack/maps | `HOOK_FRAMEWORK` | process/package evidence STRONG; APK-bundled stub classes WEAK |
| Frida maps/env/files/threads/fd/memfd | `FRIDA` | process-local STRONG; artifact/env MEDIUM; GLib-only WEAK |
| Per-thread tracer | `SELF_INTEGRITY` | MEDIUM |
| Emulator/VM markers | `EMULATOR` | CONTEXT_ONLY; never a root signal |
| Play Integrity / TEE attestation | `PLAY_INTEGRITY`, `KEY_ATTESTATION` | UNAVAILABLE until a verification backend exists |

## What RootDetector deliberately did not adopt

| Technique | Reason |
|---|---|
| `/proc/self/{mounts,mountinfo,mountstats}` mtime divergence | Not a root invariant; false-positive prone on stock devices |
| `gesture.key` / `password.key` paths | Not root detection; apps cannot legitimately read them |
| RootBeer "dangerous apps" (Lucky Patcher, Rom Manager, RootCloak…) | Package presence is not root evidence |
| ThreatMetrix SDK | Vendor risk profiling, not a root detector |
| Frida TCP port probing and D-Bus AUTH | Requires `INTERNET`; `/proc/net/tcp` is filtered without it |
| Zimperium / DexGuard native anti-tamper | Proprietary; no verifiable public behavior |
| Local TEE chain validation | Needs an ASN.1 parser and is untrusted on-device; server validation planned |

## Reproduction

```sh
# Unpack a bundle
unzip -oq app.apkm base.apk split_config.arm64_v8a.apk -d out

# Identity and provenance
aapt2 dump badging out/base.apk | head
apksigner verify --print-certs out/base.apk

# Strings and class inventory
unzip -oq out/base.apk 'classes*.dex' -d out/dex
strings -a out/dex/*.dex | grep -iE 'magisk|frida|xposed|/system/xbin/su|test-keys'
~/Library/Android/sdk/build-tools/34.0.0/dexdump out/dex/*.dex | grep -oE 'L[a-zA-Z0-9_/$]+;'

# Targeted decompilation (fast)
jadx --single-class zoloz.ap.com.toolkit.utils.MagiskDetector -d jadx out/base.apk
```

## Limitations

- Strings alone do not prove a check runs; only the Zoloz classes were read as code. CIMB's
  RootBeer call sites and Zimperium internals were not fully traced.
- The bundles are test-key-signed and provenance-unverified; official builds may differ.
- Commercial SDKs (Zimperium, ThreatMetrix) are partly native/obfuscated and were not fully
  reverse-engineered.
- Emulator markers are context, not root, and cloud phones can trip them.
