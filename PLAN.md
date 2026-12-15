# Android Root Detection App Plan

## 1. Goal and security boundary

Build a Kotlin Android app that scans the current device for evidence of root access, rooting frameworks, boot-chain compromise, and root-hiding/tampering. The main screen is a live checklist: every detector moves through `Queued`, `Scanning`, `No finding`, `Detected`, `Inconclusive`, `Unavailable`, or `Error`.

No unprivileged app can prove that a hostile operating system is clean. Kernel-level root can falsify files, processes, properties, package queries, and this app's own memory. The product must therefore say **“No indicators found”**, never **“Not rooted”** or **“Safe.”** Local checks, hardware-backed evidence, and server-verified Play Integrity are independent layers rather than substitutes for one another.

### Rooting families in scope

| Rooting family | Examples | Primary detection strategy | Important limitation |
|---|---|---|---|
| Boot-image/systemless root | Magisk and forks | Active root probe; Magisk files when visible; mount topology; Zygisk/process-map evidence; manager package; remote integrity | Magisk can rename its manager and hide mounts/files per app |
| Kernel-integrated root | KernelSU and forks | Active root probe; manager package; exposed kernel/version/module markers; module mounts; remote integrity and key attestation | A modified kernel can return fabricated results to every local check |
| Kernel-patch root | APatch/KernelPatch and forks | Active root probe; manager package; exposed APatch/KernelPatch/KPM markers; module mounts; remote integrity and key attestation | Kernel patches and SUSFS-style hiding can remove local evidence |
| Legacy system root | SuperSU, Superuser, KingRoot, KingoRoot, system `su` | Known `su` paths, executable metadata, root manager packages, daemon/socket names, writable or overlaid system partitions | Paths and packages are easy to rename; packages alone do not prove active root |
| Engineering/custom-build root | `eng`/`userdebug` builds, custom ROM with built-in `su`, insecure `adbd` | Build type/tags, security properties, `su`, SELinux state, Verified Boot state | A custom ROM or unlocked bootloader is not necessarily rooted |
| Temporary/exploit root | One-shot privilege escalation with no installed manager | Opt-in `su -c id` probe if a shell remains; hardware/Play attestation; runtime integrity changes | A finished exploit can leave no observable artifact; history cannot be proven |
| Cloaked root | Magisk DenyList, Zygisk modules, LSPosed, Shamiko, SUSFS and similar hiding | Cross-check Java/native observations, process maps, mount namespace, hook indicators, remote attestation | This is an adversarial race; no finite signature list catches every hiding tool |

Shizuku, developer options, USB debugging, emulators, custom ROMs, an unlocked bootloader, BusyBox, and a root-manager APK installed on an otherwise stock device are **not root by themselves**. Report them as contextual risk signals, not confirmed root.

## 2. Result model

Do not reduce each check to a Boolean. Use an immutable result:

```kotlin
data class CheckResult(
    val id: CheckId,
    val state: CheckState,
    val confidence: Confidence,
    val category: Category,
    val summary: String,
    val evidence: List<Evidence>,
    val limitations: List<String>,
    val durationMs: Long,
)

enum class CheckState {
    QUEUED, SCANNING, NO_FINDING, DETECTED,
    INCONCLUSIVE, UNAVAILABLE, ERROR
}

enum class Confidence { DIRECT, STRONG, MEDIUM, WEAK, CONTEXT_ONLY }
```

Every `Evidence` item records its source, sanitized observed value, and whether access was denied or the source did not exist. “Permission denied” must not be converted to “not found.” Keep raw evidence in memory only; persisted/exported results are redacted.

### Overall verdicts

1. **Confirmed root access** — the app's opt-in active probe actually returns UID 0.
2. **Root implementation detected** — an implementation-specific strong artifact is present, or independent medium signals from at least two layers agree.
3. **Device integrity compromised** — hardware/Play integrity or hook detection indicates compromise, without enough evidence to name root.
4. **Suspicious configuration** — only contextual or weak findings exist, such as an unlocked bootloader or `test-keys`.
5. **No indicators found** — all applicable checks completed with no findings; explicitly not proof of absence.
6. **Scan incomplete** — a required layer was unavailable, timed out, or errored.

Keep the rule table explicit and unit-tested. Do not use a hidden “root score”; users must be able to see which evidence produced the verdict.

## 3. Detection checklist

### A. Direct privilege and legacy root checks

| Checklist item | How to detect it | Strength and handling |
|---|---|---|
| Active root grant | User explicitly enables **Request root test**. Resolve a candidate `su` without shell interpolation, run fixed arguments equivalent to `su -c id`, enforce a short timeout, and accept only parsed `uid=0`. Show that a root-manager prompt may appear. | `uid=0` is direct proof that this app received root. Denial, timeout, missing binary, or a hidden response is inconclusive—not clean. Never run commands that write to the device. |
| `su` executable in known paths | In both Kotlin and JNI, `lstat`/`stat` known legacy paths such as `/system/bin/su`, `/system/xbin/su`, `/sbin/su`, `/vendor/bin/su`, `/su/bin/su`, and `/data/local/{bin,xbin}/su`. Record regular-file, symlink, owner, mode, and executable status where visible. | Executable `su` is strong; a filename alone is medium. Compare Java and native results to reveal simple API hooks. Do not follow arbitrary symlink chains indefinitely. |
| `su` on process `PATH` | Split the app's inherited `PATH`; use direct `stat` calls for `<dir>/su`. Do not invoke a shell or trust `which` as the only source. | Medium. A root framework can expose `su` only after a request or only to selected UIDs. |
| Legacy root manager apps | Query an exact, versioned package catalog with manifest `<queries>`, including known SuperSU/Superuser/KingRoot/Kingo packages. Read signing-certificate digests where the platform exposes them. | Package presence is medium/contextual, never direct proof. A clone can reuse a package name; a manager can be installed without active root. |
| Root daemon/socket traces | Parse readable `/proc/net/unix` entries for versioned, tested root-daemon names; corroborate with another signal. Do not connect to unknown sockets. | Medium only when a framework-specific name is exact. Names can be hidden or reused. |

### B. Magisk checks

| Checklist item | How to detect it | Strength and handling |
|---|---|---|
| Magisk manager | Query the canonical package `com.topjohnwu.magisk` and known official historical IDs through `<queries>`. | Medium. Magisk supports hiding/repackaging the manager, so absence has no meaning. |
| Magisk files/modules | Probe documented locations when visible: `/data/adb/magisk/busybox`, `/data/adb/modules`, `/data/adb/service.d`, and `/data/adb/post-fs-data.d`; also inspect `/debug_ramdisk`/legacy root tmpfs without assuming one fixed mount point. Distinguish `ENOENT` from `EACCES`. | A visible, exact Magisk artifact is strong. Most ordinary apps cannot read `/data/adb`; access denial is expected and inconclusive. |
| Magisk mounts | Parse `/proc/self/mountinfo` directly. Look for framework-specific bind/overlay/tmpfs sources and module paths, plus replacements over `/system`, `/vendor`, `/product`, or `/system_ext`. | Strong when a Magisk-specific source/path is exposed; generic overlay mounts are only medium. Use the mountinfo grammar rather than substring-only parsing. |
| Zygisk injection | Parse `/proc/self/maps` and loaded native libraries for exact, versioned Zygisk/module markers. Add a native self-check for unexpected libraries loaded before app code. | Strong evidence of injection, but not necessarily that the user granted root to this app. Hidden/renamed modules defeat signatures. |

### C. KernelSU checks

| Checklist item | How to detect it | Strength and handling |
|---|---|---|
| KernelSU manager | Query `me.weishu.kernelsu` plus separately reviewed fork IDs. Validate known signing digests when available. | Medium; manager presence is not proof of a patched running kernel. |
| KernelSU kernel/runtime traces | Read exposed kernel release/version text and readable `/proc/modules` or tracing metadata for exact KernelSU markers. Detect KernelSU module/meta-overlay mounts using fixture-derived signatures. | Strong only for exact markers verified against supported releases. “Custom kernel” alone is contextual. Do not call undocumented privileged KernelSU interfaces from the scanner. |
| KernelSU root capability | Use the same opt-in active root probe and remote attestation layers. | Direct if UID 0 is granted; otherwise absence of local markers remains inconclusive. |

### D. APatch/KernelPatch checks

| Checklist item | How to detect it | Strength and handling |
|---|---|---|
| APatch manager | Query `me.bmax.apatch` plus reviewed official/fork IDs and signing digests. | Medium; package-only evidence does not prove an active patch. |
| APatch/KPM runtime traces | Check exposed kernel/version/module data and mount information for exact APatch, KernelPatch, or KPM markers gathered from controlled fixtures. | Strong for an exact tested marker. Do not ship guessed filesystem paths; enable signatures only after a fixture demonstrates them. |
| APatch root capability | Use the opt-in active root probe, Play Integrity, and hardware-backed attestation. | These are the main independent layers when kernel-local evidence is hidden. |

### E. Boot and platform integrity checks

| Checklist item | How to detect it | Strength and handling |
|---|---|---|
| Verified Boot state | Read fixed properties through a safe `getprop` subprocess with no user input: `ro.boot.verifiedbootstate`, `ro.boot.vbmeta.device_state`, `ro.boot.flash.locked`, and `ro.boot.veritymode`. Normalize known vendor values. | Orange/red/unlocked/disabled is strong evidence of weakened boot integrity, not proof of root. Yellow/custom-key state is reported separately. Properties are locally spoofable. |
| Build security posture | Read `Build.TAGS`, `Build.TYPE`, and fixed properties `ro.secure`, `ro.debuggable`, and `ro.adb.secure`. | `test-keys`, `eng`, `userdebug`, `ro.secure=0`, or `ro.debuggable=1` are contextual/medium signals. Do not label custom ROM users rooted solely from these. |
| SELinux enforcement | Read `/sys/fs/selinux/enforce` when permitted and cross-check a fixed `getenforce` invocation where available. | Permissive/disabled is medium evidence of weakened security. An engineering build can be permissive without installed root. Disagreement is a hook/tamper signal. |
| Partition mount integrity | Parse mount options for `/`, `/system`, `/vendor`, `/product`, `/system_ext`, and dynamic-partition equivalents. Detect writable system partitions and unexpected bind/overlay replacement. | Writable protected partitions are strong on production builds. Generic overlay use can be legitimate; classify from device/build context. Never test by writing. |
| Boot/build freshness context | Record OS API level, security patch level, manufacturer, and ABI for interpreting attestation and known vendor behavior. | Context only. Never treat an old patch level as root. |

### F. Root hiding, hooks, and instrumentation

| Checklist item | How to detect it | Strength and handling |
|---|---|---|
| Xposed/LSPosed/Riru/Zygisk framework | Check exact visible manager packages, unexpected framework classes, stack traces, `/proc/self/maps`, and native library identities. Require corroboration across sources. | Strong evidence that app behavior may be altered, but hooking is not identical to root. |
| Frida/runtime instrumentation | Inspect process maps, loaded libraries, threads, and readable local socket names for exact Frida/Gadget markers. A default TCP port is only a weak hint and must never stand alone. | Report as instrumentation/tampering, not root. Renaming and embedding evade signatures. |
| Java/native disagreement | Implement a small subset of high-value checks independently in Kotlin and a memory-safe, bounded JNI library: file metadata, maps, and mountinfo. Flag materially different observations. | Disagreement is a strong tamper signal. Agreement does not establish trust because the kernel controls both views. |
| Mount namespace hiding | Compare the app's mount view with other readable process mount views, such as PID 1, only when access is allowed. Explain isolated namespaces. | Difference is medium/strong when it hides known root mounts. Access denial or identical views are inconclusive. |
| Scanner self-integrity | Verify the app signing certificate and version locally; have Play Integrity verify `appIntegrity` remotely. Detect debugger/tracer attachment as context. | Protects interpretation of results. A local self-check alone is bypassable and is not a root detector. |

### G. Remote and hardware-backed checks

| Checklist item | How to detect it | Strength and handling |
|---|---|---|
| Play Integrity | Use the Standard API. Bind `requestHash` to a server-created scan ID and request data; send the token to the backend; verify package, hash, timestamp/freshness, app integrity, and device labels. Evaluate `MEETS_DEVICE_INTEGRITY`; optionally display `MEETS_BASIC_INTEGRITY` and `MEETS_STRONG_INTEGRITY`. | Missing device integrity can mean root, hooking, an uncertified image, or an unsupported emulator; report “integrity compromised,” not a named root. Network/API/quota failure is `Unavailable`, never `Detected`. |
| Hardware-backed key attestation | Backend issues a random challenge. Generate an ephemeral hardware-backed key, return the certificate chain, and validate it only on the backend: chain signatures, current Google roots, revocation status, challenge, security level, `deviceLocked`, Verified Boot state/hash, and freshness. Delete the key after the scan. | Strong boot-state evidence and useful outside Play, but unsupported/non-GMS/vendor-rooted chains must be `Unavailable` or vendor-specific—not automatically rooted. |

## 4. Android architecture

Use a single-activity Kotlin app with Jetpack Compose and unidirectional state flow.

```mermaid
flowchart LR
    UI[Compose checklist] --> VM[ScanViewModel]
    VM --> ORCH[Scan orchestrator]
    ORCH --> LOCAL[Local Kotlin detectors]
    ORCH --> NATIVE[Bounded JNI detectors]
    ORCH --> PI[Play Integrity client]
    ORCH --> KA[Key attestation client]
    PI --> API[Verification backend]
    KA --> API
    LOCAL --> RULES[Evidence and verdict engine]
    NATIVE --> RULES
    API --> RULES
    RULES --> VM
```

Suggested modules:

- `app`: Compose UI, navigation, dependency injection, scan lifecycle.
- `detector-api`: `Detector`, `CheckResult`, evidence types, stable check IDs.
- `detector-local`: packages, properties, SELinux, files, mounts, maps, sockets.
- `detector-native`: minimal C/C++ through JNI for independent `stat`, `/proc` parsing, and loaded-library observations. Fuzz every native parser.
- `integrity-client`: Play Integrity and key-generation/challenge clients.
- `verdict-engine`: explicit evidence-combination rules with no Android dependency.
- `backend`: token decoding/verification, nonce/request binding, certificate-chain validation, rate limits, and short-lived result storage.

Set `minSdk` to 26 unless product requirements demand older devices. Set `compileSdk`/`targetSdk` to the latest stable and current Play requirement at implementation time. Prefer platform APIs and small parsers over a large root-detection dependency. RootBeer can be used as a behavior reference, not as the sole detector or truth source.

### Scanner orchestration

- Discover detector applicability first, then run read-only local checks concurrently on `Dispatchers.IO` with a small concurrency cap.
- Give every local detector a hard timeout and cancellation support. Run subprocesses with fixed executable/argument arrays, closed streams, output caps, and forced cleanup.
- Keep the opt-in active root check separate and serial because it can display a root-manager prompt.
- Treat remote checks as a separate group so an offline scan remains useful.
- Persist only the last summarized scan in encrypted app storage if history is required; default to no history.
- Version the indicator catalog. Update it through app releases initially. If remote rule updates are later required, accept only bounded data signed by a pinned key—never downloaded executable code or shell commands.

## 5. Package visibility, permissions, and privacy

- Request `INTERNET` only for remote integrity checks.
- Declare exact root/hook manager packages in `<queries>`. Do not request `QUERY_ALL_PACKAGES`; Android 11+ filters package queries and Google Play treats installed-app inventory as sensitive data.
- Request no storage, accessibility, VPN, device-admin, usage-stats, or root permission.
- Keep local scan evidence on-device. Make remote attestation opt-in or clearly disclosed, send the minimum challenge/token/certificate data, and define a short retention period.
- Export a versioned JSON report only after explicit user action. Redact unrelated package names, file contents, serials, account data, network addresses, and stable hardware identifiers.

## 6. Checklist GUI

### Main screen

1. Header with overall state, scan progress, app/rule version, and a **Scan again** action.
2. Persistent disclaimer: “No indicators found does not prove the device is unrooted.”
3. Grouped checklist sections:
   - Direct root access
   - Magisk
   - KernelSU
   - APatch/KernelPatch
   - Legacy/system root
   - Boot and system integrity
   - Hiding, hooks, and instrumentation
   - Remote attestation
4. One row per stable check ID:
   - status icon and label;
   - `Scanning…`, `No finding`, `Detected`, `Inconclusive`, `Unavailable`, or `Error`;
   - confidence badge for findings;
   - elapsed time;
   - expandable evidence and limitation text.
5. Footer actions: **Request root test** (off by default), **Run online integrity checks**, and **Export redacted report**.

Use status icons rather than interactive checkboxes: a checked box can misleadingly imply that the user selected a test or that the device is safe. Accessibility text must say the full state and finding, not rely on red/green color. Preserve completed rows during configuration changes and cancellation.

### Finding details

For each finding show:

- what was checked;
- the sanitized observed value;
- why it matters;
- confidence and known false positives;
- whether the source is local, native, hardware-backed, or server-verified;
- remediation appropriate to the finding, such as restoring the stock image and relocking only when the OEM supports safe relocking.

Never advise relocking a bootloader while a non-stock image is installed; that can make the device unbootable.

## 7. Delivery phases

### Phase 1 — Foundation

- Create the Android project, modules, CI, Compose theme, detector API, fake detectors, checklist UI, and report schema.
- Implement state restoration, cancellation, timeouts, and deterministic verdict rules before adding signatures.
- Acceptance: a fake scan demonstrates every row state and accessibility label.

### Phase 2 — Read-only local checks

- Implement build/security properties, SELinux, Verified Boot properties, `su` path/PATH checks, exact package queries, partition mounts, and process maps.
- Add strict parsers with size/line caps for `/proc/self/mountinfo`, `/proc/self/maps`, and `/proc/net/unix`.
- Acceptance: stock, unlocked-stock, userdebug, legacy-system-root, and malformed-fixture tests produce the expected non-Boolean results.

### Phase 3 — Framework-specific and native checks

- Add Magisk, KernelSU, APatch, legacy manager, hook, and instrumentation catalogs from reproducible device fixtures.
- Add the bounded JNI cross-checks and opt-in active root probe.
- Acceptance: every enabled signature has a positive fixture, a negative fixture, source/version metadata, and a documented false-positive rationale.

### Phase 4 — Remote trust

- Build the verification backend, integrate Play Integrity Standard requests, and add hardware key attestation.
- Bind every response to package, scan ID/request hash or challenge, and a short freshness window. Validate certificate chains and revocation server-side.
- Acceptance: replayed, stale, wrong-package, wrong-hash, software-attested, revoked, malformed, offline, quota, and timeout cases return distinct safe states.

### Phase 5 — Hardening and release

- Add self-signature checks, release obfuscation, native parser fuzzing, dependency review, privacy disclosure, redacted export, telemetry-off default, and Play policy review.
- Obfuscation raises bypass cost but is never counted as detection evidence.
- Publish a detector/rule version and a public false-positive reporting process.

## 8. Test matrix

Test physical devices or captured fixtures across:

- stock locked Pixel and at least one non-Pixel OEM;
- stock but bootloader-unlocked;
- AOSP `userdebug`/`eng` and a custom ROM without root;
- Magisk with Zygisk off/on, manager renamed, DenyList, modules, and a current hiding module;
- KernelSU with manager visible/hidden, modules, and SUSFS-style hiding;
- APatch with manager visible/hidden and KPM/APM modules;
- legacy system `su`, read-write system, SuperSU/Superuser-style manager;
- non-GMS device, unsupported hardware attestation, offline mode, Play API error, and quota exhaustion;
- ARM64 and x86_64, API 26, 30, 33, and current stable API;
- false-positive controls: Shizuku, developer options/ADB, BusyBox-only app, Termux files, emulator, unlocked bootloader without root, and custom-key Verified Boot.

Automated coverage:

- unit tests for every detector and verdict combination;
- golden parser fixtures, including malformed, oversized, truncated, duplicate, escaped, and permission-denied inputs;
- instrumentation tests for package visibility and subprocess timeout/cleanup;
- Compose tests for live checklist transitions, expansion, cancellation, rotation, TalkBack labels, and offline states;
- backend tests for token/challenge binding, replay rejection, certificate roots/rotation, revocation, and clock skew;
- mutation tests against verdict rules so weak/context-only evidence cannot become confirmed root;
- adversarial tests that hook one Java source, hide one mount, or falsify one property and verify that disagreement is surfaced.

## 9. Release acceptance criteria

- Every advertised rooting family maps to at least two independent detection layers, or its limitation is explicit.
- The app never reports “clean,” “safe,” or “not rooted.”
- No package, property, file, mount, or build-tag check alone produces **Confirmed root access**.
- Access denied, unsupported hardware, offline state, API errors, and timeouts remain distinguishable from a negative result.
- The active probe is opt-in, fixed-command, read-only, bounded, and cleaned up.
- Play Integrity and key attestation are verified on the backend, never trusted after on-device-only validation.
- No `QUERY_ALL_PACKAGES`, broad storage, accessibility, admin, or usage-stats permission is present.
- A full scan does not modify system state or write outside app-private storage.
- The UI exposes evidence, confidence, limitations, and detector/rule versions for every finding.

## 10. Maintenance

Review Magisk, KernelSU, APatch, Android platform, OWASP MASTG, and Play Integrity changes each release cycle. Add a signature only from an official source or reproducible fixture, and retain its positive/negative fixtures. Track false-positive rates by detector version using opt-in, aggregated telemetry only if the product later needs it.

Primary references:

- [Android Play Integrity verdicts](https://developer.android.com/google/play/integrity/verdict)
- [Android hardware-backed key attestation](https://developer.android.com/privacy-and-security/security-key-attestation)
- [Android package visibility](https://developer.android.com/training/package-visibility)
- [Android Verified Boot device state](https://source.android.com/docs/security/features/verifiedboot/device-state)
- [Magisk developer guides](https://topjohnwu.github.io/Magisk/guides.html)
- [KernelSU architecture](https://kernelsu.org/guide/what-is-kernelsu.html)
- [APatch architecture](https://apatch.dev/what-is-apatch)
- [OWASP MASTG root detection guidance](https://mas.owasp.org/MASTG/knowledge/android/MASVS-RESILIENCE/MASTG-KNOW-0027/)
