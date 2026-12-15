# RootDetector

An Android app that scans a phone for evidence of rooting methods and shows
the results as a checklist: every check is listed with its state
(Detected / No finding / Inconclusive / Unavailable), confidence, evidence,
andknown blind spots.

It answers *“what traces of root are visible to an ordinary app?”* — not
*“is this device provably clean?”*. A rooted kernel can hide evidence from
unprivileged apps, so **“No indicators found” never means “unrooted.”**

## What it checks

- **Root managers** — Magisk, KernelSU and its variants
  (KernelSU-Next, ReSukiSU, BakaSU, SukiSU-Ultra, KowSU, FinaSU), APatch /
  KernelPatch, and legacy tools (SuperSU, KingRoot, …), including
  manager signing-certificate matching.
- **Active-root evidence** — known `su` binary locations, `su` on `PATH`,
  Magisk files/mounts, KernelSU/APatch module directories, and the
  KernelSU kernel supercall (probed safely in a child process).
- **Tampering & hooking** — Zygisk presence, Xposed/LSPosed, Frida
  artifacts, suspicious mounts, and process-namespace anomalies.
- **Boot & platform state** — bootloader lock state, Verified Boot,
  SELinux mode, test-keys builds, and hardware-backed key attestation.
- **Context signals** — emulator indicators, developer options / ADB, and
  app-list hiding tools (e.g. HMA-OSS). These are reported as context and
  never count as proof of root.

Each result carries its evidence (paths, package names, property values,
errnos) and a **Limitations** note explaining what the check can miss, so a
negative result is never overstated.

## Verdicts

The headline verdict is deliberately conservative:

| Verdict | Meaning |
|---|---|
| **Root implementation detected** | Strong artifact found (working `su`, Magisk mounts, Zygisk, …) |
| **Active root confirmed** | The device actually answered a root probe — the only proof of live root |
| **Suspicious configuration** | e.g. a root-manager app is installed, but no active-root proof |
| **No indicators found** | Nothing was *seen* — not a guarantee the device is unrooted |

Devices with signs of compromise (hooking frameworks, Frida, tampered
namespaces) are flagged separately from root itself.

## Install

Download the latest APK from
[Releases](https://github.com/bizkut/RootDetector/releases) and install it
on the device (unknown-source installs must be allowed for your file
manager). The app runs entirely on-device: no accounts, no network calls,
no data collection.

## Build from source

Requires JDK 17, Android SDK platform 34 / build-tools 34.0.0, and NDK
27.2.12479018.

```sh
./gradlew :app:assembleDebug        # debuggable APK
./gradlew :app:testDebugUnitTest    # unit tests
```

Release APKs are built by GitHub Actions (`.github/workflows/release.yml`):
push a `v*` tag to publish a Release with the attached APK signed with the
project release key (signature continuity across updates; the key itself
is never published).

## Documentation

- [`PLAN.md`](PLAN.md) — design plan: detection method catalog, evidence
  model, verdict rules, and GUI states.
- [`docs/`](docs/) — technical notes, including a comparative analysis of
  detection techniques used by real banking apps
  (`docs/bank-app-detection-analysis.md`).

## Limitations

- Root can hide itself from apps (per-app mount namespaces, package-hiding
  modules such as HMA, seccomp on Android 16+): absence of evidence is not
  evidence of absence.
- A manager app's presence proves installation, not that root is active
  for other apps.
- Some checks are context only (developer mode, emulators, hiding tools)
  and are clearly labelled as such.
