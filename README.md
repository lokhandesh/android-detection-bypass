# Android Security SDK Detection Bypass

Reversed and bypassed a multi-layer device integrity detection system embedded inside production Android apps (banking and social). The SDK blocked any analysis on rooted, ADB-connected, or emulated devices.

---

## What Was Being Detected

| Check | Method used by SDK |
|---|---|
| ADB connection | Read `/proc/net/tcp` for port 5555, scanned `/proc/net/unix` for ADB socket |
| Emulator kernel | `uname()` syscall — kernel release string contains `maybe-dirty` or `ranchu` |
| Emulator CPU | `/proc/cpuinfo` — `Hardware` field shows `goldfish` or `ranchu` |
| Emulator TTY | `/proc/tty/drivers` — goldfish/ranchu TTY devices present |
| Root | Scanned `/su`, `/system/xbin/su`, Magisk paths, `/proc/mounts` for bind mounts |
| Developer mode | `ro.debuggable`, `ro.secure`, `Settings.Global.ADB_ENABLED` |
| Build integrity | `ro.kernel.qemu`, `ro.hardware`, `ro.build.fingerprint` mismatch |

---

## The Problem: Three Separate Read Paths

Every detection check had **three independent implementations**:

```
1. Java layer     — FileInputStream on /proc/* files
2. Exec layer     — Runtime.exec("uname -r"), Runtime.exec("getprop ro.hardware")
3. Native JNI     — open() and uname() called directly from stripped .so
```

Patching one layer left two others still working. The app still detected the environment.

---

## The Insight

All three paths converge at **bionic libc**. Every Java file read, every exec'd process, every JNI native call ultimately goes through bionic's `open()`, `uname()`, and `__system_property_get()`. Intercepting at bionic means all three paths are covered with a single change — below the SDK's visibility.

---

## What Was Modified (AOSP)

### 1. `bionic/libc/bionic/open.cpp` — Native file intercept
Added `smu_intercept_open()` at the top of `open()`, `__open_2()`, `openat()`, `__openat_2()`.  
For sensitive paths, returns a `memfd_create`-backed fake file descriptor containing real-device content.  
Paths intercepted: `/proc/version`, `/proc/cpuinfo`, `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/unix`, `/proc/net/if_inet6`, `/proc/net/dev`, `/proc/tty/drivers`, `/sys/fs/selinux/enforce`, `/proc/sys/kernel/osrelease`.

### 2. `bionic/libc/bionic/smu_uname.cpp` — Native uname() intercept (new file)
Overrides the auto-generated `uname()` syscall stub (removed from `SYSCALLS.TXT`).  
Calls `syscall(__NR_uname)` directly, then overwrites kernel strings with real-device values.

### 3. `libcore FileInputStreamImpl` — Java file read intercept
Intercepts `FileInputStream.read()` for the same sensitive paths at the Java layer.

### 4. `ProcessBuilderImpl` — Exec command intercept
Intercepts `Runtime.exec()` / `ProcessBuilder` for commands like `uname -r` and `getprop`.

### 5. `system_property_api.cpp` — System property intercept
`__system_property_get()` returns real-device values for `ro.kernel.qemu`, `ro.hardware`, `ro.build.fingerprint`, `ro.product.model` and all related build/QEMU properties.

**All layers check `persist.configmanager.package` + `/proc/self/cmdline` — activate only for the configured target package. All other processes see real kernel values.**

---

## Hardest Bug: Re-entrancy Boot Crash

Inside the intercept, the original code called `fopen("/proc/self/cmdline")` to identify the target process.  
`fopen()` calls `open()` → triggers the intercept → calls `fopen()` again → infinite recursion → stack overflow on boot.

**Fix:** Replaced all internal file reads with direct `syscall(__NR_openat, ...)` / `syscall(__NR_read, ...)` / `syscall(__NR_close, ...)` — bypassing the C wrapper entirely, no re-entry possible.

Second crash: `thread_local` TLS storage accessed before TLS initialized in early init.  
**Fix:** `getuid() < 10000` check moved first — exits immediately for all system processes before touching TLS.

---

## Results

See `screenshots/detection/` — app blocking analysis on the emulated device.  
See `screenshots/bypass/` — same app, same device, bypass active, running cleanly.

The bypass has remained effective through multiple app updates. The SDK calls bionic and implicitly trusts it as the OS. The only bypass would be for the SDK to use hand-written ARM64 `svc #0` assembly directly — which no commercial Android SDK does.

---

## Tools Used

- `jadx`, `apktool` — APK decompilation and Java reconstruction  
- `readelf`, `nm` — native `.so` symbol analysis  
- `adb logcat` — runtime behavior observation  
- Custom ART runtime instrumentation (modified AOSP ART) — method-level execution tracing to map obfuscated SDK call sequences  
- AOSP bionic and libcore source modification

---

## Note on Code

Source patches are not included in this repository. This writeup documents the approach, findings, and bypass methodology.
