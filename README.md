# KernelSU v3.3.2 LKM for Xiaomi Pad 5 Pro (`elish`) — Linux 4.19.325

Out-of-tree **KernelSU v3.3.2** (`versionCode 32767`, UAPI v7) Loadable Kernel Module (`kernelsu.ko`) + static `ksuinit` build for **Xiaomi Pad 5 Pro (`elish` / `M2105K81AC`)** running non-GKI kernel **`4.19.325-perf-gc22fd1a13cba`**, built via GitHub Actions without modifying the ROM's original kernel binary.

## Target & Tested Environment

- **Device**: Xiaomi Pad 5 Pro (`elish`, `M2105K81AC`, SM8250)
- **ROM**: HyperOS 4 / Android 17 (`OS4.0.6.11.XLZCNXM.D08`)
- **Kernel**: `4.19.325-perf-gc22fd1a13cba` (original kernel `Image` preserved byte-for-byte, SHA256 `3a24c4b2a421a4b882acf8c37dd67f60410b0ed42018333c3772db16eec2021c`)
- **KernelSU**: Official [KernelSU v3.3.2](https://github.com/tiann/KernelSU/releases/tag/v3.3.2) (`me.weishu.kernelsu`, `32767-7`, LKM mode)
  - Earlier `v3.3.1` (`32680-5`) artifacts remain available in [Releases](https://github.com/justistab3-bot/elish-ksu-v331-lkm/releases).
- **Key Highlights**:
  - SELinux `Enforcing`
  - All 6 ROM vendor `.ko` modules (`elish_diag_v6`, `pm_keep`, `ctl_dump`, `goodix_fp`, `proc_mv`, `fpc1540`) + `kernelsu.ko` compatible
  - Official Manager v3.3.2 (`32767-7`) matched — UID Policy snapshots/events (UAPI v7), batch symbol lookup (`KSU_IOCTL_LOOKUP_SYMBOLS`), `su` / `sucompat`, global & inherited mount namespaces, and `ksud` auto-install
  - TWRP recovery + direct Android boot preserved; unactivated Magisk stripped from ramdisk

> **Warning**
> `kernelsu.ko` and `boot_ksu_v332.img` are strictly ABI-locked to kernel **`4.19.325-perf-gc22fd1a13cba`** (`MODVERSIONS` CRCs + struct offsets) and the **`OS4.0.6.11.XLZCNXM.D08`** ramdisk. **Do NOT flash onto Android 13 (MIUI 14 / HyperOS 1) or any other ROM/kernel version** — mismatched kernels or ramdisks will cause bootloops or broken hardware drivers. Always keep a backup of your original `boot.img`.

---

## Key 4.19 Non-GKI Technical Adaptations

1. **Strict 106-Field Struct ABI Alignment (`KSU_STRICT_ABI`)**
   - Ground-truth offsets extracted by disassembling the stock `boot.img` kernel binary (`task_struct`, `cred`, `inode`, `address_space`, `file`, `dentry`, `super_block`, `selinux_state`, `selinux_ss.latest_granting`, `policydb`, `sighand_struct`, `pt_regs`, `TIF_SECCOMP`, etc.).
   - Enforced on every CI build via `scripts/abi_probe.c` + `scripts/check_abi_asm.py` (**106/106 OK**, 0 mismatches) and compile-time `BUILD_BUG_ON` assertions in `ksu_kernel/abi_check.c`, plus **163/163** `MODVERSIONS` CRC checks against `Module.symvers` and zero missing symbols against `boot.img` kallsyms.
2. **Zero Kprobes / Kretprobes (SM8250 EL2/TZ Single-Step Fix)**
   - Retail SM8250 TZ/EL2 suppresses EL1 hardware single-step (`MDSCR_EL1.SS`), causing Linux 4.19 ARM64 kprobes XOL slots to trap with `el1_undef`.
   - Replaced the `__NR_reboot` kprobe with a direct `sys_call_table` hook, disabled `syscall_regfunc`/`syscall_unregfunc` kretprobes in favor of `ksu_mark_running_process_locked()`, and skipped the `input_event` kprobe on `< 5.0`. CI fails if any kprobe/kretprobe symbol appears in `kernelsu.ko`.
3. **Linux 4.19 SELinux `policydb` (`flex_array`) Compatibility**
   - Adapted SELinux policy manipulation (`ksu_kernel/selinux/sepolicy.c` & `rules.c`) for Linux 4.19's `selinux_state.ss->policydb`, `policy_rwlock`, `latest_granting`, and `flex_array`-backed `avtab`, plus `avc_has_perm(&selinux_state, ...)` for `require_load_policy_perm`.
4. **Linux 4.19 Seccomp Fix for Manager & Root-Granted Apps**
   - Linux 4.19 lacks the Linux 5.11+ seccomp action cache bitmap, so upstream `ksu_seccomp_allow_cache(..., __NR_reboot)` is a no-op and Android's app seccomp filter (`Seccomp: 2`) traps `SYS_reboot` (`142`) with `SIGSYS` inside `libksud.so`.
   - Exported `ksu_disable_seccomp()` in `ksu_kernel/policy/app_profile.c` and invoke it in `ksu_handle_setresuid()` (`< 5.11`) **only** for the verified Manager UID and root-granted UIDs, leaving full `Seccomp: 2` intact for all normal/system apps.
5. **Known Linux 4.19 Feature Limitations**
   - **Hide SELinux Modifications (`selinux_hide`)**: Requires Linux 5.10+ RCU `struct selinux_policy` duplication and is not available on Linux 4.19. From `v3.3.2` onward, the feature handler is left unregistered so Manager cleanly marks it unsupported instead of returning `-ENOSYS (-38)`.
   - **Preinit Runner (`KSU_NO_PREINIT`)**: Disabled cleanly via upstream's `KSU_NO_PREINIT` guard for non-GKI 4.19 boot safety.
   - **Volume-Key Safe Mode / Fastbootd Rescue**: Input kprobe is skipped on 4.19 due to the SM8250 single-step constraint above.
6. **Static 4.19 `ksuinit` Loader**
   - Built `ksuinit` (and `ksu_testload` for TWRP live smoke-testing) as static `aarch64-unknown-linux-musl` binaries (`ksuinit_419/`) to load `/kernelsu.ko` at PID 1 and exec `/init.real` cleanly while keeping TWRP intact.

---

## Installation

### Option 1: Flash Pre-patched `boot_ksu_v332.img` (Exact Matching ROM Only)

Only use this if your device is on **`elish` + `OS4.0.6.11.XLZCNXM.D08` (`4.19.325-perf-gc22fd1a13cba`)**.

1. Install official **KernelSU Manager v3.3.2** (`me.weishu.kernelsu`, `32767-7`) from [tiann/KernelSU Releases](https://github.com/tiann/KernelSU/releases/tag/v3.3.2).
2. Download `boot_ksu_v332.img` and `SHA256SUMS.txt` from [Releases](https://github.com/justistab3-bot/elish-ksu-v331-lkm/releases) and verify the SHA256 checksum.
3. Keep a backup copy of your original `boot.img`.
4. Reboot to Fastboot, check your active slot, and flash the active boot partition (e.g. `boot_a`):
   ```bash
   fastboot getvar current-slot
   fastboot flash boot_a boot_ksu_v332.img
   fastboot reboot
   ```
5. After booting into HyperOS, open **KernelSU Manager** once so it automatically installs/updates `/data/adb/ksud` and `/data/adb/ksu/lib/libadbroot.so`.
6. Reboot one more time so `init.rc` runs the full `ksud post-fs-data / services / boot-completed` lifecycle.

### Option 2: Patch Your Own `boot.img` (Same Kernel `4.19.325-perf-gc22fd1a13cba`)

Download `ksuinit` and `kernelsu.ko` from [Releases](https://github.com/justistab3-bot/elish-ksu-v331-lkm/releases), then run:

```bash
python3 scripts/patch_boot_ksu.py <original_boot.img> ksuinit kernelsu.ko boot_ksu_v332.img
```

The patcher preserves the original kernel binary byte-for-byte, strips legacy Magisk ramdisk entries if present, keeps TWRP intact, moves original `/init` to `/init.real`, and installs `/init` (`ksuinit`) + `/kernelsu.ko`.

### Rollback

To restore stock boot at any time:

```bash
fastboot flash boot_a <original_boot.img>
fastboot reboot
```

---

## Repository Layout

| Path | Description |
|---|---|
| `ksu_kernel/` | KernelSU v3.3.2 kernel module source with Linux 4.19 non-GKI & zero-kprobe adaptations + `abi_check.c` |
| `ksuinit_419/` | Rust static `aarch64-unknown-linux-musl` `ksuinit` and TWRP smoke-test `ksu_testload` |
| `scripts/` | ABI probe (`abi_probe.c`, `check_abi_asm.py`), header/config sync (`sync_kconfig.py`, `patch_ksrc_abi.py`, `patch_objsec.py`), and `boot.img` ramdisk patcher (`patch_boot_ksu.py`) |
| `device.config` | Extracted `/proc/config.gz` from the target `4.19.325-perf-gc22fd1a13cba` kernel |
| `Module.symvers` | Extracted kernel symbol CRCs from the target `boot.img` |
| `.github/workflows/build.yml` | Reproducible GitHub Actions cloud build pipeline (Clang 21 + Rust musl + strict ABI/CRC/zero-kprobe gates) |

---

## Building via GitHub Actions

Fork this repository and run the **`Build KernelSU v3.3.2 LKM for elish 4.19.325`** workflow from the **Actions** tab (`workflow_dispatch`). Artifacts (`kernelsu.ko`, `kernelsu_debug.ko`, `ksuinit`, `ksu_testload`, `abi_report.txt`, `modinfo.txt`) are uploaded automatically once all 106 ABI assertions, CRC checks, and zero-kprobe gates pass.

## Credits & License

- [tiann/KernelSU](https://github.com/tiann/KernelSU) (v3.3.2 upstream)
- [HuberyBrook/kernel_xiaomi_sm8250_mod](https://github.com/HuberyBrook/kernel_xiaomi_sm8250_mod) (4.19.325 kernel headers)
- Licensed under **GPL-2.0** (matching upstream KernelSU kernel module license).
