# Notice, credits & prior art

This repository is a **Redmi Note 7 (lavender) / Android 10 / Linux 4.4 arm64 port and extension**
of the CVE-2021-1905 KGSL research line. It is not a from-scratch invention of the vulnerability.

## Main upstream

* **Gonvar/movistar-home-root** — <https://github.com/Gonvar/movistar-home-root> (MIT)
  * The original full chain on the ASKEY RG3205W "Movistar Home" (MSM8953 / armv7 / Linux 3.18 / Android 8.1):
    KGSL SVM UAF → forged PTE → arbitrary physical R/W → uid 0, plus the GUIDE, exploit, reference commits and
    the hard-won pitfalls (device wedges, stochastic panics, SELinux dead ends).
  * This repository's `kgsl_v15.c` follows that line (V5 trigger/ownership proof → V7/V8 oracle → V9 taskwalk →
    V10 SELinux → V11 cred → V12 disarm → V13 usable root) and adds the **arm64 4.4 port** plus **V14 auto-slide**
    and **V15 seccomp-clear / global `/sbin/su`**.
  * Upstream `LICENSE` (MIT) is included here as `LICENSE`; original copyright:
    `Copyright (c) 2026 the KGSL/MSM8953 research contributors`.

## CVE-2021-1905 references

* **TAKIANFIF** — [`CVE-2021-1905-CVE-2021-1906-CVE-2021-28663-CVE-2021-28664`](https://github.com/TAKIANFIF/CVE-2021-1905-CVE-2021-1906-CVE-2021-28663-CVE-2021-28664)
  — reference index for the Qualcomm GPU / ARM Mali GPU CVE line.
* Qualcomm / Google May 2021 Android Security Bulletin — CVE-2021-1905; Google noted limited, targeted
  in-the-wild exploitation.
* The corresponding fix commits (OnePlus SM8150 tree): `d6770f2b86b6` and `be897e2fa155`
  (`Hikari-no-Tenshi/android_kernel_oneplus_sm8150`); upstream fix content from Google / Qualcomm.
* **zry98/movistar-home-hacks** and the Movistar Home community — device research around the same SoC
  (EDL, bootloader, stock dumps) that made the upstream target reproducible.
* See the upstream repository's `CREDITS.md` and `GUIDE.md` for the full list and context.

## This port's additions

* **kgsl_v14 / V14 auto-slide**: derive the KASLR slide from the proven owner PTE page and the
  `kimage_voffset` variable, removing the GhostLock phase1 dependency.
* **kgsl_v15 / V15a**: clear `TIF_SECCOMP` and `task->seccomp` (mode/filter), giving `Seccomp: 0` and `mount()`.
* **V15b**: mount a tmpfs on `/sbin` and place `su` + `setlockstate` in every non-init mount namespace,
  so ordinary apps can find `su` via the default PATH.
* **Termux launcher** (`kgsl-root`), Termux:Boot auto-start script, crash/restart recovery experience.
* **kgslsu**: static aarch64 `su` gateway (Unix socket + `SO_PEERCRED` + UID allowlist + prompt/timeout) and a
  minimal Android manager APK (`com.kgslsu.manager`) with an activity dialog to allow/deny/remember.
* Port / verification on **Redmi Note 7 (lavender), MIUI 12.5.7, Android 10, kernel 4.4.192-perf+**
  (Shizuku and ClipShare were able to get root via the su path on the test device).

## Research / ethics notice

This material is published for defensive security research, education, and interoperability testing on
hardware you own or are explicitly authorised to test. Do not use it against devices, systems, or networks
you do not own or have permission to assess. Third-party names, trademarks and assets remain the property of
their respective owners; they are referenced here, not redistributed.

**WARNING**: this code is device-specific and experimental. It has caused kernel panics (`io-pgtable-arm.c:390`)
and reboots during testing, gives only a memory-only temporary root, and has no warranty. Use it only on a
device you can afford to lose data on / restore.
