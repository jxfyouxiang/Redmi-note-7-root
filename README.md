# Redmi Note 7 (lavender) — CVE-2021-1905 KGSL temporary root on Android 10 / kernel 4.4

> **研究 / 教育用途，仅限你拥有或获授权测试的设备。**
> 这是一条针对 **Redmi Note 7 / MIUI 12.5.7 / Android 10 / Linux 4.4.192-perf+** 的临时 root 路线。
> 测试过程中多次触发过 KGSL 相关 **kernel panic**（设备重启）。不是 Magisk，不要当日常 root 工具使用。

本项目把 CVE-2021-1905（Qualcomm Adreno KGSL SVM use-after-free → 伪造 PTE → 内核读/写）做成了一套
**Termux 一键启动 + 开机自动恢复 + 常规 `su` 接口 + 管理器弹窗授权** 的 PoC：

- **V14**：用已经证明的 owner PTE 页读取 `kimage_voffset`，**自动求 KASLR slide**（不再依赖 GhostLock phase1）。
- **V15a**：清当前任务的 `TIF_SECCOMP` 和 `task->seccomp`（mode/filter）→ `Seccomp: 0`，`mount()` 可用。
- **V15b**：把 `su` 挂到 **62 个非 init mount namespace 的 `/sbin`** → 普通 App 的 `Runtime.exec("su")` 也能按 PATH 找到。
- **kgslsu**：root 侧 `su` 网关（Unix socket + `SO_PEERCRED`）+ 静态 `su` 客户端 + 管理器 APK 弹窗
  （允许 / 拒绝 / 记住此 UID / 60 秒超时默认拒绝）。
- **Termux:Boot**：重启后自动重新跑 exploit，并重新起 daemon、重挂 `/sbin/su`。

在测试机上，**Shizuku**（`moe.shizuku.privileged.api`，UID 10211）与 **ClipShare**（`top.coclyun.clipshare`，UID 10209）
已经通过这个 `su` 拿到 root（弹窗授权后勾选“记住”）。

---

## Tested environment（唯一验证过的组合）

| 项 | 值 |
|---|---|
| 设备 | Redmi Note 7（lavender，adb serial 以实际为准） |
| 系统 | MIUI 12.5.7.0.QFGCNXM，Android 10（API 29） |
| 内核 | 4.4.192-perf+，aarch64 |
| 内核镜像 | 与 `kgsl_v15.c` 里的 `S_*` 符号、`OFF_*` 偏移配套的这一个 `vmlinux` |
| 初始 SELinux | Enforcing；exploit 在内存里把它改成 Permissive（`selinux_enforcing=0`） |
| 用户态 | Termux（含 sshd / Termux:Boot），普通 App（UID 不同） |
| 权限 | 不需要 BL 解锁、不需要 adb root |

> ⚠ 这些偏移/符号只对这一个内核镜像验证过。换 ROM、换内核版本、换机型大概率直接失败或 panic。
> 不要拿它试别的设备。

## 警告（务必先读）

1. **会 panic / 重启**：测试期间多次出现
   `kernel BUG at drivers/iommu/io-pgtable-arm.c:390`（KGSL duplicate-map 已知风险）→ 内核 panic → 自动重启。
   重启后 Termux:Boot 通常能把 root 恢复回来，但不保证；在重要设备/有未保存数据时不要跑。
2. **纯内存 root**：重启后 root、`/sbin` 的 tmpfs 挂载全部消失（Termux:Boot 会重新创建）。没有 Magisk 那样的持久化。
3. **不要 `kgsl-root stop` 后立刻 `kgsl-root start`**：测试中这种操作连续两次触发上述 panic。root 失效时优先 **重启**，
   让 Termux:Boot 重新开始。
4. **仅 PATH 查找有效**：`Runtime.exec("su")`、libsu 等按 PATH 找 `su` 的 App 能命中 `/sbin/su`；
   硬编码 `/system/bin/su`、`/system/xbin/su` 的 App 找不到。
5. **init namespace 故意没挂**（保留原来的 `/sbin/setlockstate`）：`adb shell` / `run-as` 的 `su` 仍不可用；
   用显式 `/data/local/tmp/su`。
6. **测试级安全**：管理器 APK 是 debuggable、debug 签名的测试构建；`/data/local/tmp/kgslsu/` 目录 0777；
   请求文件 0644；socket 0666。仅适合个人受信设备；不要放到多用户/不可信环境。
7. **不包含**：Magisk 模块、Zygisk、KernelSU/APatch API、setuid 持久化、解锁 BL、其他机型适配。

---

## 仓库结构

```
exploit/                 exploit 源码 + 构建 + Termux 启动器
  kgsl_v15.c             V15 exploit 全流程（V5 trigger + V7/V8 auto-slide oracle + V9 taskwalk
                         + V10 SELinux permissive + V11 cred=init_cred + V12 disarm
                         + V15a seccomp clear + V13 usable-root + V15b global /sbin/su）
  build.sh               aarch64 static 构建（NDK r27c）
  kgsl-root              Termux 启动器/状态工具（启动、status、logs、stop、root 命令通道）
  termux-boot-01-kgsl-root.sh   Termux:Boot 开机脚本（sleep 25 → kgsl-root start）
su/                      su 网关源码
  kgslsu.c               daemon + su 客户端（同一静态二进制：--daemon / su / --allow / --list）
  build.sh               aarch64 static 构建
  manager/               管理器 APK 的 Android 工程（framework API，无 AndroidX/Gradle）
    AndroidManifest.xml
    src/…/PromptActivity.java    弹窗（允许/拒绝/记住此 UID）
    src/…/RequestFiles.java      请求/应答文件协议
    test/…/RequestFilesTest.java 纯 Java 协议测试
    scripts/             build.sh / fetch-sdk.sh / verify.sh / test-core.sh / setup-jdk-ubuntu.sh
    res/values/…         strings.xml / styles.xml
docs/
  V15.md                 V15a/V15b 详细设计、偏移、实测日志（脱敏版）
  KGSLSU.md              su 网关 / 管理器 APK / 授权协议的详细记录（脱敏版）
  evidence/              v15_run1.log、su_probe_result.txt、ui_probe_app.xml（测试证据）
screenshots/
  manager-dialog.png     管理器弹窗示例（请求方 UID / 包名 / 命令 + 记住 / 拒绝 / 允许）
```

本地测试环境里用过的完整调试记录、旧版本二进制、OTA/内核源码、last_kmsg 等**不随仓库分发**。

---

## 依赖与构建

前置：Linux 或 WSL；**Android NDK r27c**（`aarch64-linux-android29-clang`）；
Android SDK **build-tools 29.0.3** + **platforms/android-29**；完整 **JDK 17+**（脚本在 Ubuntu 26.04 上用过 JDK 25；
其它平台给 `KGSLSU_JAVA_HOME` 即可）。

```bash
# 1) exploit → exploit/kgsl_v15
cd exploit
NDK_ROOT=~/android-ndk-r27c bash build.sh

# 2) su 网关 → su/kgslsu
cd ../su
NDK_ROOT=~/android-ndk-r27c bash build.sh

# 3) 管理器 APK → su/kgslsu-manager.apk
cd manager
bash scripts/fetch-sdk.sh        # 下载 build-tools 29.0.3 + platform 29 到 ~/android-sdk（可设 KGSLSU_ANDROID_SDK）
bash scripts/setup-jdk-ubuntu.sh # 仅 Ubuntu 镜像需要（自动提取 JDK）；已有 JDK 17+ 可跳过并设 KGSLSU_JAVA_HOME
bash scripts/build.sh
bash scripts/test-core.sh        # 可选：纯 Java 协议测试
bash scripts/verify.sh           # 可选：检查 APK manifest / 签名 / 无权限等
```

构建脚本接受 `NDK_ROOT` / `ANDROID_NDK_ROOT`、`KGSLSU_ANDROID_SDK` / `ANDROID_SDK_ROOT`、`KGSLSU_JAVA_HOME`。

---

## 部署概览

> 更完整的说明、数字和验证结果见 `docs/V15.md` / `docs/KGSLSU.md`。

1. **放文件到设备**：把 `exploit/kgsl_v15` 放 `/data/local/tmp/kgsl_v15`；`su/kgslsu` 同时作为
   `/data/local/tmp/su` 和 `/data/local/tmp/kgslsu-daemon`；`exploit/kgsl-root` 放 Termux
   `$PREFIX/bin/kgsl-root`；`exploit/termux-boot-01-kgsl-root.sh` 放 `~/.termux/boot/01-kgsl-root.sh`（chmod 700）。
2. **Termux 的 `su` 包装**：termux-tools 的 `$PREFIX/bin/su` 是脚本；改它，把 `/data/local/tmp/su` 放到查找列表最前
   （否则直接敲 `su` 还是走 Termux 原脚本）：
   ```bash
   cp -a $PREFIX/bin/su $PREFIX/bin/su.termux-tools.orig
   sed -i 's#for p in /debug_ramdisk/su#for p in /data/local/tmp/su /debug_ramdisk/su#' $PREFIX/bin/su
   ```
3. **安装管理器 APK** 并查它的 UID：
   ```bash
   adb install -r su/kgslsu-manager.apk  # MIUI 可能报 INSTALL_FAILED_USER_RESTRICTED；开“USB 安装”/或 root 后 pm install
   adb shell pm list packages -U | grep kgslsu   # 例如 uid:10171
   ```
   然后写 `/data/local/tmp/kgslsu.conf`：
   ```
   manager_uid=<上面的 UID>
   timeout=60
   ```
   （`manager_uid` 对不上时 daemon 会丢弃回答；重装管理器后 UID 可能变化。）
4. **启动 root**：在 Termux 里 `kgsl-root start`（会跑 `kgsl_v15`，成功后自动起 `kgslsu-daemon`），
   或直接 `reboot` 让 Termux:Boot 来做。启动所需文件：`~/.kgsl-root/kgsl_v15`（`kgsl-root` 会从
   `/data/local/tmp/kgsl_v15` 复制并发起）。
5. **授权**：
   ```bash
   su -c 'id'                      # Termux 自己（10212）
   su -c '/data/local/tmp/su --allow <UID>'   # 给某个 App UID 免弹窗
   su -c '/data/local/tmp/su --list'          # 看白名单
   ```
   不在白名单的 UID 会弹管理器对话框（60 秒没人点 → 拒绝）。`uid 0` 永远直接放行。

### adb shell / 其他入口

- `adb shell` 在 **init mount namespace**，那里故意没挂 `/sbin/su`：用 **`adb shell /data/local/tmp/su -c 'id'`**。
- 普通 App：`Runtime.exec("su -c ...")` / libsu 走 PATH 的 `/sbin/su`（会弹窗/白名单）。
- `kgsl-root 'id'` 也能走旧文件通道，但 worker 是 `u:r:kernel:s0`，**没有 binder**：
  `pm`/`am`/`dumpsys` 之类一定要用 `su -c '...'`，不要用 `kgsl-root`。

---

## 它是怎么工作的（一页版）

1. **CVE-2021-1905**：KGSL SVM region 的双重 `svmmap(..., MAP_FIXED)` 竞争 → 释放的页表页被我们的 VMA 保留并回收为 PTE 页。
2. **V5 ownership proof**：用 GPU 写测试候选页 → 通过 mincore 证明它（`e0/e8`）就是我们的 PTE 页。
3. **V7/V8 oracle**：用已证明的 PTE 页把指定物理页映射进用户态；读取 `kimage_voffset`（`pa_zero - 0x3345f8` 处的变量）→
   **slide = kv + pa_zero - empty_zero_page**（2MiB 对齐 + `_text`/`init_task`/memstart 校验）。不依赖 GhostLock phase1。
4. **V9 taskwalk**：`init_task.tasks` 双向链表 / `__entry_task` 找到 worker 的 `task_struct`，读 `mm`、`cred`。
5. **V10**：`selinux_enforcing = 0`。**V11**：`cred = real_cred = init_cred` → uid 0、全 caps。
6. **V12**：把伪造的 PTE 槽写回 0，disarm。**V13**：保持 root，写 proof，进入 root 命令通道 / 起 `kgslsu-daemon`。
7. **V15a**：先清 `thread_info.flags.TIF_SECCOMP`（bit 11），确认回读为 0 后再清 `task->seccomp.mode/filter`
   （`task+0x850/+0x858`，不是类型表里旧 -8 的 0x848）→ `Seccomp: 0`，然后实测 `mount(tmpfs)`。
8. **V15b**：fork helper，枚举 `/proc/<pid>/ns/mnt` 去重 → 跳过 init ns → 逐 ns `setns` → tmpfs 挂 `/sbin` 并写
   `su`/`setlockstate`（测试机 62 个 ns 全成功）。新 App 继承 zygote 的 ns → PATH 中第一个 `/sbin` 就有 `su`。

`kgslsu` 用 `SO_PEERCRED` 识别调用 UID；白名单在 `/data/local/tmp/kgslsu.allow`。未命中时 daemon 写
`/data/local/tmp/kgslsu/req.<token>` 并 `am start .../.PromptActivity --es token <token>`；管理器写
`ans.<token>`（owner 必须为 `manager_uid`），`allow` 放行，`remember=1` 追加 UID，超时/deny 拒绝。

---

## 验证摘要（2026-12-18，真实设备）

- V15 boot 自启：attempt 4 GO；`thread_info.flags=0x800 → 0`；`seccomp mode 2 → 0`；
  `/proc/self/status Seccomp: 0`；`mount(tmpfs) rc=0`。
- `[V15b] unique non-init mount namespaces: 62` / `patched=62 already_present=0 failed=0`。
- 普通 App（管理器自己的 `ProbeActivity`，UID 10171，测试用、**未包含在本仓库**）：
  `Runtime.exec("su -c ...")` → 弹窗 → 允许 → `uid=0(root) gid=0(root) groups=0(root) context=u:r:shell:s0`，
  `Seccomp: 0`，`Permissive`，`exit=0`。
- 真实第三方 App：**Shizuku**（UID 10211）与 **ClipShare**（UID 10209）取得 root；白名单记住后免弹窗。
- Termux `su -c 'id'`、管道和 PTY 都可用。

证据：`docs/evidence/`；截图：`screenshots/manager-dialog.png`。

---

## 已知限制

- 只支持本仓库针对的这一个内核/ROM；偏移和符号是硬编码的。
- 临时 root（纯内存）；重启后只能靠 Termux:Boot 重跑；没有 Magisk 模块/Zygisk。
- 只覆盖按 PATH 找 `su` 的调用；init ns 未挂（adb shell/run-as 找不到 `su`，用 `/data/local/tmp/su`）。
- `kgsl-root stop` 后立刻 `start` 可能 panic；kgsl_v15 本身也有 race 失败/panic 概率。
- 管理器 APK 为 debuggable 测试构建；调试用 `ProbeActivity` 未随仓库发布。
- 管理器 UID 必须在 `/data/local/tmp/kgslsu.conf` 的 `manager_uid` 匹配。

---

## 来源、许可与致谢

本仓库是 **Gonvar/movistar-home-root**（MIT）CVE-2021-1905 KGSL 路线的 **arm64 / kernel 4.4 / Redmi Note 7 移植与扩展**，
并参考了更早的公开研究（TAKIANFIF 的 CVE 索引、Qualcomm/Google 的 CVE 公告与修复补丁等）。
上游研究与本仓库均以 **MIT License** 发布；完整致谢见 [NOTICE.md](NOTICE.md)，许可见 [LICENSE](LICENSE)。

仅限你在**自己拥有或获授权**的设备上用于学习/研究/互操作测试；不要用于他人设备或网络。
