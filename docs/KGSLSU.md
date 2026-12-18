# kgslsu — 常规 `su` 接口 + 管理器授权弹窗（方案 A / 方式 1）

> 日期：2026-12-18 20:28 CST（`Get-Date` 现取）。
> 设备：Redmi Note 7 lavender / Android 10 / MIUI 12.5.7 / 4.4.192-perf+ / BL 锁定。
> 前置：CVE-2021-1905 KGSL 临时 root（`kgsl_v14` + `kgsl-root`，见 `V15.md`）。
> 状态：**打通、真机验证**。`su -c`、交互 shell、授权弹窗（允许/拒绝/记住/超时拒绝）、
> Termux:Boot 自动拉起均已验；**仍是纯内存临时 root**，重启后约 44s 由 Termux:Boot 恢复。

---

## 0. 一页速览

| 角色 | 东西 |
|---|---|
| root 侧 su daemon | `/data/local/tmp/kgslsu-daemon --daemon`（静态 aarch64，2,251,944B）|
| `su` 客户端 | `/data/local/tmp/su`（同一份二进制）；Termux 里 `su` 已指向它（见 §2）|
| 管理器 APK | `kgslsu-manager.apk` → `com.kgslsu.manager`（UID **10171**）`.PromptActivity`，对话框主题 |
| 监听 | `/data/local/tmp/kgslsu.sock`（0666；SO_PEERCRED 取调用者 uid/pid）|
| 授权记录 | `/data/local/tmp/kgslsu.allow`（root 0600；当前只有 `10212` = Termux）|
| 待批准请求 | `/data/local/tmp/kgslsu/req.<token>`（0644）|
| 管理器回答 | `/data/local/tmp/kgslsu/ans.<token>`（必须 owner=10171）|
| 配置 | `/data/local/tmp/kgslsu.conf`：`manager_uid=10171`、`timeout=60` |
| 日志 | `/data/local/tmp/kgslsu.log`（0644）|
| 开机启动 | `~/.termux/boot/01-kgsl-root.sh`（源 `../exploit/termux-boot-01-kgsl-root.sh`）在 `kgsl-root start` 后拉起 daemon |

使用（Termux，无需 adb）：

```bash
su -c 'id; getenforce'      # uid=0(root), context=u:r:shell:s0, Permissive
su                         # 交互式（pty）root shell
printf 'id\nexit\n' | su   # 管道式（libsu 那种用法）
kgslsu -c 'id'             # 直接调用客户端（名字 kgslsu）
```

当前**只有 Termux (UID 10212) 在 allowlist**；其他任何 UID（比如 adb shell 的 2000、别的 App）调用 `su` 会弹出管理器对话框。
允许后立即执行；勾选“记住此 UID（以后自动允许）”会把该 UID 追加到 allowlist；拒绝/返回/超时（60s）都是拒绝。

---

## 1. 组件

### 1.1 `kgslsu`（中继 + 客户端，一个二进制两种人格）

`kgslsu.c` 编译为静态 aarch64 二进制：

- `kgslsu --daemon`：root 侧（由 kgsl-root 通过 root 通道启动）。
- 作为 `su`（或 `kgslsu -c CMD`）：客户端。
- `kgslsu --allow UID` / `--list`：管理 allowlist。

源码：`kgslsu.c`；构建：`bash build.sh`（NDK r27c，`-O2 -g0 -Wall -Wextra -Werror -static`）。
产物：`kgslsu`（本地）、设备上 `/data/local/tmp/kgslsu-daemon` + `/data/local/tmp/su` + `$PREFIX/bin/kgslsu`。

协议（AF_UNIX `SOCK_STREAM`）：

- 客户端发 `struct req_hdr { magic, version, flags, cmd_len, shell_len, rows, cols }` + cmd + shell；
  之后用帧 `FR_DATA/FR_EOF/FR_WINCH` 发 stdin/窗口尺寸。
- 服务端用帧 `FR_DATA`（stdout+stderr）、`FR_EXIT`（int32 code）、`FR_ERR`（文本）回。
- `su -c CMD`：daemon fork `/system/bin/sh -c CMD`；无 `-c` 且 stdin/stdout 是 tty → `openpty` 真 PTY；
  无 tty → 管道模式（libsu 风格的交互 stdin 可用）。
- `-s SHELL`、`-l`、`-v/--version` 也支持。`su --version` → `kgslsu version 1.0 (...)`。
- 子进程环境：`PATH` 前置 `/system/bin:/system/xbin:/vendor/bin:/product/bin`，`USER/LOGNAME=root`。
- 退出码 = 命令真实 exit code（128+sig 若被杀）。

### 1.2 `kgslsu-manager.apk`（管理器，方式 1：Activity 对话框）

- package `com.kgslsu.manager`，唯一 Activity `PromptActivity`（exported=true、无 launcher、`Theme.DeviceDefault.Dialog` + AlertDialog）。
- 读取 `req.<token>`，显示：请求方 UID、PID、包名、进程、Shell、命令、CheckBox“记住此 UID（以后自动允许）”、
  “拒绝”“允许”两个按钮。
- 写 `ans.<token>`：允许=`allow\n`；允许+记住=`allow\nremember=1\n`；拒绝/Back/取消/销毁=`deny\n`。
- 安全闸：token 必须 32 位 hex；写一次（`answered` 布尔）；文件由 App 创建 → owner=UID 10171，daemon 校验 owner。
- 测试用 debug 构建（`android:debuggable="true"`，debug 签名，v1+v2）。源码/构建在 `android/`。
- APK 安装：`adb install` 在 MIUI 上会 `INSTALL_FAILED_USER_RESTRICTED`；用 root 的 `pm install -r` 成功：
  `/data/local/tmp/su -c 'pm install -r /data/local/tmp/kgslsu-manager.apk'`。

### 1.3 Termux `su` 包装（termux-tools 的脚本）

原本 `$PREFIX/bin/su` 是 termux-tools 的脚本（会找 `/sbin/su /system/bin/su ...`）。已备份为
`$PREFIX/bin/su.termux-tools.orig`，并把它改成在列表最前面找 `/data/local/tmp/su`：

```
for p in /data/local/tmp/su /debug_ramdisk/su /sbin/su ...
```

因此 **Termux 里直接 `su`** 就会走本机制。若 `pkg reinstall termux-tools` 会恢复原脚本 → 重新打这个补丁。

---

## 2. 授权流程

```
su 客户端
  → connect /data/local/tmp/kgslsu.sock（SO_PEERCRED 得 uid, pid）
  → daemon: uid==0 或 /data/local/tmp/kgslsu.allow 里有这个 uid？
       是 → 直接 fork shell（pty/pipe）
       否 → 先按 uid→包名(/data/system/packages.list)、pid→父进程 cmdline 填请求详情
            → /data/local/tmp/kgslsu/req.<token>（随机 16B hex token）
            → /system/bin/am start -n com.kgslsu.manager/.PromptActivity --es token <token> -f 0x10000000
            → 等 ans.<token>（每 50ms poll，60s 超时；答案文件 owner 必须==manager_uid）
                   allow        → 放行
                   allow+remember=1 → 追加 uid 到 allowlist 后放行
                   deny / 无答案(超时) → 回 FR_ERR "kgslsu: permission denied"，客户端 exit 1
```

- 多个并发 su：daemon 每个连接 fork 一个 handler；弹窗用 `flock(/data/local/tmp/kgslsu/prompt.lock)` 串行。
- daemon 单实例：`flock(/data/local/tmp/kgslsu/daemon.lock, LOCK_EX|LOCK_NB)`，已有一个则退出。
- handler 子进程由 daemon 的 `SIGCHLD=SIG_IGN` 自动回收（否则会积僵尸）；handler 里在 fork shell 前恢复 `SIGCHLD=SIG_DFL`。
- 允许／拒绝的 UI：等 `ans` 出现；超时后 `req`/`ans` 删除；超时后遗留在屏上的对话框点击只会写无效 ans（无对应 req）。

---

## 3. 这次踩到/修掉的坑（很关键）

1. **root worker 的 `u:r:kernel:s0` 用不了 binder**。
   实测从 kgsl-root（context kernel）跑：`service list` → `Found 0 services`；`am start` → `Can't find service: activity`；
   `pm` → `Can't find service: package`；`adb install` 的替代 `pm install` 也因此失败。
   SELinux 已 permissive，但 `u:r:shell:s0` 正常（`service list`=196）。解决：daemon 启动时写
   `/proc/self/attr/current` = `u:r:shell:s0`（`switch_to_shell_context()`），所以 su 子进程 context 是 `u:r:shell:s0`（uid0 / 全 caps）。
   **注意：直接 `kgsl-root 'am ...'` 仍会失败**——要用 `su -c`（daemon 的子进程在 shell 上下文）或经由 daemon。

2. **路径名冲突**：daemon 二进制原来叫 `/data/local/tmp/kgslsu`，而请求目录按 APK 约定是
   `/data/local/tmp/kgslsu/` → “Not a directory”。二进制改名 `/data/local/tmp/kgslsu-daemon`；目录保留 `kgslsu/`。

3. **同一 OnClickListener 同时给 positive/negative 按钮**：在 MIUI 上点“拒绝”却写了 allow
   （daemon 日志 `answer: allow`）。改成两个独立的静态 Listener 类（`AllowClick`/`DenyClick`）后：
   拒绝→`deny`、允许→`allow`、记住→`remember=1` 全部正确。并加了 `Log.i(TAG,"negative...")` 便于排查。

4. **MIUI 下 `adb shell input tap` 会 `SecurityException: ... INJECT_EVENTS permission`**；
   用 `su -c '/system/bin/input tap x y'`（root）可以注入。测试时用 uiautomator dump 拿按钮 bounds 再点击。

5. **`/data/local/tmp/kgslsu` 目录权限** 0777，req 文件 0644、ans 由 manager 写；
   `manager_uid=10171` 写在 `/data/local/tmp/kgslsu.conf`（当前是 u0_a212 创建 0600，root 可读）。

6. 与 root worker 的上下文切换无关：`kgsl-root`（root 命令通道）自己仍是 `u:r:kernel:s0`；只有 daemon 和它的 su 子进程是 `shell`。

---

## 4. 实测记录（2026-12-18）

- 20:07 左右起 daemon 有 binder 问题 → 加 context switch；`su -c 'service list | head'` 看到 196 个服务。
- 20:08 `su -c 'pm install -r ...'` 安装 APK 成功（`Success`）；UID **10171**。
- 20:08–20:12 多次弹窗：
  - uid 2000（adb shell）触发：设备屏幕出现对话框（截图 `../screenshots/manager-dialog.png`），字段：
    `请求方 UID：2000 / PID：16109 / 包名：com.android.shell / 进程：/system/bin/sh -c ... / Shell：/system/bin/sh / 命令：id`
  - 允许（不勾选）→ `answer: allow (remember=0)` → su 输出 `uid=0 ... context=u:r:shell:s0`，rc 0。
  - 拒绝（修 listener 前）→ 错答 allow；修后 → `answer: deny (remember=0)`，`kgslsu: permission denied`，rc 1。
  - Back 键 → `deny`，rc 1。
  - 勾选“记住”+允许 → `answer: allow (remember=1)`、`remembered uid=2000`，allowlist 追加 2000；下次同一 uid 直接通过（无弹窗）。
- Termux：`su -c 'id; getenforce'` → uid0 / context u:r:shell:s0 / Permissive；`printf 'id\nexit\n' | su` 与 `script -q -c su ...`（PTY）都通。
- `kgsl-root stop` 初次没杀到 daemon（它的 comm 是 `kgslsu-daemon`，不是 `kgslsu`）→ 修 kill 模式后 stop 后 `su` 报
  `kgslsu: root service is not running`，`kgsl-root start` 后 daemon 又随 `cmd_start` 一起拉起（`su-daemon-started`）。
- **20:17 事故/重启**：stop→start 后的一次 kgsl_v14 尝试在 `kgsl_v14` 进程里触发
  `kernel BUG at .../drivers/iommu/io-pgtable-arm.c:390`（`arm_lpae_init_pte` / `_gpu_set_svm_region` / `kgsl_get_unmapped_area`）→ panic → 重启
  （这是 KGSL 路线的已知 duplicate-map 风险，非 su 层引起）。重启后 `~/.kgsl-root/boot.log` 显示：
  `=== kgsl boot autostart 20:17:48 ===` → `kgsl-root start at 20:18:13` → rc=0 at 20:18:14（**slide=0x8dd400000**，`kv=0xffffff8865400000`）→ `kgslsu daemon launched`。
  重启后 `su -c id` 直接可用。
- 20:27 修 `SIGCHLD` 回收（之前 `ps` 有 `[kgslsu-daemon]` 僵尸）→ 重编译（md5 `592bf4a8…`）并重启 daemon → 无僵尸。
- 20:28 又把 allowlist 重置为只有 `10212`；从 adb shell（uid 2000）触发弹窗、点“允许” → uid0 + `FINAL_PROMPT_OK`。
  当前：**boot_id `5cf60fea-f79b-4d6c-94ea-377ae613c849`**，`kgsl_v14` pid **7629**（slide `0x8dd400000`），
  `kgslsu-daemon` pid **9679**，enforce=0（Permissive），allowlist 只有 10212。

---

## 5. 产物 / 哈希

| 文件 | 大小 | md5 | sha256 |
|---|---:|---|---|
| `kgslsu`（= 设备 `/data/local/tmp/kgslsu-daemon`、`/data/local/tmp/su`、`$PREFIX/bin/kgslsu`） | 2,251,944 | `592bf4a8d78af2830c6e537a014fd08c` | `c831a29f6cb34539520e0e486610f869833e69cf56d244a81e3c19e0dfddf55e` |
| `kgslsu.c` | — | — | `22f98bd209297cca0cf7b1da483ed58728ee71bc88bde6472d29f128b4cf4d4a` |
| `kgslsu-manager.apk`（测试构建，含调试 ProbeActivity；本仓库不含该 Activity） | 16,807 | `6381a87c580e99c3da7bb4d67f8ea59b` | `2921de6d51abd695e8f525648f1366a7131f75d4594dba8eb2cae8ba28b78ae9` |
| `../exploit/kgsl-root`（设备 `$PREFIX/bin/kgsl-root`） | 15,081 | `85a61fcdf55160fe3c823ba1ca91e17f` | `8eb40bb2560fad320858d72851c3e5a588178a6ddbb9efdb20d2f0beb45a75b1` |
| `../exploit/termux-boot-01-kgsl-root.sh`（设备 `~/.termux/boot/01-kgsl-root.sh`） | 1,944 | `4fca7ff6feca94098f25139db54cec2b` | `7b522430e04355d95e15c2083df1ad1bcaad7b5b78b53f5aebad10ba21c0637e` |
| 设备 `$PREFIX/bin/su`（termux-tools 脚本，改了一行；原备份 `su.termux-tools.orig`） | — | `6b73748eae8accd5d247836b7387adb8` | — |

设备上的关键文件：`/data/local/tmp/kgslsu.conf`（manager_uid=10171, timeout=60）、`/data/local/tmp/kgslsu.allow`（10212）、
`/data/local/tmp/kgslsu/{req.*,ans.*,prompt.lock,daemon.lock}`、`/data/local/tmp/kgslsu.log`。
测试截图：`../screenshots/manager-dialog.png`；证据：`evidence/`。

---

## 6. 限制 / 未做

1. ~~只有 Termux 的 `su` 和显式路径可用~~ → **2026-12-18 21:04 已由方案 B 解决**：`kgsl_v15` 清 seccomp
   并把 `su` 挂进 62 个非 init mount namespace 的 `/sbin`，普通 App 的 `Runtime.exec("su")` 已实测通过
   （见 §8 / `V15.md`）。仍只覆盖 **PATH 查找**；硬编码 `/system/bin/su` 的 App 不行；
   init ns 未挂，所以 adb shell/run-as 的 `su` 仍找不到（用显式 `/data/local/tmp/su`）。
2. **Seccomp**：V15 之后 root worker / kgslsu daemon / su 子进程均为 **Seccomp 0**
   （V15a 实测 `mount()` rc=0）；CapEff 全满、uid0、context `u:r:shell:s0`。
3. 管理器是 **debuggable 测试构建**（debug 签名）。`/data/local/tmp/kgslsu/` 是 0777、req 文件 0644；
   本机任意 App 可读请求详情/删文件/伪造启动 Activity（但答案必须 owner=10171 才会被接受）；
   这是“测试/个人设备”级别，不适合不可信环境。后续可把请求挪进 Termux 私有目录或加 token/权限。
4. `manager_uid` 固定 10171（装 App 后查得）；若卸载重装 UID 变化，需要 root 改 `/data/local/tmp/kgslsu.conf` 并重启 daemon。
5. KGSL 的内核 panic 风险仍在（20:17 已遇到一次）；重启后 Termux:Boot 自动恢复（约 44s），
   但个别启动会多花 attempt；这不是 su 层能消除的。
6. Termux 里 `su` 的 PATH 处理：`$PREFIX/bin/su` 会 `PATH=/debug_ramdisk:/sbin:...` 后再 exec `/data/local/tmp/su`，
   我们的 daemon 又会在子进程前置 `/system/bin:...`，所以 root 命令能找到系统工具。

---

## 7. 重建 / 重新安装（摘要）

```bash
# kgslsu (NDK r27c)
cd su && NDK_ROOT=~/android-ndk-r27c bash build.sh
# manager APK (Android SDK 29 + build-tools 29.0.3; scripts/fetch-sdk.sh fetches them)
cd su/manager && bash scripts/fetch-sdk.sh && bash scripts/build.sh
```

部署（在已 root 的情况下）：

```powershell
adb push kgslsu /data/local/tmp/kgslsu-daemon ; adb push kgslsu /data/local/tmp/su
adb shell chmod 755 /data/local/tmp/kgslsu-daemon /data/local/tmp/su
; Termux: cp /data/local/tmp/su $PREFIX/bin/kgslsu ; cp /data/local/tmp/su /data/local/tmp/su
adb push kgslsu-manager.apk /data/local/tmp/kgslsu-manager.apk
# 装 APK：/data/local/tmp/su -c 'pm install -r /data/local/tmp/kgslsu-manager.apk'
# 写配置：printf 'manager_uid=<UID>\ntimeout=60\n' > /data/local/tmp/kgslsu.conf
# 起 daemon：kgsl-root start 会自动起；或 kgsl-root 'setsid /data/local/tmp/kgslsu-daemon --daemon >> /data/local/tmp/kgslsu.log 2>&1 < /dev/null &'
# 允许 Termux：/data/local/tmp/su --allow 10212
```


---

## 8. 方案 B（kgsl_v15，2026-12-18 21:04 补）

- `kgsl_v15`（md5 `a4e75def…`，2,436,784B）：V15a 在 V11 之后清 `TIF_SECCOMP`（task+0 flags bit 0x800）→
  再清 `task->seccomp.mode/filter`（task+0x850/+0x858；types 的 0x848 是旧 -8 偏移）→ `Seccomp: 0`，
  `mount(tmpfs)` 实测 rc=0。V15b 在 V13 usable-root 阶段 fork helper，枚举 `/proc/*/ns/mnt` 去重后逐个
  `setns` + 在 `/sbin` 挂 tmpfs + 写入 `su`/`setlockstate`：**62 个非 init namespace，patched=62 failed=0**
  （含 zygote、已有各 App、Termux）。新 App 继承 zygote 的命名空间 → 自动看到 `/sbin/su`。
- `kgsl-root` 默认二进制改为 `kgsl_v15`（md5 `85a61fc…`）；stop 的 kill 列表含 v14/v15/kgslsu；
  文案改了，但 slide 的 grep token 仍是 `KGSL_V14_SLIDE`（V15 继续输出该字符串）。
- 测试时给管理器 APK 加过调试用 `com.kgslsu.manager.ProbeActivity`（exported，仅测试用，未随仓库发布）：`am start -n com.kgslsu.manager/.ProbeActivity -f 0x10000000`
  后它自己执行 `Runtime.exec("su -c "id; echo probe-ok; ..."")`，结果写 `files/su_probe_result.txt`。
  实测 PATH=`/sbin:...`，弹窗 UID 10171 / 包名 com.kgslsu.manager，点“允许”后输出 `uid=0 ... Seccomp: 0 ... exit=0`。
- 当前：boot_id `99ee0c18…`，slide `0x122e400000`，kgsl_v15 pid 7523，kgslsu-daemon pid 7604，allowlist 仍只有 10212。
- 限制：只覆盖 PATH 查找（硬编码 `/system/bin/su` 的不行）；init ns 没挂（adb shell/run-as 的 `su` 仍找不到，
  用 `/data/local/tmp/su`）；挂载是内存态，重启后由 Termux:Boot（kgsl-root 默认 v15）重建；
  KGSL 的 io-pgtable-arm.c:390 BUG_ON 风险仍在（本次试验触发两次 panic 后由 Termux:Boot 自愈）。
  详见 `V15.md`。
