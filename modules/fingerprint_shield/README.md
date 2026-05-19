# fingerprint_shield — 内核级 Android 设备指纹伪装模块

## 概述

`fingerprint_shield` 是一个 **Android ARM64 KPM (Kernel Patch Module)** 模块。它在系统调用层挂载 hook，对配置的目标 UID 进程在读取系统信息时，**在 syscall 返回用户态之前原地篡改读取缓冲区**，使目标 APP 看到的设备指纹全部是伪造的数据。

模块定义在 `module.c:4-8`：

```c
KPM_NAME("kpm-fingerprint-shield");
KPM_VERSION("0.1.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("kpm-spore");
KPM_DESCRIPTION("[UNVERIFIED] Fingerprint spoofing module for target UID");
```

---

## 架构总览（7 层）

```
┌───────────────────────────────────────────────┐
│  控制接口层  fps_control0()  [control.c]       │ ← 运行时配置
├───────────────────────────────────────────────┤
│  生效闸门层  fps_should_watch_uid() [state.c]  │ ← 仅目标 UID 生效
├───────────────────────────────────────────────┤
│  syscall hook 层  fps_install_hooks() [hooks.c]│ ← 挂载/卸载 20 个 hook
├───────────────────────────────────────────────┤
│  fd-path 追踪层 [fd_map.c]                    │ ← openat→close 生命周期
├───────────────────────────────────────────────┤
│  直接返回值改写层  fps_read_common() [hooks.c] │ ← read/pread/stat/uname
├───────────────────────────────────────────────┤
│  mmap property 替换层 [hooks.c + targets.c]    │ ← 扫描 mmap 区原地替换
├───────────────────────────────────────────────┤
│  身份生成层 [identity.c + render.c]           │ ← profile/slot/IMEI/serial
└───────────────────────────────────────────────┘
```

---

## 文件结构

| 文件 | 职责 | 核心函数 |
|---|---|---|
| `module.c` | KPM 模块入口/出口 | `fingerprint_shield_init()`, `fingerprint_shield_exit()` |
| `fps.h` | 所有数据结构和函数声明 | 结构体: `fps_state`, `fps_identity_slot`, `fps_fd_entry`, `fps_utsname`, `fps_ctx` |
| `hooks.c` | syscall hook 表 + 所有 hook 回调 | `fps_install_hooks()`, `fps_uninstall_hooks()`, `fps_read_common()`, `fps_after_mmap_common()` |
| `fd_map.c` | fd→路径哈希表 | `fps_fd_put()`, `fps_fd_get()`, `fps_fd_close()` |
| `render.c` | 所有伪装内容的构造 | `fps_build_for_path()`, `fps_build_uname()`, `fps_build_property_value()` |
| `identity.c` | 身份池、session 管理、动态 IMEI/serial | `fps_current_slot()`, `fps_refresh_dynamic_values()`, `fps_session_hash()` |
| `targets.c` | 目标路径匹配、property key 分类、mmap 替换算法 | `fps_is_target_path()`, `fps_classify_property_key()`, `fps_scan_property_buffer()` |
| `state.c` | 全局状态管理、UID 闸门 | `fps_reset_state()`, `fps_should_watch_uid()` |
| `config.c` | 参数解析 | `fps_parse_profile()`, `fps_parse_uid_arg()`, `fps_parse_bool_arg()` |
| `control.c` | `kpm_ctl0` 运行时控制接口 | `fps_control0()` |
| `format.c` | 自定义 snprintf (不依赖 libc) | `fps_snprintf()` |
| `module.lds` | 链接脚本，定义 KPM 段布局 | 将 `.kpm.info` / `.kpm.init` 等合并到 `.kpm` 段 |
| `components.cmake` | CMake 构建依赖 | 引入 `shared/trace/symbols.c` + 头文件路径 |

### 测试

| 文件 | 说明 |
|---|---|
| `test/host_tests.c` | 宿主测试：profile 解析、目标路径匹配、property mmap 扫描替换 |
| `test/run_host_tests.sh` | 编译运行宿主测试的脚本 |

---

## 核心机制详解

### 1. 闸门设计（只影响一个 UID）

定义在 `state.c:60-79` —— 所有 hook 回调进入实际改写前都要调用此函数：

```c
int fps_should_watch_uid(uid_t uid)
{
    if (!enable)  return 0;       // 模块关闭
    if (!focus_uid_set) return 0; // 未配置目标
    return uid == focus_uid;      // 精确匹配
}
```

模块加载后默认 `enable=1` 但 `focus_uid_set=0`，所以**默认不影响任何进程**。只有通过 `ctl0` 设置了 `uid=<十进制UID>` 后模块才实际工作。

### 2. Syscall Hook 表

定义在 `hooks.c:271-290`，共 **20 个 hook 条目**（10 个 64-bit + 10 个 compat 32-bit）：

| 系统调用 | AArch64 NR | 类型 | 时机 | 作用 |
|---|---|---|---|---|
| `read` | 63 | after | 劫持 read 返回内容 |
| `pread64` | 67 | after | 同上，指定偏移 |
| `openat` | 56 | after | 记录 fd→路径 |
| `openat2` | 437 | after | 同上 |
| `close` | 57 | before | 清理 fd 映射 |
| `lseek` | 62 | after | 同步伪造内容的 read 偏移 |
| `_llseek` | (compat) 140 | after | 同上，32-bit |
| `uname` | 160 | after | 改写系统信息 |
| `newfstatat` | 79 | after | 改写 property sefile 的 size |
| `fstatat64` | (compat) 327 | after | 同上，32-bit |
| `mmap` | 222 | after | 扫描并替换 property mmap 区 |
| `mmap2` | (compat) 192 | after | 同上，32-bit |

卸载逻辑 (`hooks.c:306-318`)：遍历所有 hook，对已安装的逐一调用 `fp_unwrap_syscalln()` 解除。

### 3. fd→路径映射（fd_map.c）

因为 `read` / `pread64` / `mmap` 只接收 **fd** 而不接收路径，模块必须在 openat 时记录映射关系。

**数据结构**: 1024 槽的 `struct fps_fd_entry g_fd_map[1024]` (fps.h:47-52)

```c
struct fps_fd_entry {
    int tgid;                    // 线程组 ID
    int fd;                      // 文件描述符
    int is_dir;                  // 是否为目录
    unsigned long spoof_read_pos; // 伪造内容的当前读取偏移
    char path[FPS_PATH_MAX];     // 真实路径 (256 字节)
};
```

**槽位计算** (`fd_map.c:30-33`)：
```c
static unsigned int fps_fd_slot(int tgid, int fd) {
    return (((unsigned short)(-14681 * tgid)) ^
            ((unsigned short)(31153 * fd))) & 0x3FF;
}
```

**两段查找** (`fd_map.c:40-56`)：先直查 hash 槽，失败再全表线性扫描（防碰撞）。

**read 偏移追踪**：`spoof_read_pos` 记录伪造内容的读取进度。每个 `read` 后 `fps_fd_advance_read_pos()` 累加，`lseek` 时 `fps_fd_set_read_pos()` 同步，保证多次 read 能分段读到完整伪造内容。

### 4. read / pread64 劫持流程

核心在 `hooks.c:187-260` `fps_read_common()` 中：

```
① 检查返回值 > 0, fd ≥ 0, buf 非空
② fps_fill_hook_ctx() 采集 uid/pid/tgid/comm
③ fps_should_watch_uid() 闸门
④ fps_fd_get() 查到路径
⑤ fps_is_target_path() 匹配目标路径
⑥ fps_fd_get_read_pos() 获取伪造偏移
⑦ 采样原始内容 (用于 boot_id lite 缓存等)
⑧ fps_build_for_path() 构造伪造内容
⑨ fps_resolve_text_len() + fps_slice_text() 按偏移裁剪
⑩ compat_copy_to_user() 写回用户空间
⑪ 修改 args->ret 为伪造长度
⑫ 可选日志输出
```

### 5. mmap property 替换流程

核心在 `hooks.c:82-136` `fps_after_mmap_common()`：

```
① mmap 返回值 > 0
② UID 闸门 → fd_get 查路径
③ fps_mmap_should_scan() → fps_is_mmap_spoof_path()
④ 内核态 vmalloc 缓冲区
⑤ kf_raw_copy_from_user 拷贝映射区到内核
⑥ fps_scan_property_buffer() 扫描替换
⑦ compat_copy_to_user 写回映射区
⑧ 释放缓冲区
```

**扫描替换算法** (`targets.c:180-282`)：

```
遍历每个 printable token:
  ① fps_classify_property_key() 识别 key 类型
     (匹配 fingerprint / imei / serial / model / device 等)
  ② fps_allowed_property_token() 检查该 key 是否允许出现在该 property 文件中
     (不同 property 文件放行不同 key 类型)
  ③ 在 ±96 字节窗口内找匹配的 value token
  ④ fps_property_value_matches() 确认 value 格式合法
  ⑤ fps_build_property_value() 生成替换值
  ⑥ fps_replace_in_place() 原地覆盖（不改变长度，只覆盖前 N 字节）
```

### 6. 身份池与 Session 轮换

定义在 `identity.c`：

- **Apple 身份池** — 3 个 slot (`Phone16,2` / `Phone16,1` / `Phone17,3`)
- **Qcom 身份池** — 3 个 slot (`SM8750-01` / `SM8650-02` / `SM8550-03`)

每个 slot 携带完整参数：
```c
struct fps_identity_slot {
    model, brand, manufacturer, device, product,
    platform, hardware, fingerprint, family, board_id,
    kernel_release, kernel_version, proc_version, bogomips
};
```

**Session 切换** (`identity.c:114-131`)：每次目标 UID 的新 tgid（进程）触发 `fps_refresh_identity_session()`，递增 session 计数器 → 按 `session % pool_size` 取 slot → 如果命中上一个 slot 则偏移 1 避免连续重复。

### 7. 动态 IMEI / Serial 生成

`identity.c:176-212`：

**IMEI** (15 位)：
- 固定头 `35`
- 第 3-14 位：hash 种子依次模 10 生成
- 第 15 位：**Luhn 校验位**（偶位 double，超 9 减 9，求和后 `(10 - sum%10) % 10`）

**Serial** (12 位)：
- 字符集 `0-9A-Z`
- hash 种子依次模字符集长度

同一 session 内缓存一致，跨 session 重新生成。

---

## 6 种 Profile 行为对照

来自 `fps.h:37-42` 定义的枚举，各函数内的 switch/if 分支（`render.c` 各 `fps_build_*` 函数）：

| 功能 | android(0) | apple(1) | hybrid(2) | stealth(3) | stealth_apple(4) | stealth_qcom(5) |
|---|---|---|---|---|---|---|
| **数据来源** | 硬编码 | 硬编码 | 硬编码 | hash 扰动 | slot 轮换 | slot 轮换 |
| **cpuinfo** | rev 14, 52.00, MT6895 | Apple virtual CPU | rev 13, 46.00 | rev 4-6, hash 扰 MTK | slot bogomips+hardware | slot bogomips+hardware |
| **meminfo** | 8 GB | 6 GB | 7 GB | 8 GB + hash 微扰 | ~12 GB + 扰 | ~12 GB + 扰 |
| **/proc/version** | Android 12 GKI | Darwin 字符串 | Android 13 GKI | **不改** | slot proc_version | slot proc_version |
| **uname** | Android 12 | Darwin 23.6 | Android 13 | **不改** | slot (仅 lite) | slot (仅 lite) |
| **boot_id** | 固定 UUID | APPLEFAKE2026 | 固定 UUID | lite 时扰动 | lite 时扰动 | lite 时扰动 |
| **CPU 拓扑** | 0-7 | 0-7 | 0-6 | **不改** | **不改** | **不改** |
| **小核频率** | 2.0 GHz | 3.78 GHz | 1.84 GHz | 1.95 GHz + 扰 | 1.98 GHz + 扰 | 2.1 GHz + 扰 |
| **大核频率** | 2.8 GHz | 4.04 GHz | 3.05 GHz | 2.75 GHz + 扰 | 2.55 GHz + 扰 | 3.2 GHz + 扰 |
| **超大核** | — | — | — | — | — | 3.88 GHz + 扰 |
| **thermal** | 37200 | 31800 | 34600 | 36992 + 扰 | 41280 + 扰 | 40520 + 扰 |
| **刷新率** | 144 Hz | 144 Hz | 144 Hz | 144 Hz | 144 Hz | 144 Hz |
| **SELinux** | untrusted_app | untrusted_app | untrusted_app | untrusted_app | untrusted_app | untrusted_app |

render.c 中各分支的证据位置：
- cpuinfo → `fps_build_cpuinfo()` `render.c:61-97`
- meminfo → `fps_build_meminfo()` `render.c:99-136`
- /proc/version → `fps_build_proc_version()` `render.c:138-155`
- uname → `fps_build_uname()` `render.c:389-430`
- boot_id → `fps_build_boot_id()` `render.c:157-199`
- cpufreq → `fps_cpufreq_cluster_value()` `render.c:228-244`
- thermal → `fps_build_thermal()` `render.c:368-387`
- 刷新率 → `fps_build_refresh_rate()` `render.c:247-260`
- SELinux → `fps_build_selinux_context()` `render.c:262-270`

---

## 目标路径全景

来自 `targets.c:59-90` `fps_is_target_path()` 的完整列表：

### procfs

| 路径 | 伪装内容 |
|---|---|
| `/proc/cpuinfo` | CPU 型号、BogoMIPS、Hardware |
| `/proc/meminfo` | 内存容量（MemTotal/Free/Available） |
| `/proc/version` | 内核版本字符串 |
| `/proc/sys/kernel/random/boot_id` | 启动 UUID |
| `/proc/device-tree/chosen/atag,devinfo` | SoC 平台/board_id |
| `/proc/self/attr/prev` | SELinux 上下文 |
| `/proc/thread-self/attr/current` | SELinux 上下文 |

### sysfs

| 路径模式 | 伪装内容 |
|---|---|
| `/sys/devices/system/cpu/online` | CPU 在线数 |
| `/sys/devices/system/cpu/present` | CPU 在位掩码 |
| `/sys/devices/system/cpu/possible` | CPU 最大数 |
| `/sys/devices/system/cpu/*/cpufreq/cpuinfo_max_freq` | 最高频率 |
| `/sys/devices/system/cpu/*/cpufreq/cpuinfo_min_freq` | 最低频率 |
| `/sys/devices/system/cpu/*/cpufreq/scaling_cur_freq` | 当前频率 |
| `/sys/class/thermal/thermal_zone*` | 温度 |
| `/sys/class/graphics/fb0/modes` | 显示模式 |
| `/sys/class/graphics/fb0/mode` | 分辨率+刷新率 |
| `*/drm/*/mode` | DRM 显示模式 |
| `*/refresh_rate` / `*/peak_refresh_rate` / `*/min_refresh_rate` | 刷新率 |
| `*/fps` / `*/dfps` | 刷新率 |
| `/sys/fs/selinux/context` | SELinux 上下文 |

### build.prop 文本路径

| 匹配条件 | 伪装内容 |
|---|---|
| 包含 `build.prop` 的路径 | brand/manufacturer/device/model/product/fingerprint/serial/IMEI |

### Property mmap 文件 (sefile)

`targets.c:25-50` 列出 20+ 个 `/dev/__properties__/u:object_r:*:s0` 路径，其中包括：

| sefile 标签 | 伪装的 key 类型 |
|---|---|
| `build_prop`, `build_bootimage_prop`, `build_odm_prop`, `build_attestation_prop` | fingerprint, model, device, product, platform, manufacturer, bootloader, boot_reason |
| `fingerprint_prop` | 同上 |
| `serialno_prop`, `sno_prop`, `vendor_sno_prop`, `miui_sno_prop` | serial |
| `deviceid_prop`, `vendor_deviceid_prop`, `miui_deviceid_prop` | IMEI |
| `cpu_variant_prop`, `soc_prop`, `vendor_mtk_soc_prop`, `vendor_qcom_soc_prop`, `vendor_soc_prop` | model, platform, manufacturer, fingerprint |
| `bootloader_prop` | bootloader 版本 |
| `bootloader_boot_reason_prop`, `last_boot_reason_prop` | boot reason |
| 包含 `imei`/`serial`/`sno`/`deviceid` 的路径 | 对应的 IMEI / serial |

### stat 文件 size 改写

所有上述 `/dev/__properties__/_` 路径的 `newfstatat` 返回值中 `st_size` 被改写为 `0x20000`（`hooks.c:70`），确保 APP 读取到的 property 映射区大小足够覆盖替换内容。

---

## 运行时控制接口

通过 KPM 的 `ctl0` 接口控制，处理函数 `fps_control0()` 在 `control.c`。

### 使用方式

```bash
# 写入 /sys/kernel/kpm/fingerprint_shield/ctl0 或通过 KPM 工具

# 设置目标 APP
echo "uid=10123" > /sys/kernel/kpm/fingerprint_shield/ctl0

# 取消目标
echo "uid=off"   > /sys/kernel/kpm/fingerprint_shield/ctl0

# 切换 profile
echo "stealth_apple" > /sys/kernel/kpm/fingerprint_shield/ctl0
echo "stealth_qcom"  > /sys/kernel/kpm/fingerprint_shield/ctl0
echo "apple"          > /sys/kernel/kpm/fingerprint_shield/ctl0

# 精细调节
echo "log=0 enable=1 uname_lite=1"        > ...
echo "bootid_lite=1 mmap_audit=0"         > ...
echo "log=0 enable=1 stealth_apple qcomlite"
```

### 支持参数一览

来自 `control.c:40-65` + `config.c`：

| 参数 | 类型 | 说明 |
|---|---|---|
| `uid=<十进制>` | UID | 设置目标进程 |
| `uid=off` | UID | 取消目标 |
| `enable=0|1` | 开关 | 关闭/开启模块 |
| `log=0|1` | 开关 | 关闭/开启事件日志 |
| `profile=<名称>` | Profile | 见下方 |
| `android` / `apple` / `hybrid` / `stealth` | 快捷 | 设置 profile |
| `stealth_apple` / `applelite` | 快捷 | 设置 stealth_apple profile |
| `stealth_qcom` / `qcomlite` | 快捷 | 设置 stealth_qcom profile |
| `uname_lite=0|1` / `uname-lite` / `unamelite` | 开关 | stealth 下是否改 uname |
| `bootid_lite=0|1` / `bootid-lite` / `bootidlite` | 开关 | stealth 下是否扰动 boot_id |
| `mmap_audit=0|1` | 开关 | 是否记录 mmap 替换日志 |
| `clear` | 动作 | 重置所有状态到默认值 |

Profile 解析规则 (`config.c:30-50`)：子串匹配，按优先级 `stealth_qcom` > `stealth_apple` > `stealth` > `hybrid` > `apple` > `android`。

### 返回格式

`control.c:66-73`：
```
ok enable=1 log=1 profile=android uname_lite=0 bootid_lite=0 mmap_audit=1 focus_uid_set=1 focus_uid=10123 seq=42
```

---

## 编译与构建

`components.cmake` 引入外部依赖：
- `shared/trace/symbols.c` — 符号解析（`init_symbols()` 在 `symbols.h` 声明，module.c:23 调用）

链接脚本 `module.lds` 将 `.kpm.info` / `.kpm.init` / `.kpm.ctl0` / `.kpm.ctl1` / `.kpm.exit` 段合并到 `.kpm` 输出段。

### 宿主测试

```bash
cd <project_root>
./modules/fingerprint_shield/test/run_host_tests.sh
```

编译三个源文件 `config.c + targets.c + test/host_tests.c` 为独立可执行文件，以 `FPS_HOST_TEST` 宏禁用内核头文件依赖。测试覆盖：
- Profile 参数解析 (`test_profile_parser`)
- 目标路径匹配 (`test_target_paths`)
- 文本切片函数 (`test_slice_text`)
- Property mmap 扫描替换 (`test_property_scan`)

---

## 设计要点摘要

1. **不修改内核真实状态** — 所有修改只在 syscall 返回前改写用户空间 buffer，不改变内核数据结构。
2. **精确命中** — 只影响一个 UID，不串扰其他进程。
3. **fd 追踪完整性** — 开放两次查找（hash 直查→线性扫描），防 hash 碰撞导致漏改。
4. **mmap 复写** — 对 Android property 的 mmap 路径做后扫描替换，弥补 read hook 无法覆盖的内存映射路径。
5. **Session 隔离** — 每个目标进程使用独立的身份 slot、IMEI、serial、hash seed，跨进程不一致。
6. **段式读取支持** — `spoof_read_pos` + lseek 追踪保证 `read` 分多次读也能拿到完整伪造内容。
7. **不改变替换长度** — `fps_replace_in_place()` 只覆盖前 N 字节，不改变缓冲区总长度，避免越界。
