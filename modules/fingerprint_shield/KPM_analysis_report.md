# KPM 模块分析文档

## 文档信息

- 分析对象：当前 IDA Pro MCP 已加载的 Android ARM64 KPM 模块
- 分析方式：基于 IDA 反编译、反汇编、全局变量提取、字符串提取、hook 表提取、设备侧 `dmesg` 运行日志验证
- 当前设备验证结果：

```text
[FPS] init done hooks_ok=15 hooks_total=15 enable=1 log=1 profile=android uname_lite=0 bootid_lite=0 focus_uid_set=0 focus_uid=4294967295 time_window=1776136547-1776654947
```

## 1. 摘要

该样本是一个运行在 Android ARM64 内核环境中的 KPM 模块。其核心目标是通过 syscall hook 与 mmap 内容改写，对指定目标进程返回伪造的设备指纹与系统环境信息。

模块可影响的对象包括：

- `/proc/cpuinfo`
- `/proc/meminfo`
- `/proc/version`
- `/proc/sys/kernel/random/boot_id`
- `/proc/self/attr/prev`
- `/proc/thread-self/attr/current`
- `/sys/fs/selinux/context`
- CPU 频率相关 sysfs
- thermal 温度相关 sysfs
- 刷新率相关 sysfs / drm mode
- Android property 区域中的 fingerprint、IMEI、serial、model、device、product、platform、manufacturer、bootloader、boot reason 等字段

模块具备以下显著特征：

1. 通过 15 个 syscall hook 实现多面拦截。
2. 使用 fd-path 映射表追踪文件描述符与路径关系。
3. 同时覆盖 `read/pread64/uname/newfstatat/mmap` 等多个读取路径。
4. 支持多 profile 切换：`android`、`apple`、`hybrid`、`stealth`、`stealth_apple`、`stealth_qcom`。
5. 支持基于会话的动态 IMEI / serial / boot id / 身份 slot 轮换。
6. 含初始化时间锁与运行期过期锁。
7. 实际伪造逻辑受目标 UID 条件约束，不是“加载成功就全局生效”。

## 2. 结论先行

### 2.1 模块性质

这是一个内核级设备身份伪造模块，不是普通兼容性补丁，也不是普通调试模块。

### 2.2 核心能力

它通过 hook syscall 与扫描 mmap 后的 property 内容，向用户态 App 或 SDK 返回一套人为构造的设备特征。

### 2.3 时间锁

模块带有硬编码时间窗口：

- 开始：`2026-04-14 03:15:47 UTC`
- 结束：`2026-04-20 03:15:47 UTC`

超出窗口会：

- 初始化失败，或
- 运行期停止伪造

### 2.4 日志采集时刻的设备状态

你设备上的这条 `dmesg` 日志表明，在该次日志采集时刻：

- 15 个 hook 已全部挂载成功
- 模块已初始化成功
- 当时 profile 为 `android`
- 当时 `focus_uid_set=0`
- 因此从静态逻辑看，该时刻伪造逻辑大概率尚未命中任何目标 UID

需要注意：这不是永久状态结论。运行期还会再次检查时间窗；一旦当前时间超过 `1776654947`，`should_watch_uid()` 会设置 `g_time_lock_expired=1` 并停止放行后续伪造。

## 3. 样本定位

### 3.1 基本定位

从函数命名、导出行为和字符串可判断，该样本为 ARM64 Android 内核侧 KPM 模块。

关键特征：

- `kpm_init`
- `kpm_exit`
- `kpm_ctl0`
- `fp_wrap_syscalln`
- `fp_unwrap_syscalln`
- `compat_copy_to_user`
- `compat_strncpy_from_user`
- `copy_from_user`
- `printk`

### 3.2 日志前缀

模块统一日志前缀：

```text
[FPS]
```

### 3.3 内部标识字符串

样本中出现：

```text
license=GPL
version=2.0
description=
```

## 4. 模块总体架构

该模块可分为五个逻辑面：

### 4.1 初始化面

负责：

- 重置状态
- 时间锁检查
- hook 注册

对应函数：

- `reset_state`
- `kpm_init`

### 4.2 控制面

负责：

- 开关控制
- profile 选择
- 目标 UID 设置
- 审计与日志控制

对应函数：

- `kpm_ctl0`

### 4.3 fd/path 跟踪面

负责：

- 在 `openat/openat2` 成功后记录 fd 到路径映射
- 在 `close` 前清理映射

对应函数：

- `after_open_common`
- `before_close_wrapper`
- `fd_get.constprop.0`
- `build_resolved_path.constprop.0`

### 4.4 read/uname/stat 伪造面

负责：

- 读取 `/proc/*`、sysfs、SELinux context 后改写返回内容
- 改写 `uname`
- 改写 `newfstatat` 的 `struct stat`

对应函数：

- `after_read_common`
- `after_uname_wrapper`
- `after_newfstatat_common`

### 4.5 mmap property 改写面

负责：

- 读取 property 映射区
- 扫描 key/value
- 原地替换敏感设备字段
- 审计改写前后摘要

对应函数：

- `after_mmap_common`

## 5. 初始化逻辑

### 5.1 关键函数

```text
kpm_init @ 0x12e0
```

### 5.2 执行流程

初始化流程如下：

1. 调用 `reset_state()`
2. 调用 `fps_now_seconds()`
3. 检查当前时间是否位于允许窗口
4. 若通过，置 `g_time_lock_loaded = 1`
5. 遍历 `g_hooks`
6. 对每一项调用 `fp_wrap_syscalln`
7. 记录成功数量
8. 打印初始化完成日志

### 5.3 时间锁

时间窗口由硬编码常量构成：

```text
start = 1776136547
end   = 1776654947
```

UTC 对应：

```text
2026-04-14 03:15:47
2026-04-20 03:15:47
```

### 5.4 `fps_now_seconds()` 的初始化语义

`fps_now_seconds @ 0x0` 会优先解析并调用：

1. `ktime_get_real_seconds`
2. 若失败则回退到 `get_seconds`
3. 若两者都解析失败，则返回 `-1`

这里有一个容易忽略的细节：

```c
if (now < 0 || (uint64_t)(now - start) <= end - start)
    allow_init();
else
    reject_init();
```

也就是说，初始化拒绝条件并不是“无法读取时间”，而是“成功读到时间且时间明确落在窗口外”。如果内核里两个取时符号都无法解析，模块反而会继续执行 hook 注册。

### 5.5 初始化拒绝路径

如果当前时间不在允许范围：

```c
g_time_lock_rejected = 1;
printk("[FPS] init reject stage=time_gate now=%lld start=%lld end=%lld\n", ...);
return -1;
```

### 5.6 设备侧动态验证

你当前设备的 `dmesg`：

```text
[FPS] init done hooks_ok=15 hooks_total=15 enable=1 log=1 profile=android uname_lite=0 bootid_lite=0 focus_uid_set=0 focus_uid=4294967295 time_window=1776136547-1776654947
```

这说明该次日志采集时刻：

- 初始化成功
- hook 注册成功
- 当时 profile 为 `android`
- 当时并未设置目标 UID

## 6. 运行期总闸门

### 6.1 关键函数

```text
should_watch_uid @ 0xea0
```

### 6.2 真实逻辑

根据反汇编，运行条件必须全部满足：

1. `g_time_lock_loaded == 1`
2. `g_time_lock_expired == 0`
3. `g_time_lock_rejected == 0`
4. 当前时间 `<= end`
5. `g_enable == 1`
6. `g_focus_uid_set == 1`
7. `current_uid == g_focus_uid`

### 6.3 关键结论

默认 `focus_uid_set=0` 时，即使模块已经加载，伪造逻辑也不会命中。

这意味着：

- `init done` 不等于已经在实际改值
- 还需要通过控制接口指定目标 UID

### 6.4 运行期过期

如果运行时当前时间超过上限：

```c
g_time_lock_expired = 1;
printk("[FPS] seq=%lu stage=time_expire now=%lld start=%lld end=%lld\n", ...);
return 0;
```

也就是说：

- 模块可能先成功加载
- 但之后在运行过程中自动停止伪造

## 7. 全局状态变量

| 地址 | 变量名 | 作用 |
|---|---|---|
| `0x9410` | `g_enable` | 总开关 |
| `0x9414` | `g_log_events` | 日志开关 |
| `0x9418` | `g_mmap_audit` | mmap 审计开关 |
| `0x941c` | `g_identity_tgid` | 当前身份会话绑定 TGID |
| `0x9420` | `g_dynamic_value_session` | 动态 IMEI/serial 会话号 |
| `0x9424` | `g_focus_uid` | 目标 UID |
| `0x9428` | `g_hooks` | hook 表 |
| `0x96a8` | `g_seq` | 日志序号 |
| `0x96b0` | `g_time_lock_loaded` | 初始化通过标志 |
| `0x96b4` | `g_time_lock_expired` | 运行期过期标志 |
| `0x96b8` | `g_time_lock_rejected` | 初始化拒绝标志 |
| `0x96bc` | `g_profile` | 当前 profile |
| `0x96c0` | `g_uname_lite` | uname lite 开关 |
| `0x96c4` | `g_bootid_lite` | boot id lite 开关 |
| `0x96c8` | `g_boot_read_count` | boot id 读取次数 |
| `0x96cc` | `g_boot_real_id_valid` | 真实 boot id 缓存有效标志 |
| `0x96d0` | `g_boot_real_id` | 真实 boot id 缓存 |
| `0x9710` | `g_identity_session` | 身份会话计数 |
| `0x9714` | `g_identity_slot` | 当前 slot |
| `0x9718` | `g_identity_last_slot` | 上一 slot |
| `0x971c` | `g_identity_slot_session` | slot 对应 session |
| `0x9720` | `g_identity_slot_pool_size` | slot 池大小 |
| `0x9724` | `g_identity_slot_valid` | slot 有效标志 |
| `0x9730` | `g_dynamic_imei` | 动态 IMEI |
| `0x9750` | `g_dynamic_serial` | 动态 serial |
| `0x9770` | `g_focus_uid_set` | 是否设置目标 UID |
| `0x9780` | `g_mmap_scan_buf` | mmap 扫描缓冲 |
| `0x29790` | `g_fd_map` | fd-path 映射表 |

## 8. 默认状态

### 8.1 reset_state

关键函数：

```text
reset_state @ 0xd70
```

### 8.2 默认值

该函数初始化默认状态：

```text
g_enable = 1
g_log_events = 1
g_mmap_audit = 1
g_profile = 0
g_uname_lite = 0
g_bootid_lite = 0
g_focus_uid_set = 0
g_focus_uid = -1
g_identity_tgid = -1
g_dynamic_value_session = -1
```

默认 profile：

```text
android
```

### 8.3 关键说明

默认值意味着：

- hook 挂载后处于可用状态
- 但未指定目标 UID
- 因而不一定真正执行伪造

## 9. Hook 表

共 15 项 hook：

| 序号 | syscall | syscall nr | 参数数 | before hook | after hook | compat |
|---|---:|---:|---:|---|---|---:|
| 0 | `read` | 63 | 3 | 无 | `after_read_wrapper` | 0 |
| 1 | `pread64` | 67 | 4 | 无 | `after_pread64_wrapper` | 0 |
| 2 | `openat` | 56 | 4 | 无 | `after_openat_wrapper` | 0 |
| 3 | `openat2` | 437 | 4 | 无 | `after_openat2_wrapper` | 0 |
| 4 | `newfstatat` | 79 | 4 | 无 | `after_newfstatat_wrapper` | 0 |
| 5 | `mmap` | 222 | 6 | 无 | `after_mmap_wrapper` | 0 |
| 6 | `close` | 57 | 1 | `before_close_wrapper` | 无 | 0 |
| 7 | `uname` | 160 | 1 | 无 | `after_uname_wrapper` | 0 |
| 8 | `compat_read` | 3 | 3 | 无 | `after_read_wrapper` | 1 |
| 9 | `compat_pread64` | 180 | 4 | 无 | `after_pread64_wrapper` | 1 |
| 10 | `compat_openat` | 322 | 4 | 无 | `after_openat_wrapper` | 1 |
| 11 | `compat_openat2` | 437 | 4 | 无 | `after_openat2_wrapper` | 1 |
| 12 | `compat_newfstatat` | 327 | 4 | 无 | `after_newfstatat_wrapper` | 1 |
| 13 | `compat_mmap2` | 192 | 6 | 无 | `after_compat_mmap2_wrapper` | 1 |
| 14 | `compat_close` | 6 | 1 | `before_close_wrapper` | 无 | 1 |

对应失败日志：

```text
[FPS] hook_fail name=%s nr=%d compat=%d err=%d
```

## 10. 控制接口 `kpm_ctl0`

### 10.1 作用

`kpm_ctl0` 是该模块的控制入口。

### 10.2 支持参数

```text
clear
log=
enable=
uname_lite=
bootid_lite=
mmap_audit=
uid=
uid=off
profile=apple
profile=hybrid
profile=stealth
profile=stealth_apple
profile=stealth_qcom
profile=android
applelite
qcomlite
uname-lite
unamelite
bootid-lite
bootidlite
```

### 10.3 profile 映射

| 参数 | `g_profile` |
|---|---:|
| `profile=android` 或 `android` | 0 |
| `profile=apple` 或 `apple` | 1 |
| `profile=hybrid` 或 `hybrid` | 2 |
| `profile=stealth` 或 `stealth` | 3 |
| `profile=stealth_apple`、`stealth_apple`、`applelite` | 4 |
| `profile=stealth_qcom`、`stealth_qcom`、`qcomlite` | 5 |

### 10.4 返回格式

```text
ok enable=%d log=%d profile=%s uname_lite=%d bootid_lite=%d mmap_audit=%d focus_uid_set=%d focus_uid=%u seq=%lu
```

### 10.5 关键意义

要让该模块实际生效，最关键的控制参数通常是：

```text
uid=<目标UID>
```

如果不设置该值，`should_watch_uid()` 不会放行伪造逻辑。

## 11. fd-path 跟踪逻辑

### 11.1 相关函数

- `after_open_common`
- `before_close_wrapper`
- `fd_get.constprop.0`
- `build_resolved_path.constprop.0`

### 11.2 open 后记录

`after_open_common` 在 `openat/openat2` 成功后：

1. 获取返回 fd
2. 从用户态复制路径字符串
3. 若路径为相对路径，则尝试根据 dirfd 解析
4. 写入 `g_fd_map`

### 11.3 close 前清理

`before_close_wrapper` 根据当前 `tgid + fd` 清空对应 `g_fd_map` 项。

### 11.4 数据结构

`g_fd_map`：

- 1024 项
- 每项 264 字节
- 存储 `tgid / fd / path[256]`

### 11.5 槽位计算与读取逻辑

`g_fd_map` 不是线性查找，而是按 `tgid + fd` 计算固定槽位：

```c
slot = (((uint16_t)(-14681 * tgid) ^ (uint16_t)(31153 * fd)) & 0x3FF);
entry = &g_fd_map[264 * slot];
```

- `after_open_common()` 把解析出的 path 写入该槽。
- `fd_get.constprop.0()` 直接用同一哈希公式回取槽位，再校验槽中的 `tgid/fd` 是否匹配。
- `before_close_wrapper()` 在 close 前用同一公式清理槽位。

这意味着 fd-path 恢复依赖“同一 `(tgid, fd)` 落到同一槽并且槽内内容未被覆盖”。它不是完整 map 遍历，因此若槽位冲突或旧项被覆盖，后续 `read/pread64/mmap` 可能会因为无法恢复 path 而直接跳过伪造。

### 11.6 作用

`read/pread64/mmap` 只有 fd，没有路径。该映射是后续所有伪造的前提条件之一。

## 12. 上下文采集

关键函数：

```text
fill_ctx.part.0 @ 0x2460
```

采集内容：

- `uid = current_uid()`
- `pid = raw_syscall0(178)`
- `tgid = raw_syscall0(172)`
- `comm = 当前 task comm`

日志中的：

```text
uid pid tgid comm
```

即来自这里。

## 13. read/pread64 伪造

### 13.1 核心函数

```text
after_read_common @ 0x39e8
```

### 13.2 命中条件

必须满足：

1. syscall 返回值非负
2. buffer 有效
3. `should_watch_uid()` 返回 true
4. 能通过 fd 找到路径
5. `is_target_path(path)` 返回 true

### 13.3 执行行为

命中后：

1. 从用户态拷出原始内容
2. 根据 path 和 profile 生成伪造文本
3. `compat_copy_to_user` 写回用户态 buffer
4. 输出 `stage=spoof` 日志

### 13.4 日志格式

```text
[FPS] seq=%lu stage=spoof uid=%u pid=%d tgid=%d comm=%s op=%s path=%s size=%d value=%s
```

## 14. 目标 read 路径

可确认命中的路径/子串包括：

```text
/proc/cpuinfo
/proc/meminfo
/proc/version
/proc/device-tree/chosen/atag,devinfo
/proc/sys/kernel/random/boot_id
/proc/self/attr/prev
/proc/thread-self/attr/current
/cpufreq/cpuinfo_max_freq
/cpufreq/cpuinfo_min_freq
/cpufreq/scaling_cur_freq
/thermal_zone
refresh_rate
peak_refresh_rate
min_refresh_rate
/fps
/dfps
/drm/ + /mode
/sys/fs/selinux/context
```

## 15. `/proc/cpuinfo` 伪造

内置样本包括：

```text
Processor	: AArch64 Processor
processor	: 0
BogoMIPS	: 30.00
Features	: fp asimd aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm lrcpc dcpop asimddp
Hardware	: Apple A17 Pro
```

以及：

```text
Hardware	: MT6983
Hardware	: MT6893
Hardware	: MT6895
```

stealth 类会动态填充：

```text
Hardware=%s
BogoMIPS=%s
```

## 16. `/proc/meminfo` 伪造

### 16.1 android profile

```text
MemTotal:        8126464 kB
MemFree:         1245120 kB
MemAvailable:    3622880 kB
Buffers:          120744 kB
Cached:          2284412 kB
```

### 16.2 apple profile

```text
MemTotal:        6144000 kB
MemFree:         1664000 kB
MemAvailable:    2844000 kB
Buffers:           32768 kB
Cached:          1441792 kB
```

### 16.3 hybrid profile

```text
MemTotal:        6984320 kB
MemFree:         1035264 kB
MemAvailable:    2918400 kB
Buffers:           84216 kB
Cached:          1865228 kB
```

### 16.4 stealth 类

基于固定基准加小范围扰动，避免所有会话完全相同。

## 17. `/proc/version` 伪造

内置版本包括：

```text
Darwin Kernel Version 23.6.0: root:xnu-10002.141.2~1/RELEASE_ARM64_T8122
Linux version 5.10.168-android13-11-gki (android-build@abfarm) #1 SMP PREEMPT Thu Nov 16 08:42:11 UTC 2023
Linux version 5.10.168-android12-9-gki (android-build@abfarm) #1 SMP PREEMPT Fri Sep 15 10:18:22 UTC 2023
Linux version 6.12.58-android16 (android-build@abfarm) #1 SMP PREEMPT Thu Dec 18 10:32:41 UTC 2025
Linux version 6.13.59-android16 (android-build@abfarm) #1 SMP PREEMPT Thu Jan 09 11:18:27 UTC 2026
Linux version 6.14.61-android16 (android-build@abfarm) #1 SMP PREEMPT Thu Feb 13 09:47:53 UTC 2026
```

## 18. boot_id 伪造

目标路径：

```text
/proc/sys/kernel/random/boot_id
```

典型伪造值：

```text
8f3c7d22-6a18-4fe8-9a5b-b5d21d8c4e71
00000000-0000-4000-8000-APPLEFAKE2026
4c9db1f8-3f23-4cb0-99d1-6d9a1e2f7714
```

`build_dynamic_boot_id` 还会基于读取次数修改末尾字符，并在某些 profile 下缓存真实 boot id。

## 19. `uname` 伪造

关键函数：

```text
after_uname_wrapper @ 0x3680
```

伪造字段：

- `sysname = Linux`
- `nodename = localhost`
- `release = ...`
- `version = ...`
- `machine = aarch64`

profile 对应：

| profile | release | version |
|---|---|---|
| `apple` | `23.6.0` | `Darwin Kernel Version 23.6.0: root:xnu-10002.141.2~1/RELEASE_ARM64_T8122` |
| `hybrid` | `5.10.168-android13-11-gki` | `#1 SMP PREEMPT Thu Nov 16 08:42:11 UTC 2023` |
| `android` | `5.10.168-android12-9-gki` | `#1 SMP PREEMPT Fri Sep 15 10:18:22 UTC 2023` |
| `stealth_apple/qcom` | 仅 `g_uname_lite=1` 时来自 slot 池；否则默认不改写 | 仅 `g_uname_lite=1` 时来自 slot 池；否则默认不改写 |

因此 §19 的 `stealth_apple/qcom` 行不是无条件行为。实际判断逻辑是：`stealth` profile 直接跳过；`stealth_apple` / `stealth_qcom` 只有开启 `uname_lite` 后才会把 slot 池中的 kernel release/version 写入 `struct utsname`。

## 20. CPU 频率伪造

目标路径：

```text
/cpufreq/cpuinfo_max_freq
/cpufreq/cpuinfo_min_freq
/cpufreq/scaling_cur_freq
```

模块会解析 `cpuX` 编号，根据 profile 选择频率值。

部分内置频率倾向：

| profile | 小核 max | 大核 max | 小核 min | 大核 min | 小核 cur | 大核 cur |
|---|---:|---:|---:|---:|---:|---:|
| android | 2000000 | 2800000 | 500000 | 650000 | 1450000 | 2200000 |
| apple | 3780000 | 4040000 | 900000 | 1100000 | 2650000 | 3320000 |
| hybrid | 1840000 | 3050000 | 400000 | 575000 | 1325000 | 2480000 |
| stealth | 1950000 | 2750000 | 475000 | 600000 | 1380000 | 2140000 |

stealth 类还会叠加轻微扰动。

## 21. thermal 伪造

目标子串：

```text
/thermal_zone
```

典型温度值：

| profile | 返回值 |
|---|---|
| apple | `31800` |
| hybrid | `34600` |
| android | `37200` |
| stealth | `36992 + offset` |
| stealth_apple | `41280 + offset` |
| stealth_qcom | `40520 + offset` |

## 22. 刷新率伪造

目标路径/字段：

```text
refresh_rate
peak_refresh_rate
min_refresh_rate
/fps
/dfps
/drm/.../mode
```

返回值包括：

```text
144
144.0
1080x2400@144
U:1080x2400p-144
```

## 23. SELinux context 伪造

目标路径：

```text
/sys/fs/selinux/context
/proc/self/attr/prev
/proc/thread-self/attr/current
```

典型返回：

```text
u:r:untrusted_app:s0:c123,c256,c512,c768
u:r:untrusted_app:s0:c145,c256,c512,c768
```

## 24. `newfstatat` 伪造

关键函数：

```text
after_newfstatat_common @ 0x348c
```

作用：

- 针对 property 类目标路径
- 读取并回写 `struct stat`
- 强制 `st_size = 0x20000`
- 保留 mtime / ctime

日志摘要：

```text
stat size=131072 mtime=preserved ctime=preserved
```

## 25. `mmap` 改写逻辑

关键函数：

```text
after_mmap_common @ 0x5400
```

执行条件：

1. `mmap` 返回地址合法
2. `should_watch_uid()` 返回 true
3. 根据 fd 能反查 path
4. path 命中 `is_target_path` 或 `is_stat_spoof_path`

执行行为：

1. 复制最多 `0x20000` 字节映射内容
2. 扫描可打印字符串 run
3. 分类 property key/value
4. 替换敏感字段
5. 将改写内容写回用户态映射区
6. 记录样本审计摘要

日志格式：

```text
[FPS] seq=%lu stage=mmap uid=%u pid=%d tgid=%d comm=%s op=%s path=%s size=%d value=%s
```

## 26. property 目标类别

从 `after_mmap_common` 可确认目标类别包括：

```text
miui_deviceid_prop
deviceid_prop
sno_prop
serialno_prop
soc_prop
build_prop
build_bootimage_prop
build_odm_prop
build_attestation_prop
fingerprint_prop
bootloader_prop
boot_reason_prop
cpu_variant_prop
```

## 27. property key 分类

`classify_property_key` 返回如下类别：

| 返回值 | 类别 |
|---:|---|
| 1 | fingerprint |
| 2 | IMEI / deviceid |
| 3 | serial |
| 4 | model |
| 5 | device |
| 6 | product |
| 7 | platform / variant |
| 8 | manufacturer |
| 9 | bootloader |
| 10 | boot reason |

## 28. 动态身份机制

### 28.1 identity session

关键函数：

```text
refresh_identity_session.part.0
```

作用：

- 按进程会话更新 `g_identity_session`
- 为动态 IMEI/serial 和 stealth slot 轮换提供基准

### 28.2 动态 IMEI

关键函数：

```text
refresh_dynamic_values
```

默认 fallback：

```text
356789012345678
```

动态值由：

- `g_focus_uid`
- `g_identity_session`
- 内置常量 seed

共同生成，并计算末位校验数字。

### 28.3 动态 serial

默认 fallback：

```text
A1B2C3D4E5F6
```

动态值由同一套 seed 与字符表生成。

## 29. stealth slot 机制

关键函数：

```text
current_session_slot.part.0.constprop.0
```

逻辑：

```text
slot = g_identity_session % 3
```

并通过：

- `g_identity_slot`
- `g_identity_last_slot`
- `g_identity_slot_session`

维持同一会话内一致，不同会话之间轮换。

## 30. stealth Apple-like 数据池

当前样本中 `g_stealth_apple_pool` 和 `g_stealth_qcom_pool` 内容完全一致。

每个 slot 共 14 个字段，推断含义如下：

| idx | 含义 |
|---:|---|
| 0 | model |
| 1 | brand |
| 2 | manufacturer |
| 3 | device |
| 4 | product/name |
| 5 | platform |
| 6 | hardware |
| 7 | fingerprint |
| 8 | family 标签 |
| 9 | board id |
| 10 | kernel release |
| 11 | kernel version |
| 12 | `/proc/version` 完整行 |
| 13 | BogoMIPS |

### 30.1 Slot 0

```text
model:        Phone16,2
brand:        apple
manufacturer: Apple
device:       T8150
product:      applelite_global
platform:     t8150
hardware:     T8150
fingerprint:  apple/T8150/applelite:13/TP1A.240109.001/240109:user/release-keys
family:       applelite
board_id:     0x8150
release:      6.12.58-android16
version:      #1 SMP PREEMPT Thu Dec 18 10:32:41 UTC 2025
proc_version: Linux version 6.12.58-android16 (android-build@abfarm) #1 SMP PREEMPT Thu Dec 18 10:32:41 UTC 2025
BogoMIPS:     42.00
```

### 30.2 Slot 1

```text
model:        Phone16,3
brand:        apple
manufacturer: Apple
device:       T8151
product:      applelite_plus
platform:     t8151
hardware:     T8151
fingerprint:  apple/T8151/applelite_plus:13/TP1A.240209.001/240209:user/release-keys
family:       applelite
board_id:     0x8151
release:      6.13.59-android16
version:      #1 SMP PREEMPT Thu Jan 09 11:18:27 UTC 2026
proc_version: Linux version 6.13.59-android16 (android-build@abfarm) #1 SMP PREEMPT Thu Jan 09 11:18:27 UTC 2026
BogoMIPS:     42.30
```

### 30.3 Slot 2

```text
model:        Phone17,1
brand:        apple
manufacturer: Apple
device:       T8160
product:      applelite_pro
platform:     t8160
hardware:     T8160
fingerprint:  apple/T8160/applelite_pro:14/UP1A.250108.001/250108:user/release-keys
family:       applelite
board_id:     0x8160
release:      6.14.61-android16
version:      #1 SMP PREEMPT Thu Feb 13 09:47:53 UTC 2026
proc_version: Linux version 6.14.61-android16 (android-build@abfarm) #1 SMP PREEMPT Thu Feb 13 09:47:53 UTC 2026
BogoMIPS:     42.60
```

## 31. 关键函数伪代码实现逻辑

以下伪代码不追求逐行还原寄存器/局部变量，而是把控制流、状态变更与判定条件压缩为更适合审阅的实现逻辑。

### 31.1 `kpm_init`

```c
int kpm_init(void) {
    reset_state();

    now = fps_now_seconds();
    if (now >= 0 && now < START_TIME)
        goto reject;
    if (now >= 0 && now > END_TIME)
        goto reject;

    g_time_lock_loaded = 1;
    hooks_ok = 0;

    for (hook in g_hooks) {
        compat_flag = hook.compat ? 1 : 0;
        err = fp_wrap_syscalln(hook.nr, hook.argc, compat_flag, hook.before, hook.after, 0);
        if (err == 0) {
            hook.installed = 1;
            hooks_ok++;
        } else {
            hook.installed = 0;
            if (g_log_events)
                printk("[FPS] hook_fail ...");
        }
    }

    if (g_log_events)
        printk("[FPS] init done ...");
    return 0;

reject:
    g_time_lock_rejected = 1;
    if (g_log_events)
        printk("[FPS] init reject stage=time_gate ...");
    return -1;
}
```

实现要点：

- 如果 `fps_now_seconds()` 返回负值，初始化不会拒绝，而是继续注册 hook。
- hook 表中的 compat 字段最终传给 `fp_wrap_syscalln()` 作为 compat 标志。
- 每个 hook 项都带有安装成功标志，供 `kpm_exit()` 卸载时判断。

### 31.2 `kpm_exit`

```c
int kpm_exit(void) {
    for (hook in g_hooks) {
        if (!hook.installed)
            continue;
        compat_flag = hook.compat ? 1 : 0;
        fp_unwrap_syscalln(hook.nr, compat_flag, hook.before, hook.after);
        hook.installed = 0;
    }
    if (g_log_events)
        printk("[FPS] exit\n");
    return 0;
}
```

实现要点：

- 不是盲目卸载 15 项，而是只卸载 `kpm_init()` 中记录为已安装成功的项。
- 卸载同样区分 native / compat 两种 syscall 布局。

### 31.3 `kpm_ctl0`

```c
int kpm_ctl0(const char *args, char *out, int out_len) {
    if (!args || !*args)
        goto build_status;

    if (strstr(args, "clear"))
        reset_state();

    parse_bool_arg(args, "log=", &g_log_events);
    parse_bool_arg(args, "enable=", &g_enable);
    parse_bool_arg(args, "uname_lite=", &g_uname_lite);
    parse_bool_arg(args, "bootid_lite=", &g_bootid_lite);
    parse_bool_arg(args, "mmap_audit=", &g_mmap_audit);

    if (strstr(args, "uname-lite") || strstr(args, "unamelite"))
        g_uname_lite = 1;
    if (strstr(args, "bootid-lite") || strstr(args, "bootidlite"))
        g_bootid_lite = 1;

    if (strstr(args, "profile=apple") || strstr(args, "apple"))
        g_profile = 1;
    if (strstr(args, "profile=hybrid") || strstr(args, "hybrid"))
        g_profile = 2;
    if (strstr(args, "profile=stealth") || strstr(args, "stealth"))
        g_profile = 3;
    if (strstr(args, "profile=stealth_apple") || strstr(args, "stealth_apple") || strstr(args, "applelite"))
        g_profile = 4;
    if (strstr(args, "profile=stealth_qcom") || strstr(args, "stealth_qcom") || strstr(args, "qcomlite"))
        g_profile = 5;
    if (strstr(args, "profile=android") || strstr(args, "android"))
        g_profile = 0;

    p = find_arg_key(args, "uid=");
    if (p && isdigit(p[4])) {
        g_focus_uid = parse_decimal(p + 4);
        g_focus_uid_set = 1;
    }

    if (strstr(args, "uid=off")) {
        g_focus_uid = -1;
        g_focus_uid_set = 0;
    }

build_status:
    snprintf(status, sizeof(status), "ok enable=...");
    if (out && out_len > 0)
        compat_copy_to_user(out, status, min(strlen(status) + 1, out_len));
    if (g_log_events)
        printk("[FPS] ctl0 args=%s -> %s", args ?: "", status);
    return 0;
}
```

实现要点：

- 参数解析是 `strstr()` 风格，不是严格词法解析。
- profile 之间存在覆盖顺序，最终值以后命中的分支为准。
- `uid=` 只接受紧跟其后的十进制数字；`uid=off` 会显式清空目标 UID。

### 31.4 `should_watch_uid`

```c
bool should_watch_uid(uid_t uid) {
    if (!g_time_lock_loaded)
        return false;
    if (g_time_lock_expired || g_time_lock_rejected)
        return false;

    now = fps_now_seconds();
    if (now > END_TIME) {
        g_time_lock_expired = 1;
        if (g_log_events)
            printk("[FPS] seq=%lu stage=time_expire ...");
        return false;
    }

    if (!g_enable)
        return false;
    if (!g_focus_uid_set)
        return false;
    return uid == g_focus_uid;
}
```

实现要点：

- 所有 read/mmap/uname/stat/open/close 路径最终都依赖这道闸门。
- 运行期过期后会把状态写回全局变量，而不是仅当前调用失效。

### 31.5 `after_open_common` / `fd_get.constprop.0` / `before_close_wrapper`

```c
void after_open_common(ctx) {
    args = has_syscall_wrapper ? *(void **)(ctx + 88) : (void *)(ctx + 88);
    fd = ret_from_ctx(ctx);
    dirfd = args[0];
    user_path = args[1];
    fill_ctx(&meta);

    if (fd < 0 || !user_path || !should_watch_uid(meta.uid))
        return;

    path = copy_user_path(user_path);
    if (!path)
        return;

    if (path[0] != '/')
        path = resolve_relative_path(meta, dirfd, path) ?: path;

    slot = hash(meta.tgid, fd) & 0x3FF;
    g_fd_map[slot].tgid = meta.tgid;
    g_fd_map[slot].fd = fd;
    snprintf(g_fd_map[slot].path, 256, "%s", path);
}

bool fd_get(tgid, fd, out_path) {
    slot = hash(tgid, fd) & 0x3FF;
    if (g_fd_map[slot].tgid != tgid)
        return false;
    if (g_fd_map[slot].fd != fd)
        return false;
    snprintf(out_path, 256, "%s", g_fd_map[slot].path);
    return true;
}

void before_close_wrapper(ctx) {
    fill_ctx(&meta);
    fd = get_close_fd(ctx);
    slot = hash(meta.tgid, abs(fd)) & 0x3FF;
    if (g_fd_map[slot].tgid == meta.tgid && g_fd_map[slot].fd == fd)
        clear_slot(slot);
}
```

实现要点：

- open 成功后才建立映射，因此失败的 open 不会污染 fd map。
- 读取端不是全表扫描，而是定点回取固定槽。
- close 使用 before hook，避免 fd 关闭后元信息不可恢复。

### 31.6 `after_newfstatat_common`

```c
void after_newfstatat_common(ctx) {
    if (ret_from_ctx(ctx) < 0)
        return;

    fill_ctx(&meta);
    if (!should_watch_uid(meta.uid))
        return;

    args = get_stat_args(ctx);
    pathname = copy_user_path(args.pathname);
    if (!pathname)
        return;

    resolved = pathname[0] == '/' ? pathname : resolve_relative_path(meta, args.dirfd, pathname);
    if (!is_stat_spoof_path(resolved))
        return;

    statbuf = copy_user_stat(args.statbuf);
    if (!statbuf)
        return;

    statbuf->st_size = 0x20000;
    copy_back_stat(args.statbuf, statbuf);

    if (g_log_events)
        printk("[FPS] ... stat size=131072 mtime=preserved ctime=preserved");
}
```

实现要点：

- 该路径只服务 property 类文件。
- 它不伪造整个 `struct stat`，而是重点把 `st_size` 改到 `0x20000`，为后续 mmap 扫描提供空间预期。

### 31.7 `after_uname_wrapper`

```c
void after_uname_wrapper(ctx) {
    if (ret_from_ctx(ctx) < 0)
        return;

    fill_ctx(&meta);
    if (!should_watch_uid(meta.uid))
        return;

    if (g_profile == 3)
        return; // stealth 默认不改 uname
    if ((g_profile == 4 || g_profile == 5) && !g_uname_lite)
        return;

    uts = copy_user_utsname();
    if (!uts)
        return;

    uts.sysname = "Linux";
    uts.nodename = "localhost";
    uts.machine = "aarch64";

    switch (g_profile) {
    case 1:
        uts.release = "23.6.0";
        uts.version = "Darwin Kernel Version 23.6.0: ...";
        break;
    case 2:
        uts.release = "5.10.168-android13-11-gki";
        uts.version = "#1 SMP PREEMPT Thu Nov 16 08:42:11 UTC 2023";
        break;
    case 4:
    case 5:
        slot = current_session_slot();
        uts.release = slot.release;
        uts.version = slot.version;
        break;
    default:
        uts.release = "5.10.168-android12-9-gki";
        uts.version = "#1 SMP PREEMPT Fri Sep 15 10:18:22 UTC 2023";
        break;
    }

    copy_back_utsname(uts);
}
```

实现要点：

- `stealth` profile 本身直接跳过。
- `stealth_apple/qcom` 只有在 `g_uname_lite=1` 时才使用 slot 池的 kernel release/version。

### 31.8 `after_read_common`

```c
void after_read_common(op_name, fd, ctx, user_buf, read_len) {
    if (fd < 0 || !user_buf || read_len <= 0)
        return;

    if (!should_watch_uid(ctx.uid))
        return;

    if (!fd_get(ctx.tgid, fd, path))
        return;
    if (!is_target_path(path))
        return;

    orig = copy_from_user_limited(user_buf, min(read_len, 767));
    hash = fnv_like_hash(ctx.uid, ctx.tgid, path);
    slot = maybe_pick_stealth_slot();

    if (path == "/proc/sys/kernel/random/boot_id" && g_bootid_lite && is_stealth_profile())
        spoof = build_dynamic_boot_id(orig);
    else if (path == "/proc/cpuinfo")
        spoof = build_cpuinfo(g_profile, slot);
    else if (path == "/proc/meminfo")
        spoof = build_meminfo(g_profile, hash);
    else if (path == "/proc/version")
        spoof = build_proc_version(g_profile, slot);
    else if (path is build.prop or property text file)
        spoof = build_prop_text(g_profile, slot);
    else if (path is deviceid path)
        spoof = build_dynamic_imei_or_fallback();
    else if (path is serial path)
        spoof = build_dynamic_serial_or_fallback();
    else if (path is cpufreq path)
        spoof = build_cpufreq_value(g_profile, cpu_index, hash);
    else if (path is thermal path)
        spoof = build_thermal_value(g_profile, hash);
    else if (path is refresh path)
        spoof = build_refresh_value();
    else if (path is selinux context path)
        spoof = build_selinux_context(g_profile);
    else
        return;

    compat_copy_to_user(user_buf, spoof.data, spoof.len);
    if (g_log_events)
        printk("[FPS] seq=%lu stage=spoof ...");
}
```

实现要点：

- 该函数是“按路径分发”的文本伪造中心。
- stealth profile 下的 meminfo / cpufreq / thermal 会叠加小幅 hash 扰动，不是完全固定字符串。
- build.prop 文本路径与 property area mmap 路径是两条并行分支，不应混为一谈。

### 31.9 `refresh_identity_session` / `current_session_slot` / `refresh_dynamic_values`

```c
void refresh_identity_session(void) {
    pid = raw_syscall0(178);
    tgid = raw_syscall0(172);
    if (pid <= 0 || tgid <= 0 || pid != tgid)
        return;

    comm = current_task_comm();
    if (!comm || comm[0] == 0 || comm[0] == ':' || strcmp(comm, "main") == 0 || strcmp(comm, "-") == 0)
        return;

    if (tgid != g_identity_tgid) {
        g_identity_tgid = tgid;
        g_identity_session++;
    }
}

int current_session_slot(void) {
    slot = g_identity_session % 3;
    if (slot == g_identity_last_slot)
        slot = (slot + 1) % 3;
    cache_slot_binding(slot);
    return slot;
}

void refresh_dynamic_values(void) {
    if (g_dynamic_value_session == g_identity_session && imei_not_empty() && serial_not_empty())
        return;

    seed = mix(131 * g_focus_uid, g_identity_session, 0x51F15E);
    imei = "35" + generate_12_digits(seed);
    imei += luhn_checksum(imei);

    serial = generate_12_chars_from_alphabet(seed);

    g_dynamic_value_session = g_identity_session;
}
```

实现要点：

- `g_identity_session` 的推进粒度接近“新进程主线程会话”。
- slot 轮换目标不是完全随机，而是“同 session 稳定、相邻 session 尽量不同”。
- IMEI 与 serial 以 session 为缓存边界，因此同一 session 内保持一致。

### 31.10 `build_dynamic_boot_id`

```c
string build_dynamic_boot_id(real_value_or_null) {
    if (real_value_or_null && *real_value_or_null) {
        if (!g_boot_real_id_valid) {
            g_boot_real_id = real_value_or_null;
            g_boot_real_id_valid = 1;
        }
        g_boot_read_count++;
        if (g_boot_read_count <= 1)
            return g_boot_real_id;
        base = g_boot_real_id;
    } else {
        g_boot_read_count++;
        base = g_boot_real_id_valid ? g_boot_real_id : "8f3c7d22-6a18-4fe8-9a5b-b5d21d8c4e71\n";
        if (g_boot_read_count <= 1)
            return base;
    }

    trim_trailing_newline(base);
    base[last_char] = "0123456789abcd"[min(g_boot_read_count, 15)];
    append_newline(base);
    return base;
}
```

实现要点：

- 第一次尽量保留真实 boot id 或 fallback 原值。
- 从第二次开始只改最后一个十六进制字符，制造“轻微变化但整体看似真实”的效果。

### 31.11 `after_mmap_common`

```c
void after_mmap_common(ctx) {
    mmap_addr = ret_from_ctx(ctx);
    if (mmap_addr < 0)
        return;

    fill_ctx(&meta);
    if (!should_watch_uid(meta.uid))
        return;

    args = get_mmap_args(ctx);
    if (!fd_get(meta.tgid, args.fd, path))
        return;
    if (!is_target_path(path) && !is_stat_spoof_path(path))
        return;

    scan_len = min(args.len, 0x20000);
    if (!copy_mmap_to_scan_buf(mmap_addr, scan_len)) {
        maybe_log_copy_failure();
        return;
    }

    allowed_mask = classify_property_file(path);
    pending_key_type = NONE;
    key_window = 0;
    sanitized = 0;

    for each printable_ascii_run in scan_buf {
        token = normalize(run);

        if (pending_key_type == NONE) {
            key_type = classify_property_key(token);
            if (key_type && allowed_mask_allows(key_type)) {
                pending_key_type = key_type;
                key_window = 3;
            }
            continue;
        }

        if (key_window == 0) {
            pending_key_type = NONE;
            continue;
        }

        replacement = build_replacement_for_type(pending_key_type, g_profile, slot, dynamic_values);
        if (replacement && looks_like_value(run)) {
            zero_fill(run);
            copy_truncated(run, replacement);
            sanitized++;
            pending_key_type = NONE;
            key_window = 0;
        } else {
            key_window--;
        }
    }

    if (sanitized > 0)
        compat_copy_to_user(mmap_addr, g_mmap_scan_buf, scan_len);

    if (g_log_events)
        printk("[FPS] seq=%lu stage=mmap ... sanitized=%d ...", sanitized);
}
```

实现要点：

- 该函数不是理解 Android property 二进制结构，而是把映射区当作“可打印字符串集合”去扫。
- 一个 key 只在后续有限窗口内寻找 value，因此它依赖 key/value 在局部区域内相邻。
- 替换是原地截断覆盖，不会扩展 mmap 内容长度。

## 32. 代码实现逻辑与各章节的关系

为避免阅读时把不同机制混在一起，可以按下面的“实现层次”理解：

1. `kpm_init` / `kpm_exit`：模块生命周期。
2. `kpm_ctl0`：运行期配置入口。
3. `should_watch_uid`：总闸门。
4. `after_open_common` / `fd_get` / `before_close_wrapper`：fd-path 恢复层。
5. `after_read_common` / `after_uname_wrapper` / `after_newfstatat_common`：基于 syscall 返回值的直接改写层。
6. `after_mmap_common`：property area 的二次改写层。
7. `refresh_identity_session` / `current_session_slot` / `refresh_dynamic_values` / `build_dynamic_boot_id`：动态身份生成层。

这个分层对应了该样本的真实执行顺序：

- 没有 UID 命中，就不会进入后续任何伪造分支。
- 没有 fd-path 恢复，read/mmap 侧大多无法知道自己在改什么文件。
- 没有 identity session / slot / dynamic value，stealth 系列 profile 就只剩静态 fallback，而不能形成“会话一致、跨会话轮换”的身份。 

## 33. 各 profile 行为概览

### 31.1 android

典型特征：

```text
Hardware: MT6895
fingerprint: android/MT6895/device:13/TP1A.240109.001/240109:user/release-keys
release: 5.10.168-android12-9-gki
```

### 31.2 apple

典型特征：

```text
Hardware: Apple A17 Pro
Darwin Kernel Version 23.6.0
boot_id: 00000000-0000-4000-8000-APPLEFAKE2026
```

### 31.3 hybrid

典型特征：

```text
release: 5.10.168-android13-11-gki
boot_id: 4c9db1f8-3f23-4cb0-99d1-6d9a1e2f7714
```

### 31.4 stealth

典型特征：

- 不强改 `uname`
- 使用动态扰动 meminfo / cpufreq / 温度
- 更偏轻度伪造

### 31.5 stealth_apple

典型特征：

- 使用 3 组 Apple-like slot
- 按会话轮换
- 使用 applelite 系列 fingerprint 和 kernel version

### 31.6 stealth_qcom

当前样本中，虽然命名为 qcom，但核心身份数据池内容与 stealth_apple 相同，因此 model/device/product/fingerprint/kernel release 等字段并不体现明确 Qualcomm 风格身份。它在 cpufreq 分簇、thermal 基准和 qcom property 路径覆盖上仍有 Qualcomm 风格逻辑，因此更准确的判断是：该 profile 的框架与部分行为像 qcom，但身份数据池复用了 Apple-like slot，可能是占位、未完成替换，或有意复用。

## 34. mmap property 替换矩阵

| 类别 | 识别方式 | 替换值 |
|---|---|---|
| fingerprint | `fingerprint` / value 含 `/` 与 `:` | `android/...` 或 stealth slot fingerprint |
| IMEI / deviceid | `imei` / `deviceid` | 动态 IMEI，fallback `356789012345678` |
| serial | `serial` / `sno` | 动态 serial，fallback `A1B2C3D4E5F6` |
| model | `.model` / `product.model` | `MT6895` 或 `Phone16,2/16,3/17,1` |
| device | `.device` / `product.device` | `k69v1_64` 或 `T8150/T8151/T8160` |
| product | `.product` / `product.name` | `mtk_global` 或 `applelite_*` |
| platform | `variant` / `board.platform` | `mt6895` 或 `t8150/t8151/t8160` |
| manufacturer | `manufacturer` | `MediaTek` 或 `Apple` |
| bootloader | `bootloader` | `iBoot-11881.41.5` |
| boot reason | `bootreason` / `boot_reason` | `reboot,hard_reset` |

## 35. 审计日志与证据

在 `g_mmap_audit=1` 时，`after_mmap_common` 还会构造审计摘要，例如：

```text
sample=...
sanitized=...
after=...
raw=...
evidence=scan_copy_failed
```

这些信息可用于动态验证实际改写是否发生。

## 36. 日志字典

| 日志 | 含义 |
|---|---|
| `[FPS] init reject stage=time_gate` | 初始化因时间锁被拒绝 |
| `[FPS] init done hooks_ok=...` | 初始化与 hook 注册成功 |
| `[FPS] hook_fail name=...` | 某个 syscall hook 注册失败 |
| `[FPS] ctl0 args=...` | 控制接口被调用 |
| `[FPS] seq=... stage=spoof` | read/uname/stat 伪造命中 |
| `[FPS] seq=... stage=mmap` | mmap 扫描/改写命中 |
| `[FPS] seq=... stage=time_expire` | 运行期时间锁过期，后续停止伪造 |

## 37. 风险与稳定性评估

### 35.1 高权限风险

该模块位于内核层，任何边界处理错误都可能造成系统不稳定。

### 35.2 ABI 依赖强

该模块依赖：

- syscall wrapper 布局
- task_struct 偏移
- `copy_from_user` / `copy_to_user`
- compat syscall 号
- KPM 框架导出接口

### 35.3 时间锁导致行为不稳定

即使安装成功，也可能在运行期因时间过期停止生效。

### 35.4 数据池异常

`stealth_qcom` 与 `stealth_apple` 数据池相同，是当前样本的一个异常特征。

### 35.5 默认状态不生效

默认 `focus_uid_set=0`，所以不能仅凭 `init done` 判断已经在伪造实际数据。

## 38. IoC 与可识别特征

### 36.1 静态字符串

```text
[FPS] init done
[FPS] hook_fail
[FPS] init reject stage=time_gate
[FPS] seq=%lu stage=spoof
[FPS] seq=%lu stage=mmap
[FPS] seq=%lu stage=time_expire
profile=apple
profile=stealth_apple
profile=stealth_qcom
applelite
qcomlite
APPLEFAKE2026
iBoot-11881.41.5
Phone16,2
Phone16,3
Phone17,1
applelite_global
applelite_plus
applelite_pro
```

### 36.2 路径特征

```text
/proc/cpuinfo
/proc/meminfo
/proc/version
/proc/sys/kernel/random/boot_id
/proc/self/attr/prev
/proc/thread-self/attr/current
/sys/fs/selinux/context
/cpufreq/cpuinfo_max_freq
/cpufreq/cpuinfo_min_freq
/cpufreq/scaling_cur_freq
/thermal_zone
```

### 36.3 伪造值特征

```text
android/MT6895/device:13/TP1A.240109.001/240109:user/release-keys
apple/T8150/applelite:13/TP1A.240109.001/240109:user/release-keys
apple/T8151/applelite_plus:13/TP1A.240209.001/240209:user/release-keys
apple/T8160/applelite_pro:14/UP1A.250108.001/250108:user/release-keys
356789012345678
A1B2C3D4E5F6
reboot,hard_reset
u:r:untrusted_app:s0:c123,c256,c512,c768
u:r:untrusted_app:s0:c145,c256,c512,c768
```

## 39. 最终判断

该样本的真实目标，是通过内核层 syscall hook 与 property 映射改写，为指定 UID 的 App/SDK/风控逻辑构造一套伪造设备身份。

它不是简单的“改字符串”模块，而是一套多层数据面欺骗逻辑，覆盖：

- `/proc` 文件读取
- `uname`
- `stat`
- `mmap`
- Android property 文本扫描与原地覆盖
- 动态身份与会话轮换

## 40. 当前设备上的最终状态结论

结合 IDA 分析与设备侧日志，可以得出该次日志采集时刻的状态：

1. 模块已经成功初始化。
2. 15 个 hook 已全部注册成功。
3. 当时 profile 为 `android`。
4. 当时并未设置目标 UID。
5. 因此该时刻 hook 在内核中已挂载，但实际伪造逻辑大概率尚未命中。
6. 若设置目标 UID 并在有效时间窗口内运行目标进程，模块才会开始输出 `stage=spoof` 或 `stage=mmap` 日志并实际改写结果。
7. 若运行期时间已经超过 `1776654947`，即使此前初始化成功，`should_watch_uid()` 也会关闭伪造路径。

## 41. 可直接引用的一段总结

```text
该样本为 Android ARM64 内核侧 KPM 模块，使用 15 个 syscall hook 拦截 open/read/pread64/newfstatat/mmap/uname/close 及其 compat 版本，建立 fd-path 映射并在 read 与 mmap 返回路径中改写系统信息。其目标是对指定 UID 的用户态进程伪造设备身份，包括 /proc/cpuinfo、/proc/meminfo、/proc/version、boot_id、SELinux context、CPU 频率、温度、刷新率，以及 Android property 中的 fingerprint、IMEI、serial、model、device、product、platform、manufacturer、bootloader、boot reason 等字段。模块支持 android、apple、hybrid、stealth、stealth_apple、stealth_qcom 多种 profile，并通过 identity session 机制实现 3 组身份轮换和动态 IMEI/serial 生成。样本包含双层时间锁：初始化仅允许在 2026-04-14 至 2026-04-20 UTC 窗口内完成，运行期一旦当前时间超过上限则停止伪造；若取时符号解析失败，初始化分支仍可能继续注册 hook。当前样本中，hook 注册成功不代表伪造已生效；实际伪造还要求 g_enable=1、g_focus_uid_set=1 且 current_uid==g_focus_uid。静态证据还表明 stealth_qcom 的框架与部分路径覆盖偏向 qcom，但其身份数据池复用了 stealth_apple 的 Apple-like slot。
```

## 42. 反编译证据索引

以下地址来自当前 IDA Pro MCP 会话中加载的 `动态伪4-20.kpm`，用于把结论和具体实现位置对应起来。

| 逻辑 | 函数 | 地址 | 关键证据 |
|---|---|---:|---|
| 初始化 | `kpm_init` | `0x12e0` | 重置全局状态、检查时间窗、遍历 hook 表、调用 `fp_wrap_syscalln` |
| 默认状态 | `reset_state` | `0x0d70` | 设置 `g_enable/log/audit/profile/focus_uid` 等默认值 |
| UID 闸门 | `should_watch_uid` | `0x0ea0` | 时间锁、总开关、目标 UID 三层判断 |
| 控制接口 | `kpm_ctl0` | `0x2c84` | 解析 `enable/log/profile/uid/*lite`，返回当前配置 |
| 路径命中 | `is_target_path` | `0x0080` | 精确路径和子串路径匹配 |
| property mmap/stat 命中 | `is_stat_spoof_path` | `0x0464` | `/dev/__properties__/u:object_r:*_prop:s0` 白名单 |
| property key 分类 | `classify_property_key` | `0x0a8c` | 把 key 归类为 fingerprint/IMEI/serial/model 等 |
| 身份会话刷新 | `refresh_identity_session.part.0` | `0x11a0` | 按主线程 TGID 推进 `g_identity_session` |
| boot_id 动态构造 | `build_dynamic_boot_id.part.0.constprop.0` | `0x1580` | 缓存真实 boot id，并按读取次数改最后一位 |
| IMEI/serial 动态生成 | `refresh_dynamic_values` | `0x1fec` | 基于 UID/session/seed 生成 IMEI 与 serial |
| stealth slot 选择 | `current_session_slot.part.0.constprop.0` | `0x21a0` | 3 slot 轮换与同会话稳定 |
| 上下文采集 | `fill_ctx.part.0` | `0x2460` | 采集 uid/pid/tgid/comm |
| stat 改写 | `after_newfstatat_common` | `0x348c` | 将 property 文件 `st_size` 改为 `0x20000` |
| uname 改写 | `after_uname_wrapper` | `0x3680` | 改写 `struct utsname` 390 字节 |
| read/pread 改写 | `after_read_common` | `0x39e8` | 生成并回写 `/proc`/sysfs/property 文本 |
| mmap 改写 | `after_mmap_common` | `0x5400` | 扫描 property 映射区并原地替换 |

## 43. syscall hook 调用约定与 wrapper 适配

模块对 KPM syscall hook 的调用上下文做了两种布局兼容：

1. syscall 返回值位于 hook 上下文偏移 `+80`。
2. syscall 参数区通常从上下文偏移 `+88` 读取。
3. 若 `has_syscall_wrapper != 0`，则 `+88` 位置不是参数区本身，而是一个指向 wrapper 参数区的指针。

这一点在多个 after hook 中反复出现：

```c
if (has_syscall_wrapper)
    args = *(_QWORD *)(ctx + 88);
else
    args = ctx + 88;
```

因此该模块不是只针对一种固定 KPM ABI 编译，而是尝试兼容带 syscall wrapper 和不带 syscall wrapper 的两类布局。

### 41.1 after hook 的通用执行模型

大多数 after hook 的模型相同：

1. 检查 syscall 返回值是否为非负。
2. 调用 `fill_ctx.part.0()` 采集当前上下文。
3. 调用 `should_watch_uid(uid)` 判断是否需要对当前调用者生效。
4. 从参数区或 fd map 中恢复 path。
5. 判断 path 是否命中目标。
6. 从用户态 buffer/映射区复制原始数据。
7. 构造伪造数据。
8. 使用 `compat_copy_to_user()` 写回用户态。
9. 如 `g_log_events=1`，打印 `[FPS] seq=...` 审计日志。

### 41.2 before hook 的用途

`close` 使用 before hook，不是 after hook。原因是 fd 关闭后再查询 fd-path 映射容易失效，因此模块在 close 真正执行前清理 `g_fd_map` 中的对应项。

## 44. UID 闸门的精确语义

`should_watch_uid @ 0xea0` 是所有伪造路径的核心闸门。反编译可还原为：

```c
if (!g_time_lock_loaded || *(uint64_t *)&g_time_lock_expired)
    return false;

now = fps_now_seconds();
if (now > 1776654947) {
    g_time_lock_expired = 1;
    if (g_log_events)
        printk("[FPS] seq=%lu stage=time_expire now=%lld start=%lld end=%lld\n", ...);
    return false;
}

if (!g_enable || !g_focus_uid_set)
    return false;

return uid == g_focus_uid;
```

这里有一个细节：`*(uint64_t *)&g_time_lock_expired` 一次性覆盖了相邻的 `g_time_lock_expired` 与 `g_time_lock_rejected` 状态。也就是说，只要运行期过期或初始化拒绝标志任一非零，闸门都会关闭。

### 42.1 `init done` 与实际生效的差异

`kpm_init` 只负责注册 hook。真正执行伪造还必须满足：

```text
g_time_lock_loaded = 1
g_time_lock_expired = 0
g_time_lock_rejected = 0
g_enable = 1
g_focus_uid_set = 1
current_uid() == g_focus_uid
```

因此当前日志中的：

```text
focus_uid_set=0
```

是判断“尚未实际对目标生效”的关键证据。

## 45. `kpm_ctl0` 控制接口细节

`kpm_ctl0 @ 0x2c84` 的输入是一个参数字符串，输出是状态字符串。该函数不是严格的 key-value parser，而是大量使用 `strstr()` 做子串匹配，因此参数之间存在覆盖顺序。

### 43.1 解析顺序

控制接口的主要顺序如下：

1. 如果参数为空，直接返回当前状态。
2. 如果参数包含 `clear`，调用 `reset_state()`。
3. 解析布尔参数：
   - `log=`
   - `enable=`
   - `uname_lite=`
   - `bootid_lite=`
   - `mmap_audit=`
4. 如果包含短命令，则强制开启对应 lite 开关：
   - `uname-lite` / `unamelite`
   - `bootid-lite` / `bootidlite`
5. 依次匹配 profile：
   - `profile=apple` / `apple`
   - `profile=hybrid` / `hybrid`
   - `profile=stealth` / `stealth`
   - `profile=stealth_apple` / `stealth_apple` / `applelite`
   - `profile=stealth_qcom` / `stealth_qcom` / `qcomlite`
   - `profile=android` / `android`
6. 解析 `uid=` 后面的十进制数字。
7. 如果包含 `uid=off`，清空目标 UID。
8. 生成 `ok enable=...` 状态字符串并可复制到调用者 buffer。
9. 如开启日志，打印：

```text
[FPS] ctl0 args=%s -> %s
```

### 43.2 profile 覆盖顺序的含义

因为该函数使用子串匹配，所以：

- `profile=stealth_apple` 会先命中 `stealth`，临时设置为 3，随后再命中 `stealth_apple`，最终为 4。
- `profile=stealth_qcom` 同理最终为 5。
- 如果同一参数串里同时出现 `android` 和其它 profile，后面的 `android` 检查会把 profile 覆盖回 0。

这说明控制接口对“组合参数字符串”的解析并不严格，分析动态行为时应以最终返回的 `profile=%s` 为准。

### 43.3 UID 解析限制

`uid=` 只解析紧跟其后的十进制数字：

```c
while (*p >= '0' && *p <= '9')
    uid = uid * 10 + (*p - '0');
```

因此：

- `uid=10123` 会设置 `g_focus_uid=10123`、`g_focus_uid_set=1`。
- `uid=off` 不会解析出数字，随后由 `uid=off` 分支清空 UID。
- 非数字前缀或空值不会设置目标 UID。

## 46. 路径匹配的完整分层

模块不是对所有读操作生效，而是分两层路径白名单。

### 44.1 `is_target_path`：read/pread/uname/sysfs 类目标

`is_target_path @ 0x80` 命中的路径包括：

| 类型 | 匹配方式 | 目标 |
|---|---|---|
| proc 基础信息 | 精确匹配 | `/proc/cpuinfo`、`/proc/meminfo`、`/proc/version` |
| devinfo | 精确匹配 | `/proc/device-tree/chosen/atag,devinfo` |
| boot id | 精确匹配 | `/proc/sys/kernel/random/boot_id` |
| SELinux attr | 精确匹配 | `/proc/self/attr/prev`、`/proc/thread-self/attr/current` |
| build.prop 文本 | 精确匹配 | `/system/build.prop`、`/vendor/build.prop`、`/product/build.prop`、`/odm/build.prop`、`/system_ext/build.prop` |
| Android property 文件 | 精确匹配 | 多个 `/dev/__properties__/u:object_r:*_prop:s0` |
| CPU online | 精确匹配 | `/sys/devices/system/cpu/online`、`present`、`possible` |
| framebuffer | 精确匹配 | `/sys/class/graphics/fb0/modes`、`/sys/class/graphics/fb0/mode` |
| cpufreq | 子串匹配 | `/cpufreq/cpuinfo_max_freq`、`cpuinfo_min_freq`、`scaling_cur_freq` |
| thermal | 子串匹配 | `/thermal_zone` |
| refresh | 子串匹配 | `refresh_rate`、`peak_refresh_rate`、`min_refresh_rate`、`/fps`、`/dfps`、`/drm/` + `/mode` |
| SELinux context | 子串匹配 | `/sys/fs/selinux/context` |

### 44.2 `is_stat_spoof_path`：property mmap/stat 类目标

`is_stat_spoof_path @ 0x464` 专门覆盖 property 文件，包含：

```text
build_prop
build_attestation_prop
build_bootimage_prop
build_odm_prop
bootloader_boot_reason_prop
last_boot_reason_prop
bootloader_prop
fingerprint_prop
serialno_prop
sno_prop
vendor_sno_prop
deviceid_prop
miui_deviceid_prop
miui_sno_prop
vendor_deviceid_prop
cpu_variant_prop
soc_prop
vendor_mtk_soc_prop
vendor_qcom_soc_prop
vendor_soc_prop
```

这解释了为什么模块同时 hook `newfstatat` 和 `mmap`：property 区域常以文件形式被 stat/mmap，而不是普通 read。

## 47. fd-path 映射机制补充

`read/pread64/mmap` 的 syscall 参数只有 fd，没有原始路径。模块通过 `openat/openat2` after hook 建立 fd 到 path 的缓存，再由后续 read/mmap 使用。

### 45.1 映射表结构

`g_fd_map @ 0x29790`：

```c
struct fd_path_entry {
    int tgid;
    int fd;
    char path[256];
}; // size = 264
```

总项数为 1024，占用约 `1024 * 264 = 270336` 字节。

### 45.2 open 后写入

`after_open_common` 的核心行为：

1. syscall 返回值必须为合法 fd。
2. 从用户态复制 path 字符串。
3. 如果 path 是相对路径，尝试结合 dirfd 解析。
4. 记录当前 tgid、fd、path。

### 45.3 close 前清理

`before_close_wrapper` 在 close 执行前按 tgid/fd 清理映射，避免 fd 被复用后旧路径污染后续判断。

### 45.4 路径追踪失败的影响

如果 fd map 不能恢复路径，`after_read_common` 和 `after_mmap_common` 会直接返回，不会尝试盲目改写。这使得伪造行为高度依赖 open/openat2 hook 是否先命中。

## 48. read/pread64 伪造路径细节

`after_read_common @ 0x39e8` 同时服务 `read` 与 `pread64`。入口参数中的 `a2` 是 fd，`a4` 是用户态 buffer，`a5` 是读取长度或返回长度。

### 46.1 前置条件

该函数开头的过滤条件为：

```text
fd >= 0
buffer != NULL
read_size > 0
should_watch_uid(ctx.uid) == true
fd map 能解析 path
is_target_path(path) == true
```

随后它最多复制 767 字节原始用户态内容到临时缓冲，用于 boot_id lite、审计摘要或某些动态生成逻辑。

### 46.2 输出长度控制

模块先按目标 path 构造 `v59`，再调用：

```c
compat_copy_to_user(user_buf, spoof_text, spoof_len);
```

写回长度由 `write_text_result()` 或 `snprintf()` 结果控制，通常不会超过调用者原始读取长度 `a5` 的裁剪值。

### 46.3 路径哈希扰动

函数会计算一个类似 FNV 的路径/上下文 hash：

```c
hash = 16777619 * ((16777619 * (tgid ^ 0x811C9DC5)) ^ uid);
for each char in path:
    hash = 16777619 * (char ^ hash);
```

该 hash 被用于 stealth 类 profile 的 meminfo、thermal、cpufreq 小范围扰动，使同一类输出不完全固定。

## 49. `/proc/device-tree/chosen/atag,devinfo` 行为

该路径在 `is_target_path` 与 `after_read_common` 中被单独处理。

- 对 `stealth_apple` / `stealth_qcom`，返回 slot 数据中的：

```text
platform=<slot[5]>
soc=<slot[8]>
board_id=<slot[9]>
```

- 对非 stealth slot profile，通常不返回伪造数据。

该路径用于补充 SoC/platform/board 层面的设备身份，而不仅是 Android property 层面的字段。

## 50. CPU online/present/possible 伪造

模块还覆盖：

```text
/sys/devices/system/cpu/online
/sys/devices/system/cpu/present
/sys/devices/system/cpu/possible
```

行为：

| profile | 返回 |
|---|---|
| `android` | `0-7` |
| `apple` | `0-7` |
| `hybrid` | `0-6` |
| `stealth` / `stealth_apple` / `stealth_qcom` | 不强改，直接返回 |

这说明 stealth 类不仅改变具体频率，也会避免强行改 CPU online 拓扑，降低与真实内核调度拓扑冲突的概率。

## 51. cpufreq 三档 profile 细节

`after_read_common` 会从路径中解析 `/cpuX/` 的 X，并按 CPU 编号分簇。

| profile | 分簇规则 | max freq | min freq | cur freq |
|---|---|---:|---:|---:|
| android | `cpu0-3` 小核，`cpu4+` 大核 | 2000000 / 2800000 | 500000 / 650000 | 1450000 / 2200000 |
| apple | `cpu0-3` 小核，`cpu4+` 大核 | 3780000 / 4040000 | 900000 / 1100000 | 2650000 / 3320000 |
| hybrid | `cpu0-3` 小核，`cpu4+` 大核 | 1840000 / 3050000 | 400000 / 575000 | 1325000 / 2480000 |
| stealth | `cpu0-3` 小核，`cpu4+` 大核 | 1950000 / 2750000 | 475000 / 600000 | 1380000 / 2140000 |
| stealth_apple | `cpu0-3` 小核，`cpu4+` 大核 | 1980000 / 2550000 | 520000 / 680000 | 1120000 / 1450000 |
| stealth_qcom | `cpu0-1` 小核，`cpu2-4` 中核，`cpu5+` 大核 | 2100000 / 3200000 / 3880000 | 560000 / 720000 / 840000 | 1160000 / 1760000 / 2140000 |

对 `stealth*` profile，模块还叠加 hash 扰动：

- `cpuinfo_max_freq` 和 `scaling_cur_freq`：`±24000` 范围，步长 12000。
- `cpuinfo_min_freq`：`±8000` 范围，步长 4000。

## 52. `uname` 改写细节

`after_uname_wrapper @ 0x3680` 针对 `struct utsname` 执行原地覆盖。

### 50.1 结构大小

函数从用户态读取并写回 390 字节：

```text
6 * 65 = 390
```

对应 Linux `struct utsname` 中多个 65 字节字段。

### 50.2 写入字段

模块写入：

```text
sysname  = Linux
nodename = localhost
release  = profile-specific
version  = profile-specific
machine  = aarch64
```

### 50.3 profile 条件

`uname` 的特殊条件如下：

| profile | 默认是否改写 uname | 说明 |
|---|---|---|
| android | 是 | release/version 为 Android 12 GKI 风格 |
| apple | 是 | release 为 `23.6.0`，version 为 Darwin 字符串 |
| hybrid | 是 | release/version 为 Android 13 GKI 风格 |
| stealth | 否 | 函数直接跳过 |
| stealth_apple | 取决于 `g_uname_lite` | `g_uname_lite=1` 时使用 slot kernel release/version |
| stealth_qcom | 取决于 `g_uname_lite` | `g_uname_lite=1` 时使用 slot kernel release/version |

这解释了控制接口中 `uname_lite` / `uname-lite` 的意义：它只让 stealth slot profile 在 uname 层面也暴露伪造 kernel 信息。

## 53. boot_id lite 机制

`build_dynamic_boot_id.part.0.constprop.0 @ 0x1580` 用于 stealth 类 profile 的 boot id 轻量伪造。

### 51.1 真实 boot id 缓存

如果调用时传入原始 boot id 内容，函数会：

1. 把原始值保存到 `g_boot_real_id`。
2. 设置 `g_boot_real_id_valid=1`。
3. 增加 `g_boot_read_count`。

第一次读取时倾向返回真实 boot id，后续读取时会修改末尾字符。

### 51.2 无真实值时的 fallback

如果没有可用原始值，fallback 为：

```text
8f3c7d22-6a18-4fe8-9a5b-b5d21d8c4e71
```

### 51.3 末尾字符轮换

函数会去掉末尾换行，然后根据 `g_boot_read_count` 把最后一个字符替换为：

```text
0 1 2 3 4 5 6 7 8 9 a b c d
```

超过 15 次后计数被钳制到 15。替换后再补回换行。

### 51.4 生效条件

在 `after_read_common` 中，动态 boot id 只对以下条件生效：

```text
path == /proc/sys/kernel/random/boot_id
g_bootid_lite == 1
g_profile in {stealth, stealth_apple, stealth_qcom}
```

非 lite 情况下：

| profile | boot_id |
|---|---|
| android | `8f3c7d22-6a18-4fe8-9a5b-b5d21d8c4e71` |
| apple | `00000000-0000-4000-8000-APPLEFAKE2026` |
| hybrid | `4c9db1f8-3f23-4cb0-99d1-6d9a1e2f7714` |
| stealth* | 默认不强改，除非开启 `bootid_lite` |

## 54. 动态 IMEI 生成细节

`refresh_dynamic_values @ 0x1fec` 基于当前 `g_focus_uid` 与 `g_identity_session` 生成动态 IMEI。

### 52.1 缓存条件

如果满足以下任一条件，函数会重新生成：

```text
g_dynamic_value_session != g_identity_session
g_dynamic_imei 为空
g_dynamic_serial 为空
```

生成后设置：

```text
g_dynamic_value_session = g_identity_session
```

因此同一 identity session 内 IMEI/serial 保持稳定，不会每次读取都变化。

### 52.2 IMEI 前缀与长度

函数先写入固定前缀：

```text
35
```

随后生成第 3 到第 14 位数字，再计算第 15 位校验码。最终 IMEI 长度为 15 位。

### 52.3 种子来源

伪随机 seed 由以下项混合：

```text
131 * g_focus_uid
g_identity_session
0x51F15E
```

再经过两轮乘法混淆常量：

```text
2146121005
-2073254261
```

### 52.4 校验码

末位使用 Luhn 风格校验：

- 遍历前 14 位。
- 奇数位置数字乘 2。
- 大于 9 则减 9。
- 求和后计算 `(10 - sum % 10) % 10`。

这使生成值看起来像合法 IMEI，而不是单纯随机数字串。

## 55. 动态 serial 生成细节

动态 serial 与 IMEI 共用同一轮 seed。生成逻辑：

1. 每轮把内部计数加 29。
2. 使用 `v11 = counter + 7` 参与混淆。
3. 从 `alphabet_0` 中取字符。
4. 共生成 12 个字符。
5. 写入 `g_dynamic_serial`，并以 `\0` 结尾。

fallback serial 是：

```text
A1B2C3D4E5F6
```

由于 `refresh_dynamic_values()` 以 session 为缓存边界，serial 与 IMEI 在同一 identity session 内同步稳定。

## 56. identity session 与 slot 轮换细节

### 54.1 session 递增条件

`refresh_identity_session.part.0 @ 0x11a0` 使用 syscall 获取：

```text
pid  = raw_syscall0(178)
tgid = raw_syscall0(172)
```

只有当 `pid == tgid`，也就是当前线程是进程主线程时，才继续处理。随后读取当前 task 的 `comm` 字段，并排除：

```text
main
-
空字符串
以 ':' 开头的 comm
```

当当前 TGID 与 `g_identity_tgid` 不同时：

```text
g_identity_tgid = tgid
g_identity_session++
```

这意味着模块尝试按“新进程主线程会话”而不是按每次读取来推进身份。

### 54.2 slot 选择

`current_session_slot.part.0.constprop.0 @ 0x21a0` 的默认规则是：

```text
slot = g_identity_session % 3
```

但它还维护：

```text
g_identity_slot
g_identity_last_slot
g_identity_slot_session
g_identity_slot_pool_size
g_identity_slot_valid
```

如果当前 session 已经绑定 slot 且池大小仍为 3，则直接复用旧 slot。若新 session 计算出的 slot 与上次 slot 相同，则切到下一个 slot：

```text
slot = (slot + 1) % 3
```

这避免连续两个 session 使用同一身份。

## 57. property key/value 扫描算法

`after_mmap_common @ 0x5400` 是该模块最复杂的逻辑，用于处理 Android property 区域 mmap 后的原地改写。

### 55.1 扫描范围

函数最多扫描：

```text
min(mmap_len, 0x20000)
```

扫描缓冲为：

```text
g_mmap_scan_buf @ 0x9780
```

大小可覆盖 `0x20000 + 1` 字节场景。

### 55.2 扫描单位

扫描器不是解析 Android property 文件格式，而是在映射区里寻找连续可打印 ASCII run：

```text
字符范围：0x20 到 0x7e
```

每个 run 会经过 normalize，再交给 key/value 判断逻辑。

### 55.3 key 后 value 关联窗口

当扫描到一个可识别 key 后，模块把 key 类型保存到 `v82`，并设置一个小窗口：

```text
v88 = 3
```

后续最多在 3 个 printable run 内寻找匹配 value。匹配成功后才改写 value。

这说明它假设 property mmap 中 key 与 value 在局部范围内相邻，而不是全局搜索。

### 55.4 原地替换策略

替换时模块不会扩展 mmap 内容，而是：

1. 计算当前 run 长度。
2. 用 `memset(run, 0, run_len)` 清空原 value。
3. 把伪造值复制进去。
4. 如果伪造值比原 run 长，则截断到原 run 长度。

因此 mmap 改写是“等长容量内覆盖”，不会改变文件或映射区整体布局。

### 55.5 改写计数

每成功替换一次，`v90` 增加。扫描结束后只有 `v90 > 0` 才会：

```c
compat_copy_to_user(mmap_addr, g_mmap_scan_buf, scan_len);
```

否则只记录 sample，不会写回映射区。

## 58. property 分类与适用范围

`classify_property_key @ 0xa8c` 的分类逻辑如下：

| 返回值 | key 命中条件 | 含义 |
|---:|---|---|
| 1 | `fingerprint` | build fingerprint |
| 2 | `imei` / `deviceid` | IMEI / device id |
| 3 | `serial` / `.sno` / `_sno` / `sno` | serial / sno |
| 4 | `.model` / `product.model` | model |
| 5 | `.device` / `product.device` | device |
| 6 | `.product` / `product.name` | product/name |
| 7 | `variant` / `.platform` / `board.platform` / `platform` | platform / variant |
| 8 | `manufacturer` | manufacturer |
| 9 | `bootloader` | bootloader |
| 10 | `bootreason` / `boot_reason` / `boot.reason` / `reason` | boot reason |

### 56.1 property 文件与类别掩码

`after_mmap_common` 会根据当前 property 文件名限制允许改写的类别：

| property 文件类别 | 允许/重点类别 |
|---|---|
| `miui_deviceid_prop` | IMEI/deviceid、serial/model/device/product 等局部类别 |
| `deviceid_prop` | 仅 IMEI/deviceid |
| `serialno_prop` / `sno_prop` | 仅 serial/sno |
| `build_prop` / `build_bootimage_prop` / `build_odm_prop` / `build_attestation_prop` / `fingerprint_prop` | fingerprint/model/device/product/platform/manufacturer 等 |
| `bootloader_prop` | bootloader |
| `boot_reason_prop` | boot reason |
| `soc_prop` / `cpu_variant_prop` | model/platform/manufacturer/fingerprint 相关 |

这避免在错误 property 区域里把不相关 value 误替换。

## 59. mmap 审计摘要结构

当 `g_mmap_audit=1` 时，`after_mmap_common` 会构造 `value=` 字段，典型结构是：

```text
mmap addr=<addr> len=<len> prot=<prot> flags=<flags> fd=<fd> sample=<summary> sanitized=<count> after=<fields> raw=<fields>
```

字段含义：

| 字段 | 含义 |
|---|---|
| `sample=` | mmap 前 512 字节摘要或复制失败原因 |
| `sanitized=` | 成功替换的 value 数量 |
| `after=` | 替换后抽取到的关键字段摘要 |
| `raw=` | 替换前抽取到的关键字段摘要 |
| `evidence=scan_copy_failed` | 第二阶段完整扫描复制失败 |
| `sample=copy_from_user_unavailable` | 无法解析 `copy_from_user` |
| `sample=copy_failed addr=...` | 用户态映射区读取失败 |

对于 build/soc/fingerprint 类 property，`after=` 会优先抽取：

```text
ro.product.model
ro.vendor.product.model
ro.vendor.soc.model
ro.soc.model
ro.product.device
ro.product.name
ro.product.manufacturer
ro.vendor.soc.manufacturer
ro.soc.manufacturer
ro.board.platform
platform
```

因此动态验证时，`stage=mmap` 日志比单纯 `stage=spoof` 更能说明 property 映射区确实被改写。

## 60. `newfstatat` 与 mmap 的配合

`after_newfstatat_common @ 0x348c` 只针对 `is_stat_spoof_path()` 命中的 property 文件。

### 58.1 path 解析

它从 `newfstatat(dirfd, pathname, statbuf, flags)` 的参数中取 pathname：

1. `compat_strncpy_from_user()` 复制用户态 pathname。
2. 如果是绝对路径，直接使用。
3. 如果是相对路径，调用 `build_resolved_path.constprop.0()` 结合 dirfd 解析。
4. 命中 `is_stat_spoof_path()` 后才改写 stat。

### 58.2 stat 改写

函数读取用户态 `struct stat` 136 字节，然后只修改：

```text
st_size = 0x20000
```

并保留：

```text
mtime
ctime
其它字段
```

这与 `after_mmap_common` 的最大扫描长度 `0x20000` 对应，目的很可能是让用户态认为 property 文件足够大，从而 mmap/读取足够的 property 区域。

## 61. read 与 mmap 两条 property 改写路径的区别

| 维度 | read/pread 路径 | mmap 路径 |
|---|---|---|
| 入口函数 | `after_read_common` | `after_mmap_common` |
| 目标 | 普通文件 read 返回内容 | 已 mmap 的 property 区域 |
| 处理方式 | 直接构造完整文本并覆盖用户 buffer | 扫描原映射区 key/value 并原地替换 value |
| 最大处理量 | 通常按 read 长度裁剪，内部临时 768 字节 | 最多 `0x20000` 字节 |
| property 处理 | stealth slot 时可直接生成 build.prop 文本 | 可处理真实 property area 中多个 key/value |
| 是否保持原布局 | 否，返回的是模块构造文本 | 是，尽量在原 value run 内覆盖 |
| 证据日志 | `stage=spoof` | `stage=mmap`，含 `sample/sanitized/after/raw` |

这说明模块不是只靠 `/system/build.prop` 文本欺骗，而是针对 Android 新版属性系统的 mmap 访问路径做了专门适配。

## 62. profile 行为差异补充矩阵

| 能力 | android | apple | hybrid | stealth | stealth_apple | stealth_qcom |
|---|---|---|---|---|---|---|
| `/proc/cpuinfo` | MTK 风格 | Apple A17 Pro | MTK/混合 | 轻扰动/部分保留 | slot 硬件 | slot 硬件 |
| `/proc/meminfo` | 固定 8GB 档 | 固定 6GB 档 | 固定 7GB 档 | hash 扰动 | 12GB 档扰动 | 12GB 档扰动 |
| `/proc/version` | Android 12 GKI | Darwin 字符串 | Android 13 GKI | 默认不改 | slot proc_version | slot proc_version |
| `uname` | 改 | 改 | 改 | 不改 | lite 时改 | lite 时改 |
| boot_id | 固定 Android UUID | APPLEFAKE | 固定 hybrid UUID | lite 时动态 | lite 时动态 | lite 时动态 |
| CPU online | `0-7` | `0-7` | `0-6` | 不改 | 不改 | 不改 |
| cpufreq | 双簇固定 | 双簇高频 | 双簇混合 | 双簇扰动 | 双簇扰动 | 三簇扰动 |
| thermal | 固定 37200 | 固定 31800 | 固定 34600 | 扰动 | 扰动 | 扰动 |
| build/property | MT6895/MediaTek | 多处仍可能回落 MTK，部分 Apple 字段 | 多处仍可能回落 MTK | 轻度 | slot Apple-like | slot 但数据池同 Apple-like |

## 63. stealth_qcom 异常进一步说明

从 `after_read_common` 与 `after_mmap_common` 的逻辑看，`stealth_qcom` 在部分行为上确实有 Qualcomm 风格设计：

- cpufreq 使用三簇规则：小核 `cpu0-1`，中核 `cpu2-4`，大核 `cpu5+`。
- thermal 基准为 `40520`，不同于 `stealth_apple` 的 `41280`。
- 路径命中包含 `vendor_qcom_soc_prop`。

但其 `g_stealth_qcom_pool` 内容与 `g_stealth_apple_pool` 相同，导致 model/device/product/fingerprint/kernel release 等核心身份字段仍表现为 Apple-like：

```text
Phone16,2 / Phone16,3 / Phone17,1
T8150 / T8151 / T8160
applelite_global / applelite_plus / applelite_pro
apple/T815*/...
```

因此 `stealth_qcom` 更像是“框架上准备了 qcom profile，但身份数据池复用了 Apple-like slot”的状态。仅从静态证据看，无法进一步断言这是未完成替换还是刻意复用。

## 64. 静态检测建议

可用于静态识别该样本的特征组合：

### 62.1 强特征字符串

```text
[FPS] init done hooks_ok=%d hooks_total=%d
[FPS] seq=%lu stage=mmap
[FPS] seq=%lu stage=time_expire
APPLEFAKE2026
iBoot-11881.41.5
applelite_global
Phone16,2
ro.vendor.soc.manufacturer
/dev/__properties__/u:object_r:vendor_qcom_soc_prop:s0
```

### 62.2 强特征常量

```text
1776136547
1776654947
0x20000
0x811C9DC5
16777619
0x51F15E
2146121005
-2073254261
```

### 62.3 行为组合

更稳定的检测方式不是单独查某个字符串，而是组合判断：

1. 同时存在 `fp_wrap_syscalln` / `fp_unwrap_syscalln`。
2. 同时 hook `read/pread64/openat/openat2/newfstatat/mmap/close/uname`。
3. 存在 `/dev/__properties__/u:object_r:*_prop:s0` 大量路径。
4. 存在 `stage=mmap`、`sanitized=`、`raw=`、`after=` 审计字符串。
5. 存在 `profile=stealth_apple` / `profile=stealth_qcom` 控制字符串。

## 65. 动态验证建议

在授权测试设备上，建议按以下证据链确认是否真正命中：

1. 查看初始化日志，只能证明 hook 已注册：

```text
[FPS] init done hooks_ok=15 hooks_total=15 ...
```

2. 查看控制接口返回，确认：

```text
enable=1
focus_uid_set=1
focus_uid=<目标 UID>
profile=<预期 profile>
```

3. 运行目标 UID 进程读取以下路径：

```text
/proc/cpuinfo
/proc/meminfo
/proc/version
/proc/sys/kernel/random/boot_id
/sys/devices/system/cpu/online
/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq
```

4. 观察 dmesg 是否出现：

```text
stage=spoof
```

5. 触发 Android property 读取，观察是否出现：

```text
stage=mmap
sanitized=<非零>
after=<字段摘要>
raw=<字段摘要>
```

如果只有 `init done` 而没有 `stage=spoof` / `stage=mmap`，通常说明目标 UID 未设置、时间锁已过期、目标进程 UID 不匹配，或 fd-path 映射未成功命中。

## 66. 关键边界条件

| 条件 | 影响 |
|---|---|
| 当前时间超过 `1776654947` | `g_time_lock_expired=1`，后续所有伪造停止 |
| `focus_uid_set=0` | hook 存在但不会对任何 UID 生效 |
| 目标进程未通过 open/openat2 打开目标路径 | read/mmap 可能无法通过 fd map 找到 path |
| `copy_from_user` 未解析成功 | mmap/read 的原始内容采样和扫描能力受限 |
| property value 原 run 太短 | 伪造值会被截断 |
| `g_mmap_audit=0` | mmap 仍可改写，但日志证据减少 |
| stealth profile 未开启 lite | `uname` 或 boot_id 可能保持真实值 |

## 67. 更精确的最终结论

该 KPM 模块是一套针对 Android 设备指纹采集链路的内核级定向伪造组件。它的核心设计不是“全局替换系统信息”，而是：

1. 先以 syscall hook 覆盖用户态常见采集入口。
2. 再用 fd-path 映射把 fd 还原为路径。
3. 通过 UID 闸门限定只影响指定目标进程。
4. 对 read/pread 返回文本做直接替换。
5. 对 Android property mmap 区域做原地 key/value 替换。
6. 对 stat 结果伪造 property 文件大小以配合 mmap 扫描。
7. 通过 profile、lite 开关、identity session 和 slot 池控制伪造强度与一致性。

从实现复杂度看，它明显面向会主动采集多源设备环境的 App/SDK/风控逻辑，并试图覆盖 `/proc`、sysfs、SELinux context、`uname`、Android property area 等多条信息来源。当前样本的实际生效仍受时间窗和目标 UID 强约束；在 `focus_uid_set=0` 的状态下，hook 注册成功不代表伪造已经命中。

