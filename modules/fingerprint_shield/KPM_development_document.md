# fingerprint_shield KPM 开发文档

## 1. 文档目标

本文是 `fingerprint_shield` KPM 模块的开发设计文档，面向后续实现、维护、重构和测试使用。

本文不按逆向分析视角组织，不描述“样本证据”“反编译结论”或“检测 IoC”，而是从工程实现角度说明：

- 模块目标
- 运行模型
- 控制接口
- 全局状态
- syscall hook 链路
- fd-path 映射
- read / uname / stat / mmap 改写流程
- profile 与身份池设计
- 动态 IMEI / serial / boot_id 生成
- Android property mmap 改写算法
- 日志与测试建议

本文版本明确去除时间校验逻辑：

- 不包含初始化时间窗口。
- 不包含运行期过期锁。
- 不包含 `g_time_lock_loaded` / `g_time_lock_expired` / `g_time_lock_rejected` 这类状态。
- 是否生效仅由总开关、目标 UID、profile 和具体路径命中条件决定。

本文定义的是工程化开发版，目标是实现合理、高效、可维护、可测试的核心功能，不追求逐字复刻旧实现中的遗留控制逻辑。

## 2. 模块定位

`fingerprint_shield` 是一个 Android ARM64 内核侧 KPM 模块，用于在指定 UID 的用户态进程读取系统环境信息时，返回由模块构造的设备身份与系统属性。

模块通过 syscall hook 覆盖常见信息采集入口，包括：

- 文件读取：`read` / `pread64`
- 文件打开：`openat` / `openat2`
- 文件状态：`newfstatat`
- 内存映射：`mmap` / `mmap2`
- 系统信息：`uname`
- fd 生命周期：`close`

模块的核心原则：

1. 只影响明确配置的目标 UID。
2. 不全局改写内核真实状态。
3. 尽量在 syscall 返回到用户态前改写用户态可见结果。
4. read 文本路径和 property mmap 路径分开处理。
5. 同一目标会话内保持身份一致，跨会话可轮换。

## 3. 总体架构

模块分为七层：

```text
+--------------------------------------------------+
| 控制接口层 kpm_ctl0                               |
+--------------------------------------------------+
| 生效闸门层 should_watch_uid                       |
+--------------------------------------------------+
| syscall hook 生命周期层 init / exit                |
+--------------------------------------------------+
| fd-path 跟踪层 openat/openat2/close/fd_get         |
+--------------------------------------------------+
| 直接返回值改写层 read/pread64/uname/newfstatat     |
+--------------------------------------------------+
| mmap property 改写层 mmap/mmap2                    |
+--------------------------------------------------+
| 身份生成层 profile/slot/IMEI/serial/boot_id        |
+--------------------------------------------------+
```

### 3.1 控制接口层

负责运行期配置：

- 是否启用模块
- 是否打印日志
- 目标 UID
- profile 类型
- 是否启用 uname lite
- 是否启用 boot_id lite
- 是否启用 mmap 审计

### 3.2 生效闸门层

所有 hook 回调进入实际改写前，都应调用统一闸门：

```c
static bool should_watch_uid(uid_t uid);
```

该函数只检查：

- `g_enable == 1`
- `g_focus_uid_set == 1`
- `uid == g_focus_uid`

不做任何时间校验。

### 3.3 syscall hook 生命周期层

负责模块加载与卸载：

- `kpm_init()`：重置状态并注册 hook。
- `kpm_exit()`：卸载已成功注册的 hook。

### 3.4 fd-path 跟踪层

`read`、`pread64`、`mmap` 等 syscall 只接收 fd，不直接接收 path。模块需要在 `openat/openat2` 成功后记录 fd 与 path 的关系，并在 `close` 前清理。

### 3.5 直接返回值改写层

覆盖以下路径：

- `/proc/cpuinfo`
- `/proc/meminfo`
- `/proc/version`
- `/proc/device-tree/chosen/atag,devinfo`
- `/proc/sys/kernel/random/boot_id`
- `/proc/self/attr/prev`
- `/proc/thread-self/attr/current`
- `/sys/fs/selinux/context`
- CPU online / present / possible
- CPU cpufreq
- thermal
- 刷新率
- build.prop 文本路径
- property 文件 read 路径

### 3.6 mmap property 改写层

Android property 常通过 mmap 读取，不能只依赖 read 路径。模块需要在 `mmap` 返回用户态前扫描映射区，在原地替换 property value。

### 3.7 身份生成层

负责 profile 输出、动态 IMEI、动态 serial、boot_id lite 和 stealth slot 轮换。

## 4. 全局状态设计

建议状态集中定义在一个区域，避免散落。

```c
static int g_enable;
static int g_log_events;
static int g_mmap_audit;
static int g_profile;
static int g_uname_lite;
static int g_bootid_lite;

static uid_t g_focus_uid;
static int g_focus_uid_set;

static unsigned long g_seq;

static int g_identity_tgid;
static unsigned int g_identity_session;
static int g_identity_slot;
static int g_identity_last_slot;
static int g_identity_slot_session;
static int g_identity_slot_pool_size;
static int g_identity_slot_valid;

static int g_dynamic_value_session;
static char g_dynamic_imei[16];
static char g_dynamic_serial[16];

static unsigned int g_boot_read_count;
static int g_boot_real_id_valid;
static char g_boot_real_id[64];

static struct fd_path_entry g_fd_map[1024];
static char g_mmap_scan_buf[0x20000 + 1];
```

### 4.1 默认状态

```c
static void reset_state(void) {
    g_enable = 1;
    g_log_events = 1;
    g_mmap_audit = 1;

    g_profile = PROFILE_ANDROID;
    g_uname_lite = 0;
    g_bootid_lite = 0;

    g_focus_uid = (uid_t)-1;
    g_focus_uid_set = 0;

    g_seq = 0;

    g_identity_tgid = -1;
    g_identity_session = 0;
    g_identity_slot = 0;
    g_identity_last_slot = 0;
    g_identity_slot_session = 0;
    g_identity_slot_pool_size = 0;
    g_identity_slot_valid = 0;

    g_dynamic_value_session = -1;
    g_dynamic_imei[0] = '\0';
    g_dynamic_serial[0] = '\0';

    g_boot_read_count = 0;
    g_boot_real_id_valid = 0;
    g_boot_real_id[0] = '\0';

    memset(g_fd_map, 0, sizeof(g_fd_map));
}
```

默认启用模块与日志，但不设置目标 UID。因此模块加载后不会影响任何进程，直到控制接口设置 `uid=<目标 UID>`。

## 5. profile 定义

```c
enum fps_profile {
    PROFILE_ANDROID = 0,
    PROFILE_APPLE = 1,
    PROFILE_HYBRID = 2,
    PROFILE_STEALTH = 3,
    PROFILE_STEALTH_APPLE = 4,
    PROFILE_STEALTH_QCOM = 5,
};
```

### 5.1 profile 行为矩阵

| 能力 | android | apple | hybrid | stealth | stealth_apple | stealth_qcom |
|---|---|---|---|---|---|---|
| `/proc/cpuinfo` | MTK 风格 | Apple 风格 | 混合风格 | 轻扰动 | slot 硬件 | slot 硬件 |
| `/proc/meminfo` | 固定 8GB 档 | 固定 6GB 档 | 固定 7GB 档 | hash 扰动 | 12GB 档扰动 | 12GB 档扰动 |
| `/proc/version` | Android 12 GKI | Darwin 字符串 | Android 13 GKI | 默认不改 | slot proc_version | slot proc_version |
| `uname` | 改 | 改 | 改 | 不改 | lite 时改 | lite 时改 |
| boot_id | 固定 Android UUID | APPLEFAKE | 固定 hybrid UUID | lite 时动态 | lite 时动态 | lite 时动态 |
| CPU online | `0-7` | `0-7` | `0-6` | 不改 | 不改 | 不改 |
| cpufreq | 双簇固定 | 双簇高频 | 双簇混合 | 双簇扰动 | 双簇扰动 | 三簇扰动 |
| thermal | 固定 | 固定 | 固定 | 扰动 | 扰动 | 扰动 |
| property | MTK/Android | Apple-like 部分字段 | 混合 | 轻度 | slot Apple-like | slot 数据池可替换为 qcom |

## 6. 控制接口设计

控制入口：

```c
int kpm_ctl0(const char *args, char __user *out, int out_len);
```

### 6.1 支持参数

```text
clear
log=0|1
enable=0|1
uname_lite=0|1
bootid_lite=0|1
mmap_audit=0|1
uid=<decimal uid>
uid=off
profile=android
profile=apple
profile=hybrid
profile=stealth
profile=stealth_apple
profile=stealth_qcom
android
apple
hybrid
stealth
stealth_apple
stealth_qcom
applelite
qcomlite
uname-lite
unamelite
bootid-lite
bootidlite
```

### 6.2 profile 解析规则

参数解析使用子串匹配，因此同一个参数字符串可能多次命中 profile 分支。建议保留固定顺序：

```c
if (contains(args, "apple"))
    g_profile = PROFILE_APPLE;
if (contains(args, "hybrid"))
    g_profile = PROFILE_HYBRID;
if (contains(args, "stealth"))
    g_profile = PROFILE_STEALTH;
if (contains(args, "stealth_apple") || contains(args, "applelite"))
    g_profile = PROFILE_STEALTH_APPLE;
if (contains(args, "stealth_qcom") || contains(args, "qcomlite"))
    g_profile = PROFILE_STEALTH_QCOM;
if (contains(args, "android"))
    g_profile = PROFILE_ANDROID;
```

为兼容既有控制字符串和历史调用方式，当前设计按子串匹配；如果后续要减少覆盖顺序歧义，可以另行增加严格 key-value parser。

### 6.3 UID 解析规则

```c
p = find_arg_key(args, "uid=");
if (p && isdigit(p[4])) {
    g_focus_uid = parse_decimal(p + 4);
    g_focus_uid_set = 1;
}

if (contains(args, "uid=off")) {
    g_focus_uid = (uid_t)-1;
    g_focus_uid_set = 0;
}
```

### 6.4 返回格式

```text
ok enable=%d log=%d profile=%s uname_lite=%d bootid_lite=%d mmap_audit=%d focus_uid_set=%d focus_uid=%u seq=%lu
```

注意：本开发版本不返回 `time_window`，也不返回任何时间锁状态。控制返回只暴露运行期调试和配置确认所需字段。

## 7. 生效闸门设计

```c
static bool should_watch_uid(uid_t uid) {
    if (!g_enable)
        return false;
    if (!g_focus_uid_set)
        return false;
    return uid == g_focus_uid;
}
```

该函数是所有 hook 分支的统一入口判断。任何新 hook、新路径或新 profile 都必须遵守这个闸门，避免模块全局影响系统。

### 7.1 推荐调用位置

- `after_open_common()`：只有目标 UID 的 open 才进入 fd-path 映射。
- `after_read_common()`：只有目标 UID 的 read/pread64 才尝试改写。
- `after_newfstatat_common()`：只有目标 UID 的 stat 才改写 size。
- `after_uname_wrapper()`：只有目标 UID 的 uname 才改写。
- `after_mmap_common()`：只有目标 UID 的 mmap 才扫描和替换。

## 8. syscall hook 表设计

```c
struct hook_entry {
    int nr;
    int argc;
    void *before;
    void *after;
    const char *name;
    int compat;
    int installed;
};
```

### 8.1 hook 表

| syscall | nr | argc | before | after | compat |
|---|---:|---:|---|---|---:|
| read | 63 | 3 | NULL | after_read_wrapper | 0 |
| pread64 | 67 | 4 | NULL | after_pread64_wrapper | 0 |
| openat | 56 | 4 | NULL | after_openat_wrapper | 0 |
| openat2 | 437 | 4 | NULL | after_openat2_wrapper | 0 |
| newfstatat | 79 | 4 | NULL | after_newfstatat_wrapper | 0 |
| mmap | 222 | 6 | NULL | after_mmap_wrapper | 0 |
| close | 57 | 1 | before_close_wrapper | NULL | 0 |
| uname | 160 | 1 | NULL | after_uname_wrapper | 0 |
| compat_read | 3 | 3 | NULL | after_read_wrapper | 1 |
| compat_pread64 | 180 | 4 | NULL | after_pread64_wrapper | 1 |
| compat_openat | 322 | 4 | NULL | after_openat_wrapper | 1 |
| compat_openat2 | 437 | 4 | NULL | after_openat2_wrapper | 1 |
| compat_newfstatat | 327 | 4 | NULL | after_newfstatat_wrapper | 1 |
| compat_mmap2 | 192 | 6 | NULL | after_compat_mmap2_wrapper | 1 |
| compat_close | 6 | 1 | before_close_wrapper | NULL | 1 |

### 8.2 初始化逻辑

```c
int kpm_init(void) {
    int hooks_ok = 0;

    reset_state();

    for_each_hook(hook) {
        int compat = hook->compat ? 1 : 0;
        int err = fp_wrap_syscalln(
            hook->nr,
            hook->argc,
            compat,
            hook->before,
            hook->after,
            0
        );

        if (!err) {
            hook->installed = 1;
            hooks_ok++;
        } else {
            hook->installed = 0;
            if (g_log_events)
                printk("[FPS] hook_fail name=%s nr=%d compat=%d err=%d\n",
                       hook->name, hook->nr, hook->compat, err);
        }
    }

    if (g_log_events)
        printk("[FPS] init done hooks_ok=%d hooks_total=%d enable=%d log=%d profile=%s uname_lite=%d bootid_lite=%d focus_uid_set=%d focus_uid=%u\n",
               hooks_ok, HOOK_COUNT, g_enable, g_log_events, profile_name(g_profile),
               g_uname_lite, g_bootid_lite, g_focus_uid_set, g_focus_uid);

    return 0;
}
```

### 8.3 卸载逻辑

```c
int kpm_exit(void) {
    for_each_hook(hook) {
        if (!hook->installed)
            continue;

        fp_unwrap_syscalln(
            hook->nr,
            hook->compat ? 1 : 0,
            hook->before,
            hook->after
        );
        hook->installed = 0;
    }

    if (g_log_events)
        printk("[FPS] exit\n");

    return 0;
}
```

## 9. syscall 上下文适配

不同 KPM / syscall wrapper 环境中，参数区布局可能不同。模块统一通过 `has_syscall_wrapper` 做适配。

```c
static inline unsigned long *get_syscall_args(void *ctx) {
    if (has_syscall_wrapper)
        return *(unsigned long **)((char *)ctx + 88);
    return (unsigned long *)((char *)ctx + 88);
}

static inline long get_syscall_ret(void *ctx) {
    return *(long *)((char *)ctx + 80);
}
```

所有 wrapper 应避免直接散落读取偏移，优先通过 helper 获取参数和返回值。

## 10. 上下文采集

```c
struct fps_ctx {
    uid_t uid;
    int pid;
    int tgid;
    char comm[16];
};
```

```c
static void fill_ctx(struct fps_ctx *ctx) {
    ctx->uid = current_uid();
    ctx->pid = raw_syscall0(__NR_getpid);
    ctx->tgid = raw_syscall0(__NR_gettid_or_tgid);
    read_current_comm(ctx->comm, sizeof(ctx->comm));
}
```

上下文用于：

- UID 闸门判断
- fd map 按 tgid 隔离
- 日志输出
- identity session 轮换
- hash 扰动 seed

## 11. fd-path 映射设计

### 11.1 数据结构

```c
struct fd_path_entry {
    int tgid;
    int fd;
    char path[256];
};
```

固定 1024 槽：

```c
#define FD_MAP_SIZE 1024
static struct fd_path_entry g_fd_map[FD_MAP_SIZE];
```

### 11.2 槽位计算

```c
static unsigned int fd_slot(int tgid, int fd) {
    return (((uint16_t)(-14681 * tgid)) ^ ((uint16_t)(31153 * fd))) & 0x3FF;
}
```

fd map 是固定 1024 槽哈希表，不做链式冲突处理。新 open 命中同一槽时会覆盖旧记录；后续 `read` / `pread64` / `mmap` 应先按哈希槽直查，直查失败时再线性扫描全表，仍失败才视为未知路径并跳过改写。

### 11.3 open 后记录

```c
static void after_open_common(void *ctx) {
    unsigned long *args = get_syscall_args(ctx);
    int fd = (int)get_syscall_ret(ctx);
    int dirfd = (int)args[0];
    const char __user *user_path = (const char __user *)args[1];
    struct fps_ctx meta;
    char raw_path[256];
    char resolved[512];
    const char *path_to_store;

    fill_ctx(&meta);

    if (fd < 0)
        return;
    if (!user_path)
        return;
    if (!should_watch_uid(meta.uid))
        return;
    if (compat_strncpy_from_user(raw_path, user_path, sizeof(raw_path)) <= 0)
        return;

    raw_path[sizeof(raw_path) - 1] = '\0';
    if (!raw_path[0])
        return;

    if (raw_path[0] == '/') {
        path_to_store = raw_path;
    } else if (build_resolved_path(&meta, dirfd, raw_path, resolved) > 0) {
        path_to_store = resolved;
    } else {
        path_to_store = raw_path;
    }

    slot = fd_slot(meta.tgid, fd);
    g_fd_map[slot].tgid = meta.tgid;
    g_fd_map[slot].fd = fd;
    snprintf(g_fd_map[slot].path, sizeof(g_fd_map[slot].path), "%s", path_to_store);
}
```

### 11.4 fd 读取

```c
static bool fd_get(int tgid, int fd, char out[256]) {
    unsigned int slot = fd_slot(tgid, fd);
    struct fd_path_entry *e = &g_fd_map[slot];
    unsigned int i;

    out[0] = '\0';

    if (e->tgid == tgid && e->fd == fd && e->path[0]) {
        snprintf(out, 256, "%s", e->path);
        return true;
    }

    for (i = 0; i < FD_MAP_SIZE; i++) {
        e = &g_fd_map[i];
        if (e->tgid != tgid)
            continue;
        if (e->fd != fd)
            continue;
        if (!e->path[0])
            continue;
        snprintf(out, 256, "%s", e->path);
        return true;
    }

    return false;
}
```

开发版保留“两段式查询”：先走哈希槽直查，失败后再线性扫描全表。这样可以在少量 fd-map 槽位异常或碰撞残留场景下降低漏改概率；表大小固定为 1024，线性 fallback 只在直查失败时发生，成本可控。

### 11.5 close 前清理

```c
static void before_close_wrapper(void *ctx) {
    unsigned long *args = get_syscall_args(ctx);
    int fd = (int)args[0];
    int lookup_fd = fd < 0 ? -fd : fd;
    struct fps_ctx meta;

    fill_ctx(&meta);

    if (fd < 0)
        return;

    slot = fd_slot(meta.tgid, lookup_fd);
    if (g_fd_map[slot].tgid == meta.tgid && g_fd_map[slot].fd == fd)
        memset(&g_fd_map[slot], 0, sizeof(g_fd_map[slot]));
}
```

## 12. 目标路径分类

### 12.1 read/pread 目标路径

```c
static bool is_target_path(const char *path) {
    if (!path || !path[0])
        return false;

    if (!strcmp(path, "/proc/cpuinfo")) return true;
    if (!strcmp(path, "/proc/meminfo")) return true;
    if (!strcmp(path, "/proc/version")) return true;
    if (!strcmp(path, "/proc/device-tree/chosen/atag,devinfo")) return true;
    if (!strcmp(path, "/proc/sys/kernel/random/boot_id")) return true;
    if (!strcmp(path, "/proc/self/attr/prev")) return true;
    if (!strcmp(path, "/proc/thread-self/attr/current")) return true;

    if (is_build_prop_text_path(path)) return true;
    if (is_property_file_path(path)) return true;

    if (!strcmp(path, "/sys/devices/system/cpu/online")) return true;
    if (!strcmp(path, "/sys/devices/system/cpu/present")) return true;
    if (!strcmp(path, "/sys/devices/system/cpu/possible")) return true;

    if (!strcmp(path, "/sys/class/graphics/fb0/modes")) return true;
    if (!strcmp(path, "/sys/class/graphics/fb0/mode")) return true;

    if (strstr(path, "/cpufreq/cpuinfo_max_freq")) return true;
    if (strstr(path, "/cpufreq/cpuinfo_min_freq")) return true;
    if (strstr(path, "/cpufreq/scaling_cur_freq")) return true;
    if (strstr(path, "/thermal_zone")) return true;

    if (strstr(path, "refresh_rate")) return true;
    if (strstr(path, "peak_refresh_rate")) return true;
    if (strstr(path, "min_refresh_rate")) return true;
    if (strstr(path, "/fps")) return true;
    if (strstr(path, "/dfps")) return true;
    if (strstr(path, "/drm/") && strstr(path, "/mode")) return true;

    if (strstr(path, "/sys/fs/selinux/context")) return true;

    return false;
}
```

### 12.2 stat/mmap property 路径

```c
static bool is_stat_spoof_path(const char *path) {
    return is_one_of(path,
        "/dev/__properties__/u:object_r:build_prop:s0",
        "/dev/__properties__/u:object_r:build_attestation_prop:s0",
        "/dev/__properties__/u:object_r:build_bootimage_prop:s0",
        "/dev/__properties__/u:object_r:build_odm_prop:s0",
        "/dev/__properties__/u:object_r:fingerprint_prop:s0",
        "/dev/__properties__/u:object_r:serialno_prop:s0",
        "/dev/__properties__/u:object_r:sno_prop:s0",
        "/dev/__properties__/u:object_r:vendor_sno_prop:s0",
        "/dev/__properties__/u:object_r:deviceid_prop:s0",
        "/dev/__properties__/u:object_r:miui_deviceid_prop:s0",
        "/dev/__properties__/u:object_r:miui_sno_prop:s0",
        "/dev/__properties__/u:object_r:vendor_deviceid_prop:s0",
        "/dev/__properties__/u:object_r:cpu_variant_prop:s0",
        "/dev/__properties__/u:object_r:soc_prop:s0",
        "/dev/__properties__/u:object_r:vendor_mtk_soc_prop:s0",
        "/dev/__properties__/u:object_r:vendor_qcom_soc_prop:s0",
        "/dev/__properties__/u:object_r:vendor_soc_prop:s0",
        "/dev/__properties__/u:object_r:bootloader_prop:s0",
        "/dev/__properties__/u:object_r:bootloader_boot_reason_prop:s0",
        "/dev/__properties__/u:object_r:last_boot_reason_prop:s0");
}
```

## 13. read / pread64 改写设计

入口统一到：

```c
static void after_read_common(const char *op, int fd, void *ctx, char __user *buf, size_t len);
```

### 13.1 前置过滤

```c
ret = get_syscall_ret(ctx);
if (ret <= 0)
    return;
if (fd < 0)
    return;
if (!buf || len <= 0)
    return;

fill_ctx(&meta);
if (!should_watch_uid(meta.uid))
    return;

if (!fd_get(meta.tgid, fd, path))
    return;
if (!is_target_path(path))
    return;
```

`ret` 是原 syscall 实际返回给用户态的字节数。后续采样和写回长度都应按 `min(ret, len)` 裁剪，避免把用户态本次没有读取到的区域当作有效内容处理。开发版保留显式 `ret <= 0` 闸门，以降低越界采样和超量写回风险。

### 13.2 原始内容采样

```c
sample_len = min(min(ret, len), 767);
if (k_copy_from_user)
    copy_from_user(sample, buf, sample_len);
sample[sample_len] = '\0';
```

原始内容主要用于：

- boot_id lite 缓存真实值
- mmap/read 日志摘要
- 某些动态构造逻辑

### 13.3 输出分发

```c
if (path == "/proc/cpuinfo")
    build_cpuinfo(out, out_len, profile, slot);
else if (path == "/proc/meminfo")
    build_meminfo(out, out_len, profile, hash);
else if (path == "/proc/version")
    build_proc_version(out, out_len, profile, slot);
else if (path == "/proc/sys/kernel/random/boot_id")
    build_boot_id(out, out_len, profile, sample);
else if (path == "/proc/device-tree/chosen/atag,devinfo")
    build_atag_devinfo(out, out_len, profile, slot);
else if (is_build_prop_text_path(path))
    build_build_prop_text(out, out_len, profile, slot);
else if (is_deviceid_path(path))
    build_imei(out, out_len);
else if (is_serial_path(path))
    build_serial(out, out_len);
else if (is_cpu_online_path(path))
    build_cpu_online(out, out_len, profile);
else if (is_cpufreq_path(path))
    build_cpufreq(out, out_len, profile, path, hash);
else if (is_thermal_path(path))
    build_thermal(out, out_len, profile, hash);
else if (is_refresh_path(path))
    build_refresh(out, out_len, path);
else if (is_selinux_context_path(path))
    build_selinux_context(out, out_len, profile);
else
    return;
```

### 13.4 写回与日志

```c
if (out_len > 0) {
    compat_copy_to_user(buf, out, out_len);
    if (g_log_events)
        printk("[FPS] seq=%lu stage=spoof uid=%u pid=%d tgid=%d comm=%s op=%s path=%s size=%d value=%s\n",
               ++g_seq, meta.uid, meta.pid, meta.tgid, meta.comm,
               op, path, out_len, summary(out));
}
```

## 14. `/proc/cpuinfo` 输出设计

### 14.1 slot profile

`stealth_apple` 和 `stealth_qcom` 使用 slot 数据：

```text
Processor\t: AArch64 Processor rev 4 (aarch64)
processor\t: 0
BogoMIPS\t: <slot.bogomips>
Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm lrcpc dcpop asimddp
Hardware\t: <slot.hardware>
```

### 14.2 非 slot profile

非 slot profile 可按固定模板输出，例如：

- Android / MTK 风格
- Apple 风格
- Hybrid 风格
- Stealth 轻量风格

## 15. `/proc/meminfo` 输出设计

固定 profile 可输出固定档位。stealth 系列使用 hash 做轻微扰动。

```c
hash = fnv_like(uid, tgid, path);
mem_total = base_total + ((hash % 7) << 12);
mem_free = base_free + (((hash >> 3) % 9) << 11);
mem_available = base_available + (((hash >> 5) % 9) << 12);
buffers = base_buffers + (((hash >> 7) % 7) << 9);
cached = base_cached + (((hash >> 11) % 9) << 11);
```

输出格式：

```text
MemTotal:        %d kB
MemFree:         %d kB
MemAvailable:    %d kB
Buffers:          %d kB
Cached:          %d kB
```

## 16. `/proc/version` 与 `uname` 输出设计

### 16.1 `/proc/version`

profile 对应：

| profile | 输出 |
|---|---|
| android | Android 12 GKI 字符串 |
| apple | Darwin Kernel Version 字符串 |
| hybrid | Android 13 GKI 字符串 |
| stealth | 默认不改 |
| stealth_apple | slot proc_version |
| stealth_qcom | slot proc_version |

### 16.2 `uname`

`uname` 直接改写用户态 `struct utsname`，长度按 `6 * 65 = 390` 字节处理。

```c
uts.sysname = "Linux";
uts.nodename = "localhost";
uts.machine = "aarch64";
```

profile 对应：

| profile | release | version |
|---|---|---|
| android | `5.10.168-android12-9-gki` | Android 12 GKI version |
| apple | `23.6.0` | Darwin Kernel Version |
| hybrid | `5.10.168-android13-11-gki` | Android 13 GKI version |
| stealth | 不改写 | 不改写 |
| stealth_apple | `g_uname_lite=1` 时用 slot | `g_uname_lite=1` 时用 slot |
| stealth_qcom | `g_uname_lite=1` 时用 slot | `g_uname_lite=1` 时用 slot |

## 17. boot_id 设计

### 17.1 固定输出

| profile | boot_id |
|---|---|
| android | `8f3c7d22-6a18-4fe8-9a5b-b5d21d8c4e71` |
| apple | `00000000-0000-4000-8000-APPLEFAKE2026` |
| hybrid | `4c9db1f8-3f23-4cb0-99d1-6d9a1e2f7714` |

### 17.2 lite 动态输出

`stealth` / `stealth_apple` / `stealth_qcom` 在 `g_bootid_lite=1` 时使用轻量动态逻辑：

```c
static int build_dynamic_boot_id(const char *real, char *out, size_t out_len) {
    if (real && real[0] && !g_boot_real_id_valid) {
        snprintf(g_boot_real_id, sizeof(g_boot_real_id), "%s", real);
        g_boot_real_id_valid = 1;
    }

    g_boot_read_count++;

    base = g_boot_real_id_valid ? g_boot_real_id : DEFAULT_ANDROID_BOOT_ID;

    if (g_boot_read_count <= 1) {
        snprintf(out, out_len, "%s", base);
        return strlen(out);
    }

    snprintf(out, out_len, "%s", base);
    trim_crlf(out);
    out[strlen(out) - 1] = "0123456789abcd"[min(g_boot_read_count, 15)];
    append_lf(out, out_len);
    return strlen(out);
}
```

## 18. `/proc/device-tree/chosen/atag,devinfo` 输出设计

该路径用于补充 SoC / platform / board_id 层面的身份信息，不与普通 build.prop 文本共用输出。

```c
static int build_atag_devinfo(char *out, size_t out_len, int profile, unsigned int slot) {
    const struct stealth_identity_slot *s = current_slot();

    if (profile != PROFILE_STEALTH_APPLE && profile != PROFILE_STEALTH_QCOM)
        return 0;

    return snprintf(out, out_len,
        "platform=%s\n"
        "soc=%s\n"
        "board_id=%s\n",
        s->platform,
        s->hardware,
        s->board_id);
}
```

对 `stealth_apple` / `stealth_qcom`，返回 slot 中的 `platform`、`hardware`、`board_id`。这三项共同覆盖 platform / SoC / board 维度的硬件身份信息。对非 stealth slot profile，直接跳过，不主动伪造该路径。

## 19. CPU 拓扑与频率设计

### 19.1 CPU online/present/possible

| profile | 输出 |
|---|---|
| android | `0-7` |
| apple | `0-7` |
| hybrid | `0-6` |
| stealth 系列 | 默认不强改 |

### 19.2 cpufreq

路径：

```text
/cpufreq/cpuinfo_max_freq
/cpufreq/cpuinfo_min_freq
/cpufreq/scaling_cur_freq
```

按路径中的 `/cpuX/` 解析 CPU 编号。

| profile | 分簇 | max | min | cur |
|---|---|---:|---:|---:|
| android | cpu0-3 / cpu4+ | 2000000 / 2800000 | 500000 / 650000 | 1450000 / 2200000 |
| apple | cpu0-3 / cpu4+ | 3780000 / 4040000 | 900000 / 1100000 | 2650000 / 3320000 |
| hybrid | cpu0-3 / cpu4+ | 1840000 / 3050000 | 400000 / 575000 | 1325000 / 2480000 |
| stealth | cpu0-3 / cpu4+ | 1950000 / 2750000 | 475000 / 600000 | 1380000 / 2140000 |
| stealth_apple | cpu0-3 / cpu4+ | 1980000 / 2550000 | 520000 / 680000 | 1120000 / 1450000 |
| stealth_qcom | cpu0-1 / cpu2-4 / cpu5+ | 2100000 / 3200000 / 3880000 | 560000 / 720000 / 840000 | 1160000 / 1760000 / 2140000 |

stealth 系列可叠加扰动：

```c
if (is_max_or_cur)
    value += 12000 * ((hash % 5) - 2);
else if (is_min)
    value += 4000 * ((hash % 5) - 2);
```

## 20. thermal 与刷新率设计

### 20.1 thermal

目标路径包含：

```text
/thermal_zone
```

profile 输出：

| profile | 输出 |
|---|---|
| android | `37200` |
| apple | `31800` |
| hybrid | `34600` |
| stealth | `36992 + small_offset` |
| stealth_apple | `41280 + small_offset` |
| stealth_qcom | `40520 + small_offset` |

### 20.2 刷新率

目标路径或字段：

```text
/sys/class/graphics/fb0/modes
/sys/class/graphics/fb0/mode
refresh_rate
peak_refresh_rate
min_refresh_rate
/fps
/dfps
/drm/.../mode
```

输出：

| 类型 | 输出 |
|---|---|
| fb0 modes | `U:1080x2400p-144` |
| fb0 mode / drm mode | `1080x2400@144` |
| refresh_rate 字段 | `144.0` |
| fps / dfps | `144` |

## 21. SELinux context 设计

目标：

```text
/proc/self/attr/prev
/proc/thread-self/attr/current
/sys/fs/selinux/context
```

输出示例：

```text
u:r:untrusted_app:s0:c123,c256,c512,c768
u:r:untrusted_app:s0:c145,c256,c512,c768
```

## 22. `newfstatat` 设计

目标是 property 文件。处理流程：

```c
static void after_newfstatat_common(void *ctx) {
    if (get_syscall_ret(ctx) < 0)
        return;

    fill_ctx(&meta);
    if (!should_watch_uid(meta.uid))
        return;

    args = get_syscall_args(ctx);
    dirfd = args[0];
    pathname = args[1];
    statbuf = args[2];

    path = copy_and_resolve_path(meta, dirfd, pathname);
    if (!is_stat_spoof_path(path))
        return;

    if (copy_from_user(&st, statbuf, sizeof(st)) != 0)
        return;

    st.st_size = 0x20000;

    compat_copy_to_user(statbuf, &st, sizeof(st));

    if (g_log_events)
        log_spoof("newfstatat", path, "stat size=131072 mtime=preserved ctime=preserved");
}
```

只改 `st_size`，不主动改 mtime / ctime。

## 23. Android property mmap 改写设计

### 23.1 为什么需要 mmap 改写

Android 新版 property 系统通常通过 mmap 读取 `/dev/__properties__/...` 文件。只改 `/system/build.prop` 或普通 read 路径无法覆盖这类访问方式。

### 23.2 mmap 前置条件

```c
if (mmap_addr < 0)
    return;
if (!should_watch_uid(meta.uid))
    return;
if (!fd_get(meta.tgid, fd, path))
    return;
if (!is_target_path(path) && !is_stat_spoof_path(path))
    return;
```

这里的 `fd_get()` 应与 read 路径保持一致：先按哈希槽直查，再在失败时线性扫描全表。

### 23.3 扫描范围

```c
scan_len = min(mmap_len, 0x20000);
copy_from_user(g_mmap_scan_buf, mmap_addr, scan_len);
g_mmap_scan_buf[scan_len] = '\0';
```

### 23.4 printable run 扫描

不解析 property 文件二进制格式，而是扫描连续可打印 ASCII：

```c
for (pos = 0; pos < scan_len; ) {
    if (!is_printable(g_mmap_scan_buf[pos])) {
        pos++;
        continue;
    }

    run_start = pos;
    while (pos < scan_len && is_printable(g_mmap_scan_buf[pos]))
        pos++;
    run_len = pos - run_start;

    handle_property_token(&g_mmap_scan_buf[run_start], run_len);
}
```

### 23.5 key/value 关联窗口

扫描到 key 后，在后续最多 3 个 printable run 内寻找 value。不同 property 文件允许改写的 key 类型应先做文件级过滤，再进入 value 识别与替换。

| property 文件类别 | 允许/重点类别 |
|---|---|
| `miui_deviceid_prop` | IMEI/deviceid、serial、model、device、product |
| `deviceid_prop` | 仅 IMEI/deviceid |
| `serialno_prop` / `sno_prop` | 仅 serial/sno |
| `build_prop` / `build_bootimage_prop` / `build_odm_prop` / `build_attestation_prop` / `fingerprint_prop` | fingerprint、model、device、product、platform、manufacturer |
| `bootloader_prop` | bootloader |
| `boot_reason_prop` | boot reason |
| `soc_prop` / `cpu_variant_prop` | model、platform、manufacturer、fingerprint |

```c
if (!pending_key) {
    key_type = classify_property_key(token);
    if (key_type && allowed_by_file(path, key_type)) {
        pending_key = key_type;
        window = 3;
    }
    continue;
}

if (window-- <= 0) {
    pending_key = 0;
    continue;
}

if (looks_like_value(token, pending_key)) {
    replacement = build_property_value(pending_key);
    replace_in_place(token, token_len, replacement);
    sanitized++;
    pending_key = 0;
}
```

### 23.6 原地替换

```c
static void replace_in_place(char *dst, size_t dst_len, const char *src) {
    size_t n = min(dst_len, strlen(src));
    memset(dst, 0, dst_len);
    memcpy(dst, src, n);
}
```

不能扩展 mmap 区域，也不能移动结构，只能在原 run 长度内截断覆盖。

### 23.7 写回

```c
if (sanitized > 0)
    compat_copy_to_user(mmap_addr, g_mmap_scan_buf, scan_len);
```

### 23.8 日志

```text
[FPS] seq=%lu stage=mmap uid=%u pid=%d tgid=%d comm=%s op=%s path=%s size=%d value=mmap addr=%lx len=%zu prot=%lx flags=%lx fd=%d sample=%s sanitized=%d after=%s raw=%s
```

## 24. property key 分类

```c
enum prop_key_type {
    PROP_NONE = 0,
    PROP_FINGERPRINT = 1,
    PROP_IMEI = 2,
    PROP_SERIAL = 3,
    PROP_MODEL = 4,
    PROP_DEVICE = 5,
    PROP_PRODUCT = 6,
    PROP_PLATFORM = 7,
    PROP_MANUFACTURER = 8,
    PROP_BOOTLOADER = 9,
    PROP_BOOT_REASON = 10,
};
```

分类规则：

| 类型 | 命中条件 |
|---|---|
| fingerprint | 包含 `fingerprint` |
| IMEI | 包含 `imei` / `deviceid` |
| serial | 包含 `serial` / `.sno` / `_sno` / `sno` |
| model | 包含 `.model` / `product.model` |
| device | 包含 `.device` / `product.device` |
| product | 包含 `.product` / `product.name` |
| platform | 包含 `variant` / `.platform` / `board.platform` / `platform` |
| manufacturer | 包含 `manufacturer` |
| bootloader | 包含 `bootloader` |
| boot reason | 包含 `bootreason` / `boot_reason` / `boot.reason` / `reason` |

## 25. property 替换值设计

| 类型 | android 默认值 | stealth slot 值 |
|---|---|---|
| fingerprint | `android/MT6895/...` | `slot.fingerprint` |
| IMEI/deviceid | 动态 IMEI / fallback | 动态 IMEI / fallback |
| serial/sno | 动态 serial / fallback | 动态 serial / fallback |
| model | `MT6895` | `slot.model` |
| device | `k69v1_64` | `slot.device` |
| product/name | `mtk_global` | `slot.product` |
| platform | `mt6895` | `slot.platform` |
| manufacturer | `MediaTek` | `slot.manufacturer` |
| bootloader | `iBoot-11881.41.5` | 可按 profile 定制 |
| boot reason | `reboot,hard_reset` | 可按 profile 定制 |

## 26. stealth slot 数据池

### 26.1 数据结构

```c
struct stealth_identity_slot {
    const char *model;
    const char *brand;
    const char *manufacturer;
    const char *device;
    const char *product;
    const char *platform;
    const char *hardware;
    const char *fingerprint;
    const char *family;
    const char *board_id;
    const char *kernel_release;
    const char *kernel_version;
    const char *proc_version;
    const char *bogomips;
};
```

### 26.2 slot 示例

```c
static const struct stealth_identity_slot g_stealth_apple_pool[3] = {
    {
        .model = "Phone16,2",
        .brand = "apple",
        .manufacturer = "Apple",
        .device = "T8150",
        .product = "applelite_global",
        .platform = "t8150",
        .hardware = "T8150",
        .fingerprint = "apple/T8150/applelite:13/TP1A.240109.001/240109:user/release-keys",
        .family = "applelite",
        .board_id = "0x8150",
        .kernel_release = "6.12.58-android16",
        .kernel_version = "#1 SMP PREEMPT Thu Dec 18 10:32:41 UTC 2025",
        .proc_version = "Linux version 6.12.58-android16 (android-build@abfarm) #1 SMP PREEMPT Thu Dec 18 10:32:41 UTC 2025",
        .bogomips = "42.00",
    },
    /* slot 1 */
    /* slot 2 */
};
```

当前开发版本为 `stealth_qcom` 保留独立数据池接口。如果暂时没有完整 qcom 身份数据，可以先复用 slot 结构，但应在表名和选择函数上保持独立，便于后续替换为真正 qcom 风格身份：

```c
static const struct stealth_identity_slot g_stealth_qcom_pool[3] = {
    /* qcom slot 0 */
    /* qcom slot 1 */
    /* qcom slot 2 */
};
```

## 27. identity session 与 slot 轮换

### 27.1 session 刷新

```c
static void refresh_identity_session(void) {
    int pid = raw_syscall0(__NR_getpid);
    int tgid = raw_syscall0(__NR_gettid_or_tgid);
    char comm[16];

    if (pid <= 0 || tgid <= 0)
        return;
    if (pid != tgid)
        return;

    read_current_comm(comm, sizeof(comm));
    if (!comm[0])
        return;
    if (comm[0] == ':')
        return;
    if (!strcmp(comm, "main"))
        return;
    if (!strcmp(comm, "-"))
        return;

    if (tgid != g_identity_tgid) {
        g_identity_tgid = tgid;
        g_identity_session++;
    }
}
```

### 27.2 slot 选择

```c
static unsigned int current_session_slot(void) {
    unsigned int pool_size = 3;
    unsigned int slot;

    if (g_identity_slot_valid &&
        g_identity_slot_session == g_identity_session &&
        g_identity_slot_pool_size == pool_size) {
        return g_identity_slot;
    }

    slot = g_identity_session % pool_size;
    if (slot == g_identity_last_slot)
        slot = (slot + 1) % pool_size;

    g_identity_slot = slot;
    g_identity_last_slot = slot;
    g_identity_slot_session = g_identity_session;
    g_identity_slot_pool_size = pool_size;
    g_identity_slot_valid = 1;

    return slot;
}
```

## 28. 动态 IMEI 与 serial

### 28.1 生成时机

```c
if (g_dynamic_value_session == g_identity_session &&
    g_dynamic_imei[0] &&
    g_dynamic_serial[0]) {
    return;
}
```

同一个 identity session 内保持稳定。

### 28.2 IMEI 生成

```c
static void refresh_dynamic_values(void) {
    uint32_t seed = mix_seed(g_focus_uid, g_identity_session);
    char imei[16];
    int sum = 0;

    imei[0] = '3';
    imei[1] = '5';

    for (i = 2; i < 14; i++) {
        seed = lcg(seed);
        imei[i] = '0' + (seed % 10);
    }

    for (i = 0; i < 14; i++) {
        int d = imei[i] - '0';
        if (i & 1) {
            d *= 2;
            if (d > 9)
                d -= 9;
        }
        sum += d;
    }

    imei[14] = '0' + ((10 - (sum % 10)) % 10);
    imei[15] = '\0';

    snprintf(g_dynamic_imei, sizeof(g_dynamic_imei), "%s", imei);
    build_dynamic_serial(seed, g_dynamic_serial, sizeof(g_dynamic_serial));
    g_dynamic_value_session = g_identity_session;
}
```

### 28.3 serial 生成

```c
static void build_dynamic_serial(uint32_t seed, char *out, size_t out_len) {
    static const char alphabet[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";

    for (i = 0; i < 12 && i + 1 < out_len; i++) {
        seed = mix(seed + 29 + i * 7);
        out[i] = alphabet[seed % (sizeof(alphabet) - 1)];
    }
    out[i] = '\0';
}
```

fallback：

```text
IMEI:   356789012345678
serial: A1B2C3D4E5F6
```

## 29. 日志设计

### 29.1 控制接口日志

```text
[FPS] ctl0 args=%s -> %s
```

### 29.2 hook 注册失败日志

```text
[FPS] hook_fail name=%s nr=%d compat=%d err=%d
```

### 29.3 初始化完成日志

```text
[FPS] init done hooks_ok=%d hooks_total=%d enable=%d log=%d profile=%s uname_lite=%d bootid_lite=%d focus_uid_set=%d focus_uid=%u
```

### 29.4 read/stat/uname 伪造日志

```text
[FPS] seq=%lu stage=spoof uid=%u pid=%d tgid=%d comm=%s op=%s path=%s size=%d value=%s
```

### 29.5 mmap 日志

```text
[FPS] seq=%lu stage=mmap uid=%u pid=%d tgid=%d comm=%s op=%s path=%s size=%d value=%s
```

## 30. 错误处理策略

### 30.1 copy_from_user 不可用

如果无法解析 `copy_from_user`：

- read 路径仍可对固定路径生成伪造文本。
- boot_id lite 可能无法缓存真实值。
- mmap 扫描无法执行完整复制，应跳过写回。
- 如果 `g_mmap_audit=1`，日志中记录 `copy_from_user_unavailable`。

### 30.2 fd-path 缺失

如果 `fd_get()` 失败：

- `read/pread64/mmap` 不进行盲改。
- 不扫描未知 mmap 区域。
- 不输出 spoof 日志。

### 30.3 property value 太短

如果 replacement 比原 value run 长：

- 截断到原 run 长度。
- 不移动 mmap 后续内容。
- 不改变映射区整体布局。

## 31. 测试建议

### 31.1 控制接口测试

测试命令应覆盖：

```text
enable=0
enable=1
log=0
log=1
uid=<目标 UID>
uid=off
profile=android
profile=apple
profile=hybrid
profile=stealth
profile=stealth_apple uname-lite bootid-lite
profile=stealth_qcom uname-lite bootid-lite
mmap_audit=0
mmap_audit=1
clear
```

验证返回：

```text
ok enable=... profile=... focus_uid_set=... focus_uid=...
```

### 31.2 read 路径测试

目标 UID 进程读取：

```text
/proc/cpuinfo
/proc/meminfo
/proc/version
/proc/sys/kernel/random/boot_id
/sys/devices/system/cpu/online
/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq
/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_min_freq
/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq
/sys/class/graphics/fb0/modes
/sys/class/graphics/fb0/mode
```

期望：

- 目标 UID 命中。
- 非目标 UID 不变。
- 输出长度不超过用户 buffer 可写范围。
- dmesg 出现 `stage=spoof`。

### 31.3 uname 测试

分别测试：

| profile | 预期 |
|---|---|
| android | 改写 release/version |
| apple | 改写为 Darwin 风格 |
| hybrid | 改写为 Android 13 GKI |
| stealth | 不改写 |
| stealth_apple + uname_lite=0 | 不改写 |
| stealth_apple + uname_lite=1 | slot release/version |
| stealth_qcom + uname_lite=1 | qcom slot release/version |

### 31.4 property mmap 测试

触发目标 UID 进程读取 Android property：

```text
ro.product.model
ro.product.device
ro.product.name
ro.product.manufacturer
ro.build.fingerprint
ro.serialno
ro.boot.serialno
ro.ril.oem.imei
ro.bootloader
ro.boot.bootreason
```

期望：

- dmesg 出现 `stage=mmap`。
- `sanitized` 大于 0。
- `after=` 中字段变为 profile 对应值。
- 非目标 UID 不发生替换。

## 32. 开发注意事项

1. 不要绕过 `should_watch_uid()`。
2. 不要对未知 fd/path 执行盲改。
3. mmap 替换只能原地截断覆盖，不移动结构。
4. 新增 profile 时必须同步维护：
   - `/proc/cpuinfo`
   - `/proc/meminfo`
   - `/proc/version`
   - `uname`
   - build.prop 文本
   - property mmap replacement
   - cpufreq
   - thermal
   - slot 数据池
5. 新增 property key 类型时必须同步更新：
   - `classify_property_key()`
   - property 文件 allowed mask
   - replacement builder
   - mmap 审计摘要
6. 日志中的 `value=` 应做摘要，不要直接打印过长 mmap 内容。
7. `copy_from_user` / `copy_to_user` 失败时应安全返回，不应 panic。
8. `kpm_exit()` 只卸载成功安装的 hook。
9. compat 与 native 参数布局必须统一走 helper。
10. 本开发版本不包含任何时间窗口、过期锁或时间校验逻辑。

## 33. 后续可维护方向

### 33.1 控制接口解析重构

当前子串匹配兼容性强，但容易出现覆盖顺序问题。后续可以提供严格 parser：

```text
profile=stealth_qcom,uid=10123,enable=1,log=1
```

### 33.2 qcom 数据池独立化

当前开发版本建议为 `stealth_qcom` 维护独立 identity slot，即使在早期阶段临时复用相同字段结构，也应保持独立池与独立选择入口：

- model
- brand
- manufacturer
- device
- product
- SoC
- board id
- fingerprint
- kernel release/version
- BogoMIPS

### 33.3 property 格式解析增强

当前 mmap 算法依赖 printable run 与 key/value 局部相邻。后续可以实现更贴近 Android property area 的结构解析，以降低误替换和漏替换概率。

### 33.4 并发安全

如果模块在高并发目标进程中使用，建议为以下状态加锁或使用原子操作：

- `g_fd_map`
- `g_seq`
- identity session 状态
- dynamic IMEI / serial 缓存
- boot_id 读取计数

### 33.5 单元测试与回归样例

建议维护一组纯 C mock 测试：

- `classify_property_key()`
- `is_target_path()`
- `is_stat_spoof_path()`
- `fd_slot()`
- IMEI Luhn 校验
- serial 字符集
- mmap printable run 替换
- profile 输出矩阵
