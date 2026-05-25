/* SPDX-License-Identifier: GPL-2.0-or-later */

#include <compiler.h>
#include <kpmodule.h>
#include <ktypes.h>
#include <syscall.h>
#include <hook.h>
#include <linux/string.h>
#include <linux/printk.h>
#include <common.h>
#include <kputils.h>
#include <asm/current.h>
#include <linux/sched.h>
#include <linux/pid.h>

#include "symbols.h"
#include "fps.h"


#define FPS_AT_FDCWD (-100)
#define FPS_RESOLVE_NO_XDEV      0x01
#define FPS_RESOLVE_NO_MAGICLINKS 0x02
#define FPS_RESOLVE_NO_SYMLINKS  0x04
#define FPS_RESOLVE_BENEATH      0x08
#define FPS_RESOLVE_IN_ROOT      0x10
#define FPS_RESOLVE_CACHED       0x20
#define FPS_O_DIRECTORY          00200000

struct fps_open_how {
    unsigned long long flags;
    unsigned long long mode;
    unsigned long long resolve;
};

struct fps_stat64 {
    unsigned long st_dev;
    unsigned long st_ino;
    unsigned int st_mode;
    unsigned int st_nlink;
    unsigned int st_uid;
    unsigned int st_gid;
    unsigned long st_rdev;
    unsigned long __pad1;
    long st_size;
    int st_blksize;
    int __pad2;
    long st_blocks;
    long st_atime;
    unsigned long st_atime_nsec;
    long st_mtime;
    unsigned long st_mtime_nsec;
    long st_ctime;
    unsigned long st_ctime_nsec;
    unsigned int __unused4;
    unsigned int __unused5;
};

struct fps_hook_desc {
    int *installed;
    int nr;
    int argc;
    int compat;
    void *before;
    void *after;
    const char *name;
};

static int g_read_hooked;
static int g_write_hooked;
static int g_writev_hooked;
static int g_pread_hooked;
static int g_openat_hooked;
static int g_openat2_hooked;
static int g_close_hooked;
static int g_lseek_hooked;
static int g_uname_hooked;
static int g_newfstatat_hooked;
static int g_mmap_hooked;
static int g_mmap2_hooked;
static int g_compat_read_hooked;
static int g_compat_write_hooked;
static int g_compat_writev_hooked;
static int g_compat_pread_hooked;
static int g_compat_openat_hooked;
static int g_compat_openat2_hooked;
static int g_compat_close_hooked;
static int g_compat_lseek_hooked;
static int g_compat_llseek_hooked;
static int g_compat_uname_hooked;
static int g_compat_fstatat64_hooked;
static int g_compat_mmap2_hooked;

static struct fps_inline_lock g_write_state_lock;

struct fps_write_state {
    int tgid;
    int drop_count;
};

static struct fps_write_state g_write_states[8];

void fps_clear_write_states(void)
{
    fps_inline_lock_acquire(&g_write_state_lock);
    memset(g_write_states, 0, sizeof(g_write_states));
    fps_inline_lock_release(&g_write_state_lock);
}

/*
 * Resolved function pointers (resolved at init via kallsyms).
 */
static pid_t (*fps_kf_task_pid_nr_ns)(struct task_struct *task, enum pid_type type, struct pid_namespace *ns);
static struct pid_namespace *fps_kf_init_pid_ns;
static struct file *(*fps_kf_fget)(unsigned int fd);
static void (*fps_kf_fput)(struct file *file);
static char *(*fps_kf_d_path)(struct path *path, char *buf, int buflen);

/*
 * Target file dentry/mnt pairs, resolved at init via kern_path.
 * Used to identify files in the read hook without knowing struct file layout.
 */
struct fps_target_file {
    void *dentry;       /* actually struct dentry *, opaque */
    void *mnt;          /* actually struct vfsmount *, opaque */
    const char *path;
};

#define FPS_TARGET_COUNT 8
static struct fps_target_file g_targets[FPS_TARGET_COUNT];
static int g_target_count;

/* Resolved kernel functions */
static int (*fps_kf_kern_path)(const char *, unsigned int, void *);
static struct file *(*fps_kf_filp_open)(const char *, int, int);
static int (*fps_kf_filp_close)(struct file *, void *);

void fps_resolve_pid_funcs(void)
{
    fps_kf_task_pid_nr_ns = (void *)kallsyms_lookup_name("__task_pid_nr_ns");
    fps_kf_init_pid_ns = (struct pid_namespace *)kallsyms_lookup_name("init_pid_ns");
    fps_kf_fget = (void *)kallsyms_lookup_name("fget");
    fps_kf_fput = (void *)kallsyms_lookup_name("fput");
    fps_kf_d_path = (void *)kallsyms_lookup_name("d_path");
    fps_kf_kern_path = (void *)kallsyms_lookup_name("kern_path");
    fps_kf_filp_open = (void *)kallsyms_lookup_name("filp_open");
    fps_kf_filp_close = (void *)kallsyms_lookup_name("filp_close");
}

/* Discovered f_path offset in struct file, -1 = unknown */
static int g_f_path_offset = -1;

static void fps_add_target(const char *path)
{
    char buf[16];  /* struct path = { struct vfsmount *, struct dentry * } */
    void *d;
    void *m;

    if (g_target_count >= FPS_TARGET_COUNT || !fps_kf_kern_path) {
        return;
    }
    if (fps_kf_kern_path(path, 0, buf) != 0) {
        return;
    }
    d = *(void **)(buf + 0);
    m = *(void **)(buf + 8);
    if (!d || !m) {
        return;
    }
    /*
     * On first target, try to discover f_path offset by opening the file
     * and scanning for the matching dentry/mnt pair.
     */
    if (g_target_count == 0 && g_f_path_offset < 0) {
        struct file *test_file;
        int off;

        pr_info("[fps] kern_path dentry=%lx mnt=%lx\n",
                (unsigned long)d, (unsigned long)m);
        test_file = fps_kf_filp_open ? fps_kf_filp_open(path, 0, 0) : NULL;
        if (test_file && !IS_ERR(test_file)) {
            pr_info("[fps] filp_open file=%lx\n", (unsigned long)test_file);
            for (off = 0; off <= 0x200; off += 8) {
                void *fd = *(void **)((char *)test_file + off);
                void *fm = *(void **)((char *)test_file + off + 8);
                if (fd == d && fm == m) {
                    g_f_path_offset = off;
                    pr_info("[fps] f_path offset found: 0x%x\n", off);
                    break;
                }
            }
            if (g_f_path_offset < 0) {
                /* dump first few bytes to debug */
                pr_info("[fps] f_path NOT found. file[0x00-0x20]: %lx %lx %lx %lx\n",
                    *(unsigned long *)((char *)test_file + 0),
                    *(unsigned long *)((char *)test_file + 8),
                    *(unsigned long *)((char *)test_file + 16),
                    *(unsigned long *)((char *)test_file + 24));
            }
            fps_kf_filp_close(test_file, NULL);
        } else {
            pr_info("[fps] filp_open failed: %ld\n",
                    IS_ERR(test_file) ? PTR_ERR(test_file) : -1);
        }
    }

    g_targets[g_target_count].dentry = d;
    g_targets[g_target_count].mnt = m;
    g_targets[g_target_count].path = path;
    g_target_count++;
}

void fps_init_targets(void)
{
    g_target_count = 0;
    g_f_path_offset = -1;
    fps_add_target("/proc/cpuinfo");
    fps_add_target("/proc/meminfo");
    fps_add_target("/proc/version");
    fps_add_target("/proc/sys/kernel/random/boot_id");
    fps_add_target("/sys/devices/system/cpu/online");
    fps_add_target("/sys/devices/system/cpu/present");
    fps_add_target("/sys/devices/system/cpu/possible");
}

/*
 * Identify file by sampling its read content.
 * Bypasses need for fd→path mapping (which requires openat hooks that crash).
 */
static const char *fps_identify_by_sample(const char *sample, unsigned long len)
{
    if (!sample || len == 0) return NULL;
    if (strstr(sample, "Processor") != NULL) return "/proc/cpuinfo";
    if (strstr(sample, "MemTotal") != NULL) return "/proc/meminfo";
    if (strstr(sample, "Linux version") != NULL) return "/proc/version";
    /* UUID format: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx */
    if (len >= 36 && sample[8] == '-' && sample[13] == '-' &&
        sample[18] == '-' && sample[23] == '-')
        return "/proc/sys/kernel/random/boot_id";
    if (strstr(sample, "BogoMIPS") != NULL) return "/proc/cpuinfo";
    return NULL;
}

static int fps_fd_to_path(int fd, char out[FPS_PATH_MAX])
{
    (void)fd;
    out[0] = '\0';
    return 0;
}

static int fps_current_tgid(void)
{
    pid_t nr;

    if (!current) {
        return 0;
    }
    if (task_struct_offset.tgid_offset > 0) {
        nr = *(int *)(((uintptr_t)current) + task_struct_offset.tgid_offset);
        if (nr > 0) {
            return (int)nr;
        }
    }
    if (fps_kf_task_pid_nr_ns && fps_kf_init_pid_ns) {
        nr = fps_kf_task_pid_nr_ns(current, PIDTYPE_TGID, fps_kf_init_pid_ns);
        if (nr > 0) {
            return (int)nr;
        }
    }
    return (int)(((uintptr_t)current >> 4) & 0x7fffffffU);
}

static int fps_current_pid(void)
{
    pid_t nr;

    if (!current) {
        return 0;
    }
    if (task_struct_offset.pid_offset > 0) {
        nr = *(int *)(((uintptr_t)current) + task_struct_offset.pid_offset);
        if (nr > 0) {
            return (int)nr;
        }
    }
    if (fps_kf_task_pid_nr_ns && fps_kf_init_pid_ns) {
        nr = fps_kf_task_pid_nr_ns(current, PIDTYPE_PID, fps_kf_init_pid_ns);
        if (nr > 0) {
            return (int)nr;
        }
    }
    return (int)(((uintptr_t)current >> 4) & 0x7fffffffU);
}

static void fps_current_comm(char out[16])
{
    const char *comm;

    if (!out) {
        return;
    }
    out[0] = '\0';
    if (current) {
        comm = get_task_comm(current);
        if (comm) {
            strncpy(out, comm, 15);
            out[15] = '\0';
            return;
        }
    }
    strcpy(out, "unknown");
}

static void fps_fill_hook_ctx(struct fps_ctx *ctx)
{
    fps_fill_ctx(ctx);
    ctx->pid = fps_current_pid();
    ctx->tgid = fps_current_tgid();
    fps_current_comm(ctx->comm);
}

static int fps_try_copy_stat(struct fps_stat64 *dst, const void __user *src)
{
    if (!dst || !src) {
        return 0;
    }
    return kf_raw_copy_from_user(dst, src, sizeof(*dst)) == 0;
}

static int fps_path_is_absolute(const char *path)
{
    return path && path[0] == '/';
}

static int fps_path_pop_segment(char out[FPS_PATH_MAX], unsigned long *len)
{
    if (!out || !len || *len == 0) {
        return 0;
    }

    while (*len > 1 && out[*len - 1] == '/') {
        out[--(*len)] = '\0';
    }
    while (*len > 1 && out[*len - 1] != '/') {
        out[--(*len)] = '\0';
    }
    while (*len > 1 && out[*len - 1] == '/') {
        out[--(*len)] = '\0';
    }
    if (*len == 0) {
        out[0] = '/';
        out[1] = '\0';
        *len = 1;
    }
    return 1;
}

static int fps_path_join(char out[FPS_PATH_MAX], const char *base, const char *rel)
{
    unsigned long len;
    unsigned long seg_start;
    unsigned long seg_len;
    unsigned long i;

    if (!out || !base || !rel) {
        return 0;
    }
    if (!base[0]) {
        return 0;
    }

    strncpy(out, base, FPS_PATH_MAX - 1);
    out[FPS_PATH_MAX - 1] = '\0';
    len = strlen(out);
    if (len == 0) {
        return 0;
    }

    for (seg_start = 0; rel[seg_start]; ) {
        while (rel[seg_start] == '/') {
            seg_start++;
        }
        if (!rel[seg_start]) {
            break;
        }

        seg_len = 0;
        while (rel[seg_start + seg_len] && rel[seg_start + seg_len] != '/') {
            seg_len++;
        }

        if (seg_len == 1 && rel[seg_start] == '.') {
        } else if (seg_len == 2 && rel[seg_start] == '.' && rel[seg_start + 1] == '.') {
            fps_path_pop_segment(out, &len);
        } else {
            if (len > 1 && out[len - 1] != '/') {
                if (len + 1 >= FPS_PATH_MAX) {
                    return 0;
                }
                out[len++] = '/';
                out[len] = '\0';
            }
            if (len + seg_len >= FPS_PATH_MAX) {
                return 0;
            }
            for (i = 0; i < seg_len; i++) {
                out[len + i] = rel[seg_start + i];
            }
            len += seg_len;
            out[len] = '\0';
        }

        seg_start += seg_len;
    }

    return len > 0;
}

static int fps_path_last_segment_is_dot_dir(const char *path)
{
    unsigned long len;
    const char *seg;

    if (!path || !path[0]) {
        return 0;
    }

    len = strlen(path);
    while (len > 1 && path[len - 1] == '/') {
        len--;
    }
    if (len == 1 && path[0] == '/') {
        return 1;
    }

    seg = path + len;
    while (seg > path && seg[-1] != '/') {
        seg--;
    }

    if ((unsigned long)(path + len - seg) == 1 && seg[0] == '.') {
        return 1;
    }
    if ((unsigned long)(path + len - seg) == 2 && seg[0] == '.' && seg[1] == '.') {
        return 1;
    }
    return path[len] == '/';
}

static int fps_open_path_is_dir_hint(const char *raw_path, const char *resolved_path, unsigned long long flags)
{
    if (flags & FPS_O_DIRECTORY) {
        return 1;
    }
    if (fps_path_last_segment_is_dot_dir(raw_path)) {
        return 1;
    }
    if (fps_path_last_segment_is_dot_dir(resolved_path)) {
        return 1;
    }
    return 0;
}

static int fps_resolve_relative_path(struct fps_ctx *meta, int dirfd, const char *path, char out[FPS_PATH_MAX])
{
    char base[FPS_PATH_MAX];
    unsigned long len;
    int base_is_dir = 0;

    if (!out || !path || !path[0]) {
        return 0;
    }
    if (fps_path_is_absolute(path)) {
        strncpy(out, path, FPS_PATH_MAX - 1);
        out[FPS_PATH_MAX - 1] = '\0';
        return 1;
    }
    if (dirfd == FPS_AT_FDCWD) {
        return 0;
    }
    if (!fps_fd_get_base(meta->tgid, dirfd, base, &base_is_dir)) {
        return 0;
    }
    if (!fps_path_is_absolute(base)) {
        return 0;
    }
    len = strlen(base);
    while (len > 1 && base[len - 1] == '/') {
        base[--len] = '\0';
    }
    if (!base_is_dir && len > 1 && !strstr(base, "/proc/") && !strstr(base, "/sys/") && !strstr(base, "/dev/") &&
        !strstr(base, "/apex/") && !strstr(base, "/system/") && !strstr(base, "/vendor/")) {
        while (len > 1 && base[len - 1] != '/') {
            base[--len] = '\0';
        }
        if (len > 1) {
            base[len - 1] = '\0';
        }
    }
    return fps_path_join(out, base, path);
}

static int fps_copy_path_from_user(char out[FPS_PATH_MAX], const char __user *user_path)
{
    if (!out || !user_path) {
        return 0;
    }
    if (compat_strncpy_from_user(out, user_path, FPS_PATH_MAX) <= 0) {
        return 0;
    }
    out[FPS_PATH_MAX - 1] = '\0';
    return out[0] != '\0';
}

static void fps_log_spoof(const char *stage, const char *op, const char *path, struct fps_ctx *meta, unsigned long size)
{
    if (!g_fps.log_events) {
        return;
    }

    pr_info("[fps] seq=%lu stage=%s uid=%u pid=%d tgid=%d comm=%s op=%s path=%s size=%lu\n",
            fps_next_seq(), stage, (unsigned int)meta->uid, meta->pid, meta->tgid, meta->comm,
            op, path ? path : "(null)", size);
}

static void fps_after_newfstatat_common(hook_fargs4_t *args)
{
    struct fps_ctx meta;
    struct fps_stat64 st;
    char raw_path[FPS_PATH_MAX];
    char path[FPS_PATH_MAX];
    char __user *pathname;
    char __user *statbuf;
    int dirfd;

    if ((long)args->ret < 0) {
        return;
    }

    fps_fill_hook_ctx(&meta);
    if (!fps_should_watch_uid(meta.uid)) {
        return;
    }
    dirfd = (int)syscall_argn(args, 0);
    pathname = (char __user *)syscall_argn(args, 1);
    statbuf = (char __user *)syscall_argn(args, 2);
    if (!fps_copy_path_from_user(raw_path, pathname) || !statbuf) {
        return;
    }
    if (!fps_resolve_relative_path(&meta, dirfd, raw_path, path)) {
        strncpy(path, raw_path, FPS_PATH_MAX - 1);
        path[FPS_PATH_MAX - 1] = '\0';
    }
    if (!fps_is_stat_spoof_path(path)) {
        return;
    }

    if (!fps_try_copy_stat(&st, statbuf)) {
        return;
    }

    st.st_size = 0x20000;
    compat_copy_to_user(statbuf, &st, sizeof(st));
    fps_log_spoof("stat", "newfstatat", path, &meta, (unsigned long)st.st_size);
}

static int fps_mmap_should_scan(const char *path, long prot, long flags)
{
    (void)prot;
    (void)flags;
    return fps_is_mmap_spoof_path(path);
}

static int fps_after_mmap_common(hook_fargs6_t *args)
{
    struct fps_ctx meta;
    char path[FPS_PATH_MAX];
    char __user *addr;
    unsigned long len;
    long prot;
    long flags;
    int fd;
    unsigned long scan_len;
    int sanitized;
    char *buf;

    if ((long)args->ret < 0) {
        return 0;
    }

    addr = (char __user *)(unsigned long)args->ret;
    if (!addr) {
        return 0;
    }

    fps_fill_hook_ctx(&meta);
    if (!fps_should_watch_uid(meta.uid)) {
        return 0;
    }

    fd = (int)syscall_argn(args, 4);
    len = (unsigned long)syscall_argn(args, 1);
    prot = (long)syscall_argn(args, 2);
    flags = (long)syscall_argn(args, 3);
    if (fd < 0 || !fps_fd_get(meta.tgid, fd, path)) {
        return 0;
    }
    if (!fps_mmap_should_scan(path, prot, flags)) {
        return 0;
    }
    if (len == 0) {
        return 0;
    }

    scan_len = len;
    if (scan_len > FPS_MMAP_SCAN_MAX) {
        scan_len = FPS_MMAP_SCAN_MAX;
    }
    buf = kf_vmalloc ? (char *)kf_vmalloc(scan_len + 1) : NULL;
    if (!buf) {
        return 0;
    }
    if (kf_raw_copy_from_user(buf, addr, scan_len) != 0) {
        if (kf_vfree) {
            kf_vfree(buf);
        }
        return 0;
    }
    buf[scan_len] = '\0';

    sanitized = fps_scan_property_buffer(path, buf, scan_len, fps_build_property_value);
    if (sanitized > 0) {
        compat_copy_to_user(addr, buf, scan_len);
        if (g_fps.mmap_audit) {
            fps_log_spoof("mmap", "mmap", path, &meta, (unsigned long)sanitized);
        }
    }
    if (kf_vfree) {
        kf_vfree(buf);
    }

    return sanitized;
}

static struct fps_write_state *fps_find_write_state(int tgid, int create)
{
    unsigned int i;
    struct fps_write_state *free_slot = NULL;

    for (i = 0; i < sizeof(g_write_states) / sizeof(g_write_states[0]); i++) {
        if (g_write_states[i].tgid == tgid) {
            return &g_write_states[i];
        }
        if (create && !free_slot && g_write_states[i].tgid == 0) {
            free_slot = &g_write_states[i];
        }
    }

    if (create && free_slot) {
        free_slot->tgid = tgid;
        free_slot->drop_count = 0;
        return free_slot;
    }

    return NULL;
}

static void fps_set_pending_write_drop(int tgid, int drop_count)
{
    struct fps_write_state *state;

    if (tgid <= 0 || drop_count <= 0) {
        return;
    }
    fps_inline_lock_acquire(&g_write_state_lock);
    state = fps_find_write_state(tgid, 1);
    if (!state) {
        fps_inline_lock_release(&g_write_state_lock);
        return;
    }
    state->drop_count = drop_count;
    fps_inline_lock_release(&g_write_state_lock);
}

static int fps_consume_pending_write_drop(int tgid)
{
    struct fps_write_state *state;
    int consumed = 0;

    if (tgid <= 0) {
        return 0;
    }
    fps_inline_lock_acquire(&g_write_state_lock);
    state = fps_find_write_state(tgid, 0);
    if (!state || state->drop_count <= 0) {
        fps_inline_lock_release(&g_write_state_lock);
        return 0;
    }
    state->drop_count--;
    if (state->drop_count == 0) {
        state->tgid = 0;
    }
    consumed = 1;
    fps_inline_lock_release(&g_write_state_lock);
    return consumed;
}

static int fps_match_exact_output(const char *sample, unsigned long len, const char *expected)
{
    unsigned long expected_len;

    if (!sample || !expected) {
        return 0;
    }
    expected_len = strlen(expected);
    if (len == expected_len && memcmp(sample, expected, expected_len) == 0) {
        return 1;
    }
    if (len == expected_len + 1 && memcmp(sample, expected, expected_len) == 0 && sample[expected_len] == '\n') {
        return 1;
    }
    return 0;
}

static void fps_mmap_after_hook(hook_fargs6_t *args, void *udata)
{
    (void)udata;
    fps_after_mmap_common(args);
}

static int fps_openat2_should_track(const struct fps_open_how *how, int dirfd, const char *path)
{
    unsigned long long unsupported;

    if (!how || !path || !path[0]) {
        return 0;
    }

    unsupported = how->resolve & ~(FPS_RESOLVE_NO_XDEV | FPS_RESOLVE_NO_MAGICLINKS |
                                   FPS_RESOLVE_NO_SYMLINKS | FPS_RESOLVE_BENEATH |
                                   FPS_RESOLVE_IN_ROOT | FPS_RESOLVE_CACHED);
    if (unsupported) {
        return 0;
    }
    if ((how->resolve & (FPS_RESOLVE_BENEATH | FPS_RESOLVE_IN_ROOT)) &&
        dirfd == FPS_AT_FDCWD && !fps_path_is_absolute(path)) {
        return 0;
    }
    if ((how->flags & FPS_O_DIRECTORY) && dirfd == FPS_AT_FDCWD && !fps_path_is_absolute(path)) {
        return 0;
    }

    return 1;
}

static void fps_open_after_hook(hook_fargs4_t *args, void *udata)
{
    struct fps_ctx meta;
    char raw_path[FPS_PATH_MAX];
    char path[FPS_PATH_MAX];
    char __user *user_path;
    int fd;
    int dirfd;
    long flags;
    int is_dir;

    fd = (int)args->ret;
    if (fd < 0) {
        return;
    }

    fps_fill_hook_ctx(&meta);
    if (!fps_should_watch_uid(meta.uid)) {
        return;
    }

    user_path = (char __user *)syscall_argn(args, 1);
    dirfd = (int)syscall_argn(args, 0);
    flags = (long)syscall_argn(args, 2);
    if (!fps_copy_path_from_user(raw_path, user_path)) {
        return;
    }
    if (!fps_resolve_relative_path(&meta, dirfd, raw_path, path)) {
        strncpy(path, raw_path, FPS_PATH_MAX - 1);
        path[FPS_PATH_MAX - 1] = '\0';
    }
    if (!path[0]) {
        return;
    }

    is_dir = fps_open_path_is_dir_hint(raw_path, path, (unsigned long long)flags);
    fps_fd_put(meta.tgid, fd, is_dir, path);

    if (g_fps.log_events && fps_is_target_path(path)) {
        pr_info("[fps] seq=%lu stage=open uid=%u pid=%d tgid=%d comm=%s fd=%d path=%s\n",
                fps_next_seq(), (unsigned int)meta.uid, meta.pid, meta.tgid, meta.comm, fd, path);
    }
}

static void fps_openat2_after_hook(hook_fargs4_t *args, void *udata)
{
    struct fps_ctx meta;
    struct fps_open_how how;
    char raw_path[FPS_PATH_MAX];
    char path[FPS_PATH_MAX];
    char __user *user_path;
    void __user *user_how;
    int fd;
    int dirfd;
    int is_dir;

    fd = (int)args->ret;
    if (fd < 0) {
        return;
    }

    fps_fill_hook_ctx(&meta);
    if (!fps_should_watch_uid(meta.uid)) {
        return;
    }

    user_path = (char __user *)syscall_argn(args, 1);
    user_how = (void __user *)syscall_argn(args, 2);
    dirfd = (int)syscall_argn(args, 0);
    memset(&how, 0, sizeof(how));
    if (!user_how || kf_raw_copy_from_user(&how, user_how, sizeof(how)) != 0) {
        return;
    }
    if (!fps_copy_path_from_user(raw_path, user_path)) {
        return;
    }
    if (!fps_openat2_should_track(&how, dirfd, raw_path)) {
        return;
    }
    if (!fps_resolve_relative_path(&meta, dirfd, raw_path, path)) {
        strncpy(path, raw_path, FPS_PATH_MAX - 1);
        path[FPS_PATH_MAX - 1] = '\0';
    }
    if (!path[0]) {
        return;
    }

    is_dir = fps_open_path_is_dir_hint(raw_path, path, how.flags);
    fps_fd_put(meta.tgid, fd, is_dir, path);

    if (g_fps.log_events && fps_is_target_path(path)) {
        pr_info("[fps] seq=%lu stage=open uid=%u pid=%d tgid=%d comm=%s fd=%d path=%s\n",
                fps_next_seq(), (unsigned int)meta.uid, meta.pid, meta.tgid, meta.comm, fd, path);
    }
}

static void fps_close_before_hook(hook_fargs1_t *args, void *udata)
{
    struct fps_ctx meta;
    int fd = (int)syscall_argn(args, 0);

    if (fd < 0) {
        return;
    }

    fps_fill_hook_ctx(&meta);
    fps_fd_close(meta.tgid, fd);
}

static void fps_sync_fd_seek_pos(struct fps_ctx *meta, int fd, unsigned long new_pos)
{
    char path[FPS_PATH_MAX];

    if (!meta || fd < 0) {
        return;
    }
    if (!fps_should_watch_uid(meta->uid)) {
        return;
    }
    if (!fps_fd_get(meta->tgid, fd, path)) {
        return;
    }
    if (!fps_is_target_path(path)) {
        return;
    }
    fps_fd_set_read_pos(meta->tgid, fd, new_pos);
}

static void fps_lseek_after_hook(hook_fargs3_t *args, void *udata)
{
    struct fps_ctx meta;
    long ret = (long)args->ret;
    int fd;

    (void)udata;
    if (ret < 0) {
        return;
    }

    fd = (int)syscall_argn(args, 0);
    fps_fill_hook_ctx(&meta);
    fps_sync_fd_seek_pos(&meta, fd, (unsigned long)ret);
}

static void fps_llseek_after_hook(hook_fargs5_t *args, void *udata)
{
    struct fps_ctx meta;
    unsigned long long result;
    unsigned long long __user *result_ptr;
    int fd;

    (void)udata;
    if ((long)args->ret < 0) {
        return;
    }

    fd = (int)syscall_argn(args, 0);
    result_ptr = (unsigned long long __user *)syscall_argn(args, 3);
    if (!result_ptr) {
        return;
    }
    if (kf_raw_copy_from_user(&result, result_ptr, sizeof(result)) != 0) {
        return;
    }

    fps_fill_hook_ctx(&meta);
    fps_sync_fd_seek_pos(&meta, fd, (unsigned long)result);
}

static void fps_read_common(const char *op, hook_fargs4_t *args, int fd, char __user *user_buf,
                            unsigned long len, unsigned long forced_offset, int track_fd_pos)
{
    struct fps_ctx meta;
    char path[FPS_PATH_MAX];
    char sample[128];
    char out[FPS_TEXT_MAX];
    const char *slice = out;
    unsigned long spoof_offset = forced_offset;
    unsigned long sample_len;
    unsigned long text_len;
    unsigned long write_len;
    long ret;
    int out_len;

    ret = (long)args->ret;
    if (ret <= 0 || fd < 0 || !user_buf || len == 0) {
        return;
    }

    fps_fill_hook_ctx(&meta);
    if (!fps_should_watch_uid(meta.uid)) {
        return;
    }

    /* Content-based identification: clear path and identify by sample */
    path[0] = '\0';

    /* Sample the read content (for content-based identification & spoofing) */
    sample[0] = '\0';
    sample_len = (unsigned long)ret;
    if (sample_len > len) {
        sample_len = len;
    }
    if (sample_len >= sizeof(sample)) {
        sample_len = sizeof(sample) - 1;
    }
    if (sample_len > 0) {
        /* Use compat_strncpy_from_user (always available) instead of kf_raw_copy_from_user */
        long copied = compat_strncpy_from_user(sample, user_buf, sample_len);
        if (copied > 0) {
            sample[sample_len - 1] = '\0';
        } else {
            sample[0] = '\0';
        }
    }
    if (g_fps.log_events && g_fps.seq < 20 && sample[0]) {
        char first48[49];
        memcpy(first48, sample, 48);
        first48[48] = '\0';
        pr_info("[fps] sample[%.48s]\n", first48);
    }

    /* Fallback: identify file by its content signature */
    if (!path[0] && sample[0]) {
        const char *identified = fps_identify_by_sample(sample, sample_len);
        if (g_fps.log_events && g_fps.seq < 100) {
            char first16[17];
            memcpy(first16, sample, 16);
            first16[16] = '\0';
            pr_info("[fps] id: \"%.16s\" -> %s\n",
                    first16, identified ? identified : "(null)");
        }
        if (identified) {
            strncpy(path, identified, FPS_PATH_MAX - 1);
            path[FPS_PATH_MAX - 1] = '\0';
        }
    }
    if (!path[0]) {
        return;
    }
    if (!fps_is_target_path(path)) {
        return;
    }
    /* Skip fd_map (no openat hook, stale entries from reused fds).
     * Always start spoof from beginning. */
    spoof_offset = 0;

    /* Property files: scan-and-replace specific values, preserve everything else */
    if (fps_is_property_file_path(path)) {
        unsigned long prop_len = (unsigned long)ret;
        char *prop_buf;

        if (prop_len > len) {
            prop_len = len;
        }
        if (prop_len > FPS_TEXT_MAX) {
            prop_len = FPS_TEXT_MAX;
        }
        if (prop_len > 0 && kf_vmalloc && kf_raw_copy_from_user) {
            prop_buf = (char *)kf_vmalloc(prop_len + 1);
            if (prop_buf) {
                if (kf_raw_copy_from_user(prop_buf, user_buf, prop_len) == 0) {
                    prop_buf[prop_len] = '\0';
                    fps_scan_property_buffer(path, prop_buf, prop_len,
                                              fps_build_property_value);
                    compat_copy_to_user(user_buf, prop_buf, prop_len);
                }
                if (kf_vfree) {
                    kf_vfree(prop_buf);
                }
            }
        }
        if (g_fps.log_events) {
            pr_info("[fps] seq=%lu stage=prop-scan uid=%u pid=%d tgid=%d comm=%s path=%s size=%lu\n",
                    fps_next_seq(), (unsigned int)meta.uid, meta.pid,
                    meta.tgid, meta.comm, path, prop_len);
        }
        return;
    }

    out_len = fps_build_for_path(path, out, sizeof(out), sample);
    if (out_len <= 0) {
        return;
    }

    text_len = fps_resolve_text_len(out_len, sizeof(out));
    write_len = fps_slice_text(out, text_len, spoof_offset, len, &slice);
    if (write_len == 0) {
        args->ret = 0;
        return;
    }

    /* Write spoofed data. Don't modify args->ret (crashes on this kernel). */
    compat_copy_to_user(user_buf, slice, write_len);

    if (g_fps.log_events) {
        pr_info("[fps] seq=%lu stage=spoof uid=%u pid=%d tgid=%d comm=%s op=%s path=%s off=%lu size=%lu value=%s\n",
                fps_next_seq(), (unsigned int)meta.uid, meta.pid, meta.tgid, meta.comm, op, path,
                spoof_offset, write_len, out);
    }
}

static void fps_write_before_hook(hook_fargs3_t *args, void *udata)
{
    struct fps_ctx meta;
    int fd = (int)syscall_argn(args, 0);
    char __user *user_buf = (char __user *)syscall_argn(args, 1);
    unsigned long len = (unsigned long)syscall_argn(args, 2);
    char sample[256];
    char replacement[256];
    int repl_len = 0;

    (void)udata;
    if (fd != 1 || !user_buf || len == 0) {
        return;
    }

    fps_fill_hook_ctx(&meta);
    if (!fps_should_watch_uid(meta.uid)) {
        return;
    }
    if (strcmp(meta.comm, "getprop") != 0) {
        return;
    }
    if (len <= 8 && fps_consume_pending_write_drop(meta.tgid)) {
        set_syscall_argn(args, 2, 0);
        if (g_fps.log_events) {
            pr_info("[fps] seq=%lu stage=write-short-drop uid=%u pid=%d tgid=%d comm=%s fd=%d len=%lu\n",
                    fps_next_seq(), (unsigned int)meta.uid, meta.pid, meta.tgid, meta.comm, fd, len);
        }
        return;
    }
    if (len >= sizeof(sample)) {
        len = sizeof(sample) - 1;
    }
    if (kf_raw_copy_from_user(sample, user_buf, len) != 0) {
        return;
    }
    sample[len] = '\0';
    if (fps_match_exact_output(sample, len, "22041211AC")) {
        strcpy(replacement, "MT6895");
        repl_len = 6;
    } else if (fps_match_exact_output(sample, len,
               "Redmi/rubens/rubens:13/TP1A.220624.014/V14.0.22.12.5.DEV:user/release-keys")) {
        strcpy(replacement, "android/MT6895/mtk_global:12/SP1A.210812.016/eng.user/release-keys");
        repl_len = (int)strlen(replacement);
    }

    if (repl_len <= 0) {
        return;
    }
    if ((unsigned long)repl_len + 1 >= sizeof(replacement)) {
        return;
    }
    replacement[repl_len++] = '\n';
    replacement[repl_len] = '\0';
    compat_copy_to_user(user_buf, replacement, (unsigned long)repl_len);
    set_syscall_argn(args, 2, (uint64_t)repl_len);
    fps_set_pending_write_drop(meta.tgid, 1);

    if (g_fps.log_events) {
        pr_info("[fps] seq=%lu stage=write-spoof uid=%u pid=%d tgid=%d comm=%s fd=%d size=%d value=%s\n",
                fps_next_seq(), (unsigned int)meta.uid, meta.pid, meta.tgid, meta.comm, fd, repl_len, replacement);
    }
}

struct fps_iovec {
    void __user *iov_base;
    unsigned long iov_len;
};

static void fps_writev_before_hook(hook_fargs3_t *args, void *udata)
{
    struct fps_ctx meta;
    struct fps_iovec iov[4];
    struct fps_iovec __user *user_iov = NULL;
    struct fps_iovec zero_iov;
    char sample[256];
    char replacement[256];
    int fd = (int)syscall_argn(args, 0);
    unsigned long vlen = (unsigned long)syscall_argn(args, 2);
    unsigned long user_vlen = vlen;
    unsigned long i;
    unsigned long copied = 0;
    int repl_len = 0;

    (void)udata;
    if (fd != 1 || vlen == 0) {
        return;
    }

    fps_fill_hook_ctx(&meta);
    if (!fps_should_watch_uid(meta.uid)) {
        return;
    }
    if (strcmp(meta.comm, "getprop") != 0) {
        return;
    }
    if (vlen > 4) {
        vlen = 4;
    }
    if (fps_consume_pending_write_drop(meta.tgid)) {
        user_iov = (struct fps_iovec __user *)syscall_argn(args, 1);
        if (!user_iov) {
            return;
        }
        memset(&zero_iov, 0, sizeof(zero_iov));
        for (i = 0; i < user_vlen; i++) {
            compat_copy_to_user(user_iov + i, &zero_iov, sizeof(zero_iov));
        }
        if (g_fps.log_events) {
            pr_info("[fps] seq=%lu stage=writev-drop uid=%u pid=%d tgid=%d comm=%s fd=%d vlen=%lu\n",
                    fps_next_seq(), (unsigned int)meta.uid, meta.pid, meta.tgid, meta.comm, fd, user_vlen);
        }
        return;
    }
    user_iov = (struct fps_iovec __user *)syscall_argn(args, 1);
    if (!user_iov || kf_raw_copy_from_user(iov, user_iov, sizeof(struct fps_iovec) * vlen) != 0) {
        return;
    }

    memset(sample, 0, sizeof(sample));
    for (i = 0; i < vlen && copied + 1 < sizeof(sample); i++) {
        unsigned long chunk = iov[i].iov_len;

        if (!iov[i].iov_base || chunk == 0) {
            continue;
        }
        if (chunk > sizeof(sample) - 1 - copied) {
            chunk = sizeof(sample) - 1 - copied;
        }
        if (kf_raw_copy_from_user(sample + copied, iov[i].iov_base, chunk) != 0) {
            break;
        }
        copied += chunk;
    }
    sample[copied] = '\0';

    if (fps_match_exact_output(sample, copied, "22041211AC")) {
        strcpy(replacement, "MT6895");
        repl_len = 6;
    } else if (fps_match_exact_output(sample, copied,
               "Redmi/rubens/rubens:13/TP1A.220624.014/V14.0.22.12.5.DEV:user/release-keys")) {
        strcpy(replacement, "android/MT6895/mtk_global:12/SP1A.210812.016/eng.user/release-keys");
        repl_len = (int)strlen(replacement);
    }

    if (repl_len <= 0 || !iov[0].iov_base) {
        return;
    }
    replacement[repl_len++] = '\n';
    replacement[repl_len] = '\0';
    compat_copy_to_user(iov[0].iov_base, replacement, (unsigned long)repl_len);
    iov[0].iov_len = (unsigned long)repl_len;
    compat_copy_to_user(user_iov, &iov[0], sizeof(iov[0]));
    for (i = 1; i < vlen; i++) {
        iov[i].iov_len = 0;
        compat_copy_to_user(user_iov + i, &iov[i], sizeof(iov[i]));
    }
    fps_set_pending_write_drop(meta.tgid, 1);

    if (g_fps.log_events) {
        pr_info("[fps] seq=%lu stage=writev-spoof uid=%u pid=%d tgid=%d comm=%s fd=%d size=%d value=%s\n",
                fps_next_seq(), (unsigned int)meta.uid, meta.pid, meta.tgid, meta.comm, fd, repl_len, replacement);
    }
}

static void fps_read_after_hook(hook_fargs3_t *args, void *udata)
{
    char path[FPS_PATH_MAX];
    char sample[128];
    char out[FPS_TEXT_MAX];
    const char *slice = out;
    unsigned long spoof_offset = 0;
    unsigned long sample_len;
    unsigned long text_len;
    unsigned long write_len;
    long ret = (long)args->ret;
    int fd;
    int out_len;

    (void)udata;
    if (ret <= 0) {
        return;
    }

    fd = (int)syscall_argn(args, 0);
    if (fd < 0) {
        return;
    }
    {
        struct fps_ctx meta;
        char __user *user_buf = (char __user *)syscall_argn(args, 1);
        unsigned long len = (unsigned long)syscall_argn(args, 2);

        fps_fill_hook_ctx(&meta);
        if (!fps_should_watch_uid(meta.uid)) {
            return;
        }

        path[0] = '\0';
        sample[0] = '\0';
        sample_len = (unsigned long)ret;
        if (sample_len > len) sample_len = len;
        if (sample_len >= sizeof(sample)) sample_len = sizeof(sample) - 1;
        if (sample_len > 0) {
            long copied = compat_strncpy_from_user(sample, user_buf, sample_len);
            if (copied > 0) sample[sample_len - 1] = '\0';
        }

        if (sample[0]) {
            const char *identified = NULL;
            if (strstr(sample, "Processor") != NULL ||
                strstr(sample, "BogoMIPS") != NULL)
                identified = "/proc/cpuinfo";
            else if (strstr(sample, "MemTotal") != NULL)
                identified = "/proc/meminfo";
            else if (strstr(sample, "Linux version") != NULL)
                identified = "/proc/version";
            else if (sample_len >= 36 && sample[8] == '-' &&
                     sample[13] == '-' && sample[18] == '-' && sample[23] == '-')
                identified = "/proc/sys/kernel/random/boot_id";
            if (identified) {
                strncpy(path, identified, FPS_PATH_MAX - 1);
                path[FPS_PATH_MAX - 1] = '\0';
            }
        }
        if (!path[0]) return;
        if (strstr(path, "/cpuinfo") == NULL && strstr(path, "/meminfo") == NULL &&
            strstr(path, "/version") == NULL && strstr(path, "boot_id") == NULL &&
            strstr(path, "/cpu/online") == NULL && strstr(path, "/cpu/present") == NULL &&
            strstr(path, "/cpu/possible") == NULL && strstr(path, "/cpufreq/") == NULL &&
            strstr(path, "/thermal_zone") == NULL) return;

        out_len = fps_build_for_path(path, out, sizeof(out), sample);
        if (out_len <= 0) return;

        text_len = fps_resolve_text_len(out_len, sizeof(out));
        write_len = fps_slice_text(out, text_len, spoof_offset, len, &slice);
        if (write_len == 0) return;

        compat_copy_to_user(user_buf, slice, write_len);
        args->ret = (uint64_t)write_len;

        if (g_fps.log_events) {
            pr_info("[fps] seq=%lu stage=spoof uid=%u pid=%d tgid=%d comm=%s op=%s path=%s off=%lu size=%lu value=%s\n",
                    fps_next_seq(), (unsigned int)meta.uid, meta.pid, meta.tgid, meta.comm, "read", path,
                    spoof_offset, write_len, out);
        }
    }
}

static void fps_pread_after_hook(hook_fargs4_t *args, void *udata)
{
    int fd = (int)syscall_argn(args, 0);
    char __user *buf = (char __user *)syscall_argn(args, 1);
    unsigned long len = (unsigned long)syscall_argn(args, 2);
    unsigned long offset = (unsigned long)syscall_argn(args, 3);

    fps_read_common("pread64", args, fd, buf, len, offset, 0);
}

static void fps_uname_after_hook(hook_fargs1_t *args, void *udata)
{
    struct fps_ctx meta;
    struct fps_utsname uts;
    char __user *user_uts;

    if ((long)args->ret < 0) {
        return;
    }

    fps_fill_hook_ctx(&meta);
    if (!fps_should_watch_uid(meta.uid)) {
        return;
    }
    if (fps_build_uname(&uts) <= 0) {
        return;
    }

    user_uts = (char __user *)syscall_argn(args, 0);
    if (!user_uts) {
        return;
    }

    compat_copy_to_user(user_uts, &uts, sizeof(uts));

    if (g_fps.log_events) {
        pr_info("[fps] seq=%lu stage=spoof uid=%u pid=%d tgid=%d comm=%s op=uname size=%lu\n",
                fps_next_seq(), (unsigned int)meta.uid, meta.pid, meta.tgid, meta.comm,
                (unsigned long)sizeof(uts));
    }
}

static struct fps_hook_desc g_hooks[] = {
    { &g_read_hooked, __NR_read, 3, 0, NULL, (void *)fps_read_after_hook, "read" },
    { &g_pread_hooked, __NR_pread64, 4, 0, NULL, (void *)fps_pread_after_hook, "pread64" },
    { &g_lseek_hooked, __NR_lseek, 3, 0, NULL, (void *)fps_lseek_after_hook, "lseek" },
    { &g_uname_hooked, __NR_uname, 1, 0, NULL, (void *)fps_uname_after_hook, "uname" },
    /* mmap hook disabled - causes ConfigurationController NPE
    { &g_mmap_hooked, __NR_mmap, 6, 0, NULL, (void *)fps_mmap_after_hook, "mmap" },
    { &g_mmap2_hooked, FPS_NR_mmap2, 6, 0, NULL, (void *)fps_mmap_after_hook, "mmap2" }, */
    { &g_compat_read_hooked, FPS_COMPAT_NR_read, 3, 1, NULL, (void *)fps_read_after_hook, "compat_read" },
    { &g_compat_pread_hooked, FPS_COMPAT_NR_pread64, 4, 1, NULL, (void *)fps_pread_after_hook, "compat_pread64" },
    { &g_compat_lseek_hooked, FPS_COMPAT_NR_lseek, 3, 1, NULL, (void *)fps_lseek_after_hook, "compat_lseek" },
    { &g_compat_llseek_hooked, FPS_COMPAT_NR__llseek, 5, 1, NULL, (void *)fps_llseek_after_hook, "compat_llseek" },
    { &g_compat_uname_hooked, FPS_COMPAT_NR_uname, 1, 1, NULL, (void *)fps_uname_after_hook, "compat_uname" },
    /* { &g_compat_mmap2_hooked, FPS_COMPAT_NR_mmap2, 6, 1, NULL, (void *)fps_mmap_after_hook, "compat_mmap2" }, */
};

int fps_install_hooks(void)
{
    int ok = 0;
    unsigned long total = sizeof(g_hooks) / sizeof(g_hooks[0]);
    unsigned int i;

    for (i = 0; i < sizeof(g_hooks) / sizeof(g_hooks[0]); i++) {
        struct fps_hook_desc *hook = &g_hooks[i];
        int ret = fp_wrap_syscalln(hook->nr, hook->argc, hook->compat,
                                   hook->before, hook->after, NULL);

        if (ret == 0) {
            *hook->installed = 1;
            ok++;
            continue;
        }

        *hook->installed = 0;
        if (g_fps.log_events) {
            pr_err("[fps] hook_fail name=%s nr=%d compat=%d err=%d\n",
                   hook->name, hook->nr, hook->compat, ret);
        }
    }

    pr_info("[fps] kf: task_pid_nr_ns=%lx init_pid_ns=%lx fget=%lx d_path=%lx targets=%d\n",
            (unsigned long)fps_kf_task_pid_nr_ns,
            (unsigned long)fps_kf_init_pid_ns,
            (unsigned long)fps_kf_fget,
            (unsigned long)fps_kf_d_path,
            g_target_count);
    pr_info("[fps] init done hooks_ok=%d hooks_total=%lu enable=%d log=%d profile=%s uname_lite=%d bootid_lite=%d mmap_audit=%d focus_uid_set=%d focus_uid=%u\n",
            ok, total,
            g_fps.enable, g_fps.log_events, fps_profile_name(g_fps.profile),
            g_fps.uname_lite, g_fps.bootid_lite, g_fps.mmap_audit,
            g_fps.focus_uid_set, (unsigned int)g_fps.focus_uid);

    if ((unsigned long)ok != total) {
        fps_uninstall_hooks();
        return FPS_FAILED;
    }

    return FPS_SUCCESS;
}

void fps_uninstall_hooks(void)
{
    unsigned int i;

    for (i = 0; i < sizeof(g_hooks) / sizeof(g_hooks[0]); i++) {
        struct fps_hook_desc *hook = &g_hooks[i];

        if (!*hook->installed) {
            continue;
        }
        fp_unwrap_syscalln(hook->nr, hook->compat, hook->before, hook->after);
        *hook->installed = 0;
    }

    fps_fd_clear();
    fps_clear_write_states();
    pr_info("[fps] exit\n");
}
