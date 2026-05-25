/* SPDX-License-Identifier: GPL-2.0-or-later */

#ifndef _FINGERPRINT_SHIELD_H
#define _FINGERPRINT_SHIELD_H

#ifdef FPS_HOST_TEST
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>
#ifndef __user
#define __user
#endif
#else
#include <compiler.h>
#include <ktypes.h>
#include <kpmodule.h>
#include <stdarg.h>
/* Local IS_ERR/PTR_ERR implementation (no linux/err.h in KPM headers) */
#ifndef IS_ERR
#define IS_ERR(x) ((unsigned long)(x) >= (unsigned long)-4095UL)
#define PTR_ERR(x) ((long)(x))
#define ERR_PTR(x) ((void *)((long)(x)))
#endif

/* Hardcoded f_path offset in struct file (auto-discovered: 0x10) */
#define FPS_FILE_F_PATH_OFFSET 0x10

/* Forward declarations for PID/TGID resolution via kallsyms */
struct pid;
struct pid_namespace;
#endif

#define FPS_SUCCESS 0
#define FPS_FAILED  (-1)

#define FPS_FD_MAP_SIZE 1024
#define FPS_PATH_MAX 256
#define FPS_TEXT_MAX 2048
#define FPS_MMAP_SCAN_MAX 0x20000

#define __NR_read        63
#define __NR_write       64
#define __NR_writev      66
#define __NR_pread64     67
#define __NR_openat      56
#define __NR_openat2     437
#define __NR_close       57
#define __NR_ioctl       29
#define __NR_lseek       62
#define __NR_uname       160
#define __NR_newfstatat  79
#define __NR_mmap        222
#define FPS_NR_mmap2     192

#define FPS_COMPAT_NR_read       3
#define FPS_COMPAT_NR_write      4
#define FPS_COMPAT_NR_close      6
#define FPS_COMPAT_NR_writev     146
#define FPS_COMPAT_NR_lseek      19
#define FPS_COMPAT_NR_uname      122
#define FPS_COMPAT_NR__llseek    140
#define FPS_COMPAT_NR_pread64    180
#define FPS_COMPAT_NR_mmap2      192
#define FPS_COMPAT_NR_openat     322
#define FPS_COMPAT_NR_fstatat64  327
#define FPS_COMPAT_NR_openat2    437

#define FPS_PROFILE_ANDROID       0
#define FPS_PROFILE_APPLE         1
#define FPS_PROFILE_HYBRID        2
#define FPS_PROFILE_STEALTH       3
#define FPS_PROFILE_STEALTH_APPLE 4
#define FPS_PROFILE_STEALTH_QCOM  5

struct fps_fd_entry {
    int tgid;
    int fd;
    int is_dir;
    unsigned long spoof_read_pos;
    char path[FPS_PATH_MAX];
};

struct fps_identity_slot {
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

struct fps_utsname {
    char sysname[65];
    char nodename[65];
    char release[65];
    char version[65];
    char machine[65];
    char domainname[65];
};

struct fps_state {
    int enable;
    int log_events;
    int mmap_audit;
    int profile;
    int uname_lite;
    int bootid_lite;
    uid_t focus_uid;
    int focus_uid_set;
    unsigned long seq;
    int identity_tgid;
    unsigned int identity_session;
    int identity_slot;
    int identity_last_slot;
    int identity_slot_session;
    int identity_slot_pool_size;
    int identity_slot_valid;
    int dynamic_value_session;
    char dynamic_imei[16];
    char dynamic_serial[16];
    unsigned int boot_read_count;
    int boot_real_id_valid;
    char boot_real_id[64];
};

struct fps_ctx {
    uid_t uid;
    int pid;
    int tgid;
    char comm[16];
};

struct fps_inline_lock {
    volatile unsigned int word;
};

enum fps_prop_key_type {
    FPS_PROP_NONE = 0,
    FPS_PROP_FINGERPRINT = 1,
    FPS_PROP_IMEI = 2,
    FPS_PROP_SERIAL = 3,
    FPS_PROP_MODEL = 4,
    FPS_PROP_DEVICE = 5,
    FPS_PROP_PRODUCT = 6,
    FPS_PROP_PLATFORM = 7,
    FPS_PROP_MANUFACTURER = 8,
    FPS_PROP_BOOTLOADER = 9,
    FPS_PROP_BOOT_REASON = 10,
};

extern struct fps_state g_fps;
extern struct fps_fd_entry g_fd_map[FPS_FD_MAP_SIZE];

void fps_reset_state(void);
int fps_should_watch_uid(uid_t uid);
unsigned long fps_next_seq(void);
void fps_state_lock(unsigned long *flags);
void fps_state_unlock(unsigned long flags);
const char *fps_profile_name(int profile);
int fps_parse_profile(const char *args, int current);
int fps_parse_bool_arg(const char *args, const char *key, int *out);
int fps_parse_uid_arg(const char *args, uid_t *uid, int *uid_set);
void fps_fill_ctx(struct fps_ctx *ctx);

void fps_fd_clear(void);
void fps_fd_put(int tgid, int fd, int is_dir, const char *path);
int fps_fd_get(int tgid, int fd, char out[FPS_PATH_MAX]);
int fps_fd_get_base(int tgid, int fd, char out[FPS_PATH_MAX], int *is_dir);
int fps_fd_get_read_pos(int tgid, int fd, unsigned long *offset);
void fps_fd_advance_read_pos(int tgid, int fd, unsigned long amount);
void fps_fd_set_read_pos(int tgid, int fd, unsigned long offset);
void fps_fd_close(int tgid, int fd);

const struct fps_identity_slot *fps_current_slot(void);
void fps_refresh_identity_session(const struct fps_ctx *ctx);
void fps_refresh_dynamic_values(void);
unsigned int fps_session_hash(unsigned int salt);
int fps_build_for_path(const char *path, char *out, unsigned long out_len, const char *sample);
int fps_build_uname(struct fps_utsname *out);
int fps_build_property_value(enum fps_prop_key_type key, char *out, unsigned long out_len);
int fps_is_target_path(const char *path);
enum fps_prop_key_type fps_classify_property_key(const char *token);
int fps_is_property_file_path(const char *path);
int fps_is_stat_spoof_path(const char *path);
int fps_is_mmap_spoof_path(const char *path);
unsigned long fps_resolve_text_len(int build_len, unsigned long cap);
unsigned long fps_slice_text(const char *text, unsigned long text_len, unsigned long offset,
                             unsigned long limit, const char **slice_start);
int fps_scan_property_buffer(const char *path, char *buf, unsigned long scan_len,
                             int (*build_value)(enum fps_prop_key_type key, char *out, unsigned long out_len));

long fps_control0(const char *args, char *__user out_msg, int outlen);
int fps_install_hooks(void);
void fps_uninstall_hooks(void);
void fps_clear_write_states(void);
void fps_resolve_pid_funcs(void);
void fps_init_targets(void);

#ifdef FPS_HOST_TEST
static inline void fps_inline_lock_acquire(struct fps_inline_lock *lock)
{
    while (__sync_lock_test_and_set(&lock->word, 1U)) {
    }
}

static inline void fps_inline_lock_release(struct fps_inline_lock *lock)
{
    __sync_lock_release(&lock->word);
}
#else
static inline void fps_inline_lock_acquire(struct fps_inline_lock *lock)
{
    unsigned int tmp;
    unsigned int got;

    do {
        do {
            __asm__ volatile(
                "ldaxr %w0, [%1]\n"
                : "=&r"(tmp)
                : "r"(&lock->word)
                : "memory");
        } while (tmp != 0U);

        __asm__ volatile(
            "stxr %w0, %w2, [%1]\n"
            : "=&r"(got)
            : "r"(&lock->word), "r"(1U)
            : "memory");
    } while (got != 0U);
}

static inline void fps_inline_lock_release(struct fps_inline_lock *lock)
{
    __asm__ volatile(
        "stlr %w1, [%0]\n"
        :
        : "r"(&lock->word), "r"(0U)
        : "memory");
}
#endif

#ifndef FPS_HOST_TEST
int fps_snprintf(char *buf, size_t size, const char *fmt, ...);
#define snprintf fps_snprintf
#endif

#endif
