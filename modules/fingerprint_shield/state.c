/* SPDX-License-Identifier: GPL-2.0-or-later */

#include <linux/string.h>
#include <linux/printk.h>
#include <common.h>
#include <kputils.h>

#include "fps.h"

struct fps_state g_fps;
struct fps_fd_entry g_fd_map[FPS_FD_MAP_SIZE];
static volatile int g_state_lock;

static void fps_atomic_lock(volatile int *lock_word)
{
    (void)lock_word;
}

static void fps_atomic_unlock(volatile int *lock_word)
{
    (void)lock_word;
}

void fps_state_lock(unsigned long *flags)
{
    if (flags) {
        *flags = 0;
    }
    fps_atomic_lock(&g_state_lock);
}

void fps_state_unlock(unsigned long flags)
{
    (void)flags;
    fps_atomic_unlock(&g_state_lock);
}

void fps_reset_state(void)
{
    unsigned long flags;

    fps_fd_clear();
    fps_state_lock(&flags);
    memset(&g_fps, 0, sizeof(g_fps));

    g_fps.enable = 1;
    g_fps.log_events = 1;
    g_fps.mmap_audit = 1;
    g_fps.profile = FPS_PROFILE_ANDROID;
    g_fps.focus_uid = (uid_t)-1;
    g_fps.identity_tgid = -1;
    g_fps.dynamic_value_session = -1;
    fps_state_unlock(flags);
}

int fps_should_watch_uid(uid_t uid)
{
    unsigned long flags;
    int enable;
    int focus_uid_set;
    uid_t focus_uid;

    fps_state_lock(&flags);
    enable = g_fps.enable;
    focus_uid_set = g_fps.focus_uid_set;
    focus_uid = g_fps.focus_uid;
    fps_state_unlock(flags);

    if (!enable) {
        return 0;
    }
    if (!focus_uid_set) {
        return 0;
    }
    return uid == focus_uid;
}

unsigned long fps_next_seq(void)
{
    unsigned long flags;
    unsigned long seq;

    fps_state_lock(&flags);
    g_fps.seq++;
    seq = g_fps.seq;
    fps_state_unlock(flags);
    return seq;
}

void fps_fill_ctx(struct fps_ctx *ctx)
{
    if (!ctx) {
        return;
    }

    memset(ctx, 0, sizeof(*ctx));
    ctx->uid = current_uid();
    ctx->pid = 0;
    ctx->tgid = 0;
    strcpy(ctx->comm, "unknown");
}
