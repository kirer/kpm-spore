/* SPDX-License-Identifier: GPL-2.0-or-later */

#include <linux/string.h>
#include <linux/printk.h>
#include <common.h>
#include <kputils.h>

#include "fps.h"

static struct fps_inline_lock g_fd_map_lock;

void fps_fd_clear(void)
{
    fps_inline_lock_acquire(&g_fd_map_lock);
    memset(g_fd_map, 0, sizeof(g_fd_map));
    fps_inline_lock_release(&g_fd_map_lock);
}

static unsigned int fps_fd_slot(int tgid, int fd)
{
    return (((unsigned short)(-14681 * tgid)) ^ ((unsigned short)(31153 * fd))) & 0x3FF;
}

static int fps_fd_entry_matches(const struct fps_fd_entry *entry, int tgid, int fd)
{
    return entry && entry->tgid == tgid && entry->fd == fd && entry->path[0];
}

static int fps_fd_entry_is_dir(const struct fps_fd_entry *entry)
{
    return entry && entry->path[0] && entry->is_dir;
}

static unsigned int fps_fd_find_slot_locked(int tgid, int fd, int want_empty)
{
    unsigned int start = fps_fd_slot(tgid, fd);
    unsigned int empty = FPS_FD_MAP_SIZE;
    unsigned int i;

    for (i = 0; i < FPS_FD_MAP_SIZE; i++) {
        unsigned int idx = (start + i) & (FPS_FD_MAP_SIZE - 1);

        if (fps_fd_entry_matches(&g_fd_map[idx], tgid, fd)) {
            return idx;
        }
        if (want_empty && empty == FPS_FD_MAP_SIZE && !g_fd_map[idx].path[0]) {
            empty = idx;
        }
    }

    return want_empty ? empty : FPS_FD_MAP_SIZE;
}

void fps_fd_put(int tgid, int fd, int is_dir, const char *path)
{
    unsigned int slot;

    if (!path || !path[0]) {
        return;
    }

    fps_inline_lock_acquire(&g_fd_map_lock);
    slot = fps_fd_find_slot_locked(tgid, fd, 1);
    if (slot >= FPS_FD_MAP_SIZE) {
        fps_inline_lock_release(&g_fd_map_lock);
        return;
    }
    g_fd_map[slot].tgid = tgid;
    g_fd_map[slot].fd = fd;
    g_fd_map[slot].is_dir = is_dir ? 1 : 0;
    g_fd_map[slot].spoof_read_pos = 0;
    strncpy(g_fd_map[slot].path, path, FPS_PATH_MAX - 1);
    g_fd_map[slot].path[FPS_PATH_MAX - 1] = '\0';
    fps_inline_lock_release(&g_fd_map_lock);
}

int fps_fd_get_base(int tgid, int fd, char out[FPS_PATH_MAX], int *is_dir)
{
    unsigned int slot;
    int found = 0;

    out[0] = '\0';
    if (is_dir) {
        *is_dir = 0;
    }
    fps_inline_lock_acquire(&g_fd_map_lock);
    slot = fps_fd_find_slot_locked(tgid, fd, 0);
    if (slot < FPS_FD_MAP_SIZE && fps_fd_entry_matches(&g_fd_map[slot], tgid, fd)) {
        strncpy(out, g_fd_map[slot].path, FPS_PATH_MAX - 1);
        out[FPS_PATH_MAX - 1] = '\0';
        if (is_dir) {
            *is_dir = fps_fd_entry_is_dir(&g_fd_map[slot]);
        }
        found = 1;
    }
    fps_inline_lock_release(&g_fd_map_lock);
    return found;
}

int fps_fd_get(int tgid, int fd, char out[FPS_PATH_MAX])
{
    int is_dir;

    return fps_fd_get_base(tgid, fd, out, &is_dir);
}

int fps_fd_get_read_pos(int tgid, int fd, unsigned long *offset)
{
    unsigned int slot;
    int found = 0;

    if (offset) {
        *offset = 0;
    }

    fps_inline_lock_acquire(&g_fd_map_lock);
    slot = fps_fd_find_slot_locked(tgid, fd, 0);
    if (slot < FPS_FD_MAP_SIZE && fps_fd_entry_matches(&g_fd_map[slot], tgid, fd)) {
        if (offset) {
            *offset = g_fd_map[slot].spoof_read_pos;
        }
        found = 1;
    }
    fps_inline_lock_release(&g_fd_map_lock);
    return found;
}

void fps_fd_advance_read_pos(int tgid, int fd, unsigned long amount)
{
    unsigned int slot;

    if (amount == 0) {
        return;
    }

    fps_inline_lock_acquire(&g_fd_map_lock);
    slot = fps_fd_find_slot_locked(tgid, fd, 0);
    if (slot < FPS_FD_MAP_SIZE && fps_fd_entry_matches(&g_fd_map[slot], tgid, fd)) {
        g_fd_map[slot].spoof_read_pos += amount;
    }
    fps_inline_lock_release(&g_fd_map_lock);
}

void fps_fd_set_read_pos(int tgid, int fd, unsigned long offset)
{
    unsigned int slot;

    fps_inline_lock_acquire(&g_fd_map_lock);
    slot = fps_fd_find_slot_locked(tgid, fd, 0);
    if (slot < FPS_FD_MAP_SIZE && fps_fd_entry_matches(&g_fd_map[slot], tgid, fd)) {
        g_fd_map[slot].spoof_read_pos = offset;
    }
    fps_inline_lock_release(&g_fd_map_lock);
}

void fps_fd_close(int tgid, int fd)
{
    unsigned int slot;

    fps_inline_lock_acquire(&g_fd_map_lock);
    slot = fps_fd_find_slot_locked(tgid, fd, 0);
    if (slot < FPS_FD_MAP_SIZE && fps_fd_entry_matches(&g_fd_map[slot], tgid, fd)) {
        memset(&g_fd_map[slot], 0, sizeof(g_fd_map[slot]));
    }
    fps_inline_lock_release(&g_fd_map_lock);
}
