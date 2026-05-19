/* SPDX-License-Identifier: GPL-2.0-or-later */

#include <linux/string.h>
#include <linux/printk.h>
#include <common.h>
#include <kputils.h>

#include "fps.h"

static void fps_write_response(char *__user out_msg, int outlen, const char *response)
{
    int copy_len;

    if (!out_msg || outlen <= 0 || !response) {
        return;
    }

    copy_len = (int)strlen(response) + 1;
    if (copy_len > outlen) {
        copy_len = outlen;
    }
    compat_copy_to_user(out_msg, response, copy_len);
}

long fps_control0(const char *args, char __user *out_msg, int outlen)
{
    static char response[256];
    int value;
    uid_t uid;
    int uid_set;
    unsigned long flags;

    if (!args) {
        args = "";
    }

    if (strstr(args, "clear")) {
        fps_reset_state();
    }

    fps_state_lock(&flags);
    if (fps_parse_bool_arg(args, "log=", &value)) {
        g_fps.log_events = value;
    }
    if (fps_parse_bool_arg(args, "enable=", &value)) {
        g_fps.enable = value;
    }
    if (fps_parse_bool_arg(args, "uname_lite=", &value) ||
        strstr(args, "uname-lite") || strstr(args, "unamelite")) {
        if (strstr(args, "uname-lite") || strstr(args, "unamelite")) {
            g_fps.uname_lite = 1;
        } else {
            g_fps.uname_lite = value;
        }
    }
    if (fps_parse_bool_arg(args, "bootid_lite=", &value) ||
        strstr(args, "bootid-lite") || strstr(args, "bootidlite")) {
        if (strstr(args, "bootid-lite") || strstr(args, "bootidlite")) {
            g_fps.bootid_lite = 1;
        } else {
            g_fps.bootid_lite = value;
        }
    }
    if (fps_parse_bool_arg(args, "mmap_audit=", &value)) {
        g_fps.mmap_audit = value;
    }

    uid = g_fps.focus_uid;
    uid_set = g_fps.focus_uid_set;
    if (fps_parse_uid_arg(args, &uid, &uid_set)) {
        g_fps.focus_uid = uid;
        g_fps.focus_uid_set = uid_set;
    }

    g_fps.profile = fps_parse_profile(args, g_fps.profile);

    snprintf(response, sizeof(response),
             "ok enable=%d log=%d profile=%s uname_lite=%d bootid_lite=%d mmap_audit=%d focus_uid_set=%d focus_uid=%u seq=%lu",
             g_fps.enable,
             g_fps.log_events,
             fps_profile_name(g_fps.profile),
             g_fps.uname_lite,
             g_fps.bootid_lite,
             g_fps.mmap_audit,
             g_fps.focus_uid_set,
             (unsigned int)g_fps.focus_uid,
             g_fps.seq);
    fps_state_unlock(flags);

    fps_write_response(out_msg, outlen, response);

    if (g_fps.log_events) {
        pr_info("[fps] ctl0 args=%s -> %s\n", args, response);
    }
    return 0;
}
