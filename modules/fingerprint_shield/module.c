/* SPDX-License-Identifier: GPL-2.0-or-later */

#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <common.h>
#include <kputils.h>
#include <linux/string.h>

#include "symbols.h"
#include "fps.h"

KPM_NAME("kpm-fingerprint-shield");
KPM_VERSION("0.1.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("kpm-spore");
KPM_DESCRIPTION("[UNVERIFIED] Fingerprint spoofing module for target UID");

static long fingerprint_shield_init(const char *args, const char *event, void *__user reserved)
{
    int ret;

    pr_info("[fps] fingerprint_shield loading, event=%s args=%s\n",
            event ? event : "(null)", args ? args : "");

    fps_reset_state();
    ret = init_symbols();
    if (ret != FPS_SUCCESS) {
        pr_err("[fps] required symbol resolution failed: %d\n", ret);
        return FPS_FAILED;
    }

    fps_resolve_pid_funcs();
    fps_init_targets();

    ret = fps_install_hooks();
    if (ret != FPS_SUCCESS) {
        pr_err("[fps] install hooks failed: %d\n", ret);
        return FPS_FAILED;
    }

    pr_info("[fps] fingerprint_shield loaded\n");
    return 0;
}

static long fingerprint_shield_exit(void *__user reserved)
{
    fps_uninstall_hooks();
    pr_info("[fps] fingerprint_shield unloaded\n");
    return 0;
}

KPM_INIT(fingerprint_shield_init);
KPM_CTL0(fps_control0);
KPM_EXIT(fingerprint_shield_exit);
