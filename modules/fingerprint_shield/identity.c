/* SPDX-License-Identifier: GPL-2.0-or-later */

#include <linux/string.h>
#include <common.h>

#include "fps.h"

static const struct fps_identity_slot g_apple_slots[] = {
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
    {
        .model = "Phone16,1",
        .brand = "apple",
        .manufacturer = "Apple",
        .device = "T8140",
        .product = "applelite_cn",
        .platform = "t8140",
        .hardware = "T8140",
        .fingerprint = "apple/T8140/applelite:13/TP1A.240109.001/240109:user/release-keys",
        .family = "applelite",
        .board_id = "0x8140",
        .kernel_release = "6.12.58-android16",
        .kernel_version = "#1 SMP PREEMPT Thu Dec 18 10:32:41 UTC 2025",
        .proc_version = "Linux version 6.12.58-android16 (android-build@abfarm) #1 SMP PREEMPT Thu Dec 18 10:32:41 UTC 2025",
        .bogomips = "41.20",
    },
    {
        .model = "Phone17,3",
        .brand = "apple",
        .manufacturer = "Apple",
        .device = "T8250",
        .product = "applelite_pro",
        .platform = "t8250",
        .hardware = "T8250",
        .fingerprint = "apple/T8250/applelite:14/UP1A.250101.001/250101:user/release-keys",
        .family = "applelite",
        .board_id = "0x8250",
        .kernel_release = "6.12.80-android16",
        .kernel_version = "#1 SMP PREEMPT Mon Jan 6 03:12:11 UTC 2026",
        .proc_version = "Linux version 6.12.80-android16 (android-build@abfarm) #1 SMP PREEMPT Mon Jan 6 03:12:11 UTC 2026",
        .bogomips = "43.10",
    },
};

static const struct fps_identity_slot g_qcom_slots[] = {
    {
        .model = "SM8750-01",
        .brand = "qcom",
        .manufacturer = "Qualcomm",
        .device = "kalama_pro",
        .product = "qcom_global",
        .platform = "kalama",
        .hardware = "SM8750",
        .fingerprint = "qcom/kalama/qcom_global:14/UP1A.250101.001/250101:user/release-keys",
        .family = "qcomlite",
        .board_id = "0x8750",
        .kernel_release = "6.6.30-android15",
        .kernel_version = "#1 SMP PREEMPT Fri Jan 10 05:42:13 UTC 2026",
        .proc_version = "Linux version 6.6.30-android15 (android-build@abfarm) #1 SMP PREEMPT Fri Jan 10 05:42:13 UTC 2026",
        .bogomips = "38.40",
    },
    {
        .model = "SM8650-02",
        .brand = "qcom",
        .manufacturer = "Qualcomm",
        .device = "pineapple_plus",
        .product = "qcom_cn",
        .platform = "pineapple",
        .hardware = "SM8650",
        .fingerprint = "qcom/pineapple/qcom_cn:14/UP1A.250101.001/250101:user/release-keys",
        .family = "qcomlite",
        .board_id = "0x8650",
        .kernel_release = "6.6.22-android15",
        .kernel_version = "#1 SMP PREEMPT Wed Jan 8 04:30:00 UTC 2026",
        .proc_version = "Linux version 6.6.22-android15 (android-build@abfarm) #1 SMP PREEMPT Wed Jan 8 04:30:00 UTC 2026",
        .bogomips = "37.90",
    },
    {
        .model = "SM8550-03",
        .brand = "qcom",
        .manufacturer = "Qualcomm",
        .device = "lanai_ultra",
        .product = "qcom_ultra",
        .platform = "lanai",
        .hardware = "SM8550",
        .fingerprint = "qcom/lanai/qcom_ultra:13/TP1A.240501.001/240501:user/release-keys",
        .family = "qcomlite",
        .board_id = "0x8550",
        .kernel_release = "5.15.182-android14",
        .kernel_version = "#1 SMP PREEMPT Tue May 7 06:08:17 UTC 2025",
        .proc_version = "Linux version 5.15.182-android14 (android-build@abfarm) #1 SMP PREEMPT Tue May 7 06:08:17 UTC 2025",
        .bogomips = "36.80",
    },
};

static unsigned int fps_slot_pool_size(int profile)
{
    if (profile == FPS_PROFILE_STEALTH_QCOM) {
        return sizeof(g_qcom_slots) / sizeof(g_qcom_slots[0]);
    }
    return sizeof(g_apple_slots) / sizeof(g_apple_slots[0]);
}

void fps_refresh_identity_session(const struct fps_ctx *ctx)
{
    unsigned long flags;

    if (!ctx || ctx->pid <= 0 || ctx->tgid <= 0) {
        return;
    }
    if (ctx->pid != ctx->tgid) {
        return;
    }
    if (!ctx->comm[0] || ctx->comm[0] == ':') {
        return;
    }
    if (strcmp(ctx->comm, "main") == 0 || strcmp(ctx->comm, "-") == 0) {
        return;
    }

    fps_state_lock(&flags);
    if (ctx->tgid != g_fps.identity_tgid) {
        g_fps.identity_tgid = ctx->tgid;
        g_fps.identity_session++;
        g_fps.identity_slot_valid = 0;
    }
    fps_state_unlock(flags);
}

static unsigned int fps_current_slot_index(void)
{
    unsigned long flags;
    int profile;
    unsigned int session;
    int cached_valid;
    int cached_slot_session;
    int cached_pool_size;
    int cached_slot;
    int last_slot;
    unsigned int pool_size;
    unsigned int slot;

    fps_state_lock(&flags);
    profile = g_fps.profile;
    session = g_fps.identity_session;
    cached_valid = g_fps.identity_slot_valid;
    cached_slot_session = g_fps.identity_slot_session;
    cached_pool_size = g_fps.identity_slot_pool_size;
    cached_slot = g_fps.identity_slot;
    last_slot = g_fps.identity_last_slot;
    fps_state_unlock(flags);

    pool_size = fps_slot_pool_size(profile);
    if (cached_valid && cached_slot_session == (int)session && cached_pool_size == (int)pool_size) {
        return (unsigned int)cached_slot;
    }

    slot = session % pool_size;
    if ((int)slot == last_slot) {
        slot = (slot + 1) % pool_size;
    }

    fps_state_lock(&flags);
    g_fps.identity_slot = (int)slot;
    g_fps.identity_last_slot = (int)slot;
    g_fps.identity_slot_session = (int)session;
    g_fps.identity_slot_pool_size = (int)pool_size;
    g_fps.identity_slot_valid = 1;
    fps_state_unlock(flags);
    return slot;
}

const struct fps_identity_slot *fps_current_slot(void)
{
    unsigned int slot = fps_current_slot_index();

    if (g_fps.profile == FPS_PROFILE_STEALTH_QCOM) {
        return &g_qcom_slots[slot];
    }
    return &g_apple_slots[slot];
}

static unsigned int fps_mix(unsigned int x)
{
    x ^= x >> 16;
    x *= 0x7feb352dU;
    x ^= x >> 15;
    x *= 0x846ca68bU;
    x ^= x >> 16;
    return x;
}

unsigned int fps_session_hash(unsigned int salt)
{
    unsigned long flags;
    unsigned int profile;
    uid_t focus_uid;
    unsigned int session;

    fps_state_lock(&flags);
    profile = (unsigned int)g_fps.profile;
    focus_uid = g_fps.focus_uid;
    session = g_fps.identity_session;
    fps_state_unlock(flags);

    return fps_mix(((unsigned int)focus_uid << 1) ^ session ^ (profile << 9) ^ salt);
}

void fps_refresh_dynamic_values(void)
{
    static const char alphabet[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    unsigned long flags;
    unsigned int seed;
    unsigned int session;
    uid_t focus_uid;
    char imei[16];
    char serial[16];
    int i;
    int sum = 0;

    fps_state_lock(&flags);
    if (g_fps.dynamic_value_session == (int)g_fps.identity_session &&
        g_fps.dynamic_imei[0] && g_fps.dynamic_serial[0]) {
        fps_state_unlock(flags);
        return;
    }
    session = g_fps.identity_session;
    focus_uid = g_fps.focus_uid;
    fps_state_unlock(flags);

    seed = fps_mix((unsigned int)focus_uid ^ session ^ 0x9e3779b9U);
    imei[0] = '3';
    imei[1] = '5';

    for (i = 2; i < 14; i++) {
        seed = fps_mix(seed + (unsigned int)i * 17U);
        imei[i] = (char)('0' + (seed % 10));
    }

    for (i = 0; i < 14; i++) {
        int d = imei[i] - '0';
        if (i & 1) {
            d *= 2;
            if (d > 9) {
                d -= 9;
            }
        }
        sum += d;
    }
    imei[14] = (char)('0' + ((10 - (sum % 10)) % 10));
    imei[15] = '\0';

    for (i = 0; i < 12; i++) {
        seed = fps_mix(seed + 29U + (unsigned int)i * 7U);
        serial[i] = alphabet[seed % (sizeof(alphabet) - 1)];
    }
    serial[12] = '\0';

    fps_state_lock(&flags);
    if (g_fps.dynamic_value_session != (int)session ||
        !g_fps.dynamic_imei[0] || !g_fps.dynamic_serial[0]) {
        strncpy(g_fps.dynamic_imei, imei, sizeof(g_fps.dynamic_imei) - 1);
        g_fps.dynamic_imei[sizeof(g_fps.dynamic_imei) - 1] = '\0';
        strncpy(g_fps.dynamic_serial, serial, sizeof(g_fps.dynamic_serial) - 1);
        g_fps.dynamic_serial[sizeof(g_fps.dynamic_serial) - 1] = '\0';
        g_fps.dynamic_value_session = (int)session;
    }
    fps_state_unlock(flags);
}
