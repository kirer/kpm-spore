/* SPDX-License-Identifier: GPL-2.0-or-later */

#include <linux/string.h>

#include "fps.h"

static int fps_append_text(char *out, unsigned long cap, const char *text)
{
    unsigned long len = strlen(out);
    unsigned long left;

    if (len >= cap) {
        return 0;
    }
    left = cap - len;
    if (left <= 1) {
        return 0;
    }
    strncat(out, text, left - 1);
    return (int)strlen(out);
}

static int fps_stealth_cpuinfo(char *out, unsigned long out_len)
{
    unsigned int hash = fps_session_hash(0x13579bdfU);
    unsigned int rev = 4U + (hash % 3U);
    unsigned int bogomips_major = 41U + (hash % 4U);
    unsigned int bogomips_minor = (hash >> 3) % 100U;
    const char *hardware = (hash & 1U) ? "MT6895" : "MT6895Z";

    return snprintf(out, out_len,
                    "Processor\t: AArch64 Processor rev %u (aarch64)\n"
                    "processor\t: 0\n"
                    "BogoMIPS\t: %u.%02u\n"
                    "Hardware\t: %s\n",
                    rev, bogomips_major, bogomips_minor, hardware);
}

static int fps_build_cpuinfo(char *out, unsigned long out_len)
{
    const struct fps_identity_slot *slot = fps_current_slot();

    if (g_fps.profile == FPS_PROFILE_STEALTH_APPLE || g_fps.profile == FPS_PROFILE_STEALTH_QCOM) {
        return snprintf(out, out_len,
                        "Processor\t: AArch64 Processor rev 4 (aarch64)\n"
                        "processor\t: 0\n"
                        "BogoMIPS\t: %s\n"
                        "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm lrcpc dcpop asimddp\n"
                        "Hardware\t: %s\n",
                        slot->bogomips, slot->hardware);
    }

    if (g_fps.profile == FPS_PROFILE_STEALTH) {
        return fps_stealth_cpuinfo(out, out_len);
    }

    if (g_fps.profile == FPS_PROFILE_APPLE) {
        return snprintf(out, out_len,
                        "Processor\t: Apple virtual CPU\n"
                        "processor\t: 0\n"
                        "BogoMIPS\t: 38.40\n"
                        "Hardware\t: AppleSilicon\n");
    }

    if (g_fps.profile == FPS_PROFILE_HYBRID) {
        return snprintf(out, out_len,
                        "Processor\t: AArch64 Processor rev 13 (aarch64)\n"
                        "processor\t: 0\n"
                        "BogoMIPS\t: 46.00\n"
                        "Hardware\t: HybridCore\n");
    }

    return snprintf(out, out_len,
                    "Processor\t: AArch64 Processor rev 14 (aarch64)\n"
                    "processor\t: 0\n"
                    "BogoMIPS\t: 52.00\n"
                    "Hardware\t: MT6895\n");
}

static int fps_build_meminfo(char *out, unsigned long out_len)
{
    int total = 8126464;
    int free_mem = 1720320;
    int available = 4022784;
    int buffers = 118744;
    int cached = 1682944;

    if (g_fps.profile == FPS_PROFILE_APPLE) {
        total = 6291456;
        free_mem = 1328128;
        available = 3186688;
        buffers = 94208;
        cached = 1210368;
    } else if (g_fps.profile == FPS_PROFILE_HYBRID) {
        total = 7340032;
        free_mem = 1515520;
        available = 3518464;
        buffers = 106496;
        cached = 1425408;
    } else if (g_fps.profile == FPS_PROFILE_STEALTH) {
        unsigned int hash = fps_session_hash(0x2468ace0U);

        total = 8126464 + (int)((hash % 7U) << 12);
        free_mem = 1720320 + (int)(((hash >> 3) % 9U) << 11);
        available = 4022784 + (int)(((hash >> 5) % 9U) << 12);
        buffers = 118744 + (int)(((hash >> 7) % 7U) << 9);
        cached = 1682944 + (int)(((hash >> 11) % 9U) << 11);
    }

    return snprintf(out, out_len,
                    "MemTotal:        %d kB\n"
                    "MemFree:         %d kB\n"
                    "MemAvailable:    %d kB\n"
                    "Buffers:          %d kB\n"
                    "Cached:          %d kB\n",
                    total, free_mem, available, buffers, cached);
}

static int fps_build_proc_version(char *out, unsigned long out_len)
{
    const struct fps_identity_slot *slot = fps_current_slot();

    if (g_fps.profile == FPS_PROFILE_STEALTH_APPLE || g_fps.profile == FPS_PROFILE_STEALTH_QCOM) {
        return snprintf(out, out_len, "%s\n", slot->proc_version);
    }
    if (g_fps.profile == FPS_PROFILE_APPLE) {
        return snprintf(out, out_len,
                        "Darwin Kernel Version 23.6.0: root:xnu-10002.141.3~1/RELEASE_ARM64_T8150\n");
    }
    if (g_fps.profile == FPS_PROFILE_HYBRID) {
        return snprintf(out, out_len,
                        "Linux version 5.10.168-android13-11-gki (android-build@abfarm) #1 SMP PREEMPT Thu Jan 18 08:40:00 UTC 2024\n");
    }
    if (g_fps.profile == FPS_PROFILE_STEALTH) {
        return 0;
    }
    return snprintf(out, out_len,
                    "Linux version 5.10.168-android12-9-gki (android-build@abfarm) #1 SMP PREEMPT Wed Nov 15 09:18:00 UTC 2023\n");
}

static int fps_build_boot_id(char *out, unsigned long out_len, const char *sample)
{
    const char *default_base = "8f3c7d22-6a18-4fe8-9a5b-b5d21d8c4e71";
    char base[sizeof(g_fps.boot_real_id)];
    unsigned long flags;
    unsigned int profile;
    int bootid_lite;
    unsigned int boot_read_count;
    int boot_real_id_valid;

    fps_state_lock(&flags);
    profile = (unsigned int)g_fps.profile;
    bootid_lite = g_fps.bootid_lite;
    if (sample && sample[0] && !g_fps.boot_real_id_valid) {
        strncpy(g_fps.boot_real_id, sample, sizeof(g_fps.boot_real_id) - 1);
        g_fps.boot_real_id[sizeof(g_fps.boot_real_id) - 1] = '\0';
        g_fps.boot_real_id_valid = 1;
    }
    boot_real_id_valid = g_fps.boot_real_id_valid;
    if (boot_real_id_valid) {
        strncpy(base, g_fps.boot_real_id, sizeof(base) - 1);
        base[sizeof(base) - 1] = '\0';
    } else {
        strncpy(base, default_base, sizeof(base) - 1);
        base[sizeof(base) - 1] = '\0';
    }
    if ((profile == FPS_PROFILE_STEALTH ||
         profile == FPS_PROFILE_STEALTH_APPLE ||
         profile == FPS_PROFILE_STEALTH_QCOM) && bootid_lite) {
        g_fps.boot_read_count++;
        boot_read_count = g_fps.boot_read_count;
    } else {
        boot_read_count = g_fps.boot_read_count;
    }
    fps_state_unlock(flags);

    if (profile == FPS_PROFILE_APPLE) {
        return snprintf(out, out_len, "%s\n", "00000000-0000-4000-8000-APPLEFAKE2026");
    }
    if (profile == FPS_PROFILE_HYBRID) {
        return snprintf(out, out_len, "%s\n", "4c9db1f8-3f23-4cb0-99d1-6d9a1e2f7714");
    }
    if ((profile == FPS_PROFILE_STEALTH ||
         profile == FPS_PROFILE_STEALTH_APPLE ||
         profile == FPS_PROFILE_STEALTH_QCOM) && bootid_lite) {
        snprintf(out, out_len, "%s", base);
        if (boot_read_count > 1) {
            unsigned long len = strlen(out);
            while (len > 0 && (out[len - 1] == '\n' || out[len - 1] == '\r')) {
                out[--len] = '\0';
            }
            if (len > 0) {
                out[len - 1] = "0123456789abcd"[(boot_read_count > 15 ? 15 : boot_read_count)];
            }
            fps_append_text(out, out_len, "\n");
            return (int)strlen(out);
        }
        fps_append_text(out, out_len, "\n");
        return (int)strlen(out);
    }

    return snprintf(out, out_len, "%s\n", default_base);
}

static int fps_build_atag_devinfo(char *out, unsigned long out_len)
{
    const struct fps_identity_slot *slot = fps_current_slot();

    if (g_fps.profile != FPS_PROFILE_STEALTH_APPLE && g_fps.profile != FPS_PROFILE_STEALTH_QCOM) {
        return 0;
    }

    return snprintf(out, out_len,
                    "platform=%s\n"
                    "soc=%s\n"
                    "board_id=%s\n",
                    slot->platform, slot->hardware, slot->board_id);
}

static int fps_build_build_prop(char *out, unsigned long out_len)
{
    const struct fps_identity_slot *slot = fps_current_slot();
    const char *brand = "android";
    const char *manufacturer = "MediaTek";
    const char *device = "k69v1_64";
    const char *model = "MT6895";
    const char *product = "mtk_global";
    const char *fingerprint = "android/MT6895/mtk_global:12/SP1A.210812.016/eng.user/release-keys";

    if (g_fps.profile == FPS_PROFILE_STEALTH_APPLE || g_fps.profile == FPS_PROFILE_STEALTH_QCOM) {
        brand = slot->brand;
        manufacturer = slot->manufacturer;
        device = slot->device;
        model = slot->model;
        product = slot->product;
        fingerprint = slot->fingerprint;
    } else if (g_fps.profile == FPS_PROFILE_APPLE) {
        brand = "apple";
        manufacturer = "Apple";
        device = "T8150";
        model = "Phone16,2";
        product = "applelite_global";
        fingerprint = "apple/T8150/applelite:13/TP1A.240109.001/240109:user/release-keys";
    } else if (g_fps.profile == FPS_PROFILE_HYBRID) {
        brand = "hybrid";
        manufacturer = "Hybrid";
        device = "hx1";
        model = "HX-01";
        product = "hybrid_global";
        fingerprint = "hybrid/hx1/hybrid_global:13/TP1A.221005.002/eng.user/release-keys";
    }

    fps_refresh_dynamic_values();
    return snprintf(out, out_len,
                    "ro.product.brand=%s\n"
                    "ro.product.manufacturer=%s\n"
                    "ro.product.device=%s\n"
                    "ro.product.model=%s\n"
                    "ro.product.name=%s\n"
                    "ro.build.fingerprint=%s\n"
                    "ro.serialno=%s\n"
                    "ro.ril.oem.imei=%s\n",
                    brand, manufacturer, device, model, product,
                    fingerprint, g_fps.dynamic_serial[0] ? g_fps.dynamic_serial : "A1B2C3D4E5F6",
                    g_fps.dynamic_imei[0] ? g_fps.dynamic_imei : "356789012345678");
}

static int fps_is_build_prop_text_path(const char *path)
{
    return path && strstr(path, "build.prop") != NULL;
}

static int fps_build_property_read_text(char *out, unsigned long out_len)
{
    char fingerprint[128];
    char imei[32];
    char serial[32];
    char model[64];
    char device[64];
    char product[64];
    char platform[64];
    char manufacturer[64];
    char bootloader[64];
    char boot_reason[64];

    if (fps_build_property_value(FPS_PROP_FINGERPRINT, fingerprint, sizeof(fingerprint)) <= 0) return 0;
    if (fps_build_property_value(FPS_PROP_IMEI, imei, sizeof(imei)) <= 0) return 0;
    if (fps_build_property_value(FPS_PROP_SERIAL, serial, sizeof(serial)) <= 0) return 0;
    if (fps_build_property_value(FPS_PROP_MODEL, model, sizeof(model)) <= 0) return 0;
    if (fps_build_property_value(FPS_PROP_DEVICE, device, sizeof(device)) <= 0) return 0;
    if (fps_build_property_value(FPS_PROP_PRODUCT, product, sizeof(product)) <= 0) return 0;
    if (fps_build_property_value(FPS_PROP_PLATFORM, platform, sizeof(platform)) <= 0) return 0;
    if (fps_build_property_value(FPS_PROP_MANUFACTURER, manufacturer, sizeof(manufacturer)) <= 0) return 0;
    if (fps_build_property_value(FPS_PROP_BOOTLOADER, bootloader, sizeof(bootloader)) <= 0) return 0;
    if (fps_build_property_value(FPS_PROP_BOOT_REASON, boot_reason, sizeof(boot_reason)) <= 0) return 0;

    return snprintf(out, out_len,
                    "ro.build.fingerprint=%s\n"
                    "ro.ril.oem.imei=%s\n"
                    "ro.serialno=%s\n"
                    "ro.boot.serialno=%s\n"
                    "ro.product.model=%s\n"
                    "ro.product.device=%s\n"
                    "ro.product.name=%s\n"
                    "ro.board.platform=%s\n"
                    "ro.product.manufacturer=%s\n"
                    "ro.bootloader=%s\n"
                    "ro.boot.bootreason=%s\n",
                    fingerprint, imei, serial, serial, model, device, product,
                    platform, manufacturer, bootloader, boot_reason);
}

static int fps_is_imei_path(const char *path)
{
    return strstr(path, "imei") != NULL || strstr(path, "deviceid") != NULL;
}

static int fps_is_serial_path(const char *path)
{
    return strstr(path, "serial") != NULL || strstr(path, "sno") != NULL;
}

static const char *fps_default_manufacturer(void)
{
    switch (g_fps.profile) {
    case FPS_PROFILE_APPLE:
        return "Apple";
    case FPS_PROFILE_HYBRID:
        return "Hybrid";
    default:
        return "MediaTek";
    }
}

static const char *fps_default_device(void)
{
    switch (g_fps.profile) {
    case FPS_PROFILE_APPLE:
        return "T8150";
    case FPS_PROFILE_HYBRID:
        return "hx1";
    default:
        return "k69v1_64";
    }
}

static const char *fps_default_model(void)
{
    switch (g_fps.profile) {
    case FPS_PROFILE_APPLE:
        return "Phone16,2";
    case FPS_PROFILE_HYBRID:
        return "HX-01";
    default:
        return "MT6895";
    }
}

static const char *fps_default_product(void)
{
    switch (g_fps.profile) {
    case FPS_PROFILE_APPLE:
        return "applelite_global";
    case FPS_PROFILE_HYBRID:
        return "hybrid_global";
    default:
        return "mtk_global";
    }
}

static const char *fps_default_platform(void)
{
    switch (g_fps.profile) {
    case FPS_PROFILE_APPLE:
        return "t8150";
    case FPS_PROFILE_HYBRID:
        return "hybrid";
    default:
        return "mt6895";
    }
}

static const char *fps_default_fingerprint(void)
{
    switch (g_fps.profile) {
    case FPS_PROFILE_APPLE:
        return "apple/T8150/applelite:13/TP1A.240109.001/240109:user/release-keys";
    case FPS_PROFILE_HYBRID:
        return "hybrid/hx1/hybrid_global:13/TP1A.221005.002/eng.user/release-keys";
    default:
        return "android/MT6895/mtk_global:12/SP1A.210812.016/eng.user/release-keys";
    }
}

static const char *fps_default_bootloader(void)
{
    if (g_fps.profile == FPS_PROFILE_APPLE || g_fps.profile == FPS_PROFILE_STEALTH_APPLE) {
        return "iBoot-11881.41.5";
    }
    if (g_fps.profile == FPS_PROFILE_STEALTH_QCOM) {
        return "QBL-8750.1.2";
    }
    return "unknown";
}

static const char *fps_default_boot_reason(void)
{
    if (g_fps.profile == FPS_PROFILE_APPLE || g_fps.profile == FPS_PROFILE_STEALTH_APPLE) {
        return "reboot,hard_reset";
    }
    if (g_fps.profile == FPS_PROFILE_STEALTH_QCOM) {
        return "reboot,cold";
    }
    return "reboot";
}

int fps_build_property_value(enum fps_prop_key_type key, char *out, unsigned long out_len)
{
    const struct fps_identity_slot *slot = fps_current_slot();
    const char *value = NULL;

    if (!out || out_len == 0) {
        return 0;
    }

    fps_refresh_dynamic_values();

    switch (key) {
    case FPS_PROP_FINGERPRINT:
        value = (g_fps.profile == FPS_PROFILE_STEALTH_APPLE || g_fps.profile == FPS_PROFILE_STEALTH_QCOM) ?
                slot->fingerprint : fps_default_fingerprint();
        break;
    case FPS_PROP_IMEI:
        value = g_fps.dynamic_imei[0] ? g_fps.dynamic_imei : "356789012345678";
        break;
    case FPS_PROP_SERIAL:
        value = g_fps.dynamic_serial[0] ? g_fps.dynamic_serial : "A1B2C3D4E5F6";
        break;
    case FPS_PROP_MODEL:
        value = (g_fps.profile == FPS_PROFILE_STEALTH_APPLE || g_fps.profile == FPS_PROFILE_STEALTH_QCOM) ?
                slot->model : fps_default_model();
        break;
    case FPS_PROP_DEVICE:
        value = (g_fps.profile == FPS_PROFILE_STEALTH_APPLE || g_fps.profile == FPS_PROFILE_STEALTH_QCOM) ?
                slot->device : fps_default_device();
        break;
    case FPS_PROP_PRODUCT:
        value = (g_fps.profile == FPS_PROFILE_STEALTH_APPLE || g_fps.profile == FPS_PROFILE_STEALTH_QCOM) ?
                slot->product : fps_default_product();
        break;
    case FPS_PROP_PLATFORM:
        value = (g_fps.profile == FPS_PROFILE_STEALTH_APPLE || g_fps.profile == FPS_PROFILE_STEALTH_QCOM) ?
                slot->platform : fps_default_platform();
        break;
    case FPS_PROP_MANUFACTURER:
        value = (g_fps.profile == FPS_PROFILE_STEALTH_APPLE || g_fps.profile == FPS_PROFILE_STEALTH_QCOM) ?
                slot->manufacturer : fps_default_manufacturer();
        break;
    case FPS_PROP_BOOTLOADER:
        value = fps_default_bootloader();
        break;
    case FPS_PROP_BOOT_REASON:
        value = fps_default_boot_reason();
        break;
    default:
        return 0;
    }

    return snprintf(out, out_len, "%s", value ? value : "");
}

static int fps_cpufreq_cluster_value(const char *path, int is_max, int is_min)
{
    int cpu = 1;
    int value;
    unsigned int hash;

    if (strstr(path, "cpu0") || strstr(path, "cpu1") || strstr(path, "cpu2") || strstr(path, "cpu3")) {
        cpu = 0;
    } else if (strstr(path, "cpu8") || strstr(path, "cpu9") || strstr(path, "cpu10") || strstr(path, "cpu11")) {
        cpu = 2;
    }

    hash = fps_session_hash((unsigned int)cpu * 1103515245U + 0x31415926U);

    switch (g_fps.profile) {
    case FPS_PROFILE_APPLE:
        value = cpu == 0 ? (is_max ? 3780000 : is_min ? 900000 : 2650000) : (is_max ? 4040000 : is_min ? 1100000 : 3320000);
        break;
    case FPS_PROFILE_HYBRID:
        value = cpu == 0 ? (is_max ? 1840000 : is_min ? 400000 : 1325000) : (is_max ? 3050000 : is_min ? 575000 : 2480000);
        break;
    case FPS_PROFILE_STEALTH_APPLE:
        value = cpu == 0 ? (is_max ? 1980000 : is_min ? 520000 : 1120000) : (is_max ? 2550000 : is_min ? 680000 : 1450000);
        break;
    case FPS_PROFILE_STEALTH_QCOM:
        if (cpu == 0) {
            value = is_max ? 2100000 : is_min ? 560000 : 1160000;
        } else if (cpu == 1) {
            value = is_max ? 3200000 : is_min ? 720000 : 1760000;
        } else {
            value = is_max ? 3880000 : is_min ? 840000 : 2140000;
        }
        break;
    case FPS_PROFILE_STEALTH:
        value = cpu == 0 ? (is_max ? 1950000 : is_min ? 475000 : 1380000) : (is_max ? 2750000 : is_min ? 600000 : 2140000);
        break;
    default:
        value = cpu == 0 ? (is_max ? 2000000 : is_min ? 500000 : 1450000) : (is_max ? 2800000 : is_min ? 650000 : 2200000);
        break;
    }

    if (g_fps.profile == FPS_PROFILE_STEALTH || g_fps.profile == FPS_PROFILE_STEALTH_APPLE ||
        g_fps.profile == FPS_PROFILE_STEALTH_QCOM) {
        value += (is_min ? 4000 : 12000) * ((int)(hash % 5U) - 2);
    }

    return value;
}

static int fps_build_cpu_topology(char *out, unsigned long out_len, const char *path)
{
    const char *value = "0-7";

    if (g_fps.profile == FPS_PROFILE_HYBRID) {
        value = "0-6";
    }
    if (g_fps.profile == FPS_PROFILE_STEALTH) {
        return 0;
    }
    if (strstr(path, "possible") || strstr(path, "present") || strstr(path, "online")) {
        return snprintf(out, out_len, "%s\n", value);
    }
    return 0;
}

static int fps_build_cpufreq(char *out, unsigned long out_len, const char *path)
{
    int is_max = strstr(path, "cpuinfo_max_freq") != NULL;
    int is_min = strstr(path, "cpuinfo_min_freq") != NULL;
    int is_cur = strstr(path, "scaling_cur_freq") != NULL;

    if (!is_max && !is_min && !is_cur) {
        return 0;
    }

    return snprintf(out, out_len, "%d\n", fps_cpufreq_cluster_value(path, is_max, is_min));
}

static int fps_build_thermal(char *out, unsigned long out_len, const char *path)
{
    int value = 37200;

    if (g_fps.profile == FPS_PROFILE_APPLE) {
        value = 31800;
    } else if (g_fps.profile == FPS_PROFILE_HYBRID) {
        value = 34600;
    } else if (g_fps.profile == FPS_PROFILE_STEALTH_APPLE) {
        value = 41280;
    } else if (g_fps.profile == FPS_PROFILE_STEALTH_QCOM) {
        value = 40520;
    } else if (g_fps.profile == FPS_PROFILE_STEALTH) {
        value = 36992;
    }

    if (g_fps.profile == FPS_PROFILE_STEALTH || g_fps.profile == FPS_PROFILE_STEALTH_APPLE ||
        g_fps.profile == FPS_PROFILE_STEALTH_QCOM) {
        value += (int)(fps_session_hash((unsigned int)strlen(path) ^ 0x10203040U) % 7U) * 11;
    }

    return snprintf(out, out_len, "%d\n", value);
}

static int fps_build_refresh_rate(char *out, unsigned long out_len, const char *path)
{
    if (strstr(path, "fb0/modes")) {
        return snprintf(out, out_len, "U:1080x2400p-144\n");
    }
    if (strstr(path, "fb0/mode") || (strstr(path, "/drm/") && strstr(path, "/mode"))) {
        return snprintf(out, out_len, "1080x2400@144\n");
    }
    if (strstr(path, "peak_refresh_rate") || strstr(path, "min_refresh_rate") || strstr(path, "refresh_rate")) {
        return snprintf(out, out_len, "144.0\n");
    }
    if (strstr(path, "/fps") || strstr(path, "/dfps")) {
        return snprintf(out, out_len, "144\n");
    }
    return 0;
}

static int fps_build_selinux_context(char *out, unsigned long out_len, const char *path)
{
    if (strstr(path, "/proc/self/attr/prev")) {
        return snprintf(out, out_len, "u:r:untrusted_app:s0:c123,c256,c512,c768\n");
    }
    if (strstr(path, "/proc/thread-self/attr/current") || strstr(path, "/sys/fs/selinux/context")) {
        return snprintf(out, out_len, "u:r:untrusted_app:s0:c145,c256,c512,c768\n");
    }
    return 0;
}

int fps_build_for_path(const char *path, char *out, unsigned long out_len, const char *sample)
{
    if (!path || !out || out_len == 0) {
        return 0;
    }

    out[0] = '\0';
    fps_refresh_dynamic_values();

    if (strcmp(path, "/proc/cpuinfo") == 0) {
        return fps_build_cpuinfo(out, out_len);
    }
    if (strcmp(path, "/proc/meminfo") == 0) {
        return fps_build_meminfo(out, out_len);
    }
    if (strcmp(path, "/proc/version") == 0) {
        return fps_build_proc_version(out, out_len);
    }
    if (strcmp(path, "/proc/sys/kernel/random/boot_id") == 0) {
        return fps_build_boot_id(out, out_len, sample);
    }
    if (strcmp(path, "/proc/device-tree/chosen/atag,devinfo") == 0) {
        return fps_build_atag_devinfo(out, out_len);
    }
    if (fps_is_build_prop_text_path(path)) {
        return fps_build_build_prop(out, out_len);
    }
    if (fps_is_property_file_path(path)) {
        return fps_build_property_read_text(out, out_len);
    }
    if (fps_is_imei_path(path)) {
        return snprintf(out, out_len, "%s\n",
                        g_fps.dynamic_imei[0] ? g_fps.dynamic_imei : "356789012345678");
    }
    if (fps_is_serial_path(path)) {
        return snprintf(out, out_len, "%s\n",
                        g_fps.dynamic_serial[0] ? g_fps.dynamic_serial : "A1B2C3D4E5F6");
    }
    if (strstr(path, "/devices/system/cpu/online") || strstr(path, "/devices/system/cpu/present") ||
        strstr(path, "/devices/system/cpu/possible")) {
        return fps_build_cpu_topology(out, out_len, path);
    }
    if (strstr(path, "/cpufreq/cpuinfo_max_freq") || strstr(path, "/cpufreq/cpuinfo_min_freq") ||
        strstr(path, "/cpufreq/scaling_cur_freq")) {
        return fps_build_cpufreq(out, out_len, path);
    }
    if (strstr(path, "/thermal_zone")) {
        return fps_build_thermal(out, out_len, path);
    }
    if (strstr(path, "fb0/modes") || strstr(path, "fb0/mode") || strstr(path, "refresh_rate") ||
        strstr(path, "peak_refresh_rate") || strstr(path, "min_refresh_rate") ||
        strstr(path, "/fps") || strstr(path, "/dfps") ||
        (strstr(path, "/drm/") && strstr(path, "/mode"))) {
        return fps_build_refresh_rate(out, out_len, path);
    }
    if (strstr(path, "/proc/self/attr/prev") || strstr(path, "/proc/thread-self/attr/current") ||
        strstr(path, "/sys/fs/selinux/context")) {
        return fps_build_selinux_context(out, out_len, path);
    }
    return 0;
}

static void fps_copy_uts_field(char dst[65], const char *src)
{
    memset(dst, 0, 65);
    if (src) {
        strncpy(dst, src, 64);
    }
}

int fps_build_uname(struct fps_utsname *out)
{
    const struct fps_identity_slot *slot = fps_current_slot();
    const char *release = "5.10.168-android12-9-gki";
    const char *version = "#1 SMP PREEMPT Wed Nov 15 09:18:00 UTC 2023";

    if (!out) {
        return 0;
    }
    if (g_fps.profile == FPS_PROFILE_STEALTH) {
        return 0;
    }
    if ((g_fps.profile == FPS_PROFILE_STEALTH_APPLE || g_fps.profile == FPS_PROFILE_STEALTH_QCOM) &&
        !g_fps.uname_lite) {
        return 0;
    }
    if (g_fps.profile == FPS_PROFILE_APPLE) {
        release = "23.6.0";
        version = "Darwin Kernel Version 23.6.0: root:xnu-10002.141.3~1/RELEASE_ARM64_T8150";
    } else if (g_fps.profile == FPS_PROFILE_HYBRID) {
        release = "5.10.168-android13-11-gki";
        version = "#1 SMP PREEMPT Thu Jan 18 08:40:00 UTC 2024";
    } else if (g_fps.profile == FPS_PROFILE_STEALTH_APPLE || g_fps.profile == FPS_PROFILE_STEALTH_QCOM) {
        release = slot->kernel_release;
        version = slot->kernel_version;
    }

    memset(out, 0, sizeof(*out));
    fps_copy_uts_field(out->sysname, "Linux");
    fps_copy_uts_field(out->nodename, "localhost");
    fps_copy_uts_field(out->release, release);
    fps_copy_uts_field(out->version, version);
    fps_copy_uts_field(out->machine, "aarch64");
    return sizeof(*out);
}
