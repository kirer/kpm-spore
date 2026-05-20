/* SPDX-License-Identifier: GPL-2.0-or-later */

#ifdef FPS_HOST_TEST
#include <string.h>
#else
#include <linux/string.h>
#endif

#include "fps.h"

int fps_is_property_file_path(const char *path)
{
    return path && strstr(path, "/dev/__properties__/") != NULL;
}

int fps_is_stat_spoof_path(const char *path)
{
    if (!path) {
        return 0;
    }

    if (strcmp(path, "/dev/__properties__/u:object_r:build_prop:s0") == 0) return 1;
    if (strcmp(path, "/dev/__properties__/u:object_r:build_attestation_prop:s0") == 0) return 1;
    if (strcmp(path, "/dev/__properties__/u:object_r:build_bootimage_prop:s0") == 0) return 1;
    if (strcmp(path, "/dev/__properties__/u:object_r:build_vendor_prop:s0") == 0) return 1;
    if (strcmp(path, "/dev/__properties__/u:object_r:build_odm_prop:s0") == 0) return 1;
    if (strcmp(path, "/dev/__properties__/u:object_r:fingerprint_prop:s0") == 0) return 1;
    if (strcmp(path, "/dev/__properties__/u:object_r:exported_default_prop:s0") == 0) return 1;
    if (strcmp(path, "/dev/__properties__/u:object_r:exported_system_prop:s0") == 0) return 1;
    if (strcmp(path, "/dev/__properties__/u:object_r:radio_prop:s0") == 0) return 1;
    if (strcmp(path, "/dev/__properties__/u:object_r:serialno_prop:s0") == 0) return 1;
    if (strcmp(path, "/dev/__properties__/u:object_r:sno_prop:s0") == 0) return 1;
    if (strcmp(path, "/dev/__properties__/u:object_r:vendor_sno_prop:s0") == 0) return 1;
    if (strcmp(path, "/dev/__properties__/u:object_r:deviceid_prop:s0") == 0) return 1;
    if (strcmp(path, "/dev/__properties__/u:object_r:miui_deviceid_prop:s0") == 0) return 1;
    if (strcmp(path, "/dev/__properties__/u:object_r:miui_sno_prop:s0") == 0) return 1;
    if (strcmp(path, "/dev/__properties__/u:object_r:vendor_deviceid_prop:s0") == 0) return 1;
    if (strcmp(path, "/dev/__properties__/u:object_r:cpu_variant_prop:s0") == 0) return 1;
    if (strcmp(path, "/dev/__properties__/u:object_r:soc_prop:s0") == 0) return 1;
    if (strcmp(path, "/dev/__properties__/u:object_r:vendor_mtk_soc_prop:s0") == 0) return 1;
    if (strcmp(path, "/dev/__properties__/u:object_r:vendor_qcom_soc_prop:s0") == 0) return 1;
    if (strcmp(path, "/dev/__properties__/u:object_r:vendor_soc_prop:s0") == 0) return 1;
    if (strcmp(path, "/dev/__properties__/u:object_r:bootloader_prop:s0") == 0) return 1;
    if (strcmp(path, "/dev/__properties__/u:object_r:bootloader_boot_reason_prop:s0") == 0) return 1;
    if (strcmp(path, "/dev/__properties__/u:object_r:last_boot_reason_prop:s0") == 0) return 1;

    return 0;
}

int fps_is_mmap_spoof_path(const char *path)
{
    return fps_is_stat_spoof_path(path);
}

int fps_is_target_path(const char *path)
{
    if (!path || !path[0]) {
        return 0;
    }

    if (strcmp(path, "/proc/cpuinfo") == 0) return 1;
    if (strcmp(path, "/proc/meminfo") == 0) return 1;
    if (strcmp(path, "/proc/version") == 0) return 1;
    if (strcmp(path, "/proc/device-tree/chosen/atag,devinfo") == 0) return 1;
    if (strcmp(path, "/proc/sys/kernel/random/boot_id") == 0) return 1;
    if (strcmp(path, "/proc/self/attr/prev") == 0) return 1;
    if (strcmp(path, "/proc/thread-self/attr/current") == 0) return 1;
    if (fps_is_property_file_path(path)) return 1;
    if (strstr(path, "build.prop")) return 1;
    if (strstr(path, "imei")) return 1;
    if (strstr(path, "deviceid")) return 1;
    if (strstr(path, "serial")) return 1;
    if (strstr(path, "sno")) return 1;
    if (strstr(path, "/devices/system/cpu/online")) return 1;
    if (strstr(path, "/devices/system/cpu/present")) return 1;
    if (strstr(path, "/devices/system/cpu/possible")) return 1;
    if (strstr(path, "/cpufreq/cpuinfo_max_freq")) return 1;
    if (strstr(path, "/cpufreq/cpuinfo_min_freq")) return 1;
    if (strstr(path, "/cpufreq/scaling_cur_freq")) return 1;
    if (strstr(path, "/thermal_zone")) return 1;
    if (strstr(path, "refresh_rate")) return 1;
    if (strstr(path, "peak_refresh_rate")) return 1;
    if (strstr(path, "min_refresh_rate")) return 1;
    if (strstr(path, "/fps")) return 1;
    if (strstr(path, "/dfps")) return 1;
    if (strstr(path, "/drm/") && strstr(path, "/mode")) return 1;
    if (strstr(path, "/sys/fs/selinux/context")) return 1;

    return 0;
}

static int fps_token_contains(const char *token, const char *needle)
{
    return token && needle && strstr(token, needle) != NULL;
}

enum fps_prop_key_type fps_classify_property_key(const char *token)
{
    if (!token || !token[0]) {
        return FPS_PROP_NONE;
    }
    if (fps_token_contains(token, "fingerprint")) return FPS_PROP_FINGERPRINT;
    if (fps_token_contains(token, "imei") || fps_token_contains(token, "deviceid")) return FPS_PROP_IMEI;
    if (fps_token_contains(token, "serial") || fps_token_contains(token, ".sno") ||
        fps_token_contains(token, "_sno") || fps_token_contains(token, "sno")) return FPS_PROP_SERIAL;
    if (fps_token_contains(token, ".model") || fps_token_contains(token, "product.model")) return FPS_PROP_MODEL;
    if (fps_token_contains(token, ".device") || fps_token_contains(token, "product.device")) return FPS_PROP_DEVICE;
    if (fps_token_contains(token, ".product") || fps_token_contains(token, "product.name")) return FPS_PROP_PRODUCT;
    if (fps_token_contains(token, "variant") || fps_token_contains(token, ".platform") ||
        fps_token_contains(token, "board.platform") || fps_token_contains(token, "platform")) return FPS_PROP_PLATFORM;
    if (fps_token_contains(token, "manufacturer")) return FPS_PROP_MANUFACTURER;
    if (fps_token_contains(token, "bootloader")) return FPS_PROP_BOOTLOADER;
    if (fps_token_contains(token, "bootreason") || fps_token_contains(token, "boot_reason") ||
        fps_token_contains(token, "boot.reason") || fps_token_contains(token, "reason")) return FPS_PROP_BOOT_REASON;
    return FPS_PROP_NONE;
}

unsigned long fps_resolve_text_len(int build_len, unsigned long cap)
{
    unsigned long limit;

    if (build_len <= 0 || cap == 0) {
        return 0;
    }

    limit = cap - 1;
    if ((unsigned long)build_len < limit) {
        return (unsigned long)build_len;
    }
    return limit;
}

unsigned long fps_slice_text(const char *text, unsigned long text_len, unsigned long offset,
                             unsigned long limit, const char **slice_start)
{
    unsigned long left;

    if (slice_start) {
        *slice_start = text;
    }
    if (!text || text_len == 0 || limit == 0 || offset >= text_len) {
        return 0;
    }

    if (slice_start) {
        *slice_start = text + offset;
    }
    left = text_len - offset;
    return left < limit ? left : limit;
}

static int fps_token_is_printable(char c)
{
    return c >= 0x20 && c <= 0x7e;
}

static void fps_replace_in_place(char *dst, unsigned long dst_len, const char *src)
{
    unsigned long n;
    unsigned long i;

    if (!dst || !src || dst_len == 0) {
        return;
    }

    n = strlen(src);
    if (n > dst_len) {
        n = dst_len;
    }

    memset(dst, 0, dst_len);
    for (i = 0; i < n; i++) {
        dst[i] = src[i];
    }
}

static void fps_read_token(const char *buf, unsigned long pos, unsigned long scan_len, unsigned long *token_len)
{
    unsigned long end = pos;

    while (end < scan_len && fps_token_is_printable(buf[end])) {
        end++;
    }
    if (token_len) {
        *token_len = end - pos;
    }
}

static int fps_allowed_property_token(const char *path, enum fps_prop_key_type key)
{
    if (!path || key == FPS_PROP_NONE) {
        return 0;
    }

    if (strstr(path, "miui_deviceid_prop")) {
        return key == FPS_PROP_IMEI || key == FPS_PROP_SERIAL || key == FPS_PROP_MODEL ||
               key == FPS_PROP_DEVICE || key == FPS_PROP_PRODUCT;
    }
    if (strstr(path, "deviceid_prop")) {
        return key == FPS_PROP_IMEI;
    }
    if (strstr(path, "serialno_prop") || strstr(path, "sno_prop")) {
        return key == FPS_PROP_SERIAL;
    }
    if (strstr(path, "build_prop") || strstr(path, "build_bootimage_prop") ||
        strstr(path, "build_vendor_prop") || strstr(path, "build_odm_prop") ||
        strstr(path, "build_attestation_prop") || strstr(path, "exported_default_prop") ||
        strstr(path, "exported_system_prop") || strstr(path, "radio_prop") ||
        strstr(path, "fingerprint_prop")) {
        return key == FPS_PROP_FINGERPRINT || key == FPS_PROP_MODEL || key == FPS_PROP_DEVICE ||
               key == FPS_PROP_PRODUCT || key == FPS_PROP_PLATFORM || key == FPS_PROP_MANUFACTURER ||
               key == FPS_PROP_BOOTLOADER || key == FPS_PROP_BOOT_REASON;
    }
    if (strstr(path, "bootloader_prop")) {
        return key == FPS_PROP_BOOTLOADER;
    }
    if (strstr(path, "boot_reason_prop") || strstr(path, "last_boot_reason_prop")) {
        return key == FPS_PROP_BOOT_REASON;
    }
    if (strstr(path, "soc_prop") || strstr(path, "cpu_variant_prop")) {
        return key == FPS_PROP_MODEL || key == FPS_PROP_PLATFORM || key == FPS_PROP_MANUFACTURER ||
               key == FPS_PROP_FINGERPRINT;
    }

    return 0;
}

static int fps_property_value_matches(enum fps_prop_key_type key, const char *token, unsigned long len)
{
    unsigned long i;

    if (!token || len == 0) {
        return 0;
    }

    switch (key) {
    case FPS_PROP_IMEI:
        if (len < 8) {
            return 0;
        }
        for (i = 0; i < len; i++) {
            if (token[i] < '0' || token[i] > '9') {
                return 0;
            }
        }
        return 1;
    case FPS_PROP_SERIAL:
        if (len < 6) {
            return 0;
        }
        for (i = 0; i < len; i++) {
            if (!((token[i] >= '0' && token[i] <= '9') ||
                  (token[i] >= 'A' && token[i] <= 'Z') ||
                  token[i] == '_' || token[i] == '-')) {
                return 0;
            }
        }
        return 1;
    case FPS_PROP_FINGERPRINT:
        return strstr(token, "/") != NULL || strstr(token, ":") != NULL;
    case FPS_PROP_MODEL:
    case FPS_PROP_DEVICE:
    case FPS_PROP_PRODUCT:
    case FPS_PROP_PLATFORM:
    case FPS_PROP_MANUFACTURER:
    case FPS_PROP_BOOTLOADER:
    case FPS_PROP_BOOT_REASON:
        for (i = 0; i < len; i++) {
            if (!(token[i] == '.' || token[i] == ',' || token[i] == ':' || token[i] == '/' ||
                  token[i] == '_' || token[i] == '-' ||
                  (token[i] >= '0' && token[i] <= '9') ||
                  (token[i] >= 'A' && token[i] <= 'Z') ||
                  (token[i] >= 'a' && token[i] <= 'z'))) {
                return 0;
            }
        }
        return 1;
    default:
        return 0;
    }
}

static int fps_property_key_value_adjacent(const char *buf, unsigned long key_start, unsigned long key_len,
                                           unsigned long value_start, unsigned long scan_len)
{
    unsigned long pos;
    int separators = 0;

    if (!buf || value_start <= key_start + key_len || value_start > scan_len) {
        return 0;
    }

    for (pos = key_start + key_len; pos < value_start; pos++) {
        char c = buf[pos];

        if (c == '\0' || c == '=') {
            separators++;
            continue;
        }
        if (c == ':' || c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            continue;
        }
        return 0;
    }

    return separators > 0 && separators <= 2;
}

static int fps_property_key_value_near(unsigned long a_start, unsigned long a_len,
                                       unsigned long b_start, unsigned long b_len,
                                       unsigned long max_gap)
{
    unsigned long a_end = a_start + a_len;
    unsigned long b_end = b_start + b_len;

    if (a_end <= b_start) {
        return (b_start - a_end) <= max_gap;
    }
    if (b_end <= a_start) {
        return (a_start - b_end) <= max_gap;
    }
    return 1;
}

static int fps_replace_known_property_values(const char *path, char *buf, unsigned long scan_len,
                                             int (*build_value)(enum fps_prop_key_type key, char *out, unsigned long out_len))
{
    static const struct {
        const char *needle;
        enum fps_prop_key_type key;
    } fallback_values[] = {
        { "22041211AC", FPS_PROP_MODEL },
        { "Redmi/rubens/rubens:13/TP1A.220624.014/V14.0.22.12.5.DEV:user/release-keys", FPS_PROP_FINGERPRINT },
        { "VRedmi/miproduct_rubens_cn/missi:13/TP1A.220624.014/V14.0.22.12.5.DEV:user/release-keys", FPS_PROP_FINGERPRINT },
        { "RXiaomi/missi_phone_cn/missi:13/TP1A.220624.014/V14.0.22.12.5.DEV:user/release-keys", FPS_PROP_FINGERPRINT },
    };
    unsigned int i;
    int replaced = 0;

    if (!path || !buf || !build_value) {
        return 0;
    }
    if (!strstr(path, "build_prop") &&
        !strstr(path, "build_vendor_prop") &&
        !strstr(path, "build_odm_prop") &&
        !strstr(path, "exported_default_prop") &&
        !strstr(path, "exported_system_prop") &&
        !strstr(path, "fingerprint_prop") &&
        !strstr(path, "radio_prop")) {
        return 0;
    }

    for (i = 0; i < sizeof(fallback_values) / sizeof(fallback_values[0]); i++) {
        const char *needle = fallback_values[i].needle;
        unsigned long needle_len = strlen(needle);
        unsigned long pos;
        char replacement[128];
        int repl_len;

        repl_len = build_value(fallback_values[i].key, replacement, sizeof(replacement));
        if (repl_len <= 0 || needle_len == 0 || scan_len < needle_len) {
            continue;
        }

        for (pos = 0; pos + needle_len <= scan_len; pos++) {
            if (memcmp(buf + pos, needle, needle_len) != 0) {
                continue;
            }
            fps_replace_in_place(buf + pos, needle_len, replacement);
            replaced++;
            pos += needle_len - 1;
        }
    }

    return replaced;
}

static enum fps_prop_key_type fps_guess_property_value_key(const char *path, const char *token,
                                                           unsigned long token_len)
{
    if (!path || !token || token_len == 0) {
        return FPS_PROP_NONE;
    }

    if (!fps_allowed_property_token(path, FPS_PROP_FINGERPRINT) &&
        !fps_allowed_property_token(path, FPS_PROP_MODEL)) {
        return FPS_PROP_NONE;
    }

    if (strstr(token, "/") && strstr(token, ":") && strstr(token, "release-keys") &&
        fps_allowed_property_token(path, FPS_PROP_FINGERPRINT)) {
        return FPS_PROP_FINGERPRINT;
    }
    if ((strcmp(token, "22041211AC") == 0 || strcmp(token, "miproduct") == 0) &&
        fps_allowed_property_token(path, FPS_PROP_MODEL)) {
        return FPS_PROP_MODEL;
    }
    return FPS_PROP_NONE;
}

int fps_scan_property_buffer(const char *path, char *buf, unsigned long scan_len,
                             int (*build_value)(enum fps_prop_key_type key, char *out, unsigned long out_len))
{
    enum { FPS_RECENT_TOKENS = 8 };
    unsigned long pos;
    unsigned long sanitized = 0;
    enum fps_prop_key_type pending_key = FPS_PROP_NONE;
    unsigned long pending_start = 0;
    unsigned long pending_len = 0;
    unsigned long recent_start[FPS_RECENT_TOKENS];
    unsigned long recent_len[FPS_RECENT_TOKENS];
    unsigned int recent_count = 0;
    int window = 0;

    if (!path || !buf || scan_len == 0 || !build_value) {
        return 0;
    }

    for (pos = 0; pos < scan_len; ) {
        unsigned long token_start;
        unsigned long token_len;
        enum fps_prop_key_type key;
        char saved;

        if (!fps_token_is_printable(buf[pos])) {
            pos++;
            continue;
        }

        token_start = pos;
        token_len = 0;
        fps_read_token(buf, pos, scan_len, &token_len);
        pos = token_start + token_len;
        if (token_len == 0 || token_start + token_len >= scan_len) {
            continue;
        }

        saved = buf[token_start + token_len];
        buf[token_start + token_len] = '\0';

        key = fps_guess_property_value_key(path, &buf[token_start], token_len);
        if (key != FPS_PROP_NONE) {
            char replacement[128];
            int repl_len = build_value(key, replacement, sizeof(replacement));

            if (repl_len > 0) {
                fps_replace_in_place(&buf[token_start], token_len, replacement);
                sanitized++;
                buf[token_start + token_len] = saved;
                recent_start[recent_count % FPS_RECENT_TOKENS] = token_start;
                recent_len[recent_count % FPS_RECENT_TOKENS] = token_len;
                recent_count++;
                continue;
            }
        }

        if (!pending_key) {
            key = fps_classify_property_key(&buf[token_start]);
            if (key != FPS_PROP_NONE && fps_allowed_property_token(path, key)) {
                unsigned int recent_slots = recent_count < FPS_RECENT_TOKENS ? recent_count : FPS_RECENT_TOKENS;
                unsigned int back;
                int replaced = 0;

                for (back = 0; back < recent_slots; back++) {
                    unsigned int idx = (recent_count - 1 - back) % FPS_RECENT_TOKENS;
                    unsigned long value_start = recent_start[idx];
                    unsigned long value_len = recent_len[idx];
                    char value_saved;
                    char replacement[128];
                    int repl_len;

                    if (value_len == 0 || value_start + value_len >= scan_len) {
                        continue;
                    }
                    if (!fps_property_key_value_adjacent(buf, token_start, token_len, value_start, scan_len) &&
                        !fps_property_key_value_adjacent(buf, value_start, value_len, token_start, scan_len) &&
                        !fps_property_key_value_near(token_start, token_len, value_start, value_len, 96)) {
                        continue;
                    }

                    value_saved = buf[value_start + value_len];
                    buf[value_start + value_len] = '\0';
                    if (!fps_property_value_matches(key, &buf[value_start], value_len)) {
                        buf[value_start + value_len] = value_saved;
                        continue;
                    }

                    repl_len = build_value(key, replacement, sizeof(replacement));
                    if (repl_len > 0) {
                        fps_replace_in_place(&buf[value_start], value_len, replacement);
                        sanitized++;
                        replaced = 1;
                    }
                    buf[value_start + value_len] = value_saved;
                    break;
                }

                if (!replaced) {
                    pending_key = key;
                    pending_start = token_start;
                    pending_len = token_len;
                    window = 16;
                }
            }
            buf[token_start + token_len] = saved;
            recent_start[recent_count % FPS_RECENT_TOKENS] = token_start;
            recent_len[recent_count % FPS_RECENT_TOKENS] = token_len;
            recent_count++;
            continue;
        }

        if (window-- <= 0) {
            pending_key = FPS_PROP_NONE;
            buf[token_start + token_len] = saved;
            continue;
        }

        if ((fps_property_key_value_adjacent(buf, pending_start, pending_len, token_start, scan_len) ||
             fps_property_key_value_near(pending_start, pending_len, token_start, token_len, 96)) &&
            fps_property_value_matches(pending_key, &buf[token_start], token_len)) {
            char replacement[128];
            int repl_len;

            repl_len = build_value(pending_key, replacement, sizeof(replacement));
            if (repl_len > 0) {
                fps_replace_in_place(&buf[token_start], token_len, replacement);
                sanitized++;
            }
            pending_key = FPS_PROP_NONE;
        }

        buf[token_start + token_len] = saved;
        recent_start[recent_count % FPS_RECENT_TOKENS] = token_start;
        recent_len[recent_count % FPS_RECENT_TOKENS] = token_len;
        recent_count++;
    }

    sanitized += (unsigned long)fps_replace_known_property_values(path, buf, scan_len, build_value);
    return (int)sanitized;
}
