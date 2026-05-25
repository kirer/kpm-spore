/* SPDX-License-Identifier: GPL-2.0-or-later */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FPS_HOST_TEST 1
#include "../fps.h"

static int failures;

static void expect_true(int cond, const char *name)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", name);
        failures++;
    }
}

static void expect_int(int actual, int expected, const char *name)
{
    if (actual != expected) {
        fprintf(stderr, "FAIL: %s actual=%d expected=%d\n", name, actual, expected);
        failures++;
    }
}

static void expect_str(const char *actual, const char *expected, const char *name)
{
    if (strcmp(actual, expected) != 0) {
        fprintf(stderr, "FAIL: %s actual=%s expected=%s\n", name, actual, expected);
        failures++;
    }
}

static int build_value(enum fps_prop_key_type key, char *out, unsigned long out_len)
{
    const char *value = "";

    switch (key) {
    case FPS_PROP_MODEL:
        value = "MODEL_X";
        break;
    case FPS_PROP_FINGERPRINT:
        value = "brand/device/product:14/BUILD:user/release-keys";
        break;
    case FPS_PROP_IMEI:
        value = "351234567890123";
        break;
    default:
        return 0;
    }

    return snprintf(out, out_len, "%s", value);
}

static int buffer_contains(const char *buf, unsigned long len, const char *needle)
{
    unsigned long needle_len = strlen(needle);
    unsigned long i;

    if (needle_len == 0 || len < needle_len) {
        return 0;
    }

    for (i = 0; i + needle_len <= len; i++) {
        if (memcmp(buf + i, needle, needle_len) == 0) {
            return 1;
        }
    }
    return 0;
}

static void test_profile_parser(void)
{
    expect_int(fps_parse_profile("profile=stealth_qcom uid=10123", FPS_PROFILE_ANDROID),
               FPS_PROFILE_STEALTH_QCOM, "parse stealth_qcom");
    expect_int(fps_parse_profile("android,log=1", FPS_PROFILE_STEALTH),
               FPS_PROFILE_ANDROID, "parse standalone android");
    expect_int(fps_parse_profile("profile=applelite", FPS_PROFILE_ANDROID),
               FPS_PROFILE_ANDROID, "do not match partial profile token");
}

static void test_target_paths(void)
{
    expect_true(fps_is_target_path("/proc/sys/kernel/random/boot_id"), "boot_id is target path");
    expect_true(fps_is_target_path("/dev/__properties__/u:object_r:build_prop:s0"), "property path target");
    expect_true(!fps_is_target_path("/proc/thread-self/attr/current"), "selinux thread attr excluded");
    expect_true(!fps_is_target_path("/proc/self/attr/prev"), "selinux prev attr excluded");
    expect_true(!fps_is_target_path("/sys/fs/selinux/context"), "selinux sysfs context excluded");
    expect_true(!fps_is_target_path("/data/local/tmp/other"), "non target path");
}

static void test_slice_text(void)
{
    const char *slice = NULL;
    unsigned long len;

    len = fps_slice_text("abcdef", 6, 2, 3, &slice);
    expect_int((int)len, 3, "slice length");
    expect_str(slice, "cdef", "slice offset pointer");

    len = fps_slice_text("abcdef", 6, 6, 3, &slice);
    expect_int((int)len, 0, "slice eof");

    len = fps_slice_text("abcdef", 6, 4, 8, &slice);
    expect_int((int)len, 2, "slice tail length");
    expect_true(slice[0] == 'e' && slice[1] == 'f', "slice tail content");
}

static void test_property_scan(void)
{
    char buf[256] =
        "ro.product.model" "\0" "MODEL_OLD_SLOT" "\0"
        "ro.build.fingerprint" "\0" "orig/device/product:14/OLDBUILD:user/release-keys" "\0"
        "ro.ril.oem.imei" "\0" "357000000000000" "\0";
    int sanitized;

    sanitized = fps_scan_property_buffer(
        "/dev/__properties__/u:object_r:build_prop:s0",
        buf,
        sizeof(buf) - 1,
        build_value);

    expect_true(sanitized >= 2, "sanitized property tokens");
    expect_true(buffer_contains(buf, sizeof(buf), "MODEL_X"), "model replaced");
    expect_true(buffer_contains(buf, sizeof(buf), "brand/device/product:14/BUILD:user/release-keys"), "fingerprint replaced");
}

int main(void)
{
    test_profile_parser();
    test_target_paths();
    test_slice_text();
    test_property_scan();

    if (failures) {
        return 1;
    }

    printf("fingerprint_shield host tests: PASS\n");
    return 0;
}
