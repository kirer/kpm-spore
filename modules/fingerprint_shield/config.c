/* SPDX-License-Identifier: GPL-2.0-or-later */

#ifdef FPS_HOST_TEST
#include <string.h>
#else
#include <linux/string.h>
#endif

#include "fps.h"

const char *fps_profile_name(int profile)
{
    switch (profile) {
    case FPS_PROFILE_ANDROID:
        return "android";
    case FPS_PROFILE_APPLE:
        return "apple";
    case FPS_PROFILE_HYBRID:
        return "hybrid";
    case FPS_PROFILE_STEALTH:
        return "stealth";
    case FPS_PROFILE_STEALTH_APPLE:
        return "stealth_apple";
    case FPS_PROFILE_STEALTH_QCOM:
        return "stealth_qcom";
    default:
        return "unknown";
    }
}

static int fps_token_equals(const char *token, unsigned long len, const char *value)
{
    unsigned long value_len;

    if (!token || !value) {
        return 0;
    }

    value_len = strlen(value);
    if (len != value_len) {
        return 0;
    }
    return strncmp(token, value, len) == 0;
}

static int fps_parse_profile_token(const char *token, unsigned long len, int current)
{
    if (fps_token_equals(token, len, "android") || fps_token_equals(token, len, "profile=android")) {
        return FPS_PROFILE_ANDROID;
    }
    if (fps_token_equals(token, len, "apple") || fps_token_equals(token, len, "profile=apple")) {
        return FPS_PROFILE_APPLE;
    }
    if (fps_token_equals(token, len, "hybrid") || fps_token_equals(token, len, "profile=hybrid")) {
        return FPS_PROFILE_HYBRID;
    }
    if (fps_token_equals(token, len, "stealth") || fps_token_equals(token, len, "profile=stealth")) {
        return FPS_PROFILE_STEALTH;
    }
    if (fps_token_equals(token, len, "stealth_apple") || fps_token_equals(token, len, "profile=stealth_apple") ||
        fps_token_equals(token, len, "applelite")) {
        return FPS_PROFILE_STEALTH_APPLE;
    }
    if (fps_token_equals(token, len, "stealth_qcom") || fps_token_equals(token, len, "profile=stealth_qcom") ||
        fps_token_equals(token, len, "qcomlite")) {
        return FPS_PROFILE_STEALTH_QCOM;
    }
    return current;
}

int fps_parse_profile(const char *args, int current)
{
    const char *p;
    int profile = current;

    if (!args) {
        return current;
    }

    for (p = args; *p; ) {
        const char *token = p;
        unsigned long len = 0;

        while (*p == ' ' || *p == ',' || *p == '\t' || *p == '\n') {
            p++;
        }
        token = p;
        while (p[len] && p[len] != ' ' && p[len] != ',' && p[len] != '\t' && p[len] != '\n') {
            len++;
        }
        if (len > 0) {
            profile = fps_parse_profile_token(token, len, profile);
            p += len;
            continue;
        }
        if (*p) {
            p++;
        }
    }

    return profile;
}

int fps_parse_bool_arg(const char *args, const char *key, int *out)
{
    const char *p;

    if (!args || !key || !out) {
        return 0;
    }

    p = strstr(args, key);
    if (!p) {
        return 0;
    }

    p += strlen(key);
    if (*p == '0') {
        *out = 0;
        return 1;
    }
    if (*p == '1') {
        *out = 1;
        return 1;
    }

    return 0;
}

int fps_parse_uid_arg(const char *args, uid_t *uid, int *uid_set)
{
    const char *p;
    unsigned long value = 0;
    int found = 0;

    if (!args || !uid || !uid_set) {
        return 0;
    }

    if (strstr(args, "uid=off")) {
        *uid = (uid_t)-1;
        *uid_set = 0;
        return 1;
    }

    p = strstr(args, "uid=");
    if (!p) {
        return 0;
    }

    p += 4;
    while (*p >= '0' && *p <= '9') {
        value = value * 10 + (unsigned long)(*p - '0');
        p++;
        found = 1;
    }

    if (!found) {
        return 0;
    }

    *uid = (uid_t)value;
    *uid_set = 1;
    return 1;
}
