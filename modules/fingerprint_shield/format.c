/* SPDX-License-Identifier: GPL-2.0-or-later */

#include <linux/string.h>
#include <stdarg.h>

#include "fps.h"

static void fps_buf_putc(char *buf, size_t size, size_t *pos, char c)
{
    if (size > 0 && *pos + 1 < size) {
        buf[*pos] = c;
    }
    (*pos)++;
}

static void fps_buf_puts(char *buf, size_t size, size_t *pos, const char *s)
{
    const char *p = s ? s : "(null)";

    while (*p) {
        fps_buf_putc(buf, size, pos, *p++);
    }
}

static void fps_buf_putu(char *buf, size_t size, size_t *pos, unsigned long long value,
                         unsigned int min_width, char pad)
{
    char tmp[32];
    unsigned int len = 0;

    do {
        tmp[len++] = (char)('0' + (value % 10ULL));
        value /= 10ULL;
    } while (value && len < sizeof(tmp));

    while (len < min_width && len < sizeof(tmp)) {
        tmp[len++] = pad;
    }

    while (len > 0) {
        fps_buf_putc(buf, size, pos, tmp[--len]);
    }
}

static void fps_buf_putd(char *buf, size_t size, size_t *pos, long long value,
                         unsigned int min_width, char pad)
{
    unsigned long long u;

    if (value < 0) {
        fps_buf_putc(buf, size, pos, '-');
        u = (unsigned long long)(-value);
    } else {
        u = (unsigned long long)value;
    }
    fps_buf_putu(buf, size, pos, u, min_width, pad);
}

int fps_snprintf(char *buf, size_t size, const char *fmt, ...)
{
    va_list ap;
    size_t pos = 0;

    if (!buf || size == 0 || !fmt) {
        return 0;
    }

    va_start(ap, fmt);
    while (*fmt) {
        unsigned int width = 0;
        char pad = ' ';
        int long_count = 0;

        if (*fmt != '%') {
            fps_buf_putc(buf, size, &pos, *fmt++);
            continue;
        }

        fmt++;
        if (*fmt == '%') {
            fps_buf_putc(buf, size, &pos, *fmt++);
            continue;
        }
        if (*fmt == '0') {
            pad = '0';
            fmt++;
        }
        while (*fmt >= '0' && *fmt <= '9') {
            width = width * 10U + (unsigned int)(*fmt - '0');
            fmt++;
        }
        while (*fmt == 'l') {
            long_count++;
            fmt++;
        }

        switch (*fmt) {
        case 's':
            fps_buf_puts(buf, size, &pos, va_arg(ap, const char *));
            break;
        case 'd':
        case 'i':
            if (long_count >= 2) {
                fps_buf_putd(buf, size, &pos, va_arg(ap, long long), width, pad);
            } else if (long_count == 1) {
                fps_buf_putd(buf, size, &pos, va_arg(ap, long), width, pad);
            } else {
                fps_buf_putd(buf, size, &pos, va_arg(ap, int), width, pad);
            }
            break;
        case 'u':
            if (long_count >= 2) {
                fps_buf_putu(buf, size, &pos, va_arg(ap, unsigned long long), width, pad);
            } else if (long_count == 1) {
                fps_buf_putu(buf, size, &pos, va_arg(ap, unsigned long), width, pad);
            } else {
                fps_buf_putu(buf, size, &pos, va_arg(ap, unsigned int), width, pad);
            }
            break;
        case 'c':
            fps_buf_putc(buf, size, &pos, (char)va_arg(ap, int));
            break;
        default:
            fps_buf_putc(buf, size, &pos, '%');
            if (*fmt) {
                fps_buf_putc(buf, size, &pos, *fmt);
            }
            break;
        }

        if (*fmt) {
            fmt++;
        }
    }
    va_end(ap);

    if (size > 0) {
        size_t end = pos < size - 1 ? pos : size - 1;
        buf[end] = '\0';
    }

    return (int)pos;
}
