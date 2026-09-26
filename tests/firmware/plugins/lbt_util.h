/*
 * lbt_util.h -- small helpers shared by the test-suite plugins.
 *
 * The plugin ABI hands each instance its machine-file "args" as a JSON
 * string and nothing else, so every C plugin needs *some* JSON reading. These
 * helpers handle the flat shapes our machine files use:
 *
 *   "key": "string" | 123 | "0x1f"          lbt_str / lbt_num
 *   "key": { "0x04": "0x34000", ... }        lbt_map (offset -> value pairs)
 *   "key": [[0, 0, 1], [0, 16, 17]]          lbt_triples
 *
 * Not a general JSON parser: no escapes in strings, no nesting beyond the
 * above. Good enough for configuration we write ourselves.
 */
#ifndef LBT_UTIL_H
#define LBT_UTIL_H

#include <ctype.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ladybug_plugin.h"

/* Find `"key"` followed by `:`; return a pointer just past the colon and any
 * whitespace, or NULL. */
static inline const char *lbt_find(const char *json, const char *key) {
    size_t kl = strlen(key);
    for (const char *p = json; (p = strchr(p, '"')) != NULL; p++) {
        if (strncmp(p + 1, key, kl) == 0 && p[1 + kl] == '"') {
            const char *q = p + 2 + kl;
            while (isspace((unsigned char)*q)) q++;
            if (*q != ':') continue;
            q++;
            while (isspace((unsigned char)*q)) q++;
            return q;
        }
    }
    return NULL;
}

/* Parse a number that may be quoted ("0x40", "64K") or bare (64). */
static inline int lbt_parse_num(const char **pp, uint64_t *out) {
    const char *p = *pp;
    int quoted = (*p == '"');
    if (quoted) p++;
    char *end;
    uint64_t v = strtoull(p, &end, 0);
    if (end == p) return 0;
    if (*end == 'K' || *end == 'k') { v <<= 10; end++; }
    else if (*end == 'M' || *end == 'm') { v <<= 20; end++; }
    if (quoted) {
        if (*end != '"') return 0;
        end++;
    }
    *out = v;
    *pp = end;
    return 1;
}

static inline uint64_t lbt_num(const char *json, const char *key, uint64_t dflt) {
    const char *p = lbt_find(json, key);
    uint64_t v;
    if (p && lbt_parse_num(&p, &v)) return v;
    return dflt;
}

/* Copy a string value into buf; returns 1 if found. */
static inline int lbt_str(const char *json, const char *key, char *buf, size_t n) {
    const char *p = lbt_find(json, key);
    if (!p || *p != '"' || n == 0) return 0;
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < n) buf[i++] = *p++;
    buf[i] = 0;
    return 1;
}

/* "key": { "off": value, ... } -> calls fn(ctx, off, value) per pair. */
static inline int lbt_map(const char *json, const char *key,
                          void (*fn)(void *, uint64_t, uint64_t), void *ctx) {
    const char *p = lbt_find(json, key);
    if (!p || *p != '{') return 0;
    p++;
    int n = 0;
    for (;;) {
        while (isspace((unsigned char)*p) || *p == ',') p++;
        if (*p == '}' || !*p) break;
        uint64_t k, v;
        if (!lbt_parse_num(&p, &k)) return -1;
        while (isspace((unsigned char)*p)) p++;
        if (*p++ != ':') return -1;
        while (isspace((unsigned char)*p)) p++;
        if (!lbt_parse_num(&p, &v)) return -1;
        fn(ctx, k, v);
        n++;
    }
    return n;
}

/* "key": [[a, b, c], ...] -> calls fn(ctx, a, b, c) per triple. */
static inline int lbt_triples(const char *json, const char *key,
                              void (*fn)(void *, uint64_t, uint64_t, uint64_t), void *ctx) {
    const char *p = lbt_find(json, key);
    if (!p || *p != '[') return 0;
    p++;
    int n = 0;
    for (;;) {
        while (isspace((unsigned char)*p) || *p == ',') p++;
        if (*p == ']' || !*p) break;
        if (*p++ != '[') return -1;
        uint64_t t[3];
        for (int i = 0; i < 3; i++) {
            while (isspace((unsigned char)*p) || *p == ',') p++;
            if (!lbt_parse_num(&p, &t[i])) return -1;
        }
        while (isspace((unsigned char)*p)) p++;
        if (*p++ != ']') return -1;
        fn(ctx, t[0], t[1], t[2]);
        n++;
    }
    return n;
}

static inline void lbt_logf(const lb_host_api *h, const char *fmt, ...) {
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    h->log(h->host, buf);
}

/* Merge a sub-word write into a 32-bit register: the ABI passes the access
 * as (offset, size, value), so a byte store to offset 5 of a word register
 * at 4 arrives as offset 5, size 1. */
static inline uint32_t lbt_merge(uint32_t old, uint64_t offset, uint32_t size, uint64_t value) {
    if (size >= 4) return (uint32_t)value;
    unsigned sh = (unsigned)(offset & 3) * 8;
    uint32_t mask = (size == 1 ? 0xffu : 0xffffu) << sh;
    return (old & ~mask) | (((uint32_t)value << sh) & mask);
}

/* Extract a sub-word read from a 32-bit register value. */
static inline uint64_t lbt_extract(uint32_t word, uint64_t offset, uint32_t size) {
    if (size >= 4) return word;
    unsigned sh = (unsigned)(offset & 3) * 8;
    return (word >> sh) & (size == 1 ? 0xffu : 0xffffu);
}

#endif
