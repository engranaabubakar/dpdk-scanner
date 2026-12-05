/* SPDX-License-Identifier: MIT
 *
 * Helpers shared by probe_gen and rcv_handle:
 * scan-space parsing, the duplicate-free permutation of the
 * scan space and its partitioning across workers, the
 * YAML configuration reader and banner classification for the
 * protocol-specific probes.  Header-only; no EAL needed.
 */
#ifndef SCAN_COMMON_H
#define SCAN_COMMON_H

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <arpa/inet.h>

#include "cookie.h"

/* ---- scan space ------------------------------------------------------- */

struct scan_space {
	uint32_t ip_start, ip_end;      /* host order, inclusive */
	uint16_t port_start, port_end;  /* inclusive */
};

static inline uint64_t
space_size(const struct scan_space *s)
{
	return ((uint64_t)s->ip_end - s->ip_start + 1) *
	       ((uint64_t)s->port_end - s->port_start + 1);
}

static inline uint64_t
space_nports(const struct scan_space *s)
{
	return (uint64_t)s->port_end - s->port_start + 1;
}

/* Index -> (ip, port): ports vary fastest. */
static inline void
space_target(const struct scan_space *s, uint64_t idx, uint32_t *ip, uint16_t *port)
{
	uint64_t np = space_nports(s);
	*ip = s->ip_start + (uint32_t)(idx / np);
	*port = (uint16_t)(s->port_start + idx % np);
}

/* (ip, port) -> index, or UINT64_MAX if outside the scan space. */
static inline uint64_t
space_index(const struct scan_space *s, uint32_t ip, uint16_t port)
{
	if (ip < s->ip_start || ip > s->ip_end ||
	    port < s->port_start || port > s->port_end)
		return UINT64_MAX;
	return (uint64_t)(ip - s->ip_start) * space_nports(s) +
	       (port - s->port_start);
}

static inline int
parse_ipv4(const char *s, uint32_t *out)
{
	struct in_addr a;
	if (inet_pton(AF_INET, s, &a) != 1)
		return -1;
	*out = ntohl(a.s_addr);
	return 0;
}

/* "A-B", "A" or "A/len" -> inclusive host-order range. */
static inline int
parse_ip_range(const char *arg, uint32_t *lo, uint32_t *hi)
{
	char buf[64], *sep;
	snprintf(buf, sizeof(buf), "%s", arg);
	if ((sep = strchr(buf, '/')) != NULL) {
		int len = atoi(sep + 1);
		uint32_t mask;
		*sep = 0;
		if (len < 0 || len > 32 || parse_ipv4(buf, lo))
			return -1;
		mask = len ? ~0u << (32 - len) : 0;
		*lo &= mask;
		*hi = *lo | ~mask;
		return 0;
	}
	if ((sep = strchr(buf, '-')) != NULL) {
		*sep = 0;
		if (parse_ipv4(buf, lo) || parse_ipv4(sep + 1, hi))
			return -1;
	} else if (parse_ipv4(buf, lo)) {
		return -1;
	} else {
		*hi = *lo;
	}
	return *lo <= *hi ? 0 : -1;
}

/* "P-Q" or "P" */
static inline int
parse_port_range(const char *arg, uint16_t *lo, uint16_t *hi)
{
	char *end;
	long a = strtol(arg, &end, 10), b = a;
	if (*end == '-')
		b = strtol(end + 1, &end, 10);
	if (*end || a < 1 || b > 65535 || a > b)
		return -1;
	*lo = (uint16_t)a;
	*hi = (uint16_t)b;
	return 0;
}

/* ---- duplicate-free scan order ------------------
 * A keyed 4-round Feistel network over the smallest even bit width covering
 * the space, with cycle-walking, is a bijection on [0, n): every target is
 * probed exactly once (no duplication, no omission) in a pseudo-random order.
 * With randomisation off it is the identity (sequential order). */
struct scan_perm {
	uint64_t n, key, mask;
	unsigned half;
	int enabled;
};

static inline void
perm_init(struct scan_perm *p, uint64_t n, uint64_t key, int enabled)
{
	unsigned bits = 2;
	while (bits < 64 && (1ULL << bits) < n)
		bits++;
	if (bits & 1)
		bits++;
	p->n = n;
	p->key = key;
	p->half = bits / 2;
	p->mask = (1ULL << p->half) - 1;
	p->enabled = enabled;
}

static inline uint64_t
perm_feistel(const struct scan_perm *p, uint64_t x)
{
	uint64_t l = x >> p->half, r = x & p->mask;
	for (int round = 0; round < 4; round++) {
		uint64_t f = scan_mix64(r ^ p->key ^ ((uint64_t)round << 58)) & p->mask;
		uint64_t t = l ^ f;
		l = r;
		r = t;
	}
	return (l << p->half) | r;
}

static inline uint64_t
perm_at(const struct scan_perm *p, uint64_t i)
{
	if (!p->enabled)
		return i;
	do
		i = perm_feistel(p, i);
	while (i >= p->n);
	return i;
}

/* Worker w of nw gets positions [lo, hi) of the permuted sequence. */
static inline void
shard_bounds(uint64_t n, unsigned w, unsigned nw, uint64_t *lo, uint64_t *hi)
{
	*lo = (uint64_t)((unsigned __int128)n * w / nw);
	*hi = (uint64_t)((unsigned __int128)n * (w + 1) / nw);
}

/* ---- YAML configuration --------------------------------
 * Reads the two-level "section:\n  key: value" layout of config/probe.yaml.
 * Lookups use "section.key".  Comments and quotes are stripped. */
#define CFG_MAX 64
struct scan_config {
	int n;
	char key[CFG_MAX][64];
	char val[CFG_MAX][128];
};

static inline char *
cfg_trim(char *s)
{
	char *e;
	while (isspace((unsigned char)*s))
		s++;
	e = s + strlen(s);
	while (e > s && isspace((unsigned char)e[-1]))
		*--e = 0;
	return s;
}

static inline int
cfg_load(struct scan_config *c, const char *path)
{
	char line[256], section[64] = "";
	FILE *f = fopen(path, "r");
	if (!f)
		return -1;
	c->n = 0;
	while (fgets(line, sizeof(line), f)) {
		char *hash, *colon, *k, *v;
		int indented = isspace((unsigned char)line[0]);
		/* strip comments that are not inside quotes */
		int inq = 0;
		for (hash = line; *hash; hash++) {
			if (*hash == '"')
				inq = !inq;
			else if (*hash == '#' && !inq) {
				*hash = 0;
				break;
			}
		}
		k = cfg_trim(line);
		if (!*k || !(colon = strchr(k, ':')))
			continue;
		*colon = 0;
		v = cfg_trim(colon + 1);
		k = cfg_trim(k);
		if (!indented && !*v) {
			snprintf(section, sizeof(section), "%s", k);
			continue;
		}
		if (c->n == CFG_MAX)
			break;
		if (*v == '"' && strlen(v) >= 2 && v[strlen(v) - 1] == '"') {
			v[strlen(v) - 1] = 0;
			v++;
		}
		snprintf(c->key[c->n], sizeof(c->key[0]), "%s%s%s",
			 indented ? section : "", indented ? "." : "", k);
		snprintf(c->val[c->n], sizeof(c->val[0]), "%s", v);
		c->n++;
	}
	fclose(f);
	return 0;
}

static inline const char *
cfg_get(const struct scan_config *c, const char *key)
{
	for (int i = 0; c && i < c->n; i++)
		if (strcmp(c->key[i], key) == 0)
			return c->val[i];
	return NULL;
}

static inline int
cfg_bool(const char *v)
{
	return v && (!strcasecmp(v, "true") || !strcasecmp(v, "yes") ||
		     !strcmp(v, "1") || !strcasecmp(v, "on"));
}

/* ---- banner classification ----------------------------- */
static inline int
banner_has(const uint8_t *b, uint32_t n, const char *needle)
{
	size_t m = strlen(needle);
	for (uint32_t i = 0; i + m <= n; i++)
		if (strncasecmp((const char *)b + i, needle, m) == 0)
			return 1;
	return 0;
}

static inline const char *
classify_banner(const uint8_t *b, uint32_t n, uint16_t port)
{
	if (n >= 4 && !memcmp(b, "SSH-", 4))
		return "ssh";
	if (n >= 5 && !memcmp(b, "HTTP/", 5))
		return "http";
	if (n >= 3 && !memcmp(b, "220", 3)) {
		if (banner_has(b, n, "FTP"))
			return "ftp";
		if (banner_has(b, n, "SMTP") || port == 25 || port == 587)
			return "smtp";
		return port == 21 ? "ftp" : "smtp";
	}
	if (n >= 3 && !memcmp(b, "+OK", 3))
		return "pop3";
	if (n >= 4 && !memcmp(b, "* OK", 4))
		return "imap";
	if (n >= 5 && b[4] == 0x0a && (port == 3306 || banner_has(b, n, "mysql")))
		return "mysql";
	if (n >= 3 && !memcmp(b, "RFB", 3))
		return "vnc";
	return "unknown";
}

#endif
