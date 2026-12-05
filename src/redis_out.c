/* SPDX-License-Identifier: MIT
 * Minimal Redis (RESP) writer, see redis_out.h. */
#define _GNU_SOURCE
#include "redis_out.h"

#include <errno.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int
redis_open(struct redis_out *r, const char *addr)
{
	char host[256], *colon;
	struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM };
	struct addrinfo *res, *ai;

	memset(r, 0, sizeof(*r));
	r->fd = -1;
	snprintf(host, sizeof(host), "%s", addr);
	colon = strrchr(host, ':');
	if (!colon)
		return -1;
	*colon = 0;
	if (getaddrinfo(host, colon + 1, &hints, &res) != 0)
		return -1;
	for (ai = res; ai; ai = ai->ai_next) {
		r->fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
		if (r->fd < 0)
			continue;
		if (connect(r->fd, ai->ai_addr, ai->ai_addrlen) == 0)
			break;
		close(r->fd);
		r->fd = -1;
	}
	freeaddrinfo(res);
	if (r->fd < 0)
		return -1;
	r->cap = 1 << 16;
	r->buf = malloc(r->cap);
	return r->buf ? 0 : -1;
}

static int
put(struct redis_out *r, const void *p, size_t n)
{
	if (r->len + n > r->cap) {
		size_t cap = r->cap;
		char *nb;
		while (r->len + n > cap)
			cap *= 2;
		nb = realloc(r->buf, cap);
		if (!nb)
			return -1;
		r->buf = nb;
		r->cap = cap;
	}
	memcpy(r->buf + r->len, p, n);
	r->len += n;
	return 0;
}

int
redis_cmd(struct redis_out *r, int argc, const char *const *argv, const size_t *lens)
{
	char hdr[32];
	int n = snprintf(hdr, sizeof(hdr), "*%d\r\n", argc);
	if (put(r, hdr, (size_t)n))
		return -1;
	for (int i = 0; i < argc; i++) {
		n = snprintf(hdr, sizeof(hdr), "$%zu\r\n", lens[i]);
		if (put(r, hdr, (size_t)n) || put(r, argv[i], lens[i]) ||
		    put(r, "\r\n", 2))
			return -1;
	}
	r->pending++;
	return 0;
}

/* Read until every pending reply (simple string, error, integer or bulk) is
 * consumed. */
static int
read_replies(struct redis_out *r)
{
	char in[8192];
	size_t have = 0;

	while (r->pending) {
		ssize_t got = recv(r->fd, in + have, sizeof(in) - have, 0);
		size_t pos = 0;
		if (got <= 0) {
			if (got < 0 && errno == EINTR)
				continue;
			return -1;
		}
		have += (size_t)got;
		for (;;) {
			char *eol = memmem(in + pos, have - pos, "\r\n", 2);
			size_t line_end;
			if (!eol)
				break;
			line_end = (size_t)(eol - in) + 2;
			if (in[pos] == '$') {
				long blen = strtol(in + pos + 1, NULL, 10);
				if (blen >= 0) {
					if (line_end + (size_t)blen + 2 > have)
						break;
					line_end += (size_t)blen + 2;
				}
			} else if (in[pos] == '-') {
				r->errors++;
				if (r->errors <= 5)
					fprintf(stderr, "redis: %.*s\n",
						(int)(eol - in - (long)pos), in + pos);
			}
			pos = line_end;
			r->pending--;
			if (!r->pending || pos >= have)
				break;
		}
		memmove(in, in + pos, have - pos);
		have -= pos;
		if (have == sizeof(in))
			return -1;   /* reply larger than our buffer: not expected */
	}
	return 0;
}

int
redis_flush(struct redis_out *r)
{
	size_t off = 0;
	if (r->fd < 0)
		return -1;
	while (off < r->len) {
		ssize_t n = send(r->fd, r->buf + off, r->len - off, MSG_NOSIGNAL);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		off += (size_t)n;
	}
	r->len = 0;
	return read_replies(r);
}

void
redis_close(struct redis_out *r)
{
	if (r->fd >= 0) {
		redis_flush(r);
		close(r->fd);
	}
	free(r->buf);
	r->buf = NULL;
	r->fd = -1;
}
