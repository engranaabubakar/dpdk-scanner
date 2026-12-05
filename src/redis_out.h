/* SPDX-License-Identifier: MIT
 *
 * Minimal Redis (RESP) writer for scan results.  Dependency-free: commands are
 * pipelined into a buffer and flushed in one write; replies are read and
 * counted so errors are reported.
 */
#ifndef SCAN_REDIS_OUT_H
#define SCAN_REDIS_OUT_H

#include <stddef.h>
#include <stdint.h>

struct redis_out {
	int fd;
	char *buf;
	size_t len, cap;
	unsigned pending;      /* replies still to read */
	uint64_t errors;
};

/* addr is "host:port".  Returns 0 on success. */
int redis_open(struct redis_out *r, const char *addr);
/* Queue one command of argc binary-safe arguments. */
int redis_cmd(struct redis_out *r, int argc, const char *const *argv,
	      const size_t *lens);
/* Send everything queued and read all replies. */
int redis_flush(struct redis_out *r);
void redis_close(struct redis_out *r);

#endif
