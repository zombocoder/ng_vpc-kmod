/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 zombocoder <zombocoder@gmail.com>
 *
 * ng_vpc test harness - shared declarations.
 */

#ifndef VPC_HARNESS_H
#define VPC_HARNESS_H

#include <sys/types.h>
#include <errno.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

#include <netgraph/ng_message.h>
#include <netgraph/ng_vpc/ng_vpc.h>

#define	VPC_MAXFRAME	2048
#define	VPC_KMOD	"ng_vpc"

struct vpc_ctx {
	int	cs;			/* control socket */
	int	ds;			/* data socket */
	char	node[NG_NODESIZ];	/* vpc node name */
	char	path[NG_PATHSIZ];	/* "<node>:" */
};

/*
 * vpc_setup() makes a vpc node, names it and leaves it with no hook: the
 * node is persistent, so the socket's creation hook is removed again
 * and every hook a test needs is its own.  vpc_teardown() shuts the
 * node down and closes the sockets; calling it twice is harmless.
 */
int	vpc_setup(struct vpc_ctx *c);
/* A control and data socket pair for c, replies timing out after 10 s. */
int	vpc_sockets(struct vpc_ctx *c);
void	vpc_teardown(struct vpc_ctx *c);

int	vpc_msg(struct vpc_ctx *c, int cmd, const void *arg, size_t arglen);
int	vpc_msg_resp(struct vpc_ctx *c, int cmd, const void *arg,
	    size_t arglen, void *resp, size_t resplen);

int	vpc_hook(struct vpc_ctx *c, const char *sockhook, const char *nodehook);
int	vpc_unhook(struct vpc_ctx *c, const char *sockhook);

int	vpc_send(struct vpc_ctx *c, const char *sockhook, const void *f,
	    size_t len);
int	vpc_recv(struct vpc_ctx *c, char *hookbuf, size_t hooklen, void *buf,
	    size_t buflen, int timeout_ms);
void	vpc_drain(struct vpc_ctx *c);

int	vpc_get_stats(struct vpc_ctx *c, struct ng_vpc_stats *st);

/*
 * The module.  vpc_kld_path() is the .ko the harness loads: $VPC_KO,
 * else ./ng_vpc.ko, made absolute.  vpc_kld_ensure() loads it unless
 * it is loaded; vpc_kld_unload() returns kldunload's result as 0 or -1
 * with errno.
 */
const char *vpc_kld_path(void);
int	vpc_kld_loaded(void);
int	vpc_kld_ensure(void);
int	vpc_kld_unload(void);

/*
 * vmstat -m: the in-use count of a malloc type, or 0 when the type is
 * not listed; -1 when vmstat cannot be run.  Meaningful only while the
 * type's module is loaded: an unloaded type is never listed.
 */
long long vpc_malloc_inuse(const char *type);

/* 1 if the kernel message buffer contains s, 0 if not, -1 on error. */
int	vpc_dmesg_has(const char *s);

size_t	vpc_eth(uint8_t *b, uint16_t ethertype);

struct vpc_case {
	const char	*name;
	int		(*fn)(struct vpc_ctx *);
};

#define	ASSERT_EQ(a, b) do {						\
	long long _a = (long long)(a), _b = (long long)(b);		\
	if (_a != _b) {							\
		printf("    FAIL %s:%d: %s == %s (%lld != %lld)\n",	\
		    __FILE__, __LINE__, #a, #b, _a, _b);		\
		return (1);						\
	}								\
} while (0)

#define	ASSERT_OK(x) do {						\
	int _r = (x);							\
	if (_r != 0) {							\
		printf("    FAIL %s:%d: %s returned %d (errno %d)\n",	\
		    __FILE__, __LINE__, #x, _r, errno);			\
		return (1);						\
	}								\
} while (0)

/* A call that returns -1 with errno on failure, anything else on success. */
#define	ASSERT_SYS(x) do {						\
	if ((x) == -1) {						\
		printf("    FAIL %s:%d: %s failed (errno %d)\n",	\
		    __FILE__, __LINE__, #x, errno);			\
		return (1);						\
	}								\
} while (0)

#define	ASSERT_ERRNO(x, e) do {						\
	int _r = (x);							\
	if (_r != -1 || errno != (e)) {					\
		printf("    FAIL %s:%d: %s expected errno %d, "		\
		    "got rc %d errno %d\n",				\
		    __FILE__, __LINE__, #x, (e), _r, errno);		\
		return (1);						\
	}								\
} while (0)

#endif /* VPC_HARNESS_H */
