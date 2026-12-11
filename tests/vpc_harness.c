/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 zombocoder <zombocoder@gmail.com>
 *
 * ng_vpc test harness - setup, messaging, the module and frame builders.
 */

#include <sys/types.h>
#include <sys/param.h>
#include <sys/linker.h>
#include <sys/module.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/select.h>

#include <netinet/in.h>
#include <net/ethernet.h>

#include <netgraph.h>

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "vpc_harness.h"

static int vpc_seq;

int
vpc_setup(struct vpc_ctx *c)
{

	memset(c, 0, sizeof(*c));
	c->cs = c->ds = -1;
	snprintf(c->node, sizeof(c->node), "vpctest%d_%d", (int)getpid(),
	    ++vpc_seq);
	snprintf(c->path, sizeof(c->path), "%s:", c->node);

	if (vpc_sockets(c) < 0)
		return (-1);
	/*
	 * mkpeer needs a hook on the new node, and the node accepts only
	 * its own hook names, so it is made on "port-1".  The generic
	 * messages take brace/field="value" syntax on this kernel; bare
	 * positional words are rejected with EINVAL.
	 */
	if (NgSendAsciiMsg(c->cs, ".:",
	    "mkpeer { type=\"%s\" ourhook=\"ctl\" peerhook=\"%s1\" }",
	    NG_VPC_NODE_TYPE, NG_VPC_HOOK_PORT) < 0)
		return (-1);
	if (NgSendAsciiMsg(c->cs, ".:ctl", "name { name=\"%s\" }",
	    c->node) < 0)
		return (-1);
	/* The node outlives its last hook: free "port-1" for the test. */
	if (vpc_unhook(c, "ctl") < 0)
		return (-1);
	return (0);
}

int
vpc_sockets(struct vpc_ctx *c)
{
	struct timeval tv = { .tv_sec = 10 };

	if (NgMkSockNode(NULL, &c->cs, &c->ds) < 0)
		return (-1);
	/* A reply that never comes fails the case instead of hanging. */
	if (setsockopt(c->cs, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0)
		return (-1);
	return (0);
}

void
vpc_teardown(struct vpc_ctx *c)
{

	if (c->cs >= 0) {
		(void)NgSendAsciiMsg(c->cs, c->path, "shutdown");
		close(c->cs);
	}
	if (c->ds >= 0)
		close(c->ds);
	c->cs = c->ds = -1;
}

int
vpc_msg(struct vpc_ctx *c, int cmd, const void *arg, size_t arglen)
{

	if (NgSendMsg(c->cs, c->path, NGM_VPC_COOKIE, cmd, arg, arglen) < 0)
		return (-1);
	return (0);
}

int
vpc_msg_resp(struct vpc_ctx *c, int cmd, const void *arg, size_t arglen,
    void *resp, size_t resplen)
{
	/* No conforming reply exceeds the budget (ng_vpc.h). */
	union {
		struct ng_mesg	m;
		u_char		buf[NG_VPC_RESP_BYTE_BUDGET];
	} u;
	int token;

	token = NgSendMsg(c->cs, c->path, NGM_VPC_COOKIE, cmd, arg, arglen);
	if (token < 0)
		return (-1);
	/*
	 * A reply left on the socket by an earlier call is not this
	 * request's just because it comes first: match the token.
	 */
	for (;;) {
		if (NgRecvMsg(c->cs, &u.m, sizeof(u), NULL) < 0)
			return (-1);
		if ((int)u.m.header.token == token)
			break;
	}
	if (u.m.header.arglen < resplen) {
		errno = EPROTO;
		return (-1);
	}
	memcpy(resp, u.m.data, resplen);
	return (0);
}

int
vpc_hook(struct vpc_ctx *c, const char *sockhook, const char *nodehook)
{

	if (NgSendAsciiMsg(c->cs, ".:",
	    "connect { path=\"%s\" ourhook=\"%s\" peerhook=\"%s\" }",
	    c->path, sockhook, nodehook) < 0)
		return (-1);
	return (0);
}

int
vpc_unhook(struct vpc_ctx *c, const char *sockhook)
{

	if (NgSendAsciiMsg(c->cs, ".:", "rmhook { hook=\"%s\" }",
	    sockhook) < 0)
		return (-1);
	return (0);
}

int
vpc_send(struct vpc_ctx *c, const char *sockhook, const void *f, size_t len)
{

	if (NgSendData(c->ds, sockhook, f, len) < 0)
		return (-1);
	return (0);
}

int
vpc_recv(struct vpc_ctx *c, char *hookbuf, size_t hooklen, void *buf,
    size_t buflen, int timeout_ms)
{
	char hook[NG_HOOKSIZ];
	struct timeval tv;
	fd_set rfds;
	int n;

	FD_ZERO(&rfds);
	FD_SET(c->ds, &rfds);
	tv.tv_sec = timeout_ms / 1000;
	tv.tv_usec = (timeout_ms % 1000) * 1000;
	n = select(c->ds + 1, &rfds, NULL, NULL, &tv);
	if (n < 0)
		return (-1);
	if (n == 0)
		return (0);
	n = NgRecvData(c->ds, buf, buflen, hook);
	if (n < 0)
		return (-1);
	if (hookbuf != NULL)
		strlcpy(hookbuf, hook, hooklen);
	return (n);
}

void
vpc_drain(struct vpc_ctx *c)
{
	u_char buf[VPC_MAXFRAME];

	while (vpc_recv(c, NULL, 0, buf, sizeof(buf), 0) > 0)
		continue;
}

int
vpc_get_stats(struct vpc_ctx *c, struct ng_vpc_stats *st)
{

	return (vpc_msg_resp(c, NGM_VPC_GET_STATS, NULL, 0, st, sizeof(*st)));
}

const char *
vpc_kld_path(void)
{
	static char path[PATH_MAX];
	const char *p;

	if (path[0] != '\0')
		return (path);
	p = getenv("VPC_KO");
	if (p == NULL || *p == '\0')
		p = "./" VPC_KMOD ".ko";
	if (realpath(p, path) == NULL)
		strlcpy(path, p, sizeof(path));
	return (path);
}

int
vpc_kld_loaded(void)
{

	return (modfind(VPC_KMOD) >= 0);
}

/*
 * Load ng_vpc only inside a disposable debug VM: kern.vm_guest "bhyve"
 * and a hostname lab<N>.
 * Anywhere else (a physical host) the program stops, status 3.
 */
static void
vpc_lab_guard(void)
{
	char guest[32], host[MAXHOSTNAMELEN];
	size_t len;

	len = sizeof(guest);
	if (sysctlbyname("kern.vm_guest", guest, &len, NULL, 0) != 0)
		guest[0] = '\0';
	guest[sizeof(guest) - 1] = '\0';
	if (gethostname(host, sizeof(host)) != 0)
		host[0] = '\0';
	host[sizeof(host) - 1] = '\0';
	host[strcspn(host, ".")] = '\0';
	if (strcmp(guest, "bhyve") == 0 && strncmp(host, "lab", 3) == 0 &&
	    host[3] >= '0' && host[3] <= '9' &&
	    strspn(host + 3, "0123456789") == strlen(host + 3))
		return;
	fprintf(stderr, "REFUSED: loads %s only inside a test VM "
	    "(kern.vm_guest bhyve, hostname lab<N>); here kern.vm_guest "
	    "'%s', hostname '%s'.  Nothing was loaded.\n", VPC_KMOD, guest,
	    host);
	exit(3);
}

int
vpc_kld_ensure(void)
{

	vpc_lab_guard();
	if (vpc_kld_loaded())
		return (0);
	if (kldload(vpc_kld_path()) < 0)
		return (-1);
	return (0);
}

int
vpc_kld_unload(void)
{
	int fileid;

	fileid = kldfind(VPC_KMOD ".ko");
	if (fileid < 0)
		return (-1);
	if (kldunload(fileid) < 0)
		return (-1);
	return (0);
}

long long
vpc_malloc_inuse(const char *type)
{
	char line[256], name[128];
	long long inuse, found = 0;
	FILE *f;

	f = popen("vmstat -m", "r");
	if (f == NULL)
		return (-1);
	while (fgets(line, sizeof(line), f) != NULL) {
		if (sscanf(line, " %127s %lld", name, &inuse) == 2 &&
		    strcmp(name, type) == 0)
			found = inuse;
	}
	if (pclose(f) != 0)
		return (-1);
	return (found);
}

int
vpc_dmesg_has(const char *s)
{
	char line[1024];
	int found = 0;
	FILE *f;

	f = popen("dmesg", "r");
	if (f == NULL)
		return (-1);
	while (fgets(line, sizeof(line), f) != NULL) {
		if (strstr(line, s) != NULL)
			found = 1;
	}
	if (pclose(f) != 0)
		return (-1);
	return (found);
}

/* Frame builders.  Checksums stay zero: nothing here validates them. */
static const uint8_t vpc_dmac[6] = { 0x02, 0, 0, 0, 0, 0x01 };
static const uint8_t vpc_smac[6] = { 0x02, 0, 0, 0, 0, 0x02 };

size_t
vpc_eth(uint8_t *b, uint16_t ethertype)
{
	struct ether_header *eh = (void *)b;

	memcpy(eh->ether_dhost, vpc_dmac, 6);
	memcpy(eh->ether_shost, vpc_smac, 6);
	eh->ether_type = htons(ethertype);
	return (ETHER_HDR_LEN);
}
