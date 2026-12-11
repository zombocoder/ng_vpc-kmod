/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 zombocoder <zombocoder@gmail.com>
 *
 * ng_vpc kernel functional tests.  Run as root inside the debug VM
 * (a disposable bhyve VM with a debug kernel), never on a physical host:
 *
 *	vpc_test [case]
 *
 * The module is $VPC_KO, else ./ng_vpc.ko; it is loaded if it is not.
 * Exit 0: all passed; 1: a case failed; 2: the suite could not run.
 */

#include <sys/param.h>
#include <sys/endian.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/wait.h>

#include <netinet/in.h>
#include <netinet/in_systm.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/udp_var.h>
#include <net/bpf.h>
#include <net/netisr.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <arpa/inet.h>

#include <netgraph.h>
#include <netgraph/ng_tag.h>
#include <netgraph/ng_tee.h>

#include <fcntl.h>
#include <ifaddrs.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "vpc_harness.h"

/* The ABI's fixed values, spelled out rather than taken from the header. */
#define	ABI_VERSION_2	2
#define	COOKIE_V1	1796774400U

static int	lifecycle_config(struct vpc_ctx *c);
static long long settle_inuse(void);
static int	ov_net_up(void);

/* NGM_NODEINFO of the test node. */
static int
node_info(struct vpc_ctx *c, struct nodeinfo *ni)
{
	union {
		struct ng_mesg	m;
		u_char		buf[sizeof(struct ng_mesg) +
				    sizeof(struct nodeinfo)];
	} u;
	int token;

	token = NgSendMsg(c->cs, c->path, NGM_GENERIC_COOKIE, NGM_NODEINFO,
	    NULL, 0);
	if (token < 0)
		return (-1);
	do {
		if (NgRecvMsg(c->cs, &u.m, sizeof(u), NULL) < 0)
			return (-1);
	} while ((int)u.m.header.token != token);
	memcpy(ni, u.m.data, sizeof(*ni));
	return (0);
}

/* The number of hooks on the test node. */
static int
node_hooks(struct vpc_ctx *c)
{
	struct nodeinfo ni;

	return (node_info(c, &ni) < 0 ? -1 : (int)ni.hooks);
}

/* A minimal IPv4 frame: Ethernet + 20-byte header, padded to 60. */
static size_t
ipv4_frame(uint8_t *b)
{
	struct ip *ip;
	size_t off;

	memset(b, 0, 60);
	off = vpc_eth(b, ETHERTYPE_IP);
	ip = (struct ip *)(void *)(b + off);
	ip->ip_v = 4;
	ip->ip_hl = sizeof(*ip) >> 2;
	ip->ip_len = htons(sizeof(*ip));
	ip->ip_ttl = 64;
	ip->ip_p = IPPROTO_UDP;
	ip->ip_src.s_addr = htonl(0x0a000002);
	ip->ip_dst.s_addr = htonl(0x0a000001);
	return (60);
}

/*
 * mkpeer made the node (vpc_setup); give it hooks, shut it down and
 * unload the module.  Every allocation of the ng_vpc malloc type must be
 * gone: while the module is still loaded, vmstat -m drops to zero in use
 * once the epoch has run the deferred hook frees; and the kernel does
 * not report a leak when the type is destroyed at unload.  The module
 * is loaded again for the cases after this one.
 */
static int
test_node_lifecycle(struct vpc_ctx *c)
{
	struct ng_vpc_version v;
	long long inuse;
	int i, rc;

	ASSERT_OK(vpc_msg_resp(c, NGM_VPC_GETVERSION, NULL, 0, &v,
	    sizeof(v)));
	ASSERT_OK(vpc_hook(c, "p", "port-1"));
	ASSERT_OK(vpc_hook(c, "o", "ovl-7"));
	ASSERT_EQ(vpc_malloc_inuse("ng_vpc") > 0, 1);
	/* A committed generation, and a transaction left open over it. */
	if (lifecycle_config(c) != 0)
		return (1);
	ASSERT_OK(vpc_unhook(c, "p"));
	vpc_teardown(c);

	/* Hook privates are freed through the net epoch: allow it 2 s. */
	for (i = 0; i < 40; i++) {
		inuse = vpc_malloc_inuse("ng_vpc");
		if (inuse == 0)
			break;
		usleep(50000);
	}
	ASSERT_EQ(inuse, 0);

	/* Shutdown is synchronous; allow a moment for the last unref. */
	for (i = 0; i < 20; i++) {
		rc = vpc_kld_unload();
		if (rc == 0 || errno != EBUSY)
			break;
		usleep(50000);
	}
	ASSERT_OK(rc);
	ASSERT_EQ(vpc_kld_loaded(), 0);
	ASSERT_EQ(vpc_dmesg_has("memory type ng_vpc leaked"), 0);

	ASSERT_OK(vpc_kld_ensure());
	ASSERT_OK(vpc_setup(c));
	ASSERT_OK(vpc_msg_resp(c, NGM_VPC_GETVERSION, NULL, 0, &v,
	    sizeof(v)));
	return (0);
}

static int
test_getversion(struct vpc_ctx *c)
{
	struct ng_vpc_version v;
	struct ng_mesg *reply;
	char from[NG_PATHSIZ];
	char *ascii;

	memset(&v, 0xa5, sizeof(v));
	ASSERT_OK(vpc_msg_resp(c, NGM_VPC_GETVERSION, NULL, 0, &v,
	    sizeof(v)));
	ASSERT_EQ(v.abi_version, ABI_VERSION_2);
	ASSERT_EQ(v.cookie, COOKIE_V1);
	ASSERT_EQ(memchr(v.build_id, '\0', sizeof(v.build_id)) != NULL, 1);
	ASSERT_EQ(v.build_id[0] != '\0', 1);
	printf("[build_id %s] ", v.build_id);

	/* Reads never exclude packets; a reply is announced. */
	ASSERT_EQ(NGM_VPC_GETVERSION & NGM_READONLY, NGM_READONLY);
	ASSERT_EQ(NGM_VPC_GETVERSION & NGM_HASREPLY, NGM_HASREPLY);

	/* The ASCII form, as ngctl uses it, through the parse types. */
	ASSERT_SYS(NgSendAsciiMsg(c->cs, c->path, "getversion"));
	ASSERT_SYS(NgAllocRecvAsciiMsg(c->cs, &reply, from));
	ascii = (char *)reply->data;
	ASSERT_EQ(strstr(ascii, "abi_version=2") != NULL, 1);
	ASSERT_EQ(strstr(ascii, "cookie=1796774400") != NULL, 1);
	free(reply);
	return (0);
}

static int
test_hook_names(struct vpc_ctx *c)
{
	static const char *const good[] = {
		"port-1", "pol-1", "fab-1", "eif-1", "ovl-7",
		"port-4294967294",
	};
	static const char *const bad[] = {
		/* the required refusals; ksock is gone since ABI 2 */
		"port-0", "port-01", "port-4294967295", "port-x", "ksock",
		"ksock2", "foo",
		/* more of the parser's edges */
		"port-", "pol-0", "ovl-0", "eif-007", "fab-4294967296",
		"port-99999999999", "port-1x", "port- 1", "port-+1",
		"port--1", "Port-1", "ksoc", "ovl", "",
	};
	char sh[NG_HOOKSIZ];
	size_t i;

	for (i = 0; i < nitems(good); i++) {
		snprintf(sh, sizeof(sh), "g%zu", i);
		ASSERT_OK(vpc_hook(c, sh, good[i]));
	}
	for (i = 0; i < nitems(bad); i++) {
		snprintf(sh, sizeof(sh), "b%zu", i);
		if (vpc_hook(c, sh, bad[i]) != -1 || errno != EINVAL) {
			printf("    FAIL hook \"%s\": want EINVAL, got "
			    "errno %d\n", bad[i], errno);
			return (1);
		}
	}
	/*
	 * A second hook of a name.  Netgraph refuses a duplicate hook name
	 * itself (ng_con_nodes(): EEXIST) before the node's newhook runs,
	 * so the node never sees it.
	 */
	ASSERT_ERRNO(vpc_hook(c, "p2", "port-1"), EEXIST);
	ASSERT_ERRNO(vpc_hook(c, "o2", "ovl-7"), EEXIST);

	/* Only the good hooks exist; every refusal left nothing behind. */
	ASSERT_EQ(node_hooks(c), (int)nitems(good));

	/* Hooks come and go; the node and the ovl- index survive that. */
	ASSERT_OK(vpc_unhook(c, "g4"));
	ASSERT_OK(vpc_hook(c, "o3", "ovl-7"));
	for (i = 0; i < nitems(good); i++) {
		snprintf(sh, sizeof(sh), "g%zu", i);
		if (i != 4)
			ASSERT_OK(vpc_unhook(c, sh));
	}
	ASSERT_OK(vpc_unhook(c, "o3"));
	ASSERT_EQ(node_hooks(c), 0);
	return (0);
}

/*
 * One node per host, in prison0 (spec section 5): a vpc node cannot be made
 * from inside a VNET jail.  Root there holds PRIV_NETGRAPH_CONTROL, and
 * the node's parse types trust array counts in NGM_BINARY2ASCII
 * (an upstream ng_parse issue), so the node must not be reachable from a jail.
 */
static int
test_constructor_refused_in_vnet_jail(struct vpc_ctx *c)
{
	char jail[64], cmd[256], out[512];
	size_t n;
	FILE *f;
	int st;

	(void)c;
	snprintf(jail, sizeof(jail), "vpctest%d", (int)getpid());
	snprintf(cmd, sizeof(cmd), "jail -c name=%s vnet persist", jail);
	ASSERT_EQ(system(cmd), 0);
	snprintf(cmd, sizeof(cmd), "jexec %s ngctl mkpeer . %s x %s1 2>&1",
	    jail, NG_VPC_NODE_TYPE, NG_VPC_HOOK_PORT);
	f = popen(cmd, "r");
	n = 0;
	if (f != NULL) {
		n = fread(out, 1, sizeof(out) - 1, f);
		st = pclose(f);
	} else
		st = -1;
	out[n] = '\0';
	snprintf(cmd, sizeof(cmd), "jail -r %s", jail);
	ASSERT_EQ(system(cmd), 0);

	if (f == NULL || st == 0 ||
	    strstr(out, "Operation not permitted") == NULL) {
		printf("    FAIL mkpeer in VNET jail: status %d: %s\n",
		    st, out);
		return (1);
	}
	return (0);
}

static int
test_unload_busy(struct vpc_ctx *c)
{
	struct ng_vpc_version v;

	ASSERT_ERRNO(vpc_kld_unload(), EBUSY);
	ASSERT_EQ(vpc_kld_loaded(), 1);
	ASSERT_OK(vpc_msg_resp(c, NGM_VPC_GETVERSION, NULL, 0, &v,
	    sizeof(v)));
	return (0);
}

/*
 * Nothing is configured, so nothing is forwarded: a frame on any hook is
 * dropped and counted.  port/pol/fab/eif name a port the active
 * generation lacks (no_port_config), ovl a VPC (unknown_vpc).
 */
static int
test_data_dropped_unconfigured(struct vpc_ctx *c)
{
	static const struct {
		const char	*sock;
		const char	*node;
	} h[] = {
		{ "p", "port-1" }, { "l", "pol-1" }, { "f", "fab-1" },
		{ "e", "eif-1" }, { "o", "ovl-7" },
	};
	struct ng_vpc_stats before, after;
	uint8_t f[60], rbuf[VPC_MAXFRAME];
	char rhook[NG_HOOKSIZ];
	size_t i, len;
	int n;

	for (i = 0; i < nitems(h); i++)
		ASSERT_OK(vpc_hook(c, h[i].sock, h[i].node));
	ASSERT_OK(vpc_get_stats(c, &before));
	ASSERT_EQ(before.generation, 0);

	len = ipv4_frame(f);
	for (i = 0; i < nitems(h); i++)
		ASSERT_OK(vpc_send(c, h[i].sock, f, len));
	n = vpc_recv(c, rhook, sizeof(rhook), rbuf, sizeof(rbuf), 300);
	if (n != 0) {
		printf("    FAIL: %d bytes delivered on \"%s\"\n", n, rhook);
		return (1);
	}

	ASSERT_OK(vpc_get_stats(c, &after));
	ASSERT_EQ(after.no_port_config - before.no_port_config, 4);
	ASSERT_EQ(after.unknown_vpc - before.unknown_vpc, 1);
	ASSERT_EQ(after.underlay_tx_packets, 0);
	return (0);
}

/*
 * Ask the node to translate a message with the generic ASCII2BINARY (as
 * ngctl does) or BINARY2ASCII (as ngctl does for replies) messages.
 */
union vpc_msgbuf {
	struct ng_mesg	m;
	u_char		buf[4096];
};

static int
generic_call(struct vpc_ctx *c, int cmd, const struct ng_mesg *arg,
    size_t arglen, union vpc_msgbuf *rep)
{
	int token;

	token = NgSendMsg(c->cs, c->path, NGM_GENERIC_COOKIE, cmd, arg,
	    arglen);
	if (token < 0)
		return (-1);
	do {
		if (NgRecvMsg(c->cs, &rep->m, sizeof(*rep), NULL) < 0)
			return (-1);
	} while ((int)rep->m.header.token != token);
	return (0);
}

static int
ascii2binary(struct vpc_ctx *c, const char *cmd, const char *args,
    const struct ng_mesg **bin, union vpc_msgbuf *rep)
{
	union vpc_msgbuf req;
	size_t len = strlen(args) + 1;

	memset(&req, 0, sizeof(req));
	strlcpy(req.m.header.cmdstr, cmd, sizeof(req.m.header.cmdstr));
	memcpy(req.m.data, args, len);
	req.m.header.arglen = (uint32_t)len;
	if (generic_call(c, NGM_ASCII2BINARY, &req.m,
	    sizeof(req.m) + len, rep) < 0)
		return (-1);
	*bin = (const struct ng_mesg *)(const void *)rep->m.data;
	return (0);
}

/*
 * Every message's ASCII form parses to its id and wire size, and a paged
 * reply with entries prints them: the parse types in ng_vpc.h are ABI
 * as much as the structures are.
 */
static int
test_abi_ascii(struct vpc_ctx *c)
{
	static const struct {
		const char	*cmd;
		const char	*args;
		uint32_t	id;
		size_t		len;
	} m[] = {
		{ "getversion", "", NGM_VPC_GETVERSION, 0 },
		{ "txbegin", "{ generation=0 flags=1 }", NGM_VPC_TX_BEGIN,
		    sizeof(struct ng_vpc_tx_begin_req) },
		{ "txsetport", "{ tx_id=1 port={ ep_id=1 vpc_id=2 "
		    "mac=02:00:00:00:00:01 eif_mac=02:00:00:00:00:02 "
		    "ipv4=10.0.0.5 flags=0x1 } }", NGM_VPC_TX_SETPORT,
		    sizeof(struct ng_vpc_tx_setport) },
		{ "txdelport", "{ tx_id=1 id=1 }", NGM_VPC_TX_DELPORT,
		    sizeof(struct ng_vpc_tx_id_req) },
		{ "txsetvpc", "{ tx_id=1 vpc={ vpc_id=2 vni=100 "
		    "gw_mac=02:00:00:00:00:fe ovl_mac=02:00:00:00:00:fd "
		    "inner_mtu=1390 } }", NGM_VPC_TX_SETVPC,
		    sizeof(struct ng_vpc_tx_setvpc) },
		{ "txdelvpc", "{ tx_id=1 id=2 }", NGM_VPC_TX_DELVPC,
		    sizeof(struct ng_vpc_tx_id_req) },
		{ "txsetpeers", "{ tx_id=1 npeers=1 "
		    "peers=[ { addr=10.98.0.2 } ] }", NGM_VPC_TX_SETPEERS,
		    sizeof(struct ng_vpc_tx_setpeers) +
		    sizeof(struct ng_vpc_peer) },
		{ "txsetpeers", "{ tx_id=1 npeers=0 }", NGM_VPC_TX_SETPEERS,
		    sizeof(struct ng_vpc_tx_setpeers) },
		{ "txsetlocal", "{ tx_id=1 local=10.98.0.1 }",
		    NGM_VPC_TX_SETLOCAL, sizeof(struct ng_vpc_tx_setlocal) },
		{ "txaddmap", "{ tx_id=1 nmaps=1 maps=[ { vpc_id=2 "
		    "dst=10.0.0.9 vtep=10.98.0.2 } ] }", NGM_VPC_TX_ADDMAP,
		    sizeof(struct ng_vpc_tx_maps) + sizeof(struct ng_vpc_map) },
		{ "txdelmap", "{ tx_id=1 nmaps=3 maps=[ { vpc_id=2 "
		    "dst=10.0.0.9 } { vpc_id=2 dst=10.0.0.10 } { vpc_id=3 "
		    "dst=10.0.0.9 } ] }", NGM_VPC_TX_DELMAP,
		    sizeof(struct ng_vpc_tx_maps) +
		    3 * sizeof(struct ng_vpc_map) },
		{ "txaddbind", "{ tx_id=1 nbinds=1 binds=[ { "
		    "outer_src=10.98.0.2 vni=100 inner_src=10.0.0.9 } ] }",
		    NGM_VPC_TX_ADDBIND, sizeof(struct ng_vpc_tx_binds) +
		    sizeof(struct ng_vpc_bind) },
		{ "txdelbind", "{ tx_id=1 nbinds=1 binds=[ { "
		    "outer_src=10.98.0.2 vni=100 inner_src=10.0.0.9 } ] }",
		    NGM_VPC_TX_DELBIND, sizeof(struct ng_vpc_tx_binds) +
		    sizeof(struct ng_vpc_bind) },
		{ "txsetlimits", "{ tx_id=1 limits={ arp_rate=50 "
		    "arp_burst=100 max_maps=100000 } }", NGM_VPC_TX_SETLIMITS,
		    sizeof(struct ng_vpc_tx_setlimits) },
		{ "txcommit", "{ tx_id=1 base_generation=0 flags=0x1 }",
		    NGM_VPC_TX_COMMIT, sizeof(struct ng_vpc_tx_commit_req) },
		{ "txabort", "{ tx_id=1 }", NGM_VPC_TX_ABORT,
		    sizeof(struct ng_vpc_tx_abort) },
		{ "getstats", "", NGM_VPC_GET_STATS, 0 },
		{ "getportstats", "{ start_index=0 max_entries=10 }",
		    NGM_VPC_GET_PORT_STATS, sizeof(struct ng_vpc_page_req) },
		{ "getvpcstats", "{ start_index=0 max_entries=10 }",
		    NGM_VPC_GET_VPC_STATS, sizeof(struct ng_vpc_page_req) },
		{ "getconfig", "{ kind=4 start_index=0 max_entries=10 }",
		    NGM_VPC_GET_CONFIG, sizeof(struct ng_vpc_config_req) },
		{ "resetstats", "{ what=0x1 }", NGM_VPC_RESET_STATS,
		    sizeof(struct ng_vpc_reset_req) },
		{ "resetstatspage", "{ what=0x2 start_index=0 max_entries=10 }",
		    NGM_VPC_RESET_STATS_PAGE,
		    sizeof(struct ng_vpc_reset_page_req) },
	};
	union vpc_msgbuf rep, req;
	const struct ng_mesg *bin;
	const struct ng_vpc_tx_setport *sp;
	struct ng_vpc_config_resp *cr;
	struct ng_vpc_map *mp;
	const char *ascii;
	size_t i;

	for (i = 0; i < nitems(m); i++) {
		if (ascii2binary(c, m[i].cmd, m[i].args, &bin, &rep) < 0) {
			printf("    FAIL %s: ASCII2BINARY errno %d\n",
			    m[i].cmd, errno);
			return (1);
		}
		if (bin->header.cmd != m[i].id ||
		    bin->header.arglen != m[i].len) {
			printf("    FAIL %s: cmd %#x arglen %u, want %#x %zu\n",
			    m[i].cmd, bin->header.cmd, bin->header.arglen,
			    m[i].id, m[i].len);
			return (1);
		}
	}
	/* The IPv4 field went in network order, the MACs as six bytes. */
	ASSERT_OK(ascii2binary(c, m[2].cmd, m[2].args, &bin, &rep));
	sp = (const struct ng_vpc_tx_setport *)(const void *)bin->data;
	ASSERT_EQ(sp->port.ipv4, htonl(0x0a000005));
	ASSERT_EQ(sp->port.mac[5], 0x01);
	ASSERT_EQ(sp->port.eif_mac[5], 0x02);
	ASSERT_EQ(sp->port.flags, NG_VPC_PORTF_DHCP);

	/* A GET_CONFIG page of one mapping prints it, and only it. */
	memset(&req, 0, sizeof(req));
	req.m.header.version = NG_VERSION;
	req.m.header.typecookie = NGM_VPC_COOKIE;
	req.m.header.cmd = NGM_VPC_GET_CONFIG;
	req.m.header.flags = NGF_RESP;
	req.m.header.arglen = sizeof(*cr) + 1 * sizeof(*mp);
	cr = (struct ng_vpc_config_resp *)(void *)req.m.data;
	cr->generation = 7;
	cr->kind = NG_VPC_CFG_MAPS;
	cr->total = 2;
	cr->returned = cr->next_index = 1;
	mp = NG_VPC_CONFIG_ENTRIES(cr);
	mp[0].vpc_id = 2;
	mp[0].dst = htonl(0x0a000009);
	mp[0].vtep = htonl(0x0a620002);
	ASSERT_OK(generic_call(c, NGM_BINARY2ASCII, &req.m,
	    sizeof(req.m) + req.m.header.arglen, &rep));
	bin = (const struct ng_mesg *)(const void *)rep.m.data;
	ascii = (const char *)bin->data;
	ASSERT_EQ(strstr(ascii, "dst=10.0.0.9") != NULL, 1);
	ASSERT_EQ(strstr(ascii, "vtep=10.98.0.2") != NULL, 1);
	ASSERT_EQ(strstr(ascii, "ep_id") == NULL, 1);
	ASSERT_EQ(strstr(ascii, "ovl_mac") == NULL, 1);
	ASSERT_EQ(strstr(ascii, "outer_src") == NULL, 1);
	return (0);
}

/* ---- Transactions, generations and tables -------------------------- */

#define	IP4(a, b, c, d)							\
	htonl(((uint32_t)(a) << 24) | ((uint32_t)(b) << 16) |		\
	    ((uint32_t)(c) << 8) | (uint32_t)(d))

/* A raw reply buffer: no conforming reply exceeds the budget. */
union vpc_rawbuf {
	struct ng_mesg	m;
	u_char		buf[NG_VPC_RESP_BYTE_BUDGET + 1024];
};

/*
 * Send a message and receive its reply whole; *n is the reply's size as
 * it came off the control socket (header included).
 */
static int
raw_call(struct vpc_ctx *c, int cmd, const void *arg, size_t arglen,
    union vpc_rawbuf *u, size_t *n)
{
	int got, token;

	token = NgSendMsg(c->cs, c->path, NGM_VPC_COOKIE, cmd, arg, arglen);
	if (token < 0)
		return (-1);
	do {
		got = NgRecvMsg(c->cs, &u->m, sizeof(*u), NULL);
		if (got < 0)
			return (-1);
	} while ((int)u->m.header.token != token);
	if ((size_t)got != sizeof(u->m) + u->m.header.arglen) {
		errno = EPROTO;
		return (-1);
	}
	*n = (size_t)got;
	return (0);
}

static int
tx_begin(struct vpc_ctx *c, uint64_t gen, uint32_t flags,
    struct ng_vpc_tx_begin_resp *r)
{
	struct ng_vpc_tx_begin_req q;
	struct ng_vpc_tx_begin_resp tmp;

	memset(&q, 0, sizeof(q));
	q.generation = gen;
	q.flags = flags;
	return (vpc_msg_resp(c, NGM_VPC_TX_BEGIN, &q, sizeof(q),
	    r != NULL ? r : &tmp, sizeof(tmp)));
}

static int
tx_commit(struct vpc_ctx *c, uint64_t txid, uint64_t base, uint32_t flags,
    struct ng_vpc_tx_commit_resp *r)
{
	struct ng_vpc_tx_commit_req q;
	struct ng_vpc_tx_commit_resp tmp;

	memset(&q, 0, sizeof(q));
	q.tx_id = txid;
	q.base_generation = base;
	q.flags = flags;
	return (vpc_msg_resp(c, NGM_VPC_TX_COMMIT, &q, sizeof(q),
	    r != NULL ? r : &tmp, sizeof(tmp)));
}

static int
tx_abort(struct vpc_ctx *c, uint64_t txid)
{
	struct ng_vpc_tx_abort q;

	q.tx_id = txid;
	return (vpc_msg(c, NGM_VPC_TX_ABORT, &q, sizeof(q)));
}

static void
mk_vpc(struct ng_vpc_vpc *v, uint32_t id, uint32_t vni)
{
	static const uint8_t gw[6] = { 0x02, 0x00, 0x0a, 0x14, 0x01, 0x01 };

	memset(v, 0, sizeof(*v));
	v->vpc_id = id;
	v->vni = vni;
	memcpy(v->gw_mac, gw, 6);
	v->ovl_mac[0] = 0x02;
	v->ovl_mac[3] = 0xfd;
	v->ovl_mac[4] = (uint8_t)(id >> 8);
	v->ovl_mac[5] = (uint8_t)id;
	v->inner_mtu = 1390;
}

static int
put_vpc(struct vpc_ctx *c, uint64_t txid, const struct ng_vpc_vpc *v)
{
	struct ng_vpc_tx_setvpc q;

	memset(&q, 0, sizeof(q));
	q.tx_id = txid;
	q.vpc = *v;
	return (vpc_msg(c, NGM_VPC_TX_SETVPC, &q, sizeof(q)));
}

static int
set_vpc(struct vpc_ctx *c, uint64_t txid, uint32_t id, uint32_t vni)
{
	struct ng_vpc_vpc v;

	mk_vpc(&v, id, vni);
	return (put_vpc(c, txid, &v));
}

static void
mk_port(struct ng_vpc_port *p, uint32_t ep, uint32_t vpc, uint32_t ipv4)
{

	memset(p, 0, sizeof(*p));
	p->ep_id = ep;
	p->vpc_id = vpc;
	p->mac[0] = 0x02;
	p->mac[3] = (uint8_t)(ep >> 16);
	p->mac[4] = (uint8_t)(ep >> 8);
	p->mac[5] = (uint8_t)ep;
	p->eif_mac[0] = 0x02;
	p->eif_mac[1] = 0xee;
	p->eif_mac[4] = (uint8_t)(ep >> 8);
	p->eif_mac[5] = (uint8_t)ep;
	p->ipv4 = ipv4;
}

static int
put_port(struct vpc_ctx *c, uint64_t txid, const struct ng_vpc_port *p)
{
	struct ng_vpc_tx_setport q;

	memset(&q, 0, sizeof(q));
	q.tx_id = txid;
	q.port = *p;
	return (vpc_msg(c, NGM_VPC_TX_SETPORT, &q, sizeof(q)));
}

static int
set_port(struct vpc_ctx *c, uint64_t txid, uint32_t ep, uint32_t vpc,
    uint32_t ipv4)
{
	struct ng_vpc_port p;

	mk_port(&p, ep, vpc, ipv4);
	return (put_port(c, txid, &p));
}

static int
del_obj(struct vpc_ctx *c, int cmd, uint64_t txid, uint32_t id)
{
	struct ng_vpc_tx_id_req q;

	memset(&q, 0, sizeof(q));
	q.tx_id = txid;
	q.id = id;
	return (vpc_msg(c, cmd, &q, sizeof(q)));
}

/* A batch message of n entries of esz bytes after a 16-byte header. */
static int
tx_batch(struct vpc_ctx *c, int cmd, uint64_t txid, const void *ents,
    uint32_t n, size_t esz)
{
	struct ng_vpc_tx_maps *q;	/* same header as binds and peers */
	size_t len = sizeof(*q) + n * esz;
	int err, rc;

	q = calloc(1, len);
	if (q == NULL)
		return (-1);
	q->tx_id = txid;
	q->nmaps = n;
	memcpy(q + 1, ents, n * esz);
	rc = vpc_msg(c, cmd, q, len);
	err = errno;
	free(q);
	errno = err;
	return (rc);
}

static int
tx_maps(struct vpc_ctx *c, int cmd, uint64_t txid,
    const struct ng_vpc_map *m, uint32_t n)
{

	return (tx_batch(c, cmd, txid, m, n, sizeof(*m)));
}

static int
tx_binds(struct vpc_ctx *c, int cmd, uint64_t txid,
    const struct ng_vpc_bind *b, uint32_t n)
{

	return (tx_batch(c, cmd, txid, b, n, sizeof(*b)));
}

/* In batches of at most per entries. */
static int
tx_maps_batched(struct vpc_ctx *c, int cmd, uint64_t txid,
    const struct ng_vpc_map *m, uint32_t n, uint32_t per)
{
	uint32_t i, k;

	for (i = 0; i < n; i += k) {
		k = (n - i < per) ? n - i : per;
		if (tx_maps(c, cmd, txid, m + i, k) < 0)
			return (-1);
	}
	return (0);
}

static int
tx_binds_batched(struct vpc_ctx *c, int cmd, uint64_t txid,
    const struct ng_vpc_bind *b, uint32_t n, uint32_t per)
{
	uint32_t i, k;

	for (i = 0; i < n; i += k) {
		k = (n - i < per) ? n - i : per;
		if (tx_binds(c, cmd, txid, b + i, k) < 0)
			return (-1);
	}
	return (0);
}

static int
set_peers(struct vpc_ctx *c, uint64_t txid, const uint32_t *addr, uint32_t n)
{
	struct ng_vpc_peer p[16];
	uint32_t i;

	if (n > nitems(p)) {
		errno = E2BIG;
		return (-1);
	}
	memset(p, 0, sizeof(p));
	for (i = 0; i < n; i++)
		p[i].addr = addr[i];
	return (tx_batch(c, NGM_VPC_TX_SETPEERS, txid, p, n, sizeof(p[0])));
}

static int
set_local(struct vpc_ctx *c, uint64_t txid, uint32_t addr)
{
	struct ng_vpc_tx_setlocal q;

	memset(&q, 0, sizeof(q));
	q.tx_id = txid;
	q.local = addr;
	return (vpc_msg(c, NGM_VPC_TX_SETLOCAL, &q, sizeof(q)));
}

static int
set_limits(struct vpc_ctx *c, uint64_t txid, const struct ng_vpc_limits *l)
{
	struct ng_vpc_tx_setlimits q;

	memset(&q, 0, sizeof(q));
	q.tx_id = txid;
	q.limits = *l;
	return (vpc_msg(c, NGM_VPC_TX_SETLIMITS, &q, sizeof(q)));
}

#define	CFG_RESP(u)	((struct ng_vpc_config_resp *)(void *)(u)->m.data)

static int
get_config(struct vpc_ctx *c, uint32_t kind, uint32_t start, uint32_t max,
    union vpc_rawbuf *u, size_t *n)
{
	struct ng_vpc_config_req q;
	size_t tmp;

	memset(&q, 0, sizeof(q));
	q.kind = kind;
	q.start_index = start;
	q.max_entries = max;
	if (raw_call(c, NGM_VPC_GET_CONFIG, &q, sizeof(q), u,
	    n != NULL ? n : &tmp) < 0)
		return (-1);
	if (u->m.header.arglen < sizeof(struct ng_vpc_config_resp)) {
		errno = EPROTO;
		return (-1);
	}
	return (0);
}

static size_t
cfg_esize(uint32_t kind)
{

	switch (kind) {
	case NG_VPC_CFG_PORTS:
		return (sizeof(struct ng_vpc_port));
	case NG_VPC_CFG_VPCS:
		return (sizeof(struct ng_vpc_vpc));
	case NG_VPC_CFG_PEERS:
		return (sizeof(struct ng_vpc_peer));
	case NG_VPC_CFG_MAPS:
		return (sizeof(struct ng_vpc_map));
	case NG_VPC_CFG_BINDS:
		return (sizeof(struct ng_vpc_bind));
	}
	return (0);
}

/*
 * Every entry of a kind in the active generation, read in pages of max
 * (0: as many as fit), into out (room for cap entries).  Checks each
 * page's bookkeeping as it goes.
 */
static int
get_config_all(struct vpc_ctx *c, uint32_t kind, uint32_t max, void *out,
    uint32_t cap, uint32_t *nout)
{
	union vpc_rawbuf *u;
	struct ng_vpc_config_resp *r;
	size_t esz = cfg_esize(kind);
	uint32_t start = 0, total = 0;
	uint64_t gen = 0;
	int pages = 0;

	u = malloc(sizeof(*u));
	if (u == NULL)
		return (-1);
	for (;;) {
		if (get_config(c, kind, start, max, u, NULL) < 0)
			goto fail;
		r = CFG_RESP(u);
		if (pages++ == 0) {
			total = r->total;
			gen = r->generation;
		}
		if (r->kind != kind || r->total != total ||
		    r->generation != gen ||
		    (max != 0 && r->returned > max) ||
		    r->next_index != start + r->returned ||
		    u->m.header.arglen != sizeof(*r) + r->returned * esz ||
		    start + r->returned > cap) {
			printf("    page at %u: kind %u total %u/%u gen %ju "
			    "returned %u next %u arglen %u\n", start, r->kind,
			    r->total, total, (uintmax_t)r->generation,
			    r->returned, r->next_index, u->m.header.arglen);
			errno = EPROTO;
			goto fail;
		}
		memcpy((char *)out + start * esz, NG_VPC_CONFIG_ENTRIES(r),
		    r->returned * esz);
		start += r->returned;
		if (start >= total)
			break;
		if (r->returned == 0) {
			errno = EPROTO;
			goto fail;
		}
	}
	free(u);
	*nout = start;
	return (0);
fail:
	free(u);
	return (-1);
}

/* The per-port counters of ep, from the paged GET_PORT_STATS. */
static int
port_stats(struct vpc_ctx *c, uint32_t ep, struct ng_vpc_port_stats *out)
{
	union vpc_rawbuf *u;
	struct ng_vpc_port_stats_resp *r;
	struct ng_vpc_page_req q;
	uint32_t i;
	size_t n;

	u = malloc(sizeof(*u));
	if (u == NULL)
		return (-1);
	memset(&q, 0, sizeof(q));
	for (;;) {
		if (raw_call(c, NGM_VPC_GET_PORT_STATS, &q, sizeof(q), u,
		    &n) < 0)
			break;
		r = (struct ng_vpc_port_stats_resp *)(void *)u->m.data;
		for (i = 0; i < r->returned; i++) {
			if (r->entries[i].ep_id == ep) {
				*out = r->entries[i];
				free(u);
				return (0);
			}
		}
		if (r->returned == 0 || r->next_index >= r->total) {
			errno = ENOENT;
			break;
		}
		q.start_index = r->next_index;
	}
	free(u);
	return (-1);
}

static int
test_tx_basic(struct vpc_ctx *c)
{
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_tx_commit_resp cr;
	struct ng_vpc_stats st;
	struct ng_vpc_port p, pin[2];
	struct ng_vpc_vpc v, vin[1];
	union vpc_rawbuf u;
	uint32_t n;

	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_EQ(b.active_generation, 0);
	ASSERT_EQ(b.generation, 1);
	ASSERT_EQ(b.tx_id != 0, 1);
	mk_vpc(&v, 7, 700);
	ASSERT_OK(put_vpc(c, b.tx_id, &v));
	mk_port(&p, 1, 7, IP4(10, 20, 1, 11));
	ASSERT_OK(put_port(c, b.tx_id, &p));

	/* Staged, not active. */
	ASSERT_OK(vpc_get_stats(c, &st));
	ASSERT_EQ(st.generation, 0);
	ASSERT_EQ(st.nports, 0);
	ASSERT_EQ(st.tx_open, 1);

	ASSERT_OK(tx_commit(c, b.tx_id, 0, 0, &cr));
	ASSERT_EQ(cr.generation, 1);
	ASSERT_EQ(cr.nports, 1);
	ASSERT_EQ(cr.nvpcs, 1);
	ASSERT_EQ(cr.npeers, 0);
	ASSERT_EQ(cr.nmaps, 0);
	ASSERT_EQ(cr.nbinds, 0);
	ASSERT_OK(vpc_get_stats(c, &st));
	ASSERT_EQ(st.generation, 1);
	ASSERT_EQ(st.nports, 1);
	ASSERT_EQ(st.nvpcs, 1);
	ASSERT_EQ(st.tx_open, 0);
	ASSERT_EQ(st.commits, 1);

	/* GET_CONFIG returns both objects exactly as set. */
	ASSERT_OK(get_config_all(c, NG_VPC_CFG_PORTS, 0, pin, 2, &n));
	ASSERT_EQ(n, 1);
	ASSERT_EQ(memcmp(&pin[0], &p, sizeof(p)), 0);
	ASSERT_OK(get_config_all(c, NG_VPC_CFG_VPCS, 0, vin, 1, &n));
	ASSERT_EQ(n, 1);
	ASSERT_EQ(memcmp(&vin[0], &v, sizeof(v)), 0);
	ASSERT_OK(get_config(c, NG_VPC_CFG_NONE, 0, 0, &u, NULL));
	ASSERT_EQ(CFG_RESP(&u)->generation, 1);
	ASSERT_EQ(CFG_RESP(&u)->returned, 0);
	ASSERT_EQ(CFG_RESP(&u)->local, 0);
	ASSERT_EQ(u.m.header.arglen, sizeof(struct ng_vpc_config_resp));

	/* The committed transaction is closed. */
	ASSERT_ERRNO(tx_abort(c, b.tx_id), ENOENT);

	/* The next builds on it. */
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_EQ(b.active_generation, 1);
	ASSERT_EQ(b.generation, 2);
	ASSERT_OK(set_port(c, b.tx_id, 2, 7, IP4(10, 20, 1, 12)));
	ASSERT_OK(tx_commit(c, b.tx_id, 1, 0, &cr));
	ASSERT_EQ(cr.generation, 2);
	ASSERT_EQ(cr.nports, 2);
	ASSERT_EQ(cr.nvpcs, 1);
	ASSERT_OK(get_config_all(c, NG_VPC_CFG_PORTS, 1, pin, 2, &n));
	ASSERT_EQ(n, 2);
	return (0);
}

/* Every refusal: the message is rejected whole and nothing changes. */
static int
test_tx_validation(struct vpc_ctx *c)
{
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_tx_commit_resp cr;
	struct ng_vpc_port p;
	struct ng_vpc_vpc v;
	struct ng_vpc_map m[2];
	struct ng_vpc_bind bd[1];
	struct ng_vpc_tx_begin_req bq;
	union vpc_rawbuf u;

	/* No transaction. */
	ASSERT_ERRNO(set_vpc(c, 1, 7, 700), ENOENT);
	ASSERT_ERRNO(tx_commit(c, 1, 0, 0, NULL), ENOENT);
	ASSERT_ERRNO(tx_abort(c, 1), ENOENT);
	/* Bad sizes and flags. */
	memset(&bq, 0, sizeof(bq));
	ASSERT_ERRNO(vpc_msg(c, NGM_VPC_TX_BEGIN, &bq, sizeof(bq) - 1),
	    EINVAL);
	ASSERT_ERRNO(tx_begin(c, 0, 0x2, NULL), EINVAL);

	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_ERRNO(set_vpc(c, b.tx_id + 1, 7, 700), ENOENT);
	/* VPCs. */
	ASSERT_ERRNO(set_vpc(c, b.tx_id, 0, 700), EINVAL);
	ASSERT_ERRNO(set_vpc(c, b.tx_id, 7, 0), EINVAL);
	ASSERT_ERRNO(set_vpc(c, b.tx_id, 7, 0x1000000), EINVAL);
	mk_vpc(&v, 7, 700);
	v.gw_mac[0] = 0x01;
	ASSERT_ERRNO(put_vpc(c, b.tx_id, &v), EINVAL);
	mk_vpc(&v, 7, 700);
	memset(v.ovl_mac, 0, 6);
	ASSERT_ERRNO(put_vpc(c, b.tx_id, &v), EINVAL);
	mk_vpc(&v, 7, 700);
	v.flags = 1;
	ASSERT_ERRNO(put_vpc(c, b.tx_id, &v), EINVAL);
	mk_vpc(&v, 7, 700);
	v.reserved = 1;
	ASSERT_ERRNO(put_vpc(c, b.tx_id, &v), EINVAL);
	ASSERT_OK(set_vpc(c, b.tx_id, 7, 700));
	ASSERT_ERRNO(set_vpc(c, b.tx_id, 8, 700), EEXIST);
	ASSERT_OK(set_vpc(c, b.tx_id, 7, 701));	/* its own VNI moves */
	ASSERT_OK(set_vpc(c, b.tx_id, 8, 700));	/* so 700 is free */
	/* Ports. */
	ASSERT_ERRNO(set_port(c, b.tx_id, 1, 7, 0), EINVAL);
	ASSERT_ERRNO(set_port(c, b.tx_id, 0, 7, IP4(10, 0, 0, 5)), EINVAL);
	ASSERT_ERRNO(set_port(c, b.tx_id, 1, 9, IP4(10, 0, 0, 5)), ENOENT);
	mk_port(&p, 1, 7, IP4(10, 0, 0, 5));
	p.flags = 0x2;
	ASSERT_ERRNO(put_port(c, b.tx_id, &p), EINVAL);
	mk_port(&p, 1, 7, IP4(10, 0, 0, 5));
	p.reserved = 1;
	ASSERT_ERRNO(put_port(c, b.tx_id, &p), EINVAL);
	mk_port(&p, 1, 7, IP4(10, 0, 0, 5));
	memset(p.mac, 0, 6);
	ASSERT_ERRNO(put_port(c, b.tx_id, &p), EINVAL);
	mk_port(&p, 1, 7, IP4(10, 0, 0, 5));
	p.eif_mac[0] = 0xff;
	ASSERT_ERRNO(put_port(c, b.tx_id, &p), EINVAL);
	ASSERT_OK(set_port(c, b.tx_id, 1, 7, IP4(10, 0, 0, 5)));
	ASSERT_ERRNO(del_obj(c, NGM_VPC_TX_DELPORT, b.tx_id, 99), ENOENT);
	ASSERT_ERRNO(del_obj(c, NGM_VPC_TX_DELVPC, b.tx_id, 99), ENOENT);
	/* Maps: a bad entry anywhere refuses the whole batch. */
	memset(m, 0, sizeof(m));
	m[0].vpc_id = 7;
	m[0].dst = IP4(10, 0, 0, 9);
	m[0].vtep = IP4(10, 98, 0, 2);
	m[1] = m[0];
	m[1].dst = IP4(10, 0, 0, 10);
	m[1].vtep = 0;
	ASSERT_ERRNO(tx_maps(c, NGM_VPC_TX_ADDMAP, b.tx_id, m, 2), EINVAL);
	m[1].vtep = IP4(127, 0, 0, 1);
	ASSERT_ERRNO(tx_maps(c, NGM_VPC_TX_ADDMAP, b.tx_id, m, 2), EINVAL);
	m[1].vtep = IP4(10, 98, 0, 3);
	m[1].vpc_id = 9;
	ASSERT_ERRNO(tx_maps(c, NGM_VPC_TX_ADDMAP, b.tx_id, m, 2), ENOENT);
	m[1].vpc_id = 7;
	m[1].reserved = 1;
	ASSERT_ERRNO(tx_maps(c, NGM_VPC_TX_ADDMAP, b.tx_id, m, 2), EINVAL);
	m[1].reserved = 0;
	ASSERT_ERRNO(tx_maps(c, NGM_VPC_TX_ADDMAP, b.tx_id, m, 0), EINVAL);
	/* A count that disagrees with the size. */
	{
		uint64_t q[(sizeof(struct ng_vpc_tx_maps) +
		    sizeof(struct ng_vpc_map)) / 8];
		struct ng_vpc_tx_maps *h = (struct ng_vpc_tx_maps *)q;

		memset(q, 0, sizeof(q));
		h->tx_id = b.tx_id;
		h->nmaps = 2;
		h->maps[0] = m[0];
		ASSERT_ERRNO(vpc_msg(c, NGM_VPC_TX_ADDMAP, q, sizeof(q)),
		    EINVAL);
		h->nmaps = 0xffffffffU;
		ASSERT_ERRNO(vpc_msg(c, NGM_VPC_TX_ADDMAP, q, sizeof(q)),
		    EINVAL);
	}
	{
		struct ng_vpc_map dm = m[0];

		dm.vtep = 0;
		ASSERT_ERRNO(tx_maps(c, NGM_VPC_TX_DELMAP, b.tx_id, &dm, 1),
		    ENOENT);
	}
	ASSERT_OK(tx_maps(c, NGM_VPC_TX_ADDMAP, b.tx_id, m, 2));
	/* TX_DELMAP's vtep must be 0. */
	ASSERT_ERRNO(tx_maps(c, NGM_VPC_TX_DELMAP, b.tx_id, m, 1), EINVAL);
	/* Binds. */
	memset(bd, 0, sizeof(bd));
	bd[0].outer_src = IP4(10, 98, 0, 2);
	bd[0].vni = 999;
	bd[0].inner_src = IP4(10, 0, 0, 9);
	ASSERT_ERRNO(tx_binds(c, NGM_VPC_TX_ADDBIND, b.tx_id, bd, 1), ENOENT);
	bd[0].vni = 700;
	bd[0].inner_src = 0;
	ASSERT_ERRNO(tx_binds(c, NGM_VPC_TX_ADDBIND, b.tx_id, bd, 1), EINVAL);
	bd[0].inner_src = IP4(10, 0, 0, 9);
	ASSERT_ERRNO(tx_binds(c, NGM_VPC_TX_DELBIND, b.tx_id, bd, 1), ENOENT);
	ASSERT_OK(tx_binds(c, NGM_VPC_TX_ADDBIND, b.tx_id, bd, 1));
	/* GET_CONFIG: an unknown kind. */
	ASSERT_ERRNO(get_config(c, 9, 0, 0, &u, NULL), EINVAL);

	ASSERT_OK(tx_commit(c, b.tx_id, 0, 0, &cr));
	ASSERT_EQ(cr.nvpcs, 2);
	ASSERT_EQ(cr.nports, 1);
	ASSERT_EQ(cr.nmaps, 2);
	ASSERT_EQ(cr.nbinds, 1);

	/*
	 * The last generation: UINT64_MAX is never one, so a commit cannot
	 * leave a node where every later begin fails.  TX_BEGIN refuses
	 * UINT64_MAX, asked for or derived, up front (EOVERFLOW) and opens
	 * nothing, so the node still commits afterwards.
	 */
	ASSERT_ERRNO(tx_begin(c, UINT64_MAX, 0, NULL), EOVERFLOW);
	ASSERT_ERRNO(tx_begin(c, UINT64_MAX, NG_VPC_TXF_FORCE, NULL), EOVERFLOW);
	ASSERT_OK(tx_begin(c, UINT64_MAX - 1, 0, &b));
	ASSERT_EQ(b.generation, UINT64_MAX - 1);
	ASSERT_OK(tx_commit(c, b.tx_id, 1, 0, &cr));
	ASSERT_EQ(cr.generation, UINT64_MAX - 1);
	/* The derived next would be UINT64_MAX. */
	ASSERT_ERRNO(tx_begin(c, 0, 0, NULL), EOVERFLOW);
	ASSERT_ERRNO(tx_begin(c, 0, NG_VPC_TXF_FORCE, NULL), EOVERFLOW);
	ASSERT_ERRNO(tx_begin(c, UINT64_MAX, 0, NULL), EOVERFLOW);
	ASSERT_ERRNO(tx_begin(c, UINT64_MAX - 1, 0, NULL), ESTALE);
	return (0);
}

/*
 * A VPC goes only once nothing names it: a port, a mapping (by VPC id)
 * or a binding (by its VNI).  Otherwise a VPC made again later with the
 * same id or VNI, for another tenant, would inherit them.
 */
static int
test_delvpc_dependents(struct vpc_ctx *c)
{
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_tx_commit_resp cr;
	struct ng_vpc_map m;
	struct ng_vpc_bind bd;
	struct ng_vpc_port pin[2];
	struct ng_vpc_map min[2];
	struct ng_vpc_bind bin[2];
	uint32_t n;

	memset(&m, 0, sizeof(m));
	m.vpc_id = 7;
	m.dst = IP4(10, 0, 0, 9);
	m.vtep = IP4(10, 98, 0, 2);
	memset(&bd, 0, sizeof(bd));
	bd.outer_src = IP4(10, 98, 0, 2);
	bd.vni = 700;
	bd.inner_src = IP4(10, 0, 0, 9);

	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(set_vpc(c, b.tx_id, 7, 700));
	ASSERT_OK(set_vpc(c, b.tx_id, 8, 800));
	ASSERT_OK(set_port(c, b.tx_id, 1, 7, IP4(10, 0, 0, 5)));
	ASSERT_OK(tx_maps(c, NGM_VPC_TX_ADDMAP, b.tx_id, &m, 1));
	ASSERT_OK(tx_binds(c, NGM_VPC_TX_ADDBIND, b.tx_id, &bd, 1));
	/* Staged dependents count too. */
	ASSERT_ERRNO(del_obj(c, NGM_VPC_TX_DELVPC, b.tx_id, 7), EBUSY);
	ASSERT_OK(tx_commit(c, b.tx_id, 0, 0, &cr));

	/* One kind of dependent at a time; each one alone holds it. */
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_ERRNO(del_obj(c, NGM_VPC_TX_DELVPC, b.tx_id, 7), EBUSY);
	/* A binding holds its VNI: the VPC cannot move off it. */
	ASSERT_ERRNO(set_vpc(c, b.tx_id, 7, 701), EBUSY);
	ASSERT_OK(set_vpc(c, b.tx_id, 7, 700));		/* same VNI: fine */
	/* The port moves to VPC 8, and its count with it. */
	ASSERT_OK(set_port(c, b.tx_id, 1, 8, IP4(10, 0, 0, 5)));
	ASSERT_ERRNO(del_obj(c, NGM_VPC_TX_DELVPC, b.tx_id, 7), EBUSY);
	m.vtep = 0;
	ASSERT_OK(tx_maps(c, NGM_VPC_TX_DELMAP, b.tx_id, &m, 1));
	ASSERT_ERRNO(del_obj(c, NGM_VPC_TX_DELVPC, b.tx_id, 7), EBUSY);
	ASSERT_ERRNO(del_obj(c, NGM_VPC_TX_DELVPC, b.tx_id, 8), EBUSY);
	ASSERT_OK(tx_binds(c, NGM_VPC_TX_DELBIND, b.tx_id, &bd, 1));
	ASSERT_OK(del_obj(c, NGM_VPC_TX_DELVPC, b.tx_id, 7));
	ASSERT_OK(del_obj(c, NGM_VPC_TX_DELPORT, b.tx_id, 1));
	ASSERT_OK(del_obj(c, NGM_VPC_TX_DELVPC, b.tx_id, 8));
	ASSERT_OK(tx_commit(c, b.tx_id, 1, 0, &cr));
	ASSERT_EQ(cr.nvpcs + cr.nports + cr.nmaps + cr.nbinds, 0);

	/* The same id and VNI again: nothing of the old VPC comes back. */
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(set_vpc(c, b.tx_id, 7, 700));
	ASSERT_OK(tx_commit(c, b.tx_id, 2, 0, &cr));
	ASSERT_EQ(cr.nvpcs, 1);
	ASSERT_EQ(cr.nports + cr.nmaps + cr.nbinds, 0);
	ASSERT_OK(get_config_all(c, NG_VPC_CFG_PORTS, 0, pin, 2, &n));
	ASSERT_EQ(n, 0);
	ASSERT_OK(get_config_all(c, NG_VPC_CFG_MAPS, 0, min, 2, &n));
	ASSERT_EQ(n, 0);
	ASSERT_OK(get_config_all(c, NG_VPC_CFG_BINDS, 0, bin, 2, &n));
	ASSERT_EQ(n, 0);

	/* Dependents made and removed in one transaction release it. */
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(set_port(c, b.tx_id, 2, 7, IP4(10, 0, 0, 6)));
	m.vtep = IP4(10, 98, 0, 2);
	ASSERT_OK(tx_maps(c, NGM_VPC_TX_ADDMAP, b.tx_id, &m, 1));
	ASSERT_OK(tx_maps(c, NGM_VPC_TX_ADDMAP, b.tx_id, &m, 1)); /* again */
	ASSERT_OK(tx_binds(c, NGM_VPC_TX_ADDBIND, b.tx_id, &bd, 1));
	ASSERT_ERRNO(del_obj(c, NGM_VPC_TX_DELVPC, b.tx_id, 7), EBUSY);
	ASSERT_OK(del_obj(c, NGM_VPC_TX_DELPORT, b.tx_id, 2));
	m.vtep = 0;
	ASSERT_OK(tx_maps(c, NGM_VPC_TX_DELMAP, b.tx_id, &m, 1));
	ASSERT_OK(tx_binds(c, NGM_VPC_TX_DELBIND, b.tx_id, &bd, 1));
	ASSERT_OK(del_obj(c, NGM_VPC_TX_DELVPC, b.tx_id, 7));
	ASSERT_OK(tx_commit(c, b.tx_id, 3, 0, &cr));
	ASSERT_EQ(cr.nvpcs, 0);
	return (0);
}

static int
test_tx_estale(struct vpc_ctx *c)
{
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_tx_commit_resp cr;
	struct ng_vpc_stats st;

	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(set_vpc(c, b.tx_id, 7, 700));
	ASSERT_ERRNO(tx_commit(c, b.tx_id, 1, 0, NULL), ESTALE);
	ASSERT_OK(vpc_get_stats(c, &st));
	ASSERT_EQ(st.generation, 0);
	ASSERT_EQ(st.nvpcs, 0);
	ASSERT_EQ(st.commits_stale, 1);
	/* The refusal leaves the transaction open and intact. */
	ASSERT_EQ(st.tx_open, 1);
	ASSERT_OK(tx_commit(c, b.tx_id, 0, 0, &cr));
	ASSERT_EQ(cr.generation, 1);
	ASSERT_EQ(cr.nvpcs, 1);

	/* A requested generation that is not past the active one. */
	ASSERT_ERRNO(tx_begin(c, 1, 0, NULL), ESTALE);
	ASSERT_OK(tx_begin(c, 5, 0, &b));
	ASSERT_EQ(b.generation, 5);
	ASSERT_OK(tx_commit(c, b.tx_id, 1, 0, &cr));
	ASSERT_EQ(cr.generation, 5);

	/* FORCE commits whatever the base. */
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(set_vpc(c, b.tx_id, 8, 800));
	ASSERT_ERRNO(tx_commit(c, b.tx_id, 0, 0, NULL), ESTALE);
	ASSERT_OK(tx_commit(c, b.tx_id, 0, NG_VPC_TXF_FORCE, &cr));
	ASSERT_EQ(cr.generation, 6);
	ASSERT_EQ(cr.nvpcs, 2);
	ASSERT_OK(vpc_get_stats(c, &st));
	ASSERT_EQ(st.generation, 6);
	ASSERT_EQ(st.commits_stale, 2);
	return (0);
}

static int
test_tx_abort(struct vpc_ctx *c)
{
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_tx_commit_resp cr;
	struct ng_vpc_stats st;
	struct ng_vpc_map m[4];
	struct ng_vpc_port pin[4];
	struct ng_vpc_vpc vin[2];
	struct ng_vpc_map min[8];
	uint32_t i, n;

	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(set_vpc(c, b.tx_id, 7, 700));
	ASSERT_OK(set_port(c, b.tx_id, 1, 7, IP4(10, 0, 0, 5)));
	ASSERT_OK(tx_abort(c, b.tx_id));
	ASSERT_OK(vpc_get_stats(c, &st));
	ASSERT_EQ(st.generation, 0);
	ASSERT_EQ(st.nports, 0);
	ASSERT_EQ(st.nvpcs, 0);
	ASSERT_EQ(st.tx_open, 0);
	ASSERT_EQ(st.tx_aborts, 1);
	ASSERT_OK(get_config_all(c, NG_VPC_CFG_PORTS, 0, pin, 4, &n));
	ASSERT_EQ(n, 0);
	ASSERT_ERRNO(tx_commit(c, b.tx_id, 0, 0, NULL), ENOENT);

	/* Over a committed generation: every kind of change, aborted. */
	memset(m, 0, sizeof(m));
	for (i = 0; i < 4; i++) {
		m[i].vpc_id = 7;
		m[i].dst = IP4(10, 0, 1, i + 1);
		m[i].vtep = IP4(10, 98, 0, 2);
	}
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(set_vpc(c, b.tx_id, 7, 700));
	ASSERT_OK(set_port(c, b.tx_id, 1, 7, IP4(10, 0, 0, 5)));
	ASSERT_OK(tx_maps(c, NGM_VPC_TX_ADDMAP, b.tx_id, m, 3));
	ASSERT_OK(tx_commit(c, b.tx_id, 0, 0, &cr));

	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(del_obj(c, NGM_VPC_TX_DELPORT, b.tx_id, 1));
	ASSERT_OK(set_port(c, b.tx_id, 2, 7, IP4(10, 0, 0, 6)));
	ASSERT_OK(set_vpc(c, b.tx_id, 7, 701));
	ASSERT_OK(set_vpc(c, b.tx_id, 8, 800));
	m[3].vtep = IP4(10, 98, 0, 3);
	ASSERT_OK(tx_maps(c, NGM_VPC_TX_ADDMAP, b.tx_id, &m[3], 1));
	m[0].vtep = IP4(10, 98, 0, 4);		/* replaces */
	ASSERT_OK(tx_maps(c, NGM_VPC_TX_ADDMAP, b.tx_id, &m[0], 1));
	m[1].vtep = 0;
	ASSERT_OK(tx_maps(c, NGM_VPC_TX_DELMAP, b.tx_id, &m[1], 1));
	ASSERT_OK(tx_abort(c, b.tx_id));

	ASSERT_OK(vpc_get_stats(c, &st));
	ASSERT_EQ(st.generation, 1);
	ASSERT_OK(get_config_all(c, NG_VPC_CFG_PORTS, 0, pin, 4, &n));
	ASSERT_EQ(n, 1);
	ASSERT_EQ(pin[0].ep_id, 1);
	ASSERT_OK(get_config_all(c, NG_VPC_CFG_VPCS, 0, vin, 2, &n));
	ASSERT_EQ(n, 1);
	ASSERT_EQ(vin[0].vni, 700);
	ASSERT_OK(get_config_all(c, NG_VPC_CFG_MAPS, 0, min, 8, &n));
	ASSERT_EQ(n, 3);
	for (i = 0; i < n; i++)
		ASSERT_EQ(min[i].vtep, IP4(10, 98, 0, 2));
	return (0);
}

static int
test_tx_second_begin_ebusy(struct vpc_ctx *c)
{
	struct ng_vpc_tx_begin_resp b1, b2;
	struct ng_vpc_stats st;

	ASSERT_OK(tx_begin(c, 0, 0, &b1));
	ASSERT_ERRNO(tx_begin(c, 0, 0, NULL), EBUSY);
	ASSERT_OK(vpc_get_stats(c, &st));
	ASSERT_EQ(st.tx_open, 1);
	ASSERT_OK(tx_abort(c, b1.tx_id));
	ASSERT_OK(tx_begin(c, 0, 0, &b2));
	ASSERT_EQ(b2.tx_id != b1.tx_id, 1);
	ASSERT_OK(tx_abort(c, b2.tx_id));
	return (0);
}

/*
 * A control process dies with its transaction open: its sockets close,
 * the transaction stays, and a new process takes over with FORCE.
 */
static int
test_tx_abandoned_force(struct vpc_ctx *c)
{
	struct ng_vpc_tx_begin_resp b1, b2;
	struct ng_vpc_tx_commit_resp cr;
	struct ng_vpc_stats st;
	struct ng_vpc_vpc vin[2];
	uint32_t n;

	ASSERT_OK(tx_begin(c, 0, 0, &b1));
	ASSERT_OK(set_vpc(c, b1.tx_id, 7, 700));
	ASSERT_OK(set_port(c, b1.tx_id, 1, 7, IP4(10, 0, 0, 5)));
	close(c->cs);
	close(c->ds);
	c->cs = c->ds = -1;
	ASSERT_OK(vpc_sockets(c));

	ASSERT_ERRNO(tx_begin(c, 0, 0, NULL), EBUSY);
	ASSERT_OK(tx_begin(c, 0, NG_VPC_TXF_FORCE, &b2));
	ASSERT_EQ(b2.tx_id != b1.tx_id, 1);
	ASSERT_EQ(b2.active_generation, 0);
	ASSERT_OK(vpc_get_stats(c, &st));
	ASSERT_EQ(st.tx_forced, 1);
	ASSERT_EQ(st.tx_open, 1);
	ASSERT_ERRNO(set_port(c, b1.tx_id, 2, 7, IP4(10, 0, 0, 6)), ENOENT);

	ASSERT_OK(set_vpc(c, b2.tx_id, 8, 800));
	ASSERT_OK(tx_commit(c, b2.tx_id, 0, 0, &cr));
	ASSERT_EQ(cr.generation, 1);
	ASSERT_EQ(cr.nvpcs, 1);
	ASSERT_EQ(cr.nports, 0);
	ASSERT_OK(get_config_all(c, NG_VPC_CFG_VPCS, 0, vin, 2, &n));
	ASSERT_EQ(n, 1);
	ASSERT_EQ(vin[0].vpc_id, 8);
	ASSERT_ERRNO(tx_abort(c, b1.tx_id), ENOENT);
	return (0);
}

static int
test_setpeers_rejects_own_and_loopback(struct vpc_ctx *c)
{
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_tx_commit_resp cr;
	struct ng_vpc_peer pin[4];
	union vpc_rawbuf u;
	uint32_t a[3], n;

	/* A committed local is bound (198.18.0.1:4789): it must exist. */
	ASSERT_OK(ov_net_up());
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(set_local(c, b.tx_id, IP4(198, 18, 0, 1)));
	a[0] = IP4(198, 18, 0, 1);
	ASSERT_ERRNO(set_peers(c, b.tx_id, a, 1), EINVAL);
	a[0] = IP4(127, 0, 0, 5);
	ASSERT_ERRNO(set_peers(c, b.tx_id, a, 1), EINVAL);
	a[0] = IP4(10, 98, 0, 2);
	a[1] = IP4(127, 0, 0, 1);
	ASSERT_ERRNO(set_peers(c, b.tx_id, a, 2), EINVAL);
	a[1] = 0;
	ASSERT_ERRNO(set_peers(c, b.tx_id, a, 2), EINVAL);
	a[1] = IP4(10, 98, 0, 2);			/* duplicate */
	ASSERT_ERRNO(set_peers(c, b.tx_id, a, 2), EINVAL);
	a[1] = IP4(10, 98, 0, 3);
	ASSERT_OK(set_peers(c, b.tx_id, a, 2));
	/* The local address cannot become a peer's either. */
	ASSERT_ERRNO(set_local(c, b.tx_id, IP4(10, 98, 0, 3)), EINVAL);
	ASSERT_ERRNO(set_local(c, b.tx_id, IP4(127, 0, 0, 1)), EINVAL);
	ASSERT_OK(tx_commit(c, b.tx_id, 0, 0, &cr));
	ASSERT_EQ(cr.npeers, 2);
	ASSERT_OK(get_config_all(c, NG_VPC_CFG_PEERS, 0, pin, 4, &n));
	ASSERT_EQ(n, 2);
	ASSERT_EQ((pin[0].addr == a[0] && pin[1].addr == a[1]) ||
	    (pin[0].addr == a[1] && pin[1].addr == a[0]), 1);
	ASSERT_OK(get_config(c, NG_VPC_CFG_NONE, 0, 0, &u, NULL));
	ASSERT_EQ(CFG_RESP(&u)->local, IP4(198, 18, 0, 1));

	/* TX_SETPEERS replaces the set whole, down to empty. */
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	a[0] = IP4(10, 98, 0, 4);
	ASSERT_OK(set_peers(c, b.tx_id, a, 1));
	ASSERT_OK(tx_commit(c, b.tx_id, 1, 0, &cr));
	ASSERT_EQ(cr.npeers, 1);
	ASSERT_OK(get_config_all(c, NG_VPC_CFG_PEERS, 0, pin, 4, &n));
	ASSERT_EQ(n, 1);
	ASSERT_EQ(pin[0].addr, IP4(10, 98, 0, 4));
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(set_peers(c, b.tx_id, a, 0));
	ASSERT_OK(tx_commit(c, b.tx_id, 2, 0, &cr));
	ASSERT_EQ(cr.npeers, 0);
	return (0);
}

#define	MB_N	1000

static void
mb_map(struct ng_vpc_map *m, uint32_t i)
{

	memset(m, 0, sizeof(*m));
	m->vpc_id = (i & 1) ? 8 : 7;
	m->dst = htonl(0x0a000000 + i + 1);
	m->vtep = IP4(10, 98, 0, 2 + i % 3);
}

static void
mb_bind(struct ng_vpc_bind *b, uint32_t i)
{

	memset(b, 0, sizeof(*b));
	b->outer_src = IP4(10, 98, 0, 2 + i % 3);
	b->vni = (i & 1) ? 800 : 700;
	b->inner_src = htonl(0x0b000000 + i + 1);
}

/* Each of lo..MB_N-1 exactly once, with its own fields; nothing else. */
static int
mb_check(struct vpc_ctx *c, uint32_t lo)
{
	static struct ng_vpc_map m[MB_N], mw;
	static struct ng_vpc_bind b[MB_N], bw;
	static uint8_t seen[MB_N];
	uint32_t i, k, n;

	ASSERT_OK(get_config_all(c, NG_VPC_CFG_MAPS, 100, m, MB_N, &n));
	ASSERT_EQ(n, MB_N - lo);
	memset(seen, 0, sizeof(seen));
	for (i = 0; i < n; i++) {
		k = ntohl(m[i].dst) - 0x0a000001;
		ASSERT_EQ(k >= lo && k < MB_N, 1);
		ASSERT_EQ(seen[k], 0);
		seen[k] = 1;
		mb_map(&mw, k);
		ASSERT_EQ(memcmp(&m[i], &mw, sizeof(mw)), 0);
	}
	ASSERT_OK(get_config_all(c, NG_VPC_CFG_BINDS, 100, b, MB_N, &n));
	ASSERT_EQ(n, MB_N - lo);
	memset(seen, 0, sizeof(seen));
	for (i = 0; i < n; i++) {
		k = ntohl(b[i].inner_src) - 0x0b000001;
		ASSERT_EQ(k >= lo && k < MB_N, 1);
		ASSERT_EQ(seen[k], 0);
		seen[k] = 1;
		mb_bind(&bw, k);
		ASSERT_EQ(memcmp(&b[i], &bw, sizeof(bw)), 0);
	}
	return (0);
}

static int
test_map_bind_batches(struct vpc_ctx *c)
{
	static struct ng_vpc_map m[MB_N];
	static struct ng_vpc_bind bd[MB_N];
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_tx_commit_resp cr;
	uint32_t i;

	for (i = 0; i < MB_N; i++) {
		mb_map(&m[i], i);
		mb_bind(&bd[i], i);
	}
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(set_vpc(c, b.tx_id, 7, 700));
	ASSERT_OK(set_vpc(c, b.tx_id, 8, 800));
	ASSERT_OK(tx_maps_batched(c, NGM_VPC_TX_ADDMAP, b.tx_id, m, MB_N,
	    128));
	ASSERT_OK(tx_binds_batched(c, NGM_VPC_TX_ADDBIND, b.tx_id, bd, MB_N,
	    128));
	ASSERT_OK(tx_commit(c, b.tx_id, 0, 0, &cr));
	ASSERT_EQ(cr.nmaps, MB_N);
	ASSERT_EQ(cr.nbinds, MB_N);
	if (mb_check(c, 0) != 0)
		return (1);

	/* Delete the first half, in batches; the rest stay as they were. */
	for (i = 0; i < MB_N; i++)
		m[i].vtep = 0;
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(tx_maps_batched(c, NGM_VPC_TX_DELMAP, b.tx_id, m, MB_N / 2,
	    128));
	ASSERT_OK(tx_binds_batched(c, NGM_VPC_TX_DELBIND, b.tx_id, bd,
	    MB_N / 2, 128));
	ASSERT_OK(tx_commit(c, b.tx_id, 1, 0, &cr));
	ASSERT_EQ(cr.nmaps, MB_N / 2);
	ASSERT_EQ(cr.nbinds, MB_N / 2);
	return (mb_check(c, MB_N / 2));
}

/*
 * Bindings whose keys hash alike: the trie's last level keeps them in a
 * list.  White box: t_hash mirrors ngvpc_hash() in ng_vpc_gen.c (keep
 * them in step).  The binding key is (outer << 32 | inner, VNI); for
 * another VNI, the outer and inner that give the same 64-bit hash
 * follow by XOR, and are kept when both are usable addresses.
 */
static uint64_t
t_mix(uint64_t k)
{

	k ^= k >> 33;
	k *= 0xff51afd7ed558ccdULL;
	k ^= k >> 33;
	k *= 0xc4ceb9fe1a85ec53ULL;
	k ^= k >> 33;
	return (k);
}

static uint64_t
t_hash(uint64_t k0, uint64_t k1)
{

	return (t_mix(k0 ^ t_mix(k1 + 0x9e3779b97f4a7c15ULL)));
}

static int
t_ip_ok(uint32_t a)
{
	uint32_t h = ntohl(a);

	return (h != 0 && (h >> 24) != 127 && h < 0xe0000000U);
}

static int
test_bind_hash_collision(struct vpc_ctx *c)
{
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_tx_commit_resp cr;
	struct ng_vpc_bind bd[4], out[8];
	uint64_t k0, h;
	uint32_t v, i, j, n, found;

	/* bd[0] is A; bd[1], bd[2] collide with it; bd[3] does not. */
	memset(bd, 0, sizeof(bd));
	bd[0].outer_src = IP4(10, 98, 0, 2);
	bd[0].vni = 700;
	bd[0].inner_src = IP4(10, 0, 0, 9);
	k0 = ((uint64_t)bd[0].outer_src << 32) | bd[0].inner_src;
	h = t_hash(k0, bd[0].vni);
	for (v = 701, i = 1; i < 3 && v < 800; v++) {
		uint64_t k;

		k = k0 ^ t_mix(700 + 0x9e3779b97f4a7c15ULL) ^
		    t_mix(v + 0x9e3779b97f4a7c15ULL);
		if (!t_ip_ok((uint32_t)(k >> 32)) || !t_ip_ok((uint32_t)k))
			continue;
		bd[i].outer_src = (uint32_t)(k >> 32);
		bd[i].inner_src = (uint32_t)k;
		bd[i].vni = v;
		ASSERT_EQ(t_hash(k, v), h);
		i++;
	}
	ASSERT_EQ(i, 3);
	bd[3] = bd[0];
	bd[3].inner_src = IP4(10, 0, 0, 10);

	ASSERT_OK(tx_begin(c, 0, 0, &b));
	for (i = 0; i < 3; i++)
		ASSERT_OK(set_vpc(c, b.tx_id, i + 1, bd[i].vni));
	ASSERT_OK(tx_binds(c, NGM_VPC_TX_ADDBIND, b.tx_id, bd, 4));
	ASSERT_OK(tx_binds(c, NGM_VPC_TX_ADDBIND, b.tx_id, &bd[1], 1));
	ASSERT_OK(tx_commit(c, b.tx_id, 0, 0, &cr));
	ASSERT_EQ(cr.nbinds, 4);

	/* Each one deleted in turn; the others stay, found by key. */
	for (j = 0; j < 4; j++) {
		ASSERT_OK(get_config_all(c, NG_VPC_CFG_BINDS, 1, out, 8, &n));
		ASSERT_EQ(n, 4 - j);
		for (i = j, found = 0; i < 4; i++) {
			uint32_t k;

			for (k = 0; k < n; k++)
				if (memcmp(&out[k], &bd[i],
				    sizeof(bd[i])) == 0)
					found++;
		}
		ASSERT_EQ(found, 4 - j);
		ASSERT_OK(tx_begin(c, 0, 0, &b));
		ASSERT_OK(tx_binds(c, NGM_VPC_TX_DELBIND, b.tx_id, &bd[j], 1));
		ASSERT_ERRNO(tx_binds(c, NGM_VPC_TX_DELBIND, b.tx_id, &bd[j],
		    1), ENOENT);
		ASSERT_OK(tx_commit(c, b.tx_id, cr.generation, 0, &cr));
		ASSERT_EQ(cr.nbinds, 3 - j);
	}

	/* Staged in a collision list, then aborted. */
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(tx_binds(c, NGM_VPC_TX_ADDBIND, b.tx_id, bd, 3));
	ASSERT_OK(tx_binds(c, NGM_VPC_TX_DELBIND, b.tx_id, &bd[1], 1));
	ASSERT_OK(tx_abort(c, b.tx_id));
	ASSERT_OK(get_config_all(c, NG_VPC_CFG_BINDS, 0, out, 8, &n));
	ASSERT_EQ(n, 0);
	return (0);
}

/*
 * Every GET_CONFIG page fits a control socket's receive buffer:
 * net.graph.recvspace - sizeof(struct sockaddr_ng), header included,
 * and the first page of a long table is as full as the budget allows.
 */
#define	CEIL_N	1300
#define	CEIL_OBJ 700

static int
test_getconfig_recvspace_ceiling(struct vpc_ctx *c)
{
	static const uint32_t kinds[] = {
		NG_VPC_CFG_PORTS, NG_VPC_CFG_VPCS, NG_VPC_CFG_MAPS,
		NG_VPC_CFG_BINDS,
	};
	static struct ng_vpc_map m[CEIL_N];
	static struct ng_vpc_bind bd[CEIL_N];
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_tx_commit_resp cr;
	struct ng_vpc_config_resp *r;
	union vpc_rawbuf *u;
	size_t n, esz, ceiling, rlen;
	uint32_t i, k, start, cap, seen, max;
	u_long rs;
	int pass;

	rlen = sizeof(rs);
	ASSERT_SYS(sysctlbyname("net.graph.recvspace", &rs, &rlen, NULL, 0));
	ceiling = rs - sizeof(struct sockaddr_ng);
	ASSERT_EQ(sizeof(struct sockaddr_ng), 34);

	ASSERT_OK(tx_begin(c, 0, 0, &b));
	for (i = 1; i <= CEIL_OBJ; i++)
		ASSERT_OK(set_vpc(c, b.tx_id, i, 1000 + i));
	for (i = 1; i <= CEIL_OBJ; i++)
		ASSERT_OK(set_port(c, b.tx_id, i, 1, htonl(0x0a000000 + i)));
	for (i = 0; i < CEIL_N; i++) {
		memset(&m[i], 0, sizeof(m[i]));
		m[i].vpc_id = 1;
		m[i].dst = htonl(0x0a010000 + i + 1);
		m[i].vtep = IP4(10, 98, 0, 2);
		memset(&bd[i], 0, sizeof(bd[i]));
		bd[i].outer_src = IP4(10, 98, 0, 2);
		bd[i].vni = 1001;
		bd[i].inner_src = htonl(0x0a020000 + i + 1);
	}
	ASSERT_OK(tx_maps_batched(c, NGM_VPC_TX_ADDMAP, b.tx_id, m, CEIL_N,
	    500));
	ASSERT_OK(tx_binds_batched(c, NGM_VPC_TX_ADDBIND, b.tx_id, bd, CEIL_N,
	    500));
	ASSERT_OK(tx_commit(c, b.tx_id, 0, 0, &cr));

	u = malloc(sizeof(*u));
	ASSERT_EQ(u != NULL, 1);
	for (k = 0; k < nitems(kinds); k++) {
		esz = cfg_esize(kinds[k]);
		cap = (uint32_t)((NG_VPC_RESP_BYTE_BUDGET -
		    sizeof(struct ng_mesg) - sizeof(*r)) / esz);
		/* "As many as fit", and a request for far more. */
		for (pass = 0; pass < 2; pass++) {
			max = pass == 0 ? 0 : 1000000;
			start = seen = 0;
			for (;;) {
				ASSERT_OK(get_config(c, kinds[k], start, max,
				    u, &n));
				r = CFG_RESP(u);
				if (n > ceiling) {
					printf("    FAIL kind %u page at %u: "
					    "%zu bytes > %zu\n", kinds[k],
					    start, n, ceiling);
					free(u);
					return (1);
				}
				if (start == 0)
					ASSERT_EQ(r->returned, cap);
				ASSERT_EQ(r->next_index, start + r->returned);
				seen += r->returned;
				start = r->next_index;
				if (start >= r->total || r->returned == 0)
					break;
			}
			ASSERT_EQ(seen, r->total);
			ASSERT_EQ(seen > cap, 1);
		}
	}
	free(u);
	return (0);
}

static int
test_limits_enospc(struct vpc_ctx *c)
{
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_tx_commit_resp cr;
	struct ng_vpc_limits l;
	struct ng_vpc_stats st;
	struct ng_vpc_map m[12];
	union vpc_rawbuf u;
	uint32_t a[3], i;

	memset(m, 0, sizeof(m));
	for (i = 0; i < nitems(m); i++) {
		m[i].vpc_id = 7;
		m[i].dst = IP4(10, 0, 0, i + 1);
		m[i].vtep = IP4(10, 98, 0, 2);
	}
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(set_vpc(c, b.tx_id, 7, 700));
	memset(&l, 0, sizeof(l));
	l.max_maps = 10;
	ASSERT_OK(set_limits(c, b.tx_id, &l));
	ASSERT_OK(tx_maps(c, NGM_VPC_TX_ADDMAP, b.tx_id, m, 8));
	/* Three new ones would make 11: refused whole. */
	ASSERT_ERRNO(tx_maps(c, NGM_VPC_TX_ADDMAP, b.tx_id, &m[8], 3),
	    ENOSPC);
	/* A replacement does not count against the limit. */
	m[0].vtep = IP4(10, 98, 0, 3);
	m[1] = m[8];
	ASSERT_OK(tx_maps(c, NGM_VPC_TX_ADDMAP, b.tx_id, m, 2));	/* 9 */
	/* The same new key twice in one batch is one entry. */
	m[11] = m[10];
	m[10] = m[9];
	ASSERT_OK(tx_maps(c, NGM_VPC_TX_ADDMAP, b.tx_id, &m[9], 2)); /* 10 */
	m[10] = m[11];
	ASSERT_ERRNO(tx_maps(c, NGM_VPC_TX_ADDMAP, b.tx_id, &m[10], 1),
	    ENOSPC);
	ASSERT_OK(tx_commit(c, b.tx_id, 0, 0, &cr));
	ASSERT_EQ(cr.nmaps, 10);
	ASSERT_OK(get_config(c, NG_VPC_CFG_NONE, 0, 0, &u, NULL));
	ASSERT_EQ(CFG_RESP(&u)->limits.max_maps, 10);

	/* A limit lowered under the count fails the commit, tx intact. */
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	l.max_maps = 5;
	ASSERT_OK(set_limits(c, b.tx_id, &l));
	ASSERT_ERRNO(tx_commit(c, b.tx_id, 1, 0, NULL), ENOSPC);
	ASSERT_OK(vpc_get_stats(c, &st));
	ASSERT_EQ(st.generation, 1);
	ASSERT_EQ(st.commits_failed, 1);
	ASSERT_EQ(st.tx_open, 1);
	for (i = 0; i < 5; i++)
		m[i + 2].vtep = 0;
	ASSERT_OK(tx_maps(c, NGM_VPC_TX_DELMAP, b.tx_id, &m[2], 5));
	ASSERT_OK(tx_commit(c, b.tx_id, 1, 0, &cr));
	ASSERT_EQ(cr.nmaps, 5);

	/* Every other kind. */
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	memset(&l, 0, sizeof(l));
	l.max_ports = 1;
	l.max_vpcs = 2;
	l.max_peers = 2;
	l.max_binds = 1;
	ASSERT_OK(set_limits(c, b.tx_id, &l));
	ASSERT_OK(set_port(c, b.tx_id, 1, 7, IP4(10, 0, 1, 1)));
	ASSERT_ERRNO(set_port(c, b.tx_id, 2, 7, IP4(10, 0, 1, 2)), ENOSPC);
	ASSERT_OK(set_port(c, b.tx_id, 1, 7, IP4(10, 0, 1, 3)));
	ASSERT_OK(set_vpc(c, b.tx_id, 8, 800));
	ASSERT_ERRNO(set_vpc(c, b.tx_id, 9, 900), ENOSPC);
	a[0] = IP4(10, 98, 0, 2);
	a[1] = IP4(10, 98, 0, 3);
	a[2] = IP4(10, 98, 0, 4);
	ASSERT_ERRNO(set_peers(c, b.tx_id, a, 3), ENOSPC);
	ASSERT_OK(set_peers(c, b.tx_id, a, 2));
	{
		struct ng_vpc_bind bd[2];

		memset(bd, 0, sizeof(bd));
		bd[0].outer_src = a[0];
		bd[0].vni = 700;
		bd[0].inner_src = IP4(10, 0, 0, 9);
		bd[1] = bd[0];
		bd[1].inner_src = IP4(10, 0, 0, 10);
		ASSERT_ERRNO(tx_binds(c, NGM_VPC_TX_ADDBIND, b.tx_id, bd, 2),
		    ENOSPC);
		ASSERT_OK(tx_binds(c, NGM_VPC_TX_ADDBIND, b.tx_id, bd, 1));
	}
	/* Limits must be well formed. */
	l.reserved = 1;
	ASSERT_ERRNO(set_limits(c, b.tx_id, &l), EINVAL);
	ASSERT_OK(tx_commit(c, b.tx_id, 2, 0, &cr));
	ASSERT_EQ(cr.nports, 1);
	ASSERT_EQ(cr.nvpcs, 2);
	ASSERT_EQ(cr.npeers, 2);
	ASSERT_EQ(cr.nbinds, 1);
	return (0);
}

/*
 * Per-port counter blocks belong to the port, not to a generation:
 * commits that touch another port, or replace this one, keep them.
 * Until the port path exists (a later task) a configured port is still
 * inert, but a frame arriving on its port- hook is counted on it.
 */
static int
test_counters_survive_commit(struct vpc_ctx *c)
{
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_tx_commit_resp cr;
	struct ng_vpc_port_stats ps;
	struct ng_vpc_vpc v;
	uint8_t f[60];
	size_t len;
	int i;

	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(set_vpc(c, b.tx_id, 7, 700));
	ASSERT_OK(set_port(c, b.tx_id, 1, 7, IP4(10, 0, 0, 5)));
	ASSERT_OK(set_port(c, b.tx_id, 2, 7, IP4(10, 0, 0, 6)));
	ASSERT_OK(tx_commit(c, b.tx_id, 0, 0, &cr));
	ASSERT_OK(vpc_hook(c, "p", "port-1"));
	len = ipv4_frame(f);
	for (i = 0; i < 5; i++)
		ASSERT_OK(vpc_send(c, "p", f, len));
	ASSERT_OK(port_stats(c, 1, &ps));
	ASSERT_EQ(ps.vpc_id, 7);
	ASSERT_EQ(ps.port_rx_packets, 5);
	ASSERT_EQ(ps.port_rx_bytes, 5 * len);
	ASSERT_OK(port_stats(c, 2, &ps));
	ASSERT_EQ(ps.port_rx_packets, 0);

	/* A commit that touches only port 2. */
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(set_port(c, b.tx_id, 2, 7, IP4(10, 0, 0, 7)));
	ASSERT_OK(tx_commit(c, b.tx_id, 1, 0, &cr));
	ASSERT_OK(port_stats(c, 1, &ps));
	ASSERT_EQ(ps.port_rx_packets, 5);
	ASSERT_EQ(ps.port_rx_bytes, 5 * len);

	/* One that replaces port 1 itself and changes its VPC. */
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(set_port(c, b.tx_id, 1, 7, IP4(10, 0, 0, 8)));
	mk_vpc(&v, 7, 700);
	v.inner_mtu = 1300;
	ASSERT_OK(put_vpc(c, b.tx_id, &v));
	ASSERT_OK(tx_commit(c, b.tx_id, 2, 0, &cr));
	ASSERT_OK(port_stats(c, 1, &ps));
	ASSERT_EQ(ps.port_rx_packets, 5);
	/* The carried block is the live one. */
	ASSERT_OK(vpc_send(c, "p", f, len));
	ASSERT_OK(port_stats(c, 1, &ps));
	ASSERT_EQ(ps.port_rx_packets, 6);

	/* A port deleted and made again starts from zero. */
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(del_obj(c, NGM_VPC_TX_DELPORT, b.tx_id, 1));
	ASSERT_OK(tx_commit(c, b.tx_id, 3, 0, &cr));
	ASSERT_ERRNO(port_stats(c, 1, &ps), ENOENT);
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(set_port(c, b.tx_id, 1, 7, IP4(10, 0, 0, 8)));
	ASSERT_OK(tx_commit(c, b.tx_id, 4, 0, &cr));
	ASSERT_OK(port_stats(c, 1, &ps));
	ASSERT_EQ(ps.port_rx_packets, 0);
	return (0);
}

/*
 * TX_COMMIT is a validation and one pointer store: its time does not
 * grow with the tables.  Three nodes hold 10, 1,000 and 100,000
 * mappings and as many bindings; then CT_REPS rounds commit one small
 * transaction (one replaced mapping) on each node in turn, so whatever
 * the VM does to round trips meanwhile falls on every size alike.  The
 * median commit at each size stays within 2x of the 10-entry median.
 * The loading transactions' own commits and the batch adds are
 * reported.
 */
#define	CT_NODES	3
#define	CT_REPS		31
#define	CT_BATCH	1024

static double
now_us(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (ts.tv_sec * 1e6 + ts.tv_nsec / 1e3);
}

static int
dbl_cmp(const void *a, const void *b)
{
	double x = *(const double *)a, y = *(const double *)b;

	return ((x > y) - (x < y));
}

static void
ct_map(struct ng_vpc_map *m, uint32_t i, uint32_t vtep_last)
{

	memset(m, 0, sizeof(*m));
	m->vpc_id = 7;
	m->dst = htonl(0x0a000000 + i + 1);
	m->vtep = IP4(10, 98, 0, vtep_last);
}

static void
ct_bind(struct ng_vpc_bind *b, uint32_t i)
{

	memset(b, 0, sizeof(*b));
	b->outer_src = IP4(10, 98, 0, 2);
	b->vni = 700;
	b->inner_src = htonl(0x0b000000 + i + 1);
}

/* Load n mappings and bindings in one transaction; time adds, commit. */
static int
ct_load(struct vpc_ctx *c, uint32_t n, uint64_t *gen, double *add,
    uint32_t *nb, double *load)
{
	static struct ng_vpc_map m[CT_BATCH];
	static struct ng_vpc_bind bd[CT_BATCH];
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_tx_commit_resp cr;
	uint32_t i, j, k;
	double t0;

	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(set_vpc(c, b.tx_id, 7, 700));
	*add = 0;
	*nb = 0;
	for (i = 0; i < n; i += k) {
		k = n - i < CT_BATCH ? n - i : CT_BATCH;
		for (j = 0; j < k; j++) {
			ct_map(&m[j], i + j, 2);
			ct_bind(&bd[j], i + j);
		}
		t0 = now_us();
		ASSERT_OK(tx_maps(c, NGM_VPC_TX_ADDMAP, b.tx_id, m, k));
		ASSERT_OK(tx_binds(c, NGM_VPC_TX_ADDBIND, b.tx_id, bd, k));
		*add += now_us() - t0;
		*nb += 2;
	}
	t0 = now_us();
	ASSERT_OK(tx_commit(c, b.tx_id, 0, 0, &cr));
	*load = now_us() - t0;
	ASSERT_EQ(cr.nmaps, n);
	ASSERT_EQ(cr.nbinds, n);
	*gen = cr.generation;
	return (0);
}

/* One small transaction; *t is its commit's round trip. */
static int
ct_small(struct vpc_ctx *c, uint32_t n, uint32_t r, uint64_t *gen,
    double *t)
{
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_tx_commit_resp cr;
	struct ng_vpc_map m;
	double t0;

	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ct_map(&m, (r * 7919) % n, 3 + r % 2);
	ASSERT_OK(tx_maps(c, NGM_VPC_TX_ADDMAP, b.tx_id, &m, 1));
	t0 = now_us();
	ASSERT_OK(tx_commit(c, b.tx_id, *gen, 0, &cr));
	*t = now_us() - t0;
	*gen = cr.generation;
	return (0);
}

static int
ct_run(struct vpc_ctx *n[CT_NODES])
{
	static const uint32_t sizes[CT_NODES] = { 10, 1000, 100000 };
	double t[CT_NODES][CT_REPS], med[CT_NODES], load[CT_NODES];
	double add[CT_NODES];
	uint64_t gen[CT_NODES];
	uint32_t nb[CT_NODES], r, s;

	for (s = 0; s < CT_NODES; s++)
		if (ct_load(n[s], sizes[s], &gen[s], &add[s], &nb[s],
		    &load[s]) != 0)
			return (1);
	for (r = 0; r < CT_REPS; r++)
		for (s = 0; s < CT_NODES; s++)
			if (ct_small(n[s], sizes[s], r, &gen[s],
			    &t[s][r]) != 0)
				return (1);
	printf("\n");
	for (s = 0; s < CT_NODES; s++) {
		qsort(t[s], CT_REPS, sizeof(t[s][0]), dbl_cmp);
		med[s] = t[s][CT_REPS / 2];
		printf("    entries %6u: commit median %.1f us (min %.1f, "
		    "max %.1f); load commit %.1f us; adds %.0f us in %u "
		    "batches, %.2f us/entry\n", sizes[s], med[s], t[s][0],
		    t[s][CT_REPS - 1], load[s], add[s], nb[s],
		    add[s] / (2.0 * sizes[s]));
	}
	printf("  %-32s ", "commit_time_flat");
	for (s = 1; s < CT_NODES; s++) {
		if (med[s] > 2 * med[0]) {
			printf("    FAIL commit at %u entries %.1f us > 2 x "
			    "%.1f us\n", sizes[s], med[s], med[0]);
			return (1);
		}
	}
	return (0);
}

static int
test_commit_time_flat(struct vpc_ctx *c)
{
	struct vpc_ctx c1, c2;
	struct vpc_ctx *n[CT_NODES] = { c, &c1, &c2 };
	int rc;

	if (vpc_setup(&c1) < 0 || vpc_setup(&c2) < 0) {
		printf("    FAIL setup: errno %d\n", errno);
		rc = 1;
	} else
		rc = ct_run(n);
	vpc_teardown(&c2);
	vpc_teardown(&c1);
	return (rc);
}

/*
 * A coarse guard: TX_ABORT round trips at 10, 1,000 and 100,000 staged
 * mappings (three nodes, round-robin, as for commits).  The median at
 * each size stays within 2x of the 10-entry median plus 20 us, which
 * still catches an inline free (6.3 ms at 100,000).  Round trips carry
 * other CPUs' work, the reap task's among them; ctl_hold_flat measures
 * the property itself.
 */
#define	AT_REPS		21
#define	HOLD_FLOOR_US	20.0

static int
at_stage(struct vpc_ctx *c, uint32_t n, uint64_t *txid, uint64_t *base)
{
	static struct ng_vpc_map m[CT_BATCH];
	struct ng_vpc_tx_begin_resp b;
	uint32_t i, j, k;

	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(set_vpc(c, b.tx_id, 7, 700));
	for (i = 0; i < n; i += k) {
		k = n - i < CT_BATCH ? n - i : CT_BATCH;
		for (j = 0; j < k; j++)
			ct_map(&m[j], i + j, 2);
		ASSERT_OK(tx_maps(c, NGM_VPC_TX_ADDMAP, b.tx_id, m, k));
	}
	*txid = b.tx_id;
	*base = b.active_generation;
	return (0);
}

static int
at_round(struct vpc_ctx *c, uint32_t n, double *t)
{
	uint64_t txid, base;
	double t0;

	if (at_stage(c, n, &txid, &base) != 0)
		return (1);
	t0 = now_us();
	ASSERT_OK(tx_abort(c, txid));
	*t = now_us() - t0;
	return (0);
}

static const uint32_t at_sizes[CT_NODES] = { 10, 1000, 100000 };

/* Is every v[s] within 2 x v[0] + the floor?  Prints the first not. */
static int
at_bound(const char *what, const double v[CT_NODES])
{
	uint32_t s;

	for (s = 1; s < CT_NODES; s++) {
		if (v[s] > 2 * v[0] + HOLD_FLOOR_US) {
			printf("    FAIL %s at %u staged %.1f us > 2 x %.1f "
			    "+ %.0f us\n", what, at_sizes[s], v[s], v[0],
			    HOLD_FLOOR_US);
			return (1);
		}
	}
	return (0);
}

static int
at_run(struct vpc_ctx *n[CT_NODES])
{
	double t[CT_NODES][AT_REPS], med[CT_NODES];
	uint32_t r, s;

	for (r = 0; r < AT_REPS; r++)
		for (s = 0; s < CT_NODES; s++)
			if (at_round(n[s], at_sizes[s], &t[s][r]) != 0)
				return (1);
	printf("\n");
	for (s = 0; s < CT_NODES; s++) {
		qsort(t[s], AT_REPS, sizeof(t[s][0]), dbl_cmp);
		med[s] = t[s][AT_REPS / 2];
		printf("    staged %6u: abort median %.1f us (min %.1f, "
		    "max %.1f)\n", at_sizes[s], med[s], t[s][0],
		    t[s][AT_REPS - 1]);
	}
	printf("  %-32s ", "abort_time_flat");
	return (at_bound("abort round trip", med));
}

static int
at_nodes(struct vpc_ctx *c, int (*run)(struct vpc_ctx *[CT_NODES]))
{
	struct vpc_ctx c1, c2;
	struct vpc_ctx *n[CT_NODES] = { c, &c1, &c2 };
	int rc;

	if (vpc_setup(&c1) < 0 || vpc_setup(&c2) < 0) {
		printf("    FAIL setup: errno %d\n", errno);
		rc = 1;
	} else
		rc = run(n);
	vpc_teardown(&c2);
	vpc_teardown(&c1);
	return (rc);
}

static int
test_abort_time_flat(struct vpc_ctx *c)
{

	return (at_nodes(c, at_run));
}

/*
 * The property itself, measured in the kernel: how long one control
 * message holds the node's ctl lock (INVARIANTS kernels publish it as
 * debug.ng_vpc.n<id>.ctl_hold_last_ns).  A pending Netgraph writer, and
 * the packets queued behind it, wait that long.  With 10, 1,000 and
 * 100,000 mappings staged, the longest hold of TX_ABORT, of a FORCE
 * TX_BEGIN over the staged transaction, and of TX_COMMIT stays within
 * 2x of the 10-entry one plus 20 us.
 */
#define	HOLD_REPS	7

static int
hold_name(struct vpc_ctx *c, char *name, size_t len)
{
	struct nodeinfo ni;

	ASSERT_OK(node_info(c, &ni));
	snprintf(name, len, "debug.ng_vpc.n%x.ctl_hold_last_ns", ni.id);
	return (0);
}

static int
hold_last(const char *name, double *us)
{
	uint64_t ns;
	size_t len = sizeof(ns);

	ASSERT_OK(sysctlbyname(name, &ns, &len, NULL, 0));
	*us = ns / 1000.0;
	return (0);
}

enum { HOLD_ABORT, HOLD_FORCE, HOLD_COMMIT, HOLD_OPS };

static int
hold_round(struct vpc_ctx *c, const char *name, uint32_t n, int op,
    double *us)
{
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_tx_commit_resp cr;
	uint64_t txid, base;

	if (at_stage(c, n, &txid, &base) != 0)
		return (1);
	switch (op) {
	case HOLD_ABORT:
		ASSERT_OK(tx_abort(c, txid));
		return (hold_last(name, us));
	case HOLD_FORCE:
		ASSERT_OK(tx_begin(c, 0, NG_VPC_TXF_FORCE, &b));
		if (hold_last(name, us) != 0)
			return (1);
		ASSERT_OK(tx_abort(c, b.tx_id));
		return (0);
	default:
		ASSERT_OK(tx_commit(c, txid, base, 0, &cr));
		ASSERT_EQ(cr.nmaps, n);
		return (hold_last(name, us));
	}
}

static int
hold_run(struct vpc_ctx *n[CT_NODES])
{
	static const char *const ops[HOLD_OPS] = { "abort", "force",
	    "commit" };
	char name[CT_NODES][64];
	double mx[HOLD_OPS][CT_NODES], us;
	uint32_t r, s;
	int op, rc = 0;

	for (s = 0; s < CT_NODES; s++)
		if (hold_name(n[s], name[s], sizeof(name[s])) != 0)
			return (1);
	memset(mx, 0, sizeof(mx));
	for (r = 0; r < HOLD_REPS; r++)
		for (op = 0; op < HOLD_OPS; op++)
			for (s = 0; s < CT_NODES; s++) {
				if (hold_round(n[s], name[s], at_sizes[s], op,
				    &us) != 0)
					return (1);
				if (us > mx[op][s])
					mx[op][s] = us;
			}
	printf("\n");
	for (op = 0; op < HOLD_OPS; op++)
		printf("    %-6s max ctl hold: %.1f / %.1f / %.1f us at "
		    "10 / 1000 / 100000 staged\n", ops[op], mx[op][0],
		    mx[op][1], mx[op][2]);
	printf("  %-32s ", "ctl_hold_flat");
	for (op = 0; op < HOLD_OPS && rc == 0; op++)
		rc = at_bound(ops[op], mx[op]);
	return (rc);
}

static int
test_ctl_hold_flat(struct vpc_ctx *c)
{
	int on;
	size_t len = sizeof(on);

	/* Only INVARIANTS kernels have the measurement. */
	if (sysctlbyname("kern.features.invariants", &on, &len, NULL,
	    0) < 0) {
		printf("[skipped: kernel without INVARIANTS] ");
		return (0);
	}
	return (at_nodes(c, hold_run));
}

/*
 * A loader dies with 100,000 mappings staged.  The next control process
 * takes over with FORCE, commits at once and shuts the node down, all
 * while the abandoned transaction may still be being freed.  Nothing
 * leaks: with no node left, ng_vpc's allocations drop to zero.
 */
static int
test_force_large_then_shutdown(struct vpc_ctx *c)
{
	static struct ng_vpc_map m[CT_BATCH];
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_tx_commit_resp cr;
	uint32_t i, j, k, n = 100000;
	double t0, tf;

	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(set_vpc(c, b.tx_id, 7, 700));
	for (i = 0; i < n; i += k) {
		k = n - i < CT_BATCH ? n - i : CT_BATCH;
		for (j = 0; j < k; j++)
			ct_map(&m[j], i + j, 2);
		ASSERT_OK(tx_maps(c, NGM_VPC_TX_ADDMAP, b.tx_id, m, k));
	}
	close(c->cs);
	close(c->ds);
	c->cs = c->ds = -1;
	ASSERT_OK(vpc_sockets(c));
	t0 = now_us();
	ASSERT_OK(tx_begin(c, 0, NG_VPC_TXF_FORCE, &b));
	tf = now_us() - t0;
	ASSERT_OK(set_vpc(c, b.tx_id, 8, 800));
	ASSERT_OK(tx_commit(c, b.tx_id, 0, 0, &cr));
	ASSERT_EQ(cr.nvpcs, 1);
	ASSERT_EQ(cr.nmaps, 0);
	printf("[FORCE over 100000 staged: %.1f us] ", tf);
	vpc_teardown(c);
	ASSERT_EQ(settle_inuse(), 0);
	ASSERT_OK(vpc_setup(c));
	return (0);
}

/*
 * NGM_READONLY on every message: the node's own command list, read
 * through ASCII2BINARY name by name, gives every id the flag.  (The
 * kernel also refuses to build without it: a _Static_assert per entry
 * of the list the command table is generated from.)
 */
static int
test_readonly_flag(struct vpc_ctx *c)
{
	static const struct {
		const char	*name;
		const char	*args;
	} m[] = {
		{ "getversion", "" },
		{ "txbegin", "{ }" },
		{ "txsetport", "{ port={ mac=02:00:00:00:00:01 "
		    "eif_mac=02:00:00:00:00:02 ipv4=10.0.0.5 } }" },
		{ "txdelport", "{ }" },
		{ "txsetvpc", "{ vpc={ gw_mac=02:00:00:00:00:fe "
		    "ovl_mac=02:00:00:00:00:fd } }" },
		{ "txdelvpc", "{ }" },
		{ "txsetpeers", "{ }" },
		{ "txsetlocal", "{ local=10.98.0.1 }" },
		{ "txaddmap", "{ }" },
		{ "txdelmap", "{ }" },
		{ "txaddbind", "{ }" },
		{ "txdelbind", "{ }" },
		{ "txsetlimits", "{ }" },
		{ "txcommit", "{ }" },
		{ "txabort", "{ }" },
		{ "getstats", "" },
		{ "getportstats", "{ }" },
		{ "getvpcstats", "{ }" },
		{ "getconfig", "{ }" },
		{ "resetstats", "{ }" },
		{ "resetstatspage", "{ what=0x2 }" },
	};
	union vpc_msgbuf rep;
	const struct ng_mesg *bin;
	uint32_t seen = 0, id;
	size_t i;

	for (i = 0; i < nitems(m); i++) {
		if (ascii2binary(c, m[i].name, m[i].args, &bin, &rep) < 0) {
			printf("    FAIL %s: ASCII2BINARY errno %d\n",
			    m[i].name, errno);
			return (1);
		}
		if ((bin->header.cmd & NGM_READONLY) == 0) {
			printf("    FAIL %s: cmd %#x not NGM_READONLY\n",
			    m[i].name, bin->header.cmd);
			return (1);
		}
		id = bin->header.cmd & ~(uint32_t)(NGM_READONLY |
		    NGM_HASREPLY);
		ASSERT_EQ(id >= 1 && id <= 21, 1);
		ASSERT_EQ(seen & (1U << id), 0);
		seen |= 1U << id;
	}
	ASSERT_EQ(seen, 0x3ffffeU);
	return (0);
}

/*
 * Nothing a transaction allocates outlives it: an abort frees the
 * staged objects at once, and a commit that deletes everything returns
 * the node to its allocation count once the net epoch has passed.
 */
static int
load_all(struct vpc_ctx *c, uint64_t txid, struct ng_vpc_map *m,
    struct ng_vpc_bind *bd, uint32_t n)
{
	uint32_t a[2];

	/* A committed local is bound (198.18.0.1:4789): it must exist. */
	ASSERT_OK(ov_net_up());
	a[0] = IP4(10, 98, 0, 2);
	a[1] = IP4(10, 98, 0, 3);
	ASSERT_OK(set_local(c, txid, IP4(198, 18, 0, 1)));
	ASSERT_OK(set_peers(c, txid, a, 2));
	ASSERT_OK(set_vpc(c, txid, 7, 700));
	ASSERT_OK(set_vpc(c, txid, 8, 800));
	ASSERT_OK(set_port(c, txid, 1, 7, IP4(10, 0, 0, 5)));
	ASSERT_OK(set_port(c, txid, 2, 8, IP4(10, 0, 0, 6)));
	ASSERT_OK(tx_maps_batched(c, NGM_VPC_TX_ADDMAP, txid, m, n, 128));
	ASSERT_OK(tx_binds_batched(c, NGM_VPC_TX_ADDBIND, txid, bd, n, 128));
	return (0);
}

/* The ng_vpc in-use count once it has stopped changing (<= 5 s). */
static long long
settle_inuse(void)
{
	long long prev = -2, cur;
	int i;

	for (i = 0; i < 50; i++) {
		cur = vpc_malloc_inuse("ng_vpc");
		if (cur == prev)
			break;
		prev = cur;
		usleep(100000);
	}
	return (cur);
}

static int
test_tx_no_leak(struct vpc_ctx *c)
{
	static struct ng_vpc_map m[MB_N];
	static struct ng_vpc_bind bd[MB_N];
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_tx_commit_resp cr;
	long long base, inuse;
	uint32_t i;

	for (i = 0; i < MB_N; i++) {
		mb_map(&m[i], i);
		mb_bind(&bd[i], i);
	}
	/* Earlier cases' nodes may still be going through the epoch. */
	base = settle_inuse();
	ASSERT_EQ(base > 0, 1);

	ASSERT_OK(tx_begin(c, 0, 0, &b));
	if (load_all(c, b.tx_id, m, bd, MB_N) != 0)
		return (1);
	ASSERT_EQ(vpc_malloc_inuse("ng_vpc") > base + 2 * MB_N, 1);
	/* An abort frees from a task: allow it a moment. */
	ASSERT_OK(tx_abort(c, b.tx_id));
	ASSERT_EQ(settle_inuse(), base);

	ASSERT_OK(tx_begin(c, 0, 0, &b));
	if (load_all(c, b.tx_id, m, bd, MB_N) != 0)
		return (1);
	ASSERT_OK(tx_commit(c, b.tx_id, 0, 0, &cr));
	/* Replace half, then delete everything. */
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	for (i = 0; i < MB_N / 2; i++)
		m[i].vtep = IP4(10, 98, 0, 9);
	ASSERT_OK(tx_maps_batched(c, NGM_VPC_TX_ADDMAP, b.tx_id, m, MB_N / 2,
	    128));
	ASSERT_OK(set_port(c, b.tx_id, 1, 7, IP4(10, 0, 0, 9)));
	ASSERT_OK(tx_commit(c, b.tx_id, 1, 0, &cr));
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	for (i = 0; i < MB_N; i++)
		m[i].vtep = 0;
	ASSERT_OK(tx_maps_batched(c, NGM_VPC_TX_DELMAP, b.tx_id, m, MB_N,
	    128));
	ASSERT_OK(tx_binds_batched(c, NGM_VPC_TX_DELBIND, b.tx_id, bd, MB_N,
	    128));
	ASSERT_OK(del_obj(c, NGM_VPC_TX_DELPORT, b.tx_id, 1));
	ASSERT_OK(del_obj(c, NGM_VPC_TX_DELPORT, b.tx_id, 2));
	ASSERT_OK(del_obj(c, NGM_VPC_TX_DELVPC, b.tx_id, 7));
	ASSERT_OK(del_obj(c, NGM_VPC_TX_DELVPC, b.tx_id, 8));
	ASSERT_OK(set_peers(c, b.tx_id, NULL, 0));
	ASSERT_OK(set_local(c, b.tx_id, 0));
	ASSERT_OK(tx_commit(c, b.tx_id, 2, 0, &cr));
	ASSERT_EQ(cr.nmaps + cr.nbinds + cr.nports + cr.nvpcs + cr.npeers, 0);
	for (i = 0; i < 40; i++) {
		inuse = vpc_malloc_inuse("ng_vpc");
		if (inuse == base)
			break;
		usleep(50000);
	}
	ASSERT_EQ(inuse, base);
	return (0);
}

/* ---- Port path and ARP responders ---------------------------------- */

/*
 * One port, ep 1 in VPC 7, with the spec's values.  The test's ng_socket
 * hooks stand in for the graph: "p" on port-1 is the guest's tap, "l"
 * on pol-1 and "f" on fab-1 are ng_policy, "e" on eif-1 is the
 * endpoint's eiface in the VPC router's VNET.
 */
static const uint8_t pp_mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x0b };
static const uint8_t pp_gw[6] = { 0x02, 0x00, 0x0a, 0x14, 0x01, 0x01 };
static const uint8_t pp_eif[6] = { 0x02, 0xee, 0x00, 0x00, 0x00, 0x0b };
static const uint8_t pp_other[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x0c };
static const uint8_t pp_bcast[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
static const uint8_t pp_mcast[6] = { 0x01, 0x00, 0x5e, 0x00, 0x00, 0x01 };
static const uint8_t pp_zero[6] = { 0 };
#define	PP_IP		IP4(10, 20, 1, 11)
#define	PP_GWIP		IP4(10, 20, 1, 1)
#define	PP_PEERIP	IP4(10, 20, 2, 5)

#define	PP_NOPOL	0x01	/* leave pol-1 unconnected */
#define	PP_NOPORT	0x02	/* commit the VPC only, no setport */

static int
pp_setup(struct vpc_ctx *c, int flags, const struct ng_vpc_limits *lim)
{
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_port p;

	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(set_vpc(c, b.tx_id, 7, 700));
	if ((flags & PP_NOPORT) == 0) {
		mk_port(&p, 1, 7, PP_IP);
		memcpy(p.mac, pp_mac, 6);
		memcpy(p.eif_mac, pp_eif, 6);
		ASSERT_OK(put_port(c, b.tx_id, &p));
	}
	if (lim != NULL)
		ASSERT_OK(set_limits(c, b.tx_id, lim));
	ASSERT_OK(tx_commit(c, b.tx_id, 0, 0, NULL));
	ASSERT_OK(vpc_hook(c, "p", "port-1"));
	if ((flags & PP_NOPOL) == 0)
		ASSERT_OK(vpc_hook(c, "l", "pol-1"));
	ASSERT_OK(vpc_hook(c, "f", "fab-1"));
	ASSERT_OK(vpc_hook(c, "e", "eif-1"));
	return (0);
}

/* Ethernet/IPv4/UDP 40000 -> 53, len bytes in all (>= 42), IHL 5. */
static size_t
pp_ipv4(uint8_t *b, size_t len, const uint8_t dst[6], const uint8_t src[6],
    uint32_t ipsrc, uint32_t ipdst)
{
	struct ether_header *eh = (void *)b;
	struct ip *ip = (void *)(b + ETHER_HDR_LEN);
	size_t i;

	memset(b, 0, len);
	memcpy(eh->ether_dhost, dst, 6);
	memcpy(eh->ether_shost, src, 6);
	eh->ether_type = htons(ETHERTYPE_IP);
	ip->ip_v = 4;
	ip->ip_hl = sizeof(*ip) >> 2;
	ip->ip_len = htons((uint16_t)(len - ETHER_HDR_LEN));
	ip->ip_ttl = 64;
	ip->ip_p = IPPROTO_UDP;
	ip->ip_src.s_addr = ipsrc;
	ip->ip_dst.s_addr = ipdst;
	be16enc(b + 34, 40000);
	be16enc(b + 36, 53);
	be16enc(b + 38, (uint16_t)(len - 34));
	for (i = 42; i < len; i++)
		b[i] = (uint8_t)i;
	return (len);
}

/* An Ethernet/IPv4 ARP packet, zero-padded to 60 bytes. */
static size_t
pp_arp(uint8_t *b, const uint8_t edst[6], const uint8_t esrc[6],
    uint16_t op, const uint8_t sha[6], uint32_t spa, const uint8_t tha[6],
    uint32_t tpa)
{
	struct ether_header *eh = (void *)b;
	uint8_t *a = b + ETHER_HDR_LEN;

	memset(b, 0, 60);
	memcpy(eh->ether_dhost, edst, 6);
	memcpy(eh->ether_shost, esrc, 6);
	eh->ether_type = htons(ETHERTYPE_ARP);
	be16enc(a, 1);
	be16enc(a + 2, ETHERTYPE_IP);
	a[4] = 6;
	a[5] = 4;
	be16enc(a + 6, op);
	memcpy(a + 8, sha, 6);
	memcpy(a + 14, &spa, 4);
	memcpy(a + 18, tha, 6);
	memcpy(a + 24, &tpa, 4);
	return (60);
}

/* A guest's ARP request from the bound MAC. */
static size_t
pp_arp_req(uint8_t *b, const uint8_t edst[6], uint32_t spa, uint32_t tpa)
{

	return (pp_arp(b, edst, pp_mac, 1, pp_mac, spa, pp_zero, tpa));
}

/* Nothing arrives on any hook within ms. */
#define	ASSERT_NONE(c, ms) do {						\
	uint8_t nb_[VPC_MAXFRAME];					\
	char nh_[NG_HOOKSIZ];						\
	int nn_;							\
									\
	nn_ = vpc_recv((c), nh_, sizeof(nh_), nb_, sizeof(nb_), (ms));	\
	if (nn_ != 0) {							\
		printf("    FAIL %s:%d: %d bytes delivered on \"%s\"\n", \
		    __FILE__, __LINE__, nn_, nn_ > 0 ? nh_ : "?");	\
		return (1);						\
	}								\
} while (0)

/* The next frame within 1 s must arrive on hook: its length in *n. */
#define	ASSERT_RECV(c, hook, buf, n) do {				\
	char rh_[NG_HOOKSIZ];						\
									\
	*(n) = vpc_recv((c), rh_, sizeof(rh_), (buf), VPC_MAXFRAME,	\
	    1000);							\
	if (*(n) <= 0) {						\
		printf("    FAIL %s:%d: nothing on \"%s\" (%d)\n",	\
		    __FILE__, __LINE__, (hook), *(n));			\
		return (1);						\
	}								\
	if (strcmp(rh_, (hook)) != 0) {					\
		printf("    FAIL %s:%d: %d bytes on \"%s\", "		\
		    "expected \"%s\"\n", __FILE__, __LINE__, *(n), rh_,	\
		    (hook));						\
		return (1);						\
	}								\
} while (0)

/* Port counter idx (enum ng_vpc_port_counter) of ep 1. */
static long long
pp_ctr(struct vpc_ctx *c, int idx)
{
	struct ng_vpc_port_stats ps;
	uint64_t v;

	if (port_stats(c, 1, &ps) != 0)
		return (-1);
	/* The counters follow ep_id and vpc_id, in enum order. */
	memcpy(&v, (const char *)&ps +
	    offsetof(struct ng_vpc_port_stats, port_rx_packets) +
	    (size_t)idx * sizeof(v), sizeof(v));
	return ((long long)v);
}

#define	PC(n)	NG_VPC_PC_##n

static int
test_port_to_pol_ipv4(struct vpc_ctx *c)
{
	uint8_t f[VPC_MAXFRAME], r[VPC_MAXFRAME];
	size_t len;
	int n;

	if (pp_setup(c, 0, NULL) != 0)
		return (1);
	len = pp_ipv4(f, 1000, pp_gw, pp_mac, PP_IP, PP_PEERIP);
	ASSERT_OK(vpc_send(c, "p", f, len));
	ASSERT_RECV(c, "l", r, &n);
	ASSERT_EQ(n, len);
	ASSERT_EQ(memcmp(f, r, len), 0);
	ASSERT_NONE(c, 100);
	ASSERT_EQ(pp_ctr(c, PC(port_rx_packets)), 1);
	ASSERT_EQ(pp_ctr(c, PC(port_rx_bytes)), len);
	return (0);
}

static int
test_pol_to_port_rewrite(struct vpc_ctx *c)
{
	uint8_t f[VPC_MAXFRAME], r[VPC_MAXFRAME];
	size_t len;
	int n;

	if (pp_setup(c, 0, NULL) != 0)
		return (1);
	len = pp_ipv4(f, 400, pp_other, pp_eif, PP_PEERIP, PP_IP);
	ASSERT_OK(vpc_send(c, "l", f, len));
	ASSERT_RECV(c, "p", r, &n);
	ASSERT_EQ(n, len);
	ASSERT_EQ(memcmp(r, pp_mac, 6), 0);
	ASSERT_EQ(memcmp(r + 6, pp_gw, 6), 0);
	ASSERT_EQ(memcmp(r + 12, f + 12, len - 12), 0);
	ASSERT_NONE(c, 100);
	ASSERT_EQ(pp_ctr(c, PC(port_tx_packets)), 1);
	ASSERT_EQ(pp_ctr(c, PC(port_tx_bytes)), len);
	return (0);
}

static int
test_fab_to_eif_rewrite(struct vpc_ctx *c)
{
	uint8_t f[VPC_MAXFRAME], r[VPC_MAXFRAME];
	size_t len;
	int n;

	if (pp_setup(c, 0, NULL) != 0)
		return (1);
	len = pp_ipv4(f, 300, pp_gw, pp_mac, PP_IP, PP_PEERIP);
	ASSERT_OK(vpc_send(c, "f", f, len));
	ASSERT_RECV(c, "e", r, &n);
	ASSERT_EQ(n, len);
	ASSERT_EQ(memcmp(r, pp_eif, 6), 0);
	ASSERT_EQ(memcmp(r + 6, f + 6, len - 6), 0);
	ASSERT_NONE(c, 100);
	ASSERT_EQ(pp_ctr(c, PC(eif_tx_packets)), 1);
	ASSERT_EQ(pp_ctr(c, PC(eif_tx_bytes)), len);
	return (0);
}

static int
test_eif_to_fab(struct vpc_ctx *c)
{
	uint8_t f[VPC_MAXFRAME], r[VPC_MAXFRAME];
	size_t len;
	int n;

	if (pp_setup(c, 0, NULL) != 0)
		return (1);
	len = pp_ipv4(f, 500, pp_mac, pp_eif, PP_PEERIP, PP_IP);
	ASSERT_OK(vpc_send(c, "e", f, len));
	ASSERT_RECV(c, "f", r, &n);
	ASSERT_EQ(n, len);
	ASSERT_EQ(memcmp(f, r, len), 0);
	ASSERT_NONE(c, 100);
	ASSERT_EQ(pp_ctr(c, PC(eif_rx_packets)), 1);
	ASSERT_EQ(pp_ctr(c, PC(eif_rx_bytes)), len);
	ASSERT_EQ(pp_ctr(c, PC(eif_bad_src)), 0);
	return (0);
}

/* IPv4 on eif- must come from the eiface's own MAC. */
static int
test_eif_bad_src(struct vpc_ctx *c)
{
	uint8_t f[VPC_MAXFRAME];
	size_t len;

	if (pp_setup(c, 0, NULL) != 0)
		return (1);
	len = pp_ipv4(f, 200, pp_mac, pp_other, PP_PEERIP, PP_IP);
	ASSERT_OK(vpc_send(c, "e", f, len));
	len = pp_ipv4(f, 200, pp_mac, pp_gw, PP_PEERIP, PP_IP);
	ASSERT_OK(vpc_send(c, "e", f, len));
	ASSERT_NONE(c, 200);
	ASSERT_EQ(pp_ctr(c, PC(eif_bad_src)), 2);
	ASSERT_EQ(pp_ctr(c, PC(eif_rx_packets)), 2);
	return (0);
}

/* Each spoof and filter class of spec 6.2: counted, never toward policy. */
static int
test_spoofs_never_reach_pol(struct vpc_ctx *c)
{
	static const struct {
		const char	*what;
		int		ctr;
	} k[] = {
		{ "eth src", PC(spoof_src_mac) },
		{ "arp sha", PC(spoof_arp_sha) },
		{ "arp spa", PC(spoof_arp_spa) },
		{ "ip src", PC(spoof_ip_src) },
		{ "ipv6", PC(ethertype) },
		{ "vlan", PC(ethertype) },
		{ "to bcast", PC(ipv4_not_to_gw_mac) },
		{ "to mcast", PC(ipv4_not_to_gw_mac) },
		{ "to other", PC(ipv4_not_to_gw_mac) },
		{ "dhcp", PC(dhcp_reserved) },
		{ "arp reply", PC(arp_dropped) },
		{ "ip version", PC(ipv4_malformed) },
	};
	uint8_t f[VPC_MAXFRAME];
	long long before, after;
	size_t i, len;

	if (pp_setup(c, 0, NULL) != 0)
		return (1);
	for (i = 0; i < nitems(k); i++) {
		len = pp_ipv4(f, 100, pp_gw, pp_mac, PP_IP, PP_PEERIP);
		switch (i) {
		case 0:
			memcpy(f + 6, pp_other, 6);
			break;
		case 1:
			len = pp_arp(f, pp_bcast, pp_mac, 1, pp_other, PP_IP,
			    pp_zero, PP_GWIP);
			break;
		case 2:
			len = pp_arp_req(f, pp_bcast, IP4(10, 20, 1, 12),
			    PP_GWIP);
			break;
		case 3:
			memcpy(f + 26, &(uint32_t){ IP4(10, 20, 1, 12) }, 4);
			break;
		case 4:
			be16enc(f + 12, 0x86dd);
			break;
		case 5:
			be16enc(f + 12, 0x8100);
			break;
		case 6:
			memcpy(f, pp_bcast, 6);
			break;
		case 7:
			memcpy(f, pp_mcast, 6);
			break;
		case 8:
			memcpy(f, pp_other, 6);
			break;
		case 9:
			len = pp_ipv4(f, 300, pp_bcast, pp_mac, 0,
			    IP4(255, 255, 255, 255));
			be16enc(f + 34, 68);
			be16enc(f + 36, 67);
			break;
		case 10:
			len = pp_arp(f, pp_gw, pp_mac, 2, pp_mac, PP_IP,
			    pp_gw, PP_GWIP);
			break;
		case 11:
			f[14] = 0x65;
			break;
		}
		before = pp_ctr(c, k[i].ctr);
		ASSERT_OK(vpc_send(c, "p", f, len));
		after = pp_ctr(c, k[i].ctr);
		if (after - before != 1) {
			printf("    FAIL: %s: counter %d moved %lld\n",
			    k[i].what, k[i].ctr, after - before);
			return (1);
		}
	}
	ASSERT_NONE(c, 300);
	ASSERT_EQ(pp_ctr(c, PC(port_rx_packets)), nitems(k));
	ASSERT_EQ(pp_ctr(c, PC(arp_answered)), 0);
	return (0);
}

static int
test_arp_answered_not_forwarded(struct vpc_ctx *c)
{
	uint8_t f[VPC_MAXFRAME], r[VPC_MAXFRAME], want[60];
	size_t len;
	int n;

	if (pp_setup(c, 0, NULL) != 0)
		return (1);
	/* Spec 6.2's reply: from the gateway MAC, for the address asked. */
	len = pp_arp_req(f, pp_bcast, PP_IP, PP_GWIP);
	ASSERT_OK(vpc_send(c, "p", f, len));
	ASSERT_RECV(c, "p", r, &n);
	ASSERT_EQ(n, 60);
	(void)pp_arp(want, pp_mac, pp_gw, 2, pp_gw, PP_GWIP, pp_mac, PP_IP);
	ASSERT_EQ(memcmp(r, want, 60), 0);

	/* Unicast to the gateway, for any address; a probe from 0.0.0.0. */
	len = pp_arp_req(f, pp_gw, PP_IP, IP4(169, 254, 169, 254));
	ASSERT_OK(vpc_send(c, "p", f, len));
	ASSERT_RECV(c, "p", r, &n);
	(void)pp_arp(want, pp_mac, pp_gw, 2, pp_gw, IP4(169, 254, 169, 254),
	    pp_mac, PP_IP);
	ASSERT_EQ(memcmp(r, want, 60), 0);
	len = pp_arp_req(f, pp_bcast, 0, PP_PEERIP);
	ASSERT_OK(vpc_send(c, "p", f, len));
	ASSERT_RECV(c, "p", r, &n);
	(void)pp_arp(want, pp_mac, pp_gw, 2, pp_gw, PP_PEERIP, pp_mac, 0);
	ASSERT_EQ(memcmp(r, want, 60), 0);

	ASSERT_NONE(c, 200);
	ASSERT_EQ(pp_ctr(c, PC(arp_answered)), 3);
	ASSERT_EQ(pp_ctr(c, PC(port_tx_packets)), 3);
	ASSERT_EQ(pp_ctr(c, PC(port_tx_bytes)), 3 * 60);
	return (0);
}

/* The guest's gratuitous ARP and its probe for its own address. */
static int
test_arp_self_unanswered(struct vpc_ctx *c)
{
	uint8_t f[VPC_MAXFRAME];
	size_t len;

	if (pp_setup(c, 0, NULL) != 0)
		return (1);
	len = pp_arp_req(f, pp_bcast, PP_IP, PP_IP);
	ASSERT_OK(vpc_send(c, "p", f, len));
	len = pp_arp_req(f, pp_bcast, 0, PP_IP);
	ASSERT_OK(vpc_send(c, "p", f, len));
	ASSERT_NONE(c, 200);
	ASSERT_EQ(pp_ctr(c, PC(arp_self_unanswered)), 2);
	ASSERT_EQ(pp_ctr(c, PC(arp_answered)), 0);
	return (0);
}

/*
 * No pol- peer: IPv4 is dropped, ARP is still answered.  A peer that
 * comes and goes is followed; fab- and eif- without a peer drop too.
 */
static int
test_no_pol_peer(struct vpc_ctx *c)
{
	uint8_t f[VPC_MAXFRAME], r[VPC_MAXFRAME];
	size_t len;
	int n;

	if (pp_setup(c, PP_NOPOL, NULL) != 0)
		return (1);
	len = pp_ipv4(f, 200, pp_gw, pp_mac, PP_IP, PP_PEERIP);
	ASSERT_OK(vpc_send(c, "p", f, len));
	ASSERT_NONE(c, 200);
	ASSERT_EQ(pp_ctr(c, PC(no_policy_peer)), 1);

	len = pp_arp_req(f, pp_bcast, PP_IP, PP_GWIP);
	ASSERT_OK(vpc_send(c, "p", f, len));
	ASSERT_RECV(c, "p", r, &n);
	ASSERT_EQ(n, 60);
	ASSERT_EQ(pp_ctr(c, PC(arp_answered)), 1);

	ASSERT_OK(vpc_hook(c, "l", "pol-1"));
	len = pp_ipv4(f, 200, pp_gw, pp_mac, PP_IP, PP_PEERIP);
	ASSERT_OK(vpc_send(c, "p", f, len));
	ASSERT_RECV(c, "l", r, &n);
	ASSERT_OK(vpc_unhook(c, "l"));
	ASSERT_OK(vpc_send(c, "p", f, len));
	ASSERT_NONE(c, 200);
	ASSERT_EQ(pp_ctr(c, PC(no_policy_peer)), 2);

	/* fab- in with no eif- peer; pol- in with no port- peer. */
	ASSERT_OK(vpc_unhook(c, "e"));
	ASSERT_OK(vpc_send(c, "f", f, len));
	ASSERT_OK(vpc_hook(c, "l", "pol-1"));
	ASSERT_OK(vpc_unhook(c, "p"));
	ASSERT_OK(vpc_send(c, "l", f, len));
	ASSERT_NONE(c, 200);
	ASSERT_EQ(pp_ctr(c, PC(no_peer)), 2);
	return (0);
}

/* Hooks connected, but no committed port: everything drops. */
static int
test_uncommitted_port_drops(struct vpc_ctx *c)
{
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_stats s0, s1;
	struct ng_vpc_port p;
	uint8_t f[VPC_MAXFRAME], a[60];
	size_t len;

	if (pp_setup(c, PP_NOPORT, NULL) != 0)
		return (1);
	/* Staged in an open transaction is not committed. */
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	mk_port(&p, 1, 7, PP_IP);
	memcpy(p.mac, pp_mac, 6);
	memcpy(p.eif_mac, pp_eif, 6);
	ASSERT_OK(put_port(c, b.tx_id, &p));

	ASSERT_OK(vpc_get_stats(c, &s0));
	len = pp_ipv4(f, 200, pp_gw, pp_mac, PP_IP, PP_PEERIP);
	(void)pp_arp_req(a, pp_bcast, PP_IP, PP_GWIP);
	ASSERT_OK(vpc_send(c, "p", f, len));
	ASSERT_OK(vpc_send(c, "p", a, sizeof(a)));
	ASSERT_OK(vpc_send(c, "l", f, len));
	ASSERT_OK(vpc_send(c, "f", f, len));
	memcpy(f + 6, pp_eif, 6);
	ASSERT_OK(vpc_send(c, "e", f, len));
	ASSERT_NONE(c, 300);
	ASSERT_OK(vpc_get_stats(c, &s1));
	ASSERT_EQ(s1.no_port_config - s0.no_port_config, 5);
	ASSERT_OK(tx_abort(c, b.tx_id));
	return (0);
}

/*
 * The ARP token bucket: at the default 50/s, burst 100, a burst of 200
 * requests gets the burst plus what refills meanwhile; the rest are
 * counted arp_ratelimited.  Replies are read as they come, so the
 * socket buffer never refuses one.
 */
static int
pp_arp_burst(struct vpc_ctx *c, int count, int *got, double *secs)
{
	uint8_t f[60], r[VPC_MAXFRAME];
	char h[NG_HOOKSIZ];
	double t0;
	int i, n;

	*got = 0;
	t0 = now_us();
	for (i = 0; i < count; i++) {
		(void)pp_arp_req(f, pp_bcast, PP_IP,
		    IP4(10, 20, 3, (uint8_t)(i % 250 + 1)));
		ASSERT_OK(vpc_send(c, "p", f, sizeof(f)));
		while ((n = vpc_recv(c, h, sizeof(h), r, sizeof(r), 0)) > 0)
			if (strcmp(h, "p") == 0 && n == 60)
				(*got)++;
	}
	*secs = (now_us() - t0) / 1e6;
	while ((n = vpc_recv(c, h, sizeof(h), r, sizeof(r), 200)) > 0)
		if (strcmp(h, "p") == 0 && n == 60)
			(*got)++;
	return (0);
}

static int
test_arp_ratelimit(struct vpc_ctx *c)
{
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_limits lim;
	long long ans, lim0;
	double secs;
	int got;

	if (pp_setup(c, 0, NULL) != 0)
		return (1);
	if (pp_arp_burst(c, 200, &got, &secs) != 0)
		return (1);
	ans = pp_ctr(c, PC(arp_answered));
	printf("[200 in %.3f s: %lld answered] ", secs, ans);
	ASSERT_EQ(got, ans);
	ASSERT_EQ(ans + pp_ctr(c, PC(arp_ratelimited)), 200);
	ASSERT_EQ(secs < 1.0, 1);
	ASSERT_EQ(ans >= NG_VPC_ARP_BURST_DEFAULT, 1);
	ASSERT_EQ(ans <= NG_VPC_ARP_BURST_DEFAULT + NG_VPC_ARP_RATE_DEFAULT,
	    1);
	ASSERT_EQ(ans <= NG_VPC_ARP_BURST_DEFAULT + 1 +
	    (long long)(NG_VPC_ARP_RATE_DEFAULT * secs), 1);

	/* TX_SETLIMITS sets them: 10/s, burst 5.  Wait out the debt. */
	memset(&lim, 0, sizeof(lim));
	lim.arp_rate = 10;
	lim.arp_burst = 5;
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(set_limits(c, b.tx_id, &lim));
	ASSERT_OK(tx_commit(c, b.tx_id, 1, 0, NULL));
	usleep(2500000);
	lim0 = pp_ctr(c, PC(arp_answered));
	if (pp_arp_burst(c, 40, &got, &secs) != 0)
		return (1);
	ans = pp_ctr(c, PC(arp_answered)) - lim0;
	printf("[40 at 10/s in %.3f s: %lld answered] ", secs, ans);
	ASSERT_EQ(got, ans);
	ASSERT_EQ(ans >= 5, 1);
	ASSERT_EQ(ans <= 5 + 1 + (long long)(10 * secs), 1);
	return (0);
}

/*
 * The VPC router's ARP on eif-: answered for the bound address only,
 * with the guest's MAC; never forwarded either way.
 */
static int
test_eif_router_arp(struct vpc_ctx *c)
{
	uint8_t f[VPC_MAXFRAME], r[VPC_MAXFRAME], want[60];
	size_t len;
	int n;

	if (pp_setup(c, 0, NULL) != 0)
		return (1);
	len = pp_arp(f, pp_bcast, pp_eif, 1, pp_eif, PP_GWIP, pp_zero, PP_IP);
	ASSERT_OK(vpc_send(c, "e", f, len));
	ASSERT_RECV(c, "e", r, &n);
	ASSERT_EQ(n, 60);
	(void)pp_arp(want, pp_eif, pp_mac, 2, pp_mac, PP_IP, pp_eif,
	    PP_GWIP);
	ASSERT_EQ(memcmp(r, want, 60), 0);
	ASSERT_EQ(pp_ctr(c, PC(vpc_arp_answered)), 1);
	ASSERT_EQ(pp_ctr(c, PC(eif_tx_packets)), 1);

	/* Another address: unanswered. */
	len = pp_arp(f, pp_bcast, pp_eif, 1, pp_eif, PP_GWIP, pp_zero,
	    IP4(10, 20, 1, 12));
	ASSERT_OK(vpc_send(c, "e", f, len));
	/* The router's own gratuitous ARP and probe: never answered. */
	len = pp_arp(f, pp_bcast, pp_eif, 1, pp_eif, PP_GWIP, pp_zero,
	    PP_GWIP);
	ASSERT_OK(vpc_send(c, "e", f, len));
	len = pp_arp(f, pp_bcast, pp_eif, 1, pp_eif, 0, pp_zero, PP_GWIP);
	ASSERT_OK(vpc_send(c, "e", f, len));
	ASSERT_NONE(c, 200);
	ASSERT_EQ(pp_ctr(c, PC(vpc_arp_unanswered)), 1);
	ASSERT_EQ(pp_ctr(c, PC(vpc_arp_self_unanswered)), 2);
	ASSERT_EQ(pp_ctr(c, PC(vpc_arp_answered)), 1);
	return (0);
}

/* eif- passes IPv4 only; ARP that is not a request is dropped. */
static int
test_eif_ethertype(struct vpc_ctx *c)
{
	uint8_t f[VPC_MAXFRAME];
	size_t len;

	if (pp_setup(c, 0, NULL) != 0)
		return (1);
	len = pp_ipv4(f, 200, pp_mac, pp_eif, PP_PEERIP, PP_IP);
	be16enc(f + 12, 0x86dd);
	ASSERT_OK(vpc_send(c, "e", f, len));
	be16enc(f + 12, 0x8100);
	ASSERT_OK(vpc_send(c, "e", f, len));
	len = pp_arp(f, pp_mac, pp_eif, 2, pp_eif, PP_GWIP, pp_mac, PP_IP);
	ASSERT_OK(vpc_send(c, "e", f, len));
	ASSERT_NONE(c, 200);
	ASSERT_EQ(pp_ctr(c, PC(vpc_ethertype)), 2);
	ASSERT_EQ(pp_ctr(c, PC(vpc_arp_dropped)), 1);
	ASSERT_EQ(pp_ctr(c, PC(eif_rx_packets)), 3);
	return (0);
}

/*
 * A peer disconnecting from its own side runs ng_vpc's disconnect
 * without the node's lock, while frames on that hook may still be on
 * their way in (a queued item passes Netgraph's validity check, then
 * the hook dies before rcvdata loads its private data).
 *
 * The peers are two ng_tee nodes: the test socket feeds each tee's
 * "left", and its "right" is connected to port-1 or eif-1.  Two threads
 * blast frames into the tees while a third makes each tee drop and
 * reconnect "right" (rmhook/connect sent to the tee, so the disconnect
 * runs from the peer's side), for DR_SECS.  The socket's own hooks
 * never change: never remove an ng_socket hook while sending on it.
 * That was observed once in the test VM to panic in ng_address_hook() <-
 * ngd_send() with a freed-memory pattern; no standalone reproducer
 * yet.
 *
 * Expected: no panic, WITNESS clean, no nomem, and every frame ng_vpc
 * saw counted once, on the port (port_rx, eif_rx) or as hook_gone.
 * Frames Netgraph itself drops on the way (a hook already invalid:
 * ENETDOWN, or EIO for a queued item) never reach ng_vpc, and the tees
 * count a frame as sent before they know, so the check is that ng_vpc
 * counts no more than the tees took in; the gap (frames a tee had no
 * right hook for, or Netgraph dropped) is reported.
 */
#define	DR_SECS		10

struct dr_arg {
	struct vpc_ctx	*c;
	const char	*sock;		/* socket hook to the tee's left */
	const char	*node;		/* ng_vpc hook for the tee's right */
	const uint8_t	*f;
	size_t		len;
	volatile int	*stop;
	long long	sent;
	long long	refused;
	long long	churns;
	int		failed;
};

static void *
dr_sender(void *a0)
{
	struct dr_arg *a = a0;

	while (!*a->stop) {
		if (vpc_send(a->c, a->sock, a->f, a->len) == 0)
			a->sent++;
		else
			a->refused++;
	}
	return (NULL);
}

/* Connect tee .:<sock>'s right to the vpc node's hook node. */
static int
dr_connect(struct vpc_ctx *c, const char *sock, const char *node)
{
	char path[NG_PATHSIZ];

	snprintf(path, sizeof(path), ".:%s", sock);
	return (NgSendAsciiMsg(c->cs, path,
	    "connect { path=\"%s\" ourhook=\"right\" peerhook=\"%s\" }",
	    c->path, node) < 0 ? -1 : 0);
}

static int
dr_rmright(struct vpc_ctx *c, const char *sock)
{
	char path[NG_PATHSIZ];

	snprintf(path, sizeof(path), ".:%s", sock);
	return (NgSendAsciiMsg(c->cs, path, "rmhook { hook=\"right\" }") < 0 ?
	    -1 : 0);
}

static void *
dr_churner(void *a0)
{
	struct dr_arg *a = a0;
	static const char *const sock[] = { "tp", "te" };
	static const char *const node[] = { "port-1", "eif-1" };
	int i;

	/*
	 * Netgraph connects in steps queued on both nodes, so a reconnect
	 * can overtake the last teardown: EEXIST and ENOENT are expected
	 * and only counted.  Anything else stops the churn.
	 */
	for (i = 0; !*a->stop; i ^= 1) {
		if (dr_rmright(a->c, sock[i]) != 0 && errno != ENOENT) {
			a->failed = errno;
			break;
		}
		if (dr_connect(a->c, sock[i], node[i]) != 0) {
			if (errno != EEXIST) {
				a->failed = errno;
				break;
			}
			a->refused++;
			continue;
		}
		a->churns++;
	}
	return (NULL);
}

/* After the churn: the tee's right connected again, within 2 s. */
static int
dr_settle(struct vpc_ctx *c, const char *sock, const char *node)
{
	int i;

	for (i = 0; i < 40; i++) {
		if (dr_connect(c, sock, node) == 0 || errno != EEXIST)
			return (0);
		(void)dr_rmright(c, sock);
		usleep(50000);
	}
	return (-1);
}

/*
 * Frames tee .:<sock> took in on left (from the socket).  The tee's
 * right-hook stats restart with each new right hook, so they cannot
 * count across the churn.
 */
static long long
dr_tee_out(struct vpc_ctx *c, const char *sock)
{
	union {
		struct ng_mesg	m;
		u_char		buf[sizeof(struct ng_mesg) +
				    sizeof(struct ng_tee_stats)];
	} u;
	char path[NG_PATHSIZ];
	struct ng_tee_stats st;
	int token;

	snprintf(path, sizeof(path), ".:%s", sock);
	token = NgSendMsg(c->cs, path, NGM_TEE_COOKIE, NGM_TEE_GET_STATS,
	    NULL, 0);
	if (token < 0)
		return (-1);
	do {
		if (NgRecvMsg(c->cs, &u.m, sizeof(u), NULL) < 0)
			return (-1);
	} while ((int)u.m.header.token != token);
	if (u.m.header.arglen < sizeof(st))
		return (-1);
	memcpy(&st, u.m.data, sizeof(st));
	return ((long long)st.left.inFrames);
}

static int
test_disconnect_race(struct vpc_ctx *c)
{
	uint8_t fp[100], fe[100], r[VPC_MAXFRAME];
	struct dr_arg ap, ae, ac;
	struct ng_vpc_stats s0, s1;
	volatile int stop = 0;
	pthread_t tp, te, tc;
	long long r0, r1, sent, passed, counted, gone;
	int n;

	if (pp_setup(c, 0, NULL) != 0)
		return (1);
	ASSERT_OK(vpc_unhook(c, "p"));
	ASSERT_OK(vpc_unhook(c, "e"));
	ASSERT_SYS(NgSendAsciiMsg(c->cs, ".:", "mkpeer { type=\"tee\" "
	    "ourhook=\"tp\" peerhook=\"left\" }"));
	ASSERT_SYS(NgSendAsciiMsg(c->cs, ".:", "mkpeer { type=\"tee\" "
	    "ourhook=\"te\" peerhook=\"left\" }"));
	ASSERT_OK(dr_connect(c, "tp", "port-1"));
	ASSERT_OK(dr_connect(c, "te", "eif-1"));

	/* Dropped and counted on the port; nothing goes out. */
	(void)pp_ipv4(fp, sizeof(fp), pp_gw, pp_other, PP_IP, PP_PEERIP);
	(void)pp_ipv4(fe, sizeof(fe), pp_mac, pp_other, PP_PEERIP, PP_IP);
	memset(&ap, 0, sizeof(ap));
	ap.c = c;
	ap.stop = &stop;
	ae = ac = ap;
	ap.sock = "tp";
	ap.f = fp;
	ap.len = sizeof(fp);
	ae.sock = "te";
	ae.f = fe;
	ae.len = sizeof(fe);

	ASSERT_OK(vpc_get_stats(c, &s0));
	r0 = pp_ctr(c, PC(port_rx_packets)) + pp_ctr(c, PC(eif_rx_packets));
	ASSERT_OK(pthread_create(&tp, NULL, dr_sender, &ap));
	ASSERT_OK(pthread_create(&te, NULL, dr_sender, &ae));
	ASSERT_OK(pthread_create(&tc, NULL, dr_churner, &ac));
	sleep(DR_SECS);
	stop = 1;
	(void)pthread_join(tp, NULL);
	(void)pthread_join(te, NULL);
	(void)pthread_join(tc, NULL);
	if (ac.failed != 0) {
		printf("    FAIL: churn stopped after %lld: errno %d\n",
		    ac.churns, ac.failed);
		return (1);
	}
	usleep(500000);		/* let queued items run */
	ASSERT_OK(dr_settle(c, "tp", "port-1"));
	ASSERT_OK(dr_settle(c, "te", "eif-1"));
	usleep(100000);
	ASSERT_OK(vpc_get_stats(c, &s1));
	r1 = pp_ctr(c, PC(port_rx_packets)) + pp_ctr(c, PC(eif_rx_packets));
	sent = ap.sent + ae.sent;
	passed = dr_tee_out(c, "tp") + dr_tee_out(c, "te");
	gone = (long long)(s1.hook_gone - s0.hook_gone);
	counted = (r1 - r0) + gone;
	printf("[%lld churns (%lld overtaken); %lld sent, %lld into the "
	    "tees; counted %lld (rx %lld, hook_gone %lld); not delivered "
	    "%lld] ", ac.churns, ac.refused, sent, passed, counted,
	    r1 - r0, gone, passed - counted);
	ASSERT_EQ(ac.churns > 100, 1);
	ASSERT_EQ(sent > 1000, 1);
	ASSERT_EQ(passed > 0 && passed <= sent, 1);
	ASSERT_EQ(counted > 0 && counted <= passed, 1);
	ASSERT_EQ(s1.nomem - s0.nomem, 0);

	/* Both paths still work. */
	ASSERT_NONE(c, 100);
	(void)pp_ipv4(fp, sizeof(fp), pp_gw, pp_mac, PP_IP, PP_PEERIP);
	ASSERT_OK(vpc_send(c, "tp", fp, sizeof(fp)));
	ASSERT_RECV(c, "l", r, &n);
	ASSERT_EQ(n, sizeof(fp));
	(void)pp_ipv4(fe, sizeof(fe), pp_mac, pp_eif, PP_PEERIP, PP_IP);
	ASSERT_OK(vpc_send(c, "te", fe, sizeof(fe)));
	ASSERT_RECV(c, "f", r, &n);
	ASSERT_EQ(n, sizeof(fe));
	ASSERT_SYS(NgSendAsciiMsg(c->cs, ".:tp", "shutdown"));
	ASSERT_SYS(NgSendAsciiMsg(c->cs, ".:te", "shutdown"));
	return (0);
}

/*
 * The policy peer goes away while ng_vpc sends to it (spec G6, section
 * 11 "peer shutdown mid-traffic"): frames flow port-1 -> pol-1 while
 * pol-1's peer, an ng_hub made on pol-1 and connected on to a second
 * socket node ("tl" to the hub's "s"), is shut down or drops pol-1
 * from its side (rmhook sent to the hub), and made again, for SP_SECS.
 * A hub, not a tee: a tee shut down with both hooks connected splices
 * its peers together (ng_bypass()), which would leave pol-1 on the
 * socket.
 *
 * Unlike disconnect_race, the hook that dies is one ng_vpc sends out
 * of, not one it receives on.  The sending socket's hooks never change
 * while it sends: ngd_send() looks its hook up by name in the node's
 * hook list, and churn on that list is what disconnect_race warns of;
 * the receiving socket, whose "tl" comes and goes, never sends.
 *
 * Expected: no panic, WITNESS clean; port-1 stays connected, so
 * hook_gone stays 0; frames that found no policy peer are counted
 * no_policy_peer (some must be).  Conservation, on ng_vpc's own
 * counters once they are still: every frame counted in (port_rx) is
 * counted exactly once on its way out, as handed to the policy peer
 * (pol_tx_packets), as one of the port's drops, or as nomem (a
 * refusal by the receiving socket, its buffer full, comes back through
 * the hub as ENOBUFS).  What the hub loses after taking a frame is
 * outside ng_vpc: delivered <= pol_tx_packets, and the difference is
 * reported.  Then, deterministically: with pol-1 gone every frame is
 * no_policy_peer and nothing comes out, and a new policy peer gets
 * frames again.
 */
#define	SP_SECS		5
#define	SP_BURST	8
#define	SP_RCVBUF	(1024 * 1024)

static int	ov_fd(int fd);

struct sp_arg {
	struct vpc_ctx	*c;
	int		cs2;		/* the receiving socket node */
	int		ds2;
	const uint8_t	*f;
	size_t		len;
	volatile int	*stop;
	long long	sent;
	long long	refused;
	long long	got;
	long long	rounds;
	int		failed;
};

/* The port counters a frame from the guest can end in (spec 6.2). */
static const int sp_port_drops[] = {
	PC(spoof_src_mac), PC(spoof_arp_sha), PC(spoof_arp_spa),
	PC(spoof_ip_src), PC(ethertype), PC(ipv4_not_to_gw_mac),
	PC(arp_self_unanswered), PC(arp_answered), PC(arp_dropped),
	PC(arp_ratelimited), PC(dhcp_reserved), PC(no_policy_peer),
	PC(no_peer), PC(ipv4_malformed),
};

struct sp_ctrs {
	uint64_t	rx;		/* port_rx_packets */
	uint64_t	fwd;		/* pol_tx_packets */
	uint64_t	drops;		/* sum of sp_port_drops */
	uint64_t	npp;		/* no_policy_peer, also in drops */
	uint64_t	nomem;		/* node */
	uint64_t	gone;		/* node hook_gone */
};

static int
sp_ctrs(struct vpc_ctx *c, struct sp_ctrs *k)
{
	struct ng_vpc_port_stats ps;
	struct ng_vpc_stats st;
	uint64_t v[NG_VPC_PC_COUNT];
	size_t i;

	if (vpc_get_stats(c, &st) != 0 || port_stats(c, 1, &ps) != 0)
		return (-1);
	memcpy(v, (const char *)&ps +
	    offsetof(struct ng_vpc_port_stats, port_rx_packets), sizeof(v));
	memset(k, 0, sizeof(*k));
	k->rx = v[PC(port_rx_packets)];
	k->fwd = v[PC(pol_tx_packets)];
	for (i = 0; i < nitems(sp_port_drops); i++)
		k->drops += v[sp_port_drops[i]];
	k->npp = v[PC(no_policy_peer)];
	k->nomem = st.nomem;
	k->gone = st.hook_gone;
	return (0);
}

/* The counters once two reads 100 ms apart agree, within 5 s. */
static int
sp_ctrs_still(struct vpc_ctx *c, struct sp_ctrs *k)
{
	struct sp_ctrs prev;
	int i;

	if (sp_ctrs(c, &prev) != 0)
		return (-1);
	for (i = 0; i < 50; i++) {
		usleep(100000);
		if (sp_ctrs(c, k) != 0)
			return (-1);
		if (memcmp(k, &prev, sizeof(*k)) == 0)
			return (0);
		prev = *k;
	}
	errno = ETIMEDOUT;
	return (-1);
}

static void *
sp_sender(void *a0)
{
	struct sp_arg *a = a0;
	int i;

	while (!*a->stop) {
		for (i = 0; i < SP_BURST; i++) {
			if (vpc_send(a->c, "p", a->f, a->len) == 0)
				a->sent++;
			else
				a->refused++;
		}
		usleep(100);
	}
	return (NULL);
}

/* A frame on the receiving socket within ms: 1, 0 if none, -1. */
static int
sp_recv(int ds, int ms)
{
	struct pollfd pfd = { .fd = ds, .events = POLLIN };
	uint8_t buf[VPC_MAXFRAME];
	char hook[NG_HOOKSIZ];
	int n;

	n = poll(&pfd, 1, ms);
	if (n <= 0)
		return (n);
	if (NgRecvData(ds, buf, sizeof(buf), hook) < 0)
		return (-1);
	return (strcmp(hook, "tl") == 0 ? 1 : 0);
}

static void *
sp_receiver(void *a0)
{
	struct sp_arg *a = a0;

	while (!*a->stop)
		if (sp_recv(a->ds2, 50) > 0)
			a->got++;
	return (NULL);
}

/* Send a message to pol-1's peer, through the vpc node. */
static int
sp_peer_msg(struct vpc_ctx *c, const char *msg)
{
	char path[NG_PATHSIZ];

	snprintf(path, sizeof(path), "%spol-1", c->path);
	return (NgSendAsciiMsg(c->cs, path, "%s", msg) < 0 ? -1 : 0);
}

static void *
sp_churner(void *a0)
{
	struct sp_arg *a = a0;
	struct vpc_ctx *c = a->c;

	/*
	 * Netgraph runs connect and shutdown in steps queued on the
	 * nodes, so the next round can find the last hub still there
	 * (EEXIST) or already gone (ENOENT): counted, not fatal.
	 */
	while (!*a->stop) {
		if (NgSendAsciiMsg(c->cs, c->path, "mkpeer { type=\"hub\" "
		    "ourhook=\"pol-1\" peerhook=\"v\" }") < 0) {
			if (errno != EEXIST) {
				a->failed = errno;
				break;
			}
			a->refused++;
			(void)sp_peer_msg(c, "shutdown");
			usleep(1000);
			continue;
		}
		if (NgSendAsciiMsg(a->cs2, ".:", "connect { path=\"%spol-1\" "
		    "ourhook=\"tl\" peerhook=\"s\" }", c->path) < 0 &&
		    errno != EEXIST && errno != ENOENT) {
			a->failed = errno;
			break;
		}
		usleep(2000);
		/* Odd rounds: the hub drops pol-1 first, then goes. */
		if ((a->rounds & 1) != 0)
			(void)sp_peer_msg(c, "rmhook { hook=\"v\" }");
		(void)NgSendAsciiMsg(a->cs2, ".:tl", "shutdown");
		(void)sp_peer_msg(c, "shutdown");
		a->rounds++;
		usleep(1000);
	}
	return (NULL);
}

static int
test_shutdown_peer_midtraffic(struct vpc_ctx *c)
{
	uint8_t f[100], r[VPC_MAXFRAME];
	struct sp_ctrs k0, k1;
	struct sp_arg as, ar, ac;
	volatile int stop = 0;
	pthread_t ts, tr, tc;
	long long rx, fwd, drops, npp, nomem, gone;
	int i, n, rb;

	if (pp_setup(c, PP_NOPOL, NULL) != 0)
		return (1);
	(void)pp_ipv4(f, sizeof(f), pp_gw, pp_mac, PP_IP, PP_PEERIP);
	memset(&as, 0, sizeof(as));
	ASSERT_SYS(NgMkSockNode(NULL, &as.cs2, &as.ds2));
	(void)ov_fd(as.cs2);
	(void)ov_fd(as.ds2);
	rb = SP_RCVBUF;		/* fewer refusals; best effort */
	(void)setsockopt(as.ds2, SOL_SOCKET, SO_RCVBUF, &rb, sizeof(rb));
	as.c = c;
	as.f = f;
	as.len = sizeof(f);
	as.stop = &stop;
	ar = ac = as;

	ASSERT_OK(sp_ctrs(c, &k0));
	ASSERT_OK(pthread_create(&tr, NULL, sp_receiver, &ar));
	ASSERT_OK(pthread_create(&ts, NULL, sp_sender, &as));
	ASSERT_OK(pthread_create(&tc, NULL, sp_churner, &ac));
	sleep(SP_SECS);
	stop = 1;
	(void)pthread_join(ts, NULL);
	(void)pthread_join(tc, NULL);
	(void)pthread_join(tr, NULL);
	if (ac.failed != 0) {
		printf("    FAIL: churn stopped after %lld rounds: errno %d\n",
		    ac.rounds, ac.failed);
		return (1);
	}
	/* The last hub gone, its queue run; collect what is left. */
	for (i = 0; i < 40; i++) {
		(void)NgSendAsciiMsg(as.cs2, ".:tl", "shutdown");
		if (sp_peer_msg(c, "shutdown") != 0 && errno == ENOENT)
			break;
		usleep(50000);
	}
	ASSERT_EQ(i < 40, 1);
	usleep(500000);
	while (sp_recv(as.ds2, 100) > 0)
		ar.got++;
	ASSERT_OK(sp_ctrs_still(c, &k1));
	rx = (long long)(k1.rx - k0.rx);
	fwd = (long long)(k1.fwd - k0.fwd);
	drops = (long long)(k1.drops - k0.drops);
	npp = (long long)(k1.npp - k0.npp);
	nomem = (long long)(k1.nomem - k0.nomem);
	gone = (long long)(k1.gone - k0.gone);
	printf("[%lld rounds (%lld overtaken); %lld sent, port_rx %lld = "
	    "pol_tx %lld + drops %lld (no_policy_peer %lld) + nomem %lld; "
	    "hook_gone %lld; delivered %lld, lost in a dying hub %lld] ",
	    ac.rounds, ac.refused, as.sent, rx, fwd, drops, npp, nomem, gone,
	    ar.got, fwd - ar.got);
	/* Conservation: each frame in is counted out exactly once. */
	ASSERT_EQ(rx, fwd + drops + nomem);
	ASSERT_EQ(gone, 0);
	ASSERT_EQ(drops, npp);
	/* What left ng_vpc: no more delivered than handed over. */
	ASSERT_EQ(ar.got <= fwd, 1);
	ASSERT_EQ(ar.got + npp + nomem <= rx, 1);
	ASSERT_EQ(ac.rounds > 50, 1);
	ASSERT_EQ(as.sent > 1000, 1);
	ASSERT_EQ(rx > 0 && rx <= as.sent, 1);
	ASSERT_EQ(ar.got > 0, 1);
	ASSERT_EQ(npp > 0, 1);

	/* pol-1 gone: every frame counted, nothing out. */
	for (i = 0; i < 100; i++)
		ASSERT_OK(vpc_send(c, "p", f, sizeof(f)));
	ASSERT_NONE(c, 200);
	ASSERT_EQ(pp_ctr(c, PC(no_policy_peer)), (long long)k1.npp + 100);
	ASSERT_EQ(pp_ctr(c, PC(port_rx_packets)), (long long)k1.rx + 100);
	ASSERT_EQ(pp_ctr(c, PC(pol_tx_packets)), (long long)k1.fwd);

	/* A new policy peer gets frames again. */
	ASSERT_OK(vpc_hook(c, "l", "pol-1"));
	ASSERT_OK(vpc_send(c, "p", f, sizeof(f)));
	ASSERT_RECV(c, "l", r, &n);
	ASSERT_EQ(n, sizeof(f));
	ASSERT_EQ(memcmp(f, r, sizeof(f)), 0);
	ASSERT_EQ(pp_ctr(c, PC(pol_tx_packets)), (long long)k1.fwd + 1);
	return (0);
}

/*
 * hook_gone, aimed at (spec G4).  The
 * counter is for a frame inside rcvdata whose hook's disconnect has
 * already run.  The only way it could is a peer removing the link from
 * its side while a queued item is between Netgraph's validity check
 * and rcvdata's load of the hook private, a window of a few
 * instructions.  Debug kernels have a knob that widens it:
 * debug.ng_vpc.rcvdata_delay_us makes rcvdata spin before that load.
 *
 * With a delay of HG_DELAY_MS:
 *   t = 0      A sends on port-1 from the socket: its rcvdata spins
 *              for HG_DELAY_MS as a reader of the node, in A's thread;
 *   t = 100    a writer is queued on the node (NGM_RMHOOK of a hook it
 *              does not have: harmless), from a thread and socket of its
 *              own, because ng_socket waits for a message to be applied;
 *   t = 200    B sends through a hub ("h" of a second socket node to
 *              the hub's "s", the hub's "v" on eif-1; a second socket,
 *              because A's send holds the first one's send lock): the
 *              node has a queued writer, so B's item is queued and the
 *              send returns at once, the hub's lock released;
 *   t = D      A returns, the writer runs, a Netgraph thread applies
 *              B's item: it passes the validity check and spins in
 *              rcvdata until 2D;
 *   t = 1.5D   the hub is told to drop "v": from the peer's side,
 *              during B's spin, with nothing holding the hub.
 *
 * If the peer's removal could run ng_vpc's disconnect beside B's
 * rcvdata, B would load a NULL private and count hook_gone.  On 15.1 it
 * cannot: ng_destroy_hook() sends the far end its own removal as a
 * writer function queued on that node (ng_rmhook_self(), ng_send_fn(),
 * NGQF_WRITER), so it waits for B.  Asserted: B is counted exactly
 * once, as eif_rx and delivered out fab-1, hook_gone 0, and eif-1 is
 * gone afterwards.  The timings show the schedule happened as above.
 * Skipped (passes, says so) without the knob, i.e. on a kernel without
 * INVARIANTS.
 */
#define	HG_DELAY_MS	400
#define	HG_SYSCTL	"debug.ng_vpc.rcvdata_delay_us"

struct hg_arg {
	struct vpc_ctx	*c;
	const uint8_t	*f;
	size_t		len;
	double		t0, t1;		/* the send's start and end, us */
	int		rc;
};

static void *
hg_sender(void *a0)
{
	struct hg_arg *a = a0;

	a->t0 = now_us();
	a->rc = vpc_send(a->c, "p", a->f, a->len);
	a->t1 = now_us();
	return (NULL);
}

static int	hg_rmhook(int cs, const char *path, const char *hook);

/* The writer: its own control socket, which waits until it is applied. */
static void *
hg_writer(void *a0)
{
	struct hg_arg *a = a0;
	struct vpc_ctx w;

	w = *a->c;
	a->t0 = now_us();
	if (vpc_sockets(&w) != 0)
		a->rc = -1;
	else
		a->rc = hg_rmhook(w.cs, w.path, "fab-99");
	a->t1 = now_us();
	if (w.cs >= 0)
		close(w.cs);
	if (w.ds >= 0)
		close(w.ds);
	return (NULL);
}

static int
hg_delay(u_int us)
{

	return (sysctlbyname(HG_SYSCTL, NULL, NULL, &us, sizeof(us)));
}

/* NGM_RMHOOK of hook, sent to path; not waited for. */
static int
hg_rmhook(int cs, const char *path, const char *hook)
{
	struct ngm_rmhook rm;

	memset(&rm, 0, sizeof(rm));
	strlcpy(rm.ourhook, hook, sizeof(rm.ourhook));
	return (NgSendMsg(cs, path, NGM_GENERIC_COOKIE, NGM_RMHOOK, &rm,
	    sizeof(rm)) < 0 ? -1 : 0);
}

static void
hg_sleep_until(double t)
{
	double d;

	d = t - now_us();
	if (d > 0)
		usleep((useconds_t)d);
}

static int
hg_run(struct vpc_ctx *c, struct vpc_ctx *b2)
{
	uint8_t fp[100], fe[100], r[VPC_MAXFRAME];
	struct ng_vpc_stats s0, s1;
	struct hg_arg a, aw;
	char hook[NG_HOOKSIZ];
	pthread_t t, tw;
	const double d = HG_DELAY_MS * 1000.0;
	double t0, tb0, tb1, trm0, trm1;
	long long rx0, er0, ft0, rx, er, ft, gone;
	int hooks0, n, got_l = 0, got_f = 0, rc;

	if (pp_setup(c, 0, NULL) != 0)
		return (1);
	ASSERT_OK(vpc_unhook(c, "e"));
	ASSERT_OK(vpc_sockets(b2));
	ASSERT_SYS(NgSendAsciiMsg(b2->cs, ".:", "mkpeer { type=\"hub\" "
	    "ourhook=\"h\" peerhook=\"s\" }"));
	ASSERT_SYS(NgSendAsciiMsg(b2->cs, ".:h", "connect { path=\"%s\" "
	    "ourhook=\"v\" peerhook=\"eif-1\" }", c->path));
	(void)pp_ipv4(fp, sizeof(fp), pp_gw, pp_mac, PP_IP, PP_PEERIP);
	(void)pp_ipv4(fe, sizeof(fe), pp_mac, pp_eif, PP_PEERIP, PP_IP);
	/* Both paths work, undelayed. */
	ASSERT_OK(vpc_send(b2, "h", fe, sizeof(fe)));
	ASSERT_RECV(c, "f", r, &n);
	ASSERT_OK(vpc_get_stats(c, &s0));
	rx0 = pp_ctr(c, PC(port_rx_packets));
	er0 = pp_ctr(c, PC(eif_rx_packets));
	ft0 = pp_ctr(c, PC(fab_tx_packets));
	hooks0 = node_hooks(c);

	ASSERT_OK(hg_delay(HG_DELAY_MS * 1000));
	memset(&a, 0, sizeof(a));
	a.c = c;
	a.f = fp;
	a.len = sizeof(fp);
	t0 = now_us();
	aw = a;
	rc = 0;
	ASSERT_OK(pthread_create(&t, NULL, hg_sender, &a));
	hg_sleep_until(t0 + 100000);
	if (pthread_create(&tw, NULL, hg_writer, &aw) != 0) {
		(void)pthread_join(t, NULL);
		return (1);
	}
	hg_sleep_until(t0 + 200000);
	tb0 = now_us();
	if (vpc_send(b2, "h", fe, sizeof(fe)) != 0)
		rc = -1;
	tb1 = now_us();
	hg_sleep_until(t0 + 1.5 * d);
	trm0 = now_us();
	if (hg_rmhook(b2->cs, ".:h", "v") != 0)
		rc = -1;
	trm1 = now_us();
	(void)pthread_join(t, NULL);
	(void)pthread_join(tw, NULL);
	hg_sleep_until(t0 + 2 * d + 500000);
	ASSERT_OK(hg_delay(0));
	ASSERT_OK(rc);
	ASSERT_OK(a.rc);
	ASSERT_OK(aw.rc);

	while ((n = vpc_recv(c, hook, sizeof(hook), r, sizeof(r), 200)) > 0) {
		if (strcmp(hook, "l") == 0)
			got_l++;
		else if (strcmp(hook, "f") == 0)
			got_f++;
	}
	ASSERT_OK(vpc_get_stats(c, &s1));
	rx = pp_ctr(c, PC(port_rx_packets)) - rx0;
	er = pp_ctr(c, PC(eif_rx_packets)) - er0;
	ft = pp_ctr(c, PC(fab_tx_packets)) - ft0;
	gone = (long long)(s1.hook_gone - s0.hook_gone);
	printf("[A in rcvdata %.0f ms; the writer applied at +%.0f ms; "
	    "B's send %.2f ms (queued); the hub "
	    "dropped eif-1 at +%.0f ms in %.2f ms, B's spin from +%.0f to "
	    "+%.0f ms; B: eif_rx %+lld, fab_tx %+lld, out fab-1 %d, "
	    "hook_gone %+lld] ", (a.t1 - a.t0) / 1000, (aw.t1 - t0) / 1000,
	    (tb1 - tb0) / 1000,
	    (trm0 - t0) / 1000, (trm1 - trm0) / 1000, (a.t1 - t0) / 1000,
	    (a.t1 - t0 + d) / 1000, er, ft, got_f, gone);
	/* The schedule: A spun, B was queued, the removal fell in B's spin. */
	ASSERT_EQ(a.t1 - a.t0 >= 0.9 * d, 1);
	ASSERT_EQ(tb1 - tb0 < d / 4, 1);
	ASSERT_EQ(trm0 > a.t1 && trm1 < a.t1 + 0.9 * d, 1);
	/* A: through, once. */
	ASSERT_EQ(rx, 1);
	ASSERT_EQ(got_l, 1);
	/* B: counted exactly once; on 15.1 delivered, not hook_gone. */
	ASSERT_EQ(er + gone, 1);
	ASSERT_EQ(gone, 0);
	ASSERT_EQ(ft, 1);
	ASSERT_EQ(got_f, 1);
	ASSERT_EQ(s1.nomem - s0.nomem, 0);
	/* And the removal did happen, after B. */
	ASSERT_EQ(node_hooks(c), hooks0 - 1);
	return (0);
}

static int
test_hook_gone_window(struct vpc_ctx *c)
{
	struct vpc_ctx b2;
	size_t sz;
	u_int cur;
	int rc;

	sz = sizeof(cur);
	if (sysctlbyname(HG_SYSCTL, &cur, &sz, NULL, 0) < 0) {
		printf("[no %s: not a debug kernel; skipped] ", HG_SYSCTL);
		return (0);
	}
	b2 = *c;
	b2.cs = b2.ds = -1;
	rc = hg_run(c, &b2);
	/* The hub goes with b2's socket node, its last hook. */
	if (b2.cs >= 0)
		(void)NgSendAsciiMsg(b2.cs, ".:h", "shutdown");
	if (b2.cs >= 0)
		close(b2.cs);
	if (b2.ds >= 0)
		close(b2.ds);
	if (hg_delay(0) != 0) {
		printf("    FAIL: cannot reset %s (errno %d)\n", HG_SYSCTL,
		    errno);
		rc = 1;
	}
	return (rc);
}

/* ---- Overlay: ovl- and the underlay socket (spec 6.1, 6.3, 6.4) --- */

/*
 * The node's own UDP socket, which a commit binds to local:4789
 * (OV_LOCAL, an alias of lo0), and userland UDP sockets on aliases of
 * lo0: a receiver standing for the mapped VTEP, and senders that bind
 * any source address (IP_BINDANY), standing for peers, strangers, the
 * host itself and loopback.  The aliases are added once, if missing,
 * and removed at exit.
 *
 * Extra nodes, extra sockets, a second vpc node and the host changes a
 * case makes (routes, interfaces, PF) are recorded in ov and undone by
 * ov_cleanup() after the case, whether it passed or not.  No socket
 * hook is removed while anything sends on it (observed once to panic;
 * see disconnect_race).
 */
#define	OV_VPC		7
#define	OV_VNI		7
#define	OV_PORT		NG_VPC_VXLAN_PORT
#define	OV_LOCAL	IP4(198, 18, 0, 1)	/* the host's own address */
#define	OV_PEER		IP4(198, 18, 0, 2)	/* a peer with a binding */
#define	OV_STRANGER	IP4(198, 18, 0, 3)	/* not a peer */
#define	OV_PEER2	IP4(198, 18, 0, 4)	/* a peer without bindings */
#define	OV_LOCAL2	IP4(198, 18, 0, 5)	/* another own address */
#define	OV_VTEP		IP4(198, 18, 0, 9)	/* the mapped VTEP */
#define	OV_ABSENT	IP4(203, 0, 113, 77)	/* on no interface */
#define	OV_HERE		PP_IP			/* 10.20.1.11, local guest */
#define	OV_THERE	PP_PEERIP		/* 10.20.2.5, behind OV_PEER */

static const char *const ov_aliases[] = {
	"198.18.0.1", "198.18.0.2", "198.18.0.3", "198.18.0.4", "198.18.0.5",
	"198.18.0.9",
};
/* mk_vpc(): the gateway, and VPC 7's and 8's overlay eiface MACs. */
static const uint8_t ov_gw[6] = { 0x02, 0x00, 0x0a, 0x14, 0x01, 0x01 };
static const uint8_t ov_ovl[6] = { 0x02, 0x00, 0x00, 0xfd, 0x00, 0x07 };
static const uint8_t ov_ovl8[6] = { 0x02, 0x00, 0x00, 0xfd, 0x00, 0x08 };
/* A remote guest, and what the remote router put as destination. */
static const uint8_t ov_rmac[6] = { 0x02, 0x00, 0x14, 0x02, 0x00, 0x05 };
static const uint8_t ov_rdst[6] = { 0x02, 0x00, 0x99, 0x99, 0x99, 0x99 };

#define	VC(n)	NG_VPC_VC_##n

static struct {
	int		fd[8];
	int		nfd;
	char		node[8][NG_PATHSIZ];
	int		nnode;
	struct vpc_ctx	c2;
	int		c2_up;
	int		added[nitems(ov_aliases)];
	int		net_up;
	char		jail[32];	/* a VNET jail, or "" */
	char		eif[NG_NODESIZ]; /* an eiface node's name, or "" */
	char		ifn[IFNAMSIZ];	/* its ifnet, or "" */
	pid_t		lpid;		/* a listener in the jail, or 0 */
	char		undo[8][160];	/* shell commands, run last first */
	int		nundo;
} ov;


static int
ov_fd(int fd)
{

	if (fd >= 0 && ov.nfd < (int)nitems(ov.fd))
		ov.fd[ov.nfd++] = fd;
	return (fd);
}

/* Remove node path after the case. */
static void
ov_node(const char *fmt, ...) __printflike(1, 2);
static void
ov_node(const char *fmt, ...)
{
	va_list ap;

	if (ov.nnode >= (int)nitems(ov.node))
		return;
	va_start(ap, fmt);
	vsnprintf(ov.node[ov.nnode++], NG_PATHSIZ, fmt, ap);
	va_end(ap);
}

/* Run the shell command fmt: 0 if it exited 0, else -1. */
static int
ov_sh(const char *fmt, ...) __printflike(1, 2);
static int
ov_sh(const char *fmt, ...)
{
	char cmd[256];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(cmd, sizeof(cmd), fmt, ap);
	va_end(ap);
	return (system(cmd) == 0 ? 0 : -1);
}

/* Run the shell command fmt at cleanup, after the jail is down. */
static void
ov_undo(const char *fmt, ...) __printflike(1, 2);
static void
ov_undo(const char *fmt, ...)
{
	va_list ap;

	if (ov.nundo >= (int)nitems(ov.undo)) {
		printf("    ov_undo: no room for %s\n", fmt);
		return;
	}
	va_start(ap, fmt);
	vsnprintf(ov.undo[ov.nundo++], sizeof(ov.undo[0]), fmt, ap);
	va_end(ap);
}

/* Run cmd every 100 ms until it exits 0, at most 30 s: 0, or -1. */
static int
ov_sh_wait(const char *cmd)
{
	int i;

	for (i = 0; i < 300; i++) {
		if (system(cmd) == 0)
			return (0);
		usleep(100000);
	}
	return (-1);
}

/*
 * The jail and eiface of a case, in the teardown order of ADR-01: the
 * listener stopped, the ifnet home in prison0, the jail removed and
 * gone, and only then the eiface's node.  If the ifnet or the jail does
 * not go within 30 s, Netgraph is left as it is, for a person to see:
 * the run stops here, before vpc_teardown() would shut down the
 * eiface's peer.
 */
static void
ov_jail_down(void)
{
	char cmd[128];

	if (ov.lpid > 0) {
		(void)kill(ov.lpid, SIGKILL);
		(void)waitpid(ov.lpid, NULL, 0);
		ov.lpid = 0;
	}
	if (ov.jail[0] != '\0') {
		snprintf(cmd, sizeof(cmd), "ifconfig %s > /dev/null 2>&1",
		    ov.ifn);
		if (ov.ifn[0] != '\0' && system(cmd) != 0) {
			(void)ov_sh("ifconfig %s -vnet %s > /dev/null 2>&1",
			    ov.ifn, ov.jail);
			if (ov_sh_wait(cmd) != 0) {
				printf("    cleanup: %s not home from %s in "
				    "30 s; jail and Netgraph left as they "
				    "are\n", ov.ifn, ov.jail);
				exit(1);
			}
		}
		(void)ov_sh("jail -r %s > /dev/null 2>&1", ov.jail);
		snprintf(cmd, sizeof(cmd), "! jls -d -j %s > /dev/null 2>&1",
		    ov.jail);
		if (ov_sh_wait(cmd) != 0) {
			printf("    cleanup: %s still there after 30 s; "
			    "Netgraph left as it is\n", ov.jail);
			exit(1);
		}
		ov.jail[0] = '\0';
	}
	if (ov.eif[0] != '\0')
		(void)ov_sh("ngctl shutdown %s: > /dev/null 2>&1", ov.eif);
	ov.eif[0] = ov.ifn[0] = '\0';
}

static void
ov_cleanup(struct vpc_ctx *c)
{
	int i;

	ov_jail_down();
	for (i = ov.nundo - 1; i >= 0; i--)
		(void)system(ov.undo[i]);
	for (i = ov.nnode - 1; i >= 0; i--)
		if (c->cs >= 0)
			(void)NgSendAsciiMsg(c->cs, ov.node[i], "shutdown");
	for (i = 0; i < ov.nfd; i++)
		close(ov.fd[i]);
	if (ov.c2_up)
		vpc_teardown(&ov.c2);
	ov.nfd = ov.nnode = ov.c2_up = ov.nundo = 0;
}

static int
ov_has_addr(const char *a)
{
	struct ifaddrs *ifa, *p;
	struct in_addr in;
	int found = 0;

	if (inet_pton(AF_INET, a, &in) != 1 || getifaddrs(&ifa) < 0)
		return (-1);
	for (p = ifa; p != NULL && !found; p = p->ifa_next)
		if (p->ifa_addr != NULL && p->ifa_addr->sa_family == AF_INET &&
		    ((struct sockaddr_in *)(void *)p->ifa_addr)->sin_addr.s_addr
		    == in.s_addr)
			found = 1;
	freeifaddrs(ifa);
	return (found);
}

static void
ov_net_down(void)
{
	char cmd[128];
	size_t i;

	for (i = 0; i < nitems(ov_aliases); i++) {
		if (!ov.added[i])
			continue;
		snprintf(cmd, sizeof(cmd), "ifconfig lo0 inet %s -alias",
		    ov_aliases[i]);
		(void)system(cmd);
	}
}

static int
ov_net_up(void)
{
	char cmd[128];
	size_t i;
	int h;

	if (ov.net_up)
		return (0);
	for (i = 0; i < nitems(ov_aliases); i++) {
		if ((h = ov_has_addr(ov_aliases[i])) < 0)
			return (-1);
		if (h)
			continue;
		snprintf(cmd, sizeof(cmd), "ifconfig lo0 inet %s/32 alias",
		    ov_aliases[i]);
		if (system(cmd) != 0)
			return (-1);
		ov.added[i] = 1;
	}
	ov.net_up = 1;
	(void)atexit(ov_net_down);
	return (0);
}

static void
ov_sin(struct sockaddr_in *s, uint32_t addr, uint16_t port)
{

	memset(s, 0, sizeof(*s));
	s->sin_len = sizeof(*s);
	s->sin_family = AF_INET;
	s->sin_port = htons(port);
	s->sin_addr.s_addr = addr;
}

/* The UDP receiver at addr:4789. */
static int
ov_rx_open(uint32_t addr)
{
	struct sockaddr_in sin;
	int fd;

	fd = ov_fd(socket(AF_INET, SOCK_DGRAM, 0));
	if (fd < 0)
		return (-1);
	ov_sin(&sin, addr, OV_PORT);
	if (bind(fd, (struct sockaddr *)&sin, sizeof(sin)) < 0)
		return (-1);
	return (fd);
}

/* A datagram within ms: its length, 0 if none came, -1 on error. */
static ssize_t
ov_rx_recv(int fd, void *buf, size_t len, int ms, struct sockaddr_in *from)
{
	struct pollfd pfd = { .fd = fd, .events = POLLIN };
	socklen_t fl = sizeof(*from);
	int n;

	n = poll(&pfd, 1, ms);
	if (n <= 0)
		return (n);
	return (recvfrom(fd, buf, len, 0, (struct sockaddr *)from, &fl));
}

/* One datagram to the underlay socket (OV_LOCAL:4789), from src:sport. */
static int
ov_udp_send(uint32_t src, uint16_t sport, const void *p, size_t len)
{
	struct sockaddr_in sin;
	int fd, on = 1, rc = -1;

	if ((fd = socket(AF_INET, SOCK_DGRAM, 0)) < 0)
		return (-1);
	ov_sin(&sin, src, sport);
	if (setsockopt(fd, IPPROTO_IP, IP_BINDANY, &on, sizeof(on)) < 0 ||
	    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on)) < 0 ||
	    bind(fd, (struct sockaddr *)&sin, sizeof(sin)) < 0)
		goto out;
	ov_sin(&sin, OV_LOCAL, OV_PORT);
	if (sendto(fd, p, len, 0, (struct sockaddr *)&sin, sizeof(sin)) !=
	    (ssize_t)len)
		goto out;
	rc = 0;
out:
	close(fd);
	return (rc);
}

/* A VXLAN datagram: the 8-byte header (flags, VNI), then inner. */
static size_t
ov_vxlan(uint8_t *b, uint8_t flags, uint32_t vni, const uint8_t *inner,
    size_t ilen)
{

	b[0] = flags;
	b[1] = b[2] = b[3] = 0;
	be32enc(b + 4, vni << 8);
	memcpy(b + 8, inner, ilen);
	return (8 + ilen);
}

/* A received inner frame from the remote guest at src to OV_HERE. */
static size_t
ov_rx_inner(uint8_t *b, size_t len, uint32_t src)
{

	return (pp_ipv4(b, len, ov_rdst, ov_rmac, src, OV_HERE));
}

/*
 * VPC 7 (VNI 7) with the host's address, peers OV_PEER and OV_PEER2,
 * one mapping (7, OV_THERE) -> OV_VTEP and one binding (OV_PEER, 7,
 * OV_THERE); ovl-7 on "o".  The commit binds the underlay socket to
 * OV_LOCAL:4789.
 */
#define	OV_NOLOCAL	0x01	/* local 0: no underlay socket */
#define	OV_NOO		0x02	/* ovl-7 unconnected */
#define	OV_VPC8		0x04	/* VPC 8, VNI 8, ovl-8 on "o8" */
#define	OV_BIND8	0x08	/* and the binding (OV_PEER, 8, OV_THERE) */

static int
ov_setup(struct vpc_ctx *c, int flags)
{
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_bind bd[2];
	struct ng_vpc_map mp;
	uint32_t peers[2] = { OV_PEER, OV_PEER2 };

	ASSERT_OK(ov_net_up());
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(set_vpc(c, b.tx_id, OV_VPC, OV_VNI));
	if ((flags & OV_VPC8) != 0)
		ASSERT_OK(set_vpc(c, b.tx_id, 8, 8));
	if ((flags & OV_NOLOCAL) == 0)
		ASSERT_OK(set_local(c, b.tx_id, OV_LOCAL));
	ASSERT_OK(set_peers(c, b.tx_id, peers, 2));
	memset(&mp, 0, sizeof(mp));
	mp.vpc_id = OV_VPC;
	mp.dst = OV_THERE;
	mp.vtep = OV_VTEP;
	ASSERT_OK(tx_maps(c, NGM_VPC_TX_ADDMAP, b.tx_id, &mp, 1));
	memset(bd, 0, sizeof(bd));
	bd[0].outer_src = bd[1].outer_src = OV_PEER;
	bd[0].inner_src = bd[1].inner_src = OV_THERE;
	bd[0].vni = OV_VNI;
	bd[1].vni = 8;
	ASSERT_OK(tx_binds(c, NGM_VPC_TX_ADDBIND, b.tx_id, bd,
	    (flags & OV_BIND8) != 0 ? 2 : 1));
	ASSERT_OK(tx_commit(c, b.tx_id, 0, 0, NULL));
	if ((flags & OV_NOO) == 0)
		ASSERT_OK(vpc_hook(c, "o", "ovl-7"));
	if ((flags & OV_VPC8) != 0)
		ASSERT_OK(vpc_hook(c, "o8", "ovl-8"));
	return (0);
}

/* The counters of VPC vpc, from the paged GET_VPC_STATS. */
static int
vpc_stats_of(struct vpc_ctx *c, uint32_t vpc, struct ng_vpc_vpc_stats *out)
{
	union vpc_rawbuf *u;
	struct ng_vpc_vpc_stats_resp *r;
	struct ng_vpc_page_req q;
	uint32_t i;
	size_t n;

	u = malloc(sizeof(*u));
	if (u == NULL)
		return (-1);
	memset(&q, 0, sizeof(q));
	for (;;) {
		if (raw_call(c, NGM_VPC_GET_VPC_STATS, &q, sizeof(q), u,
		    &n) < 0)
			break;
		r = (struct ng_vpc_vpc_stats_resp *)(void *)u->m.data;
		for (i = 0; i < r->returned; i++) {
			if (r->entries[i].vpc_id == vpc) {
				*out = r->entries[i];
				free(u);
				return (0);
			}
		}
		if (r->returned == 0 || r->next_index >= r->total) {
			errno = ENOENT;
			break;
		}
		q.start_index = r->next_index;
	}
	free(u);
	return (-1);
}

/* VPC counter idx (enum ng_vpc_vpc_counter) of vpc. */
static long long
ov_vctr(struct vpc_ctx *c, uint32_t vpc, int idx)
{
	struct ng_vpc_vpc_stats vs;
	uint64_t v;

	if (vpc_stats_of(c, vpc, &vs) != 0)
		return (-1);
	memcpy(&v, (const char *)&vs +
	    offsetof(struct ng_vpc_vpc_stats, ovl_rx_packets) +
	    (size_t)idx * sizeof(v), sizeof(v));
	return ((long long)v);
}

/* The node counters the receive path counts drops in. */
#define	OV_RX_DROPS(s)							\
	((s).peer_unknown + (s).not_vxlan + (s).unknown_vni +		\
	 (s).binding_miss)

/* Nothing reaches the VTEP receiver fd within ms. */
#define	ASSERT_NO_DGRAM(fd, ms) do {					\
	struct sockaddr_in nf_;						\
	uint8_t nd_[VPC_MAXFRAME];					\
	ssize_t nn_;							\
									\
	nn_ = ov_rx_recv((fd), nd_, sizeof(nd_), (ms), &nf_);		\
	if (nn_ != 0) {							\
		printf("    FAIL %s:%d: %zd bytes reached the VTEP\n",	\
		    __FILE__, __LINE__, nn_);				\
		return (1);						\
	}								\
} while (0)

/*
 * A bpf(4) reader on lo0 (DLT_NULL), in immediate mode: it sees each
 * datagram looped there once, with the IPv4 header as ip_output() sent
 * it.  *blen is the buffer size every read must use.
 */
static int
ov_bpf_open(u_int *blen)
{
	struct ifreq ifr;
	u_int on = 1;
	int fd;

	if ((fd = ov_fd(open("/dev/bpf", O_RDONLY))) < 0)
		return (-1);
	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, "lo0", sizeof(ifr.ifr_name));
	if (ioctl(fd, BIOCSETIF, &ifr) < 0 ||
	    ioctl(fd, BIOCIMMEDIATE, &on) < 0 ||
	    ioctl(fd, BIOCGBLEN, blen) < 0)
		return (-1);
	return (fd);
}

/*
 * The outer IPv4 and UDP headers of the first UDP datagram src -> dst
 * to port 4789 that fd sees within ms, into hdr: 0, or -1 if none came.
 */
static int
ov_bpf_outer(int fd, u_int blen, uint32_t src, uint32_t dst, int ms,
    uint8_t hdr[28])
{
	struct pollfd pfd = { .fd = fd, .events = POLLIN };
	const struct bpf_hdr *bh;
	const uint8_t *p, *ip;
	uint8_t *buf;
	uint32_t a;
	ssize_t n;
	int found = -1, waited;

	if ((buf = malloc(blen)) == NULL)
		return (-1);
	for (waited = 0; found != 0 && waited < ms; waited += 10) {
		if (poll(&pfd, 1, 10) <= 0)
			continue;
		if ((n = read(fd, buf, blen)) <= 0)
			break;
		for (p = buf; found != 0 && p < buf + n;
		    p += BPF_WORDALIGN(bh->bh_hdrlen + bh->bh_caplen)) {
			bh = (const struct bpf_hdr *)(const void *)p;
			ip = p + bh->bh_hdrlen + 4;	/* past DLT_NULL */
			if (bh->bh_caplen < 4 + 28 || (ip[0] >> 4) != 4 ||
			    ip[9] != IPPROTO_UDP || (ip[0] & 0x0f) != 5)
				continue;
			memcpy(&a, ip + 12, 4);
			if (a != src)
				continue;
			memcpy(&a, ip + 16, 4);
			if (a != dst || be16dec(ip + 22) != OV_PORT)
				continue;
			memcpy(hdr, ip, 28);
			found = 0;
		}
	}
	free(buf);
	return (found);
}

/* net.inet.ip.ttl, the TTL ip_output() gives what the node sends. */
static int
ov_ip_ttl(void)
{
	size_t sz;
	int ttl;

	sz = sizeof(ttl);
	if (sysctlbyname("net.inet.ip.ttl", &ttl, &sz, NULL, 0) < 0)
		return (-1);
	return (ttl);
}

/*
 * A frame on ovl-7 to a mapped destination leaves as one datagram from
 * local:4789 to the VTEP's port 4789: VXLAN (I flag, VNI 7) and the
 * frame unchanged.  Its outer IPv4 header, read with bpf on lo0, has
 * DF set, the host's default TTL, and no UDP checksum.
 */
static int
test_ovl_send_encap(struct vpc_ctx *c)
{
	uint8_t f[VPC_MAXFRAME], r[VPC_MAXFRAME], h[28];
	struct ng_vpc_stats s0, s1;
	struct sockaddr_in from;
	size_t len;
	ssize_t n;
	u_int blen;
	int bfd, fd, ttl;

	if (ov_setup(c, 0) != 0)
		return (1);
	ASSERT_SYS(fd = ov_rx_open(OV_VTEP));
	ASSERT_SYS(bfd = ov_bpf_open(&blen));
	ASSERT_SYS(ttl = ov_ip_ttl());
	ASSERT_OK(vpc_get_stats(c, &s0));
	len = pp_ipv4(f, 100, ov_gw, ov_ovl, OV_HERE, OV_THERE);
	ASSERT_OK(vpc_send(c, "o", f, len));
	n = ov_rx_recv(fd, r, sizeof(r), 1000, &from);
	ASSERT_EQ(n, 8 + len);
	/* VXLAN: I flag, VNI 7, reserved bits 0; the frame unchanged. */
	ASSERT_EQ(be32dec(r), 0x08000000);
	ASSERT_EQ(be32dec(r + 4), OV_VNI << 8);
	ASSERT_EQ(memcmp(r + 8, f, len), 0);
	/* From the generation's local and port 4789. */
	ASSERT_EQ(from.sin_addr.s_addr, OV_LOCAL);
	ASSERT_EQ(ntohs(from.sin_port), OV_PORT);
	/* The outer headers as sent. */
	ASSERT_OK(ov_bpf_outer(bfd, blen, OV_LOCAL, OV_VTEP, 1000, h));
	printf("[ttl %d, off 0x%04x] ", h[8], be16dec(h + 6));
	ASSERT_EQ(h[0], 0x45);
	ASSERT_EQ(be16dec(h + 2), 28 + 8 + len);
	ASSERT_EQ(be16dec(h + 6) & IP_DF, IP_DF);
	ASSERT_EQ(be16dec(h + 6) & (IP_MF | IP_OFFMASK), 0);
	ASSERT_EQ(h[8], ttl);
	ASSERT_EQ(be16dec(h + 20), OV_PORT);
	ASSERT_EQ(be16dec(h + 24), 8 + 8 + len);
	ASSERT_EQ(be16dec(h + 26), 0);
	ASSERT_NONE(c, 100);
	ASSERT_OK(vpc_get_stats(c, &s1));
	ASSERT_EQ(s1.underlay_tx_packets - s0.underlay_tx_packets, 1);
	ASSERT_EQ(s1.underlay_tx_bytes - s0.underlay_tx_bytes, 8 + len);
	ASSERT_EQ(s1.tx_error - s0.tx_error, 0);
	ASSERT_EQ(ov_vctr(c, OV_VPC, VC(ovl_rx_packets)), 1);
	ASSERT_EQ(ov_vctr(c, OV_VPC, VC(ovl_rx_bytes)), len);
	return (0);
}

static int
test_ovl_map_miss(struct vpc_ctx *c)
{
	uint8_t f[VPC_MAXFRAME];
	struct ng_vpc_stats s0, s1;
	size_t len;
	int fd;

	if (ov_setup(c, 0) != 0)
		return (1);
	ASSERT_SYS(fd = ov_rx_open(OV_VTEP));
	ASSERT_OK(vpc_get_stats(c, &s0));
	len = pp_ipv4(f, 100, ov_gw, ov_ovl, OV_HERE, IP4(10, 20, 2, 6));
	ASSERT_OK(vpc_send(c, "o", f, len));
	ASSERT_NO_DGRAM(fd, 300);
	ASSERT_NONE(c, 50);
	ASSERT_OK(vpc_get_stats(c, &s1));
	ASSERT_EQ(ov_vctr(c, OV_VPC, VC(map_miss)), 1);
	ASSERT_EQ(s1.underlay_tx_packets - s0.underlay_tx_packets, 0);
	return (0);
}

static int
test_ovl_oversize(struct vpc_ctx *c)
{
	uint8_t f[VPC_MAXFRAME], r[VPC_MAXFRAME];
	struct sockaddr_in from;
	size_t len;
	int fd;

	if (ov_setup(c, 0) != 0)
		return (1);
	ASSERT_SYS(fd = ov_rx_open(OV_VTEP));
	/* Total length 1391 > inner_mtu 1390: dropped, never fragmented. */
	len = pp_ipv4(f, 14 + 1391, ov_gw, ov_ovl, OV_HERE, OV_THERE);
	ASSERT_OK(vpc_send(c, "o", f, len));
	ASSERT_NO_DGRAM(fd, 300);
	ASSERT_EQ(ov_vctr(c, OV_VPC, VC(oversize)), 1);
	/* Exactly 1390 passes. */
	len = pp_ipv4(f, 14 + 1390, ov_gw, ov_ovl, OV_HERE, OV_THERE);
	ASSERT_OK(vpc_send(c, "o", f, len));
	ASSERT_EQ(ov_rx_recv(fd, r, sizeof(r), 1000, &from), 8 + len);
	ASSERT_EQ(memcmp(r + 8, f, len), 0);
	/* A short datagram padded past the MTU is no smaller on the wire. */
	len = pp_ipv4(f, 14 + 1391, ov_gw, ov_ovl, OV_HERE, OV_THERE);
	be16enc(f + 16, 100);
	ASSERT_OK(vpc_send(c, "o", f, len));
	ASSERT_NO_DGRAM(fd, 300);
	ASSERT_EQ(ov_vctr(c, OV_VPC, VC(oversize)), 2);
	ASSERT_EQ(ov_vctr(c, OV_VPC, VC(map_miss)), 0);
	return (0);
}

/* VPC 7's second destination, unmapped by ov_setup(): mapped to vtep. */
#define	OV_THERE2	IP4(10, 20, 2, 6)

static int
ov_map2(struct vpc_ctx *c, uint32_t vtep)
{
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_map mp;

	ASSERT_OK(tx_begin(c, 0, 0, &b));
	memset(&mp, 0, sizeof(mp));
	mp.vpc_id = OV_VPC;
	mp.dst = OV_THERE2;
	mp.vtep = vtep;
	ASSERT_OK(tx_maps(c, NGM_VPC_TX_ADDMAP, b.tx_id, &mp, 1));
	ASSERT_OK(tx_commit(c, b.tx_id, b.active_generation, 0, NULL));
	return (0);
}

/*
 * A send the host refuses: VPC 7's OV_THERE2 is mapped to 192.0.2.99,
 * which a reject route makes unreachable.  ip_output() fails
 * (EHOSTUNREACH): tx_error, and nothing counted as sent.
 */
static int
test_ovl_tx_error_unreachable(struct vpc_ctx *c)
{
	uint8_t f[VPC_MAXFRAME];
	struct ng_vpc_stats s0, s1;
	size_t len;

	if (ov_setup(c, 0) != 0)
		return (1);
	ASSERT_OK(ov_map2(c, IP4(192, 0, 2, 99)));
	ov_undo("route -q delete -host 192.0.2.99 > /dev/null 2>&1");
	ASSERT_OK(ov_sh("route -q add -host 192.0.2.99 127.0.0.1 -reject"));
	ASSERT_OK(vpc_get_stats(c, &s0));
	len = pp_ipv4(f, 100, ov_gw, ov_ovl, OV_HERE, OV_THERE2);
	ASSERT_OK(vpc_send(c, "o", f, len));
	ASSERT_NONE(c, 300);
	ASSERT_OK(vpc_get_stats(c, &s1));
	ASSERT_EQ(s1.tx_error - s0.tx_error, 1);
	ASSERT_EQ(s1.underlay_tx_packets - s0.underlay_tx_packets, 0);
	ASSERT_EQ(s1.underlay_tx_bytes - s0.underlay_tx_bytes, 0);
	ASSERT_EQ(s1.no_underlay - s0.no_underlay, 0);
	ASSERT_EQ(s1.nomem - s0.nomem, 0);
	ASSERT_EQ(ov_vctr(c, OV_VPC, VC(ovl_rx_packets)), 1);
	return (0);
}

/*
 * DF: a datagram longer than its route's MTU is refused, never
 * fragmented.  A full frame (inner IPv4 of the default inner MTU, 1390)
 * is a 1440-byte datagram.  The route to a lo0 alias is the alias's own
 * and refuses -mtu (EEXIST on add, EINVAL on change), so the VTEP,
 * 198.18.0.10, lives on a cloned loopback whose MTU its route follows:
 * 1420, then 1440.
 */
static int
test_ovl_df_not_fragmented(struct vpc_ctx *c)
{
	uint8_t f[VPC_MAXFRAME], r[VPC_MAXFRAME];
	struct ng_vpc_stats s0, s1;
	struct sockaddr_in from;
	char lo[IFNAMSIZ], *nl;
	size_t len;
	FILE *p;
	int fd;

	if (ov_setup(c, 0) != 0)
		return (1);
	ASSERT_OK(ov_map2(c, IP4(198, 18, 0, 10)));
	ASSERT_EQ((p = popen("ifconfig lo create", "r")) != NULL, 1);
	if (fgets(lo, sizeof(lo), p) == NULL)
		lo[0] = '\0';
	ASSERT_EQ(pclose(p), 0);
	if ((nl = strchr(lo, '\n')) != NULL)
		*nl = '\0';
	ASSERT_EQ(strncmp(lo, "lo", 2), 0);
	ov_undo("ifconfig %s destroy", lo);
	ASSERT_OK(ov_sh("ifconfig %s inet 198.18.0.10/32 mtu 1420 up", lo));
	ASSERT_SYS(fd = ov_rx_open(IP4(198, 18, 0, 10)));
	len = pp_ipv4(f, 14 + 1390, ov_gw, ov_ovl, OV_HERE, OV_THERE2);

	ASSERT_OK(vpc_get_stats(c, &s0));
	ASSERT_OK(vpc_send(c, "o", f, len));
	ASSERT_NO_DGRAM(fd, 300);
	ASSERT_OK(vpc_get_stats(c, &s1));
	ASSERT_EQ(s1.tx_error - s0.tx_error, 1);
	ASSERT_EQ(s1.underlay_tx_packets - s0.underlay_tx_packets, 0);
	ASSERT_EQ(ov_vctr(c, OV_VPC, VC(oversize)), 0);

	ASSERT_OK(ov_sh("ifconfig %s mtu 1440", lo));
	ASSERT_OK(vpc_send(c, "o", f, len));
	ASSERT_EQ(ov_rx_recv(fd, r, sizeof(r), 1000, &from), 8 + len);
	ASSERT_EQ(memcmp(r + 8, f, len), 0);
	ASSERT_NO_DGRAM(fd, 100);
	ASSERT_OK(vpc_get_stats(c, &s1));
	ASSERT_EQ(s1.tx_error - s0.tx_error, 1);
	ASSERT_EQ(s1.underlay_tx_packets - s0.underlay_tx_packets, 1);
	ASSERT_EQ(s1.underlay_tx_bytes - s0.underlay_tx_bytes, 8 + len);
	return (0);
}

/* The router's ARP on ovl-: any target answered with the gateway MAC. */
static int
test_ovl_arp_any(struct vpc_ctx *c)
{
	const uint32_t tpa[2] = { PP_PEERIP, IP4(10, 20, 77, 7) };
	uint8_t f[VPC_MAXFRAME], r[VPC_MAXFRAME];
	struct ng_vpc_stats s0, s1;
	uint32_t rtr = IP4(10, 20, 1, 1), v;
	size_t i;
	int fd, n;

	if (ov_setup(c, 0) != 0)
		return (1);
	ASSERT_SYS(fd = ov_rx_open(OV_VTEP));
	ASSERT_OK(vpc_get_stats(c, &s0));
	for (i = 0; i < nitems(tpa); i++) {
		(void)pp_arp(f, pp_bcast, ov_ovl, 1, ov_ovl, rtr, pp_zero,
		    tpa[i]);
		ASSERT_OK(vpc_send(c, "o", f, 60));
		ASSERT_RECV(c, "o", r, &n);
		ASSERT_EQ(n, 60);
		ASSERT_EQ(memcmp(r, ov_ovl, 6), 0);		/* to sha */
		ASSERT_EQ(memcmp(r + 6, ov_gw, 6), 0);
		ASSERT_EQ(be16dec(r + 12), ETHERTYPE_ARP);
		ASSERT_EQ(be16dec(r + 20), 2);
		ASSERT_EQ(memcmp(r + 22, ov_gw, 6), 0);	/* sha */
		memcpy(&v, r + 28, 4);
		ASSERT_EQ(v, tpa[i]);				/* spa */
		ASSERT_EQ(memcmp(r + 32, ov_ovl, 6), 0);	/* tha */
		memcpy(&v, r + 38, 4);
		ASSERT_EQ(v, rtr);				/* tpa */
	}
	/* The router's own gratuitous ARP is never answered. */
	(void)pp_arp(f, pp_bcast, ov_ovl, 1, ov_ovl, rtr, pp_zero, rtr);
	ASSERT_OK(vpc_send(c, "o", f, 60));
	ASSERT_NONE(c, 300);
	ASSERT_NO_DGRAM(fd, 50);
	ASSERT_OK(vpc_get_stats(c, &s1));
	ASSERT_EQ(ov_vctr(c, OV_VPC, VC(vpc_arp_answered)), 2);
	ASSERT_EQ(ov_vctr(c, OV_VPC, VC(vpc_arp_self_unanswered)), 1);
	ASSERT_EQ(ov_vctr(c, OV_VPC, VC(ovl_tx_packets)), 2);
	ASSERT_EQ(s1.underlay_tx_packets - s0.underlay_tx_packets, 0);
	return (0);
}

static int
test_rx_ok(struct vpc_ctx *c)
{
	uint8_t in[VPC_MAXFRAME], d[VPC_MAXFRAME], r[VPC_MAXFRAME];
	struct ng_vpc_stats s0, s1;
	size_t ilen, dlen;
	int n;

	if (ov_setup(c, OV_VPC8 | OV_BIND8) != 0)
		return (1);
	ASSERT_OK(vpc_get_stats(c, &s0));
	ilen = ov_rx_inner(in, 120, OV_THERE);
	dlen = ov_vxlan(d, 0x08, OV_VNI, in, ilen);
	ASSERT_OK(ov_udp_send(OV_PEER, 0, d, dlen));
	ASSERT_RECV(c, "o", r, &n);
	ASSERT_EQ(n, ilen);
	ASSERT_EQ(memcmp(r, ov_ovl, 6), 0);
	ASSERT_EQ(memcmp(r + 6, ov_gw, 6), 0);
	ASSERT_EQ(memcmp(r + 12, in + 12, ilen - 12), 0);
	/* Any outer source port: it plays no part (spec section 6.1). */
	ASSERT_OK(ov_udp_send(OV_PEER, OV_PORT, d, dlen));
	ASSERT_RECV(c, "o", r, &n);
	ASSERT_EQ(n, ilen);
	/* Reserved flag bits are ignored. */
	d[0] = 0xff;
	ASSERT_OK(ov_udp_send(OV_PEER, 0, d, dlen));
	ASSERT_RECV(c, "o", r, &n);
	/* VNI 8 leaves by VPC 8's hook, with VPC 8's MAC. */
	dlen = ov_vxlan(d, 0x08, 8, in, ilen);
	ASSERT_OK(ov_udp_send(OV_PEER, 0, d, dlen));
	ASSERT_RECV(c, "o8", r, &n);
	ASSERT_EQ(n, ilen);
	ASSERT_EQ(memcmp(r, ov_ovl8, 6), 0);
	ASSERT_EQ(memcmp(r + 6, ov_gw, 6), 0);
	ASSERT_NONE(c, 100);
	ASSERT_OK(vpc_get_stats(c, &s1));
	ASSERT_EQ(s1.underlay_rx_packets - s0.underlay_rx_packets, 4);
	ASSERT_EQ(OV_RX_DROPS(s1) - OV_RX_DROPS(s0), 0);
	ASSERT_EQ(ov_vctr(c, OV_VPC, VC(ovl_tx_packets)), 3);
	ASSERT_EQ(ov_vctr(c, OV_VPC, VC(ovl_tx_bytes)), 3 * ilen);
	ASSERT_EQ(ov_vctr(c, 8, VC(ovl_tx_packets)), 1);
	return (0);
}

/*
 * One datagram from src:sport, dropped: nothing delivered, and the
 * node counter at offset off moves by exactly one.
 */
static int
ov_rx_dropped(struct vpc_ctx *c, uint32_t src, uint16_t sport,
    const uint8_t *d, size_t dlen, size_t off)
{
	struct ng_vpc_stats s0, s1;
	uint64_t a, b;

	ASSERT_OK(vpc_get_stats(c, &s0));
	ASSERT_OK(ov_udp_send(src, sport, d, dlen));
	ASSERT_NONE(c, 300);
	ASSERT_OK(vpc_get_stats(c, &s1));
	memcpy(&a, (const char *)&s0 + off, sizeof(a));
	memcpy(&b, (const char *)&s1 + off, sizeof(b));
	ASSERT_EQ(b - a, 1);
	ASSERT_EQ(OV_RX_DROPS(s1) - OV_RX_DROPS(s0), 1);
	ASSERT_EQ(s1.underlay_rx_packets - s0.underlay_rx_packets, 1);
	return (0);
}

#define	NCO(n)	offsetof(struct ng_vpc_stats, n)

static int
test_rx_peer_unknown(struct vpc_ctx *c)
{
	uint8_t in[VPC_MAXFRAME], d[VPC_MAXFRAME];
	size_t dlen;

	if (ov_setup(c, 0) != 0)
		return (1);
	dlen = ov_vxlan(d, 0x08, OV_VNI, in, ov_rx_inner(in, 100, OV_THERE));
	/* A stranger, from any port, 4789 included. */
	if (ov_rx_dropped(c, OV_STRANGER, 0, d, dlen, NCO(peer_unknown)) ||
	    ov_rx_dropped(c, OV_STRANGER, OV_PORT, d, dlen,
	    NCO(peer_unknown)))
		return (1);
	return (0);
}

static int
test_rx_unknown_vni(struct vpc_ctx *c)
{
	uint8_t in[VPC_MAXFRAME], d[VPC_MAXFRAME];
	size_t dlen;

	if (ov_setup(c, 0) != 0)
		return (1);
	dlen = ov_vxlan(d, 0x08, 8, in, ov_rx_inner(in, 100, OV_THERE));
	return (ov_rx_dropped(c, OV_PEER, 0, d, dlen, NCO(unknown_vni)));
}

static int
test_rx_not_vxlan(struct vpc_ctx *c)
{
	uint8_t in[VPC_MAXFRAME], d[VPC_MAXFRAME];
	size_t dlen;

	if (ov_setup(c, 0) != 0)
		return (1);
	/* The I flag clear, every other bit set. */
	dlen = ov_vxlan(d, 0xf7, OV_VNI, in, ov_rx_inner(in, 100, OV_THERE));
	if (ov_rx_dropped(c, OV_PEER, 0, d, dlen, NCO(not_vxlan)))
		return (1);
	/* Shorter than a VXLAN header. */
	d[0] = 0x08;
	return (ov_rx_dropped(c, OV_PEER, 0, d, 7, NCO(not_vxlan)));
}

/* The binding is (OV_PEER, 7, OV_THERE): each field wrong in turn. */
static int
test_rx_binding_miss_each_field(struct vpc_ctx *c)
{
	uint8_t in[VPC_MAXFRAME], d[VPC_MAXFRAME];
	size_t dlen, ilen;

	if (ov_setup(c, OV_VPC8) != 0)
		return (1);
	ilen = ov_rx_inner(in, 100, OV_THERE);
	/* Outer source: another peer. */
	dlen = ov_vxlan(d, 0x08, OV_VNI, in, ilen);
	if (ov_rx_dropped(c, OV_PEER2, 0, d, dlen, NCO(binding_miss)))
		return (1);
	/* VNI: another VPC's, which exists and is hooked. */
	dlen = ov_vxlan(d, 0x08, 8, in, ilen);
	if (ov_rx_dropped(c, OV_PEER, 0, d, dlen, NCO(binding_miss)))
		return (1);
	/* Inner source: another address behind the same peer. */
	ilen = ov_rx_inner(in, 100, IP4(10, 20, 2, 6));
	dlen = ov_vxlan(d, 0x08, OV_VNI, in, ilen);
	return (ov_rx_dropped(c, OV_PEER, 0, d, dlen, NCO(binding_miss)));
}

/*
 * A bound peer's datagram whose inner frame is not Ethernet + sane IPv4
 * (spec section 6.1, step 5): dropped before the binding, counted on
 * the VPC as exactly one of inner_ethertype or inner_malformed, and
 * nothing delivered.  The binding (OV_PEER, 7, OV_THERE) would let
 * every one of them through.
 */
static int
test_rx_inner_checks(struct vpc_ctx *c)
{
	static const struct {
		const char	*what;
		uint16_t	type;	/* ethertype, 0: keep IPv4 */
		int		ihl;	/* first IPv4 byte, -1: keep */
		int		tlen;	/* totlen beyond the frame by, 0: keep */
		int		vc;	/* the one VPC counter */
	} k[] = {
		{ "arp",	0x0806, -1, 0, VC(inner_ethertype) },
		{ "ipv6",	0x86dd, -1, 0, VC(inner_ethertype) },
		{ "vlan",	0x8100, -1, 0, VC(inner_ethertype) },
		{ "ihl 4",	0, 0x44, 0, VC(inner_malformed) },
		{ "totlen",	0, -1, 1, VC(inner_malformed) },
		{ "version 6",	0, 0x65, 0, VC(inner_malformed) },
	};
	uint8_t in[VPC_MAXFRAME], d[VPC_MAXFRAME], r[VPC_MAXFRAME];
	struct ng_vpc_stats s0, s1;
	long long e0, e1, m0, m1, t0, t1;
	size_t dlen, i, ilen;
	int n;

	if (ov_setup(c, 0) != 0)
		return (1);
	for (i = 0; i < nitems(k); i++) {
		ilen = ov_rx_inner(in, 100, OV_THERE);
		if (k[i].type != 0)
			be16enc(in + 12, k[i].type);
		if (k[i].ihl >= 0)
			in[14] = (uint8_t)k[i].ihl;
		if (k[i].tlen != 0)
			be16enc(in + 16, (uint16_t)(ilen - 14 + k[i].tlen));
		dlen = ov_vxlan(d, 0x08, OV_VNI, in, ilen);
		e0 = ov_vctr(c, OV_VPC, VC(inner_ethertype));
		m0 = ov_vctr(c, OV_VPC, VC(inner_malformed));
		t0 = ov_vctr(c, OV_VPC, VC(ovl_tx_packets));
		ASSERT_OK(vpc_get_stats(c, &s0));
		ASSERT_OK(ov_udp_send(OV_PEER, 0, d, dlen));
		ASSERT_NONE(c, 300);
		ASSERT_OK(vpc_get_stats(c, &s1));
		e1 = ov_vctr(c, OV_VPC, VC(inner_ethertype));
		m1 = ov_vctr(c, OV_VPC, VC(inner_malformed));
		t1 = ov_vctr(c, OV_VPC, VC(ovl_tx_packets));
		printf("[%s] ", k[i].what);
		ASSERT_EQ(s1.underlay_rx_packets - s0.underlay_rx_packets, 1);
		ASSERT_EQ(OV_RX_DROPS(s1) - OV_RX_DROPS(s0), 0);
		ASSERT_EQ(e1 - e0,
		    k[i].vc == VC(inner_ethertype) ? 1 : 0);
		ASSERT_EQ(m1 - m0,
		    k[i].vc == VC(inner_malformed) ? 1 : 0);
		ASSERT_EQ(t1 - t0, 0);
	}
	/* The same frame, unmodified, is delivered. */
	ilen = ov_rx_inner(in, 100, OV_THERE);
	dlen = ov_vxlan(d, 0x08, OV_VNI, in, ilen);
	ASSERT_OK(ov_udp_send(OV_PEER, 0, d, dlen));
	ASSERT_RECV(c, "o", r, &n);
	ASSERT_EQ(n, ilen);
	return (0);
}

/*
 * A valid, bound datagram for VPC 7 while ovl-7 is not connected: the
 * VPC counts no_peer, and the frame goes nowhere, not back out the
 * underlay.
 */
static int
test_rx_no_ovl_hook(struct vpc_ctx *c)
{
	uint8_t in[VPC_MAXFRAME], d[VPC_MAXFRAME];
	struct ng_vpc_stats s0, s1;
	size_t dlen;
	int fd, fd2;

	if (ov_setup(c, OV_NOO) != 0)
		return (1);
	ASSERT_SYS(fd = ov_rx_open(OV_VTEP));
	ASSERT_SYS(fd2 = ov_rx_open(OV_PEER));
	dlen = ov_vxlan(d, 0x08, OV_VNI, in, ov_rx_inner(in, 100, OV_THERE));
	ASSERT_OK(vpc_get_stats(c, &s0));
	ASSERT_OK(ov_udp_send(OV_PEER, 0, d, dlen));
	ASSERT_NONE(c, 300);
	ASSERT_NO_DGRAM(fd, 100);
	ASSERT_NO_DGRAM(fd2, 100);
	ASSERT_OK(vpc_get_stats(c, &s1));
	ASSERT_EQ(s1.underlay_rx_packets - s0.underlay_rx_packets, 1);
	ASSERT_EQ(OV_RX_DROPS(s1) - OV_RX_DROPS(s0), 0);
	ASSERT_EQ(s1.underlay_tx_packets - s0.underlay_tx_packets, 0);
	ASSERT_EQ(ov_vctr(c, OV_VPC, VC(no_peer)), 1);
	ASSERT_EQ(ov_vctr(c, OV_VPC, VC(ovl_tx_packets)), 0);
	return (0);
}

/*
 * A mapped frame on ovl-7 while local is 0, so the node has no underlay
 * socket: no_underlay, nothing sent anywhere.
 */
static int
test_ovl_no_underlay(struct vpc_ctx *c)
{
	uint8_t f[VPC_MAXFRAME];
	struct ng_vpc_stats s0, s1;
	size_t len;
	int fd;

	if (ov_setup(c, OV_NOLOCAL) != 0)
		return (1);
	ASSERT_SYS(fd = ov_rx_open(OV_VTEP));
	ASSERT_OK(vpc_get_stats(c, &s0));
	len = pp_ipv4(f, 100, ov_gw, ov_ovl, OV_HERE, OV_THERE);
	ASSERT_OK(vpc_send(c, "o", f, len));
	ASSERT_NO_DGRAM(fd, 300);
	ASSERT_NONE(c, 50);
	ASSERT_OK(vpc_get_stats(c, &s1));
	ASSERT_EQ(s1.no_underlay - s0.no_underlay, 1);
	ASSERT_EQ(s1.underlay_tx_packets - s0.underlay_tx_packets, 0);
	ASSERT_EQ(ov_vctr(c, OV_VPC, VC(ovl_rx_packets)), 1);
	ASSERT_EQ(ov_vctr(c, OV_VPC, VC(map_miss)), 0);
	ASSERT_EQ(ov_vctr(c, OV_VPC, VC(oversize)), 0);
	return (0);
}

static int
test_rx_own_addr_and_loopback(struct vpc_ctx *c)
{
	uint8_t in[VPC_MAXFRAME], d[VPC_MAXFRAME];
	size_t dlen;

	if (ov_setup(c, 0) != 0)
		return (1);
	dlen = ov_vxlan(d, 0x08, OV_VNI, in, ov_rx_inner(in, 100, OV_THERE));
	if (ov_rx_dropped(c, OV_LOCAL, 0, d, dlen, NCO(peer_unknown)) ||
	    ov_rx_dropped(c, IP4(127, 0, 0, 1), 0, d, dlen,
	    NCO(peer_unknown)))
		return (1);
	return (0);
}

/*
 * Nothing received ever leaves by the underlay, mapped destination or
 * not.
 */
static int
test_rx_no_transit(struct vpc_ctx *c)
{
	uint8_t in[VPC_MAXFRAME], d[VPC_MAXFRAME], r[VPC_MAXFRAME];
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_stats s0, s1;
	struct ng_vpc_map mp;
	size_t dlen, ilen;
	int fd, n;

	if (ov_setup(c, 0) != 0)
		return (1);
	/* Even the local guest's address mapped to the VTEP. */
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	memset(&mp, 0, sizeof(mp));
	mp.vpc_id = OV_VPC;
	mp.dst = OV_HERE;
	mp.vtep = OV_VTEP;
	ASSERT_OK(tx_maps(c, NGM_VPC_TX_ADDMAP, b.tx_id, &mp, 1));
	ASSERT_OK(tx_commit(c, b.tx_id, 1, 0, NULL));
	ASSERT_SYS(fd = ov_rx_open(OV_VTEP));
	ASSERT_OK(vpc_get_stats(c, &s0));
	ilen = ov_rx_inner(in, 100, OV_THERE);
	dlen = ov_vxlan(d, 0x08, OV_VNI, in, ilen);
	ASSERT_OK(ov_udp_send(OV_PEER, 0, d, dlen));
	ASSERT_RECV(c, "o", r, &n);
	/* To a remote destination (OV_THERE is mapped): the same. */
	ilen = pp_ipv4(in, 100, ov_rdst, ov_rmac, OV_THERE, OV_THERE);
	dlen = ov_vxlan(d, 0x08, OV_VNI, in, ilen);
	ASSERT_OK(ov_udp_send(OV_PEER, 0, d, dlen));
	ASSERT_RECV(c, "o", r, &n);
	ASSERT_NO_DGRAM(fd, 300);
	ASSERT_OK(vpc_get_stats(c, &s1));
	ASSERT_EQ(s1.underlay_tx_packets - s0.underlay_tx_packets, 0);
	ASSERT_EQ(s1.underlay_rx_packets - s0.underlay_rx_packets, 2);
	return (0);
}

static uint16_t	ul_cksum(const uint8_t *p, size_t n);

/*
 * A received inner frame from the remote guest: Ethernet, IPv4 OV_THERE
 * -> OV_HERE with its header checksum, UDP 40000 -> 9 with its checksum
 * over the pseudo-header, then plen (even) payload bytes.
 */
static size_t
ov_rx_inner_udp(uint8_t *b, size_t plen)
{
	uint8_t ps[VPC_MAXFRAME];
	size_t len, ul;
	uint16_t sum;

	ul = 8 + plen;
	len = pp_ipv4(b, 14 + 20 + ul, ov_rdst, ov_rmac, OV_THERE, OV_HERE);
	be16enc(b + 36, 9);
	be16enc(b + 24, ul_cksum(b + 14, 20));
	memcpy(ps, b + 26, 8);
	ps[8] = 0;
	ps[9] = IPPROTO_UDP;
	be16enc(ps + 10, (uint16_t)ul);
	memcpy(ps + 12, b + 34, ul);
	sum = ul_cksum(ps, 12 + ul);
	be16enc(b + 40, sum != 0 ? sum : 0xffff);
	return (len);
}

/* The jail's "with bad checksum" count of netstat -s -p udp, or -1. */
static long long
ov_jail_udp_badsum(const char *jail)
{
	char cmd[128], line[256];
	long long v = -1;
	FILE *f;

	snprintf(cmd, sizeof(cmd), "jexec %s netstat -s -p udp", jail);
	if ((f = popen(cmd, "r")) == NULL)
		return (-1);
	while (fgets(line, sizeof(line), f) != NULL)
		if (strstr(line, "with bad checksum") != NULL)
			v = strtoll(line, NULL, 10);
	if (pclose(f) != 0)
		return (-1);
	return (v);
}

/* The ifnet name of eiface node, from getifname, into buf. */
static int
ov_ifname(const char *node, char *buf, size_t len)
{
	char cmd[128], line[256], *p, *q;
	FILE *f;
	int rc = -1;

	snprintf(cmd, sizeof(cmd), "ngctl msg %s: getifname", node);
	if ((f = popen(cmd, "r")) == NULL)
		return (-1);
	while (fgets(line, sizeof(line), f) != NULL) {
		if (strstr(line, "Args:") == NULL ||
		    (p = strchr(line, '"')) == NULL ||
		    (q = strchr(p + 1, '"')) == NULL)
			continue;
		*q = '\0';
		if (strlcpy(buf, p + 1, len) < len)
			rc = 0;
	}
	if (pclose(f) != 0)
		return (-1);
	return (rc);
}

/*
 * The router's side of VPC 7 as a VNET jail: an eiface on hook of node
 * at (a path ending in ':'; the vpc node's ovl-7, left unconnected by
 * OV_NOO, or a node in between), with VPC 7's overlay MAC, moved into a
 * new jail at OV_HERE/24.  ov_jail_down() takes it all down.  *jidp is
 * the jail's id.
 */
static int
ov_jail_up(struct vpc_ctx *c, const char *at, const char *hook, int *jidp)
{
	char cmd[128], line[64];
	FILE *f;
	int jid;

	snprintf(ov.eif, sizeof(ov.eif), "%s_rx", c->node);
	ASSERT_OK(ov_sh("ngctl mkpeer %s eiface %s ether", at, hook));
	ASSERT_OK(ov_sh("ngctl name %s%s %s", at, hook, ov.eif));
	ASSERT_OK(ov_ifname(ov.eif, ov.ifn, sizeof(ov.ifn)));
	ASSERT_OK(ov_sh("ifconfig %s ether %02x:%02x:%02x:%02x:%02x:%02x",
	    ov.ifn, ov_ovl[0], ov_ovl[1], ov_ovl[2], ov_ovl[3], ov_ovl[4],
	    ov_ovl[5]));
	snprintf(ov.jail, sizeof(ov.jail), "vpcrx%d", (int)getpid());
	ASSERT_OK(ov_sh("jail -c name=%s path=/ vnet persist > /dev/null",
	    ov.jail));
	ASSERT_OK(ov_sh("ifconfig %s vnet %s", ov.ifn, ov.jail));
	ASSERT_OK(ov_sh("jexec %s ifconfig %s inet 10.20.1.11/24 up",
	    ov.jail, ov.ifn));
	snprintf(cmd, sizeof(cmd), "jls -j %s jid", ov.jail);
	ASSERT_EQ((f = popen(cmd, "r")) != NULL, 1);
	jid = fgets(line, sizeof(line), f) != NULL ? atoi(line) : 0;
	ASSERT_EQ(pclose(f), 0);
	ASSERT_EQ(jid > 0, 1);
	*jidp = jid;
	return (0);
}

/*
 * From the jail with id jid, one UDP datagram to dst:port, through FIB
 * fib (SO_SETFIB), or the socket's default if fib is -1: 0 once sent,
 * else -1.  Until ARP resolves, the jail's stack holds it.
 */
static int
ov_jail_send(int jid, int fib, uint32_t dst, uint16_t port)
{
	struct sockaddr_in sin;
	uint8_t p[32];
	pid_t pid;
	int fd, st;

	if ((pid = fork()) < 0)
		return (-1);
	if (pid == 0) {
		memset(p, 0x5a, sizeof(p));
		if (jail_attach(jid) != 0 ||
		    (fd = socket(AF_INET, SOCK_DGRAM, 0)) < 0)
			_exit(2);
		if (fib >= 0 && setsockopt(fd, SOL_SOCKET, SO_SETFIB, &fib,
		    sizeof(fib)) < 0)
			_exit(3);
		ov_sin(&sin, dst, port);
		if (sendto(fd, p, sizeof(p), 0, (struct sockaddr *)&sin,
		    sizeof(sin)) != (ssize_t)sizeof(p))
			_exit(4);
		_exit(0);
	}
	if (waitpid(pid, &st, 0) != pid)
		return (-1);
	if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
		printf("[jail sender: status %#x] ", st);
		return (-1);
	}
	return (0);
}

/*
 * In the jail with id jid, a UDP socket on addr:port.  It writes one
 * byte to wfd once bound, then, when 2 s pass with nothing more, the
 * number of datagrams it got (an int), and exits.
 */
static pid_t
ov_jail_listen(int jid, uint32_t addr, uint16_t port, int wfd)
{
	struct pollfd pfd;
	struct sockaddr_in sin;
	uint8_t buf[VPC_MAXFRAME];
	pid_t pid;
	int fd, n;

	if ((pid = fork()) != 0)
		return (pid);
	if (jail_attach(jid) != 0 ||
	    (fd = socket(AF_INET, SOCK_DGRAM, 0)) < 0)
		_exit(2);
	ov_sin(&sin, addr, port);
	if (bind(fd, (struct sockaddr *)&sin, sizeof(sin)) < 0 ||
	    write(wfd, "r", 1) != 1)
		_exit(2);
	pfd.fd = fd;
	pfd.events = POLLIN;
	for (n = 0; poll(&pfd, 1, 2000) > 0; n++)
		if (recv(fd, buf, sizeof(buf), 0) < 0)
			_exit(2);
	if (write(wfd, &n, sizeof(n)) != (ssize_t)sizeof(n))
		_exit(2);
	_exit(0);
}

/* Read len bytes from fd within ms: 0, or -1. */
static int
ov_read_within(int fd, void *buf, size_t len, int ms)
{
	struct pollfd pfd = { .fd = fd, .events = POLLIN };

	if (poll(&pfd, 1, ms) != 1)
		return (-1);
	return (read(fd, buf, len) == (ssize_t)len ? 0 : -1);
}

/*
 * The receive scrub keeps nothing of the host's checksum state: lo0
 * marks the outer datagram's checksums valid, and an inner datagram
 * that kept those marks would pass the router VNET's UDP unchecked.
 * ovl-7's eiface, with VPC 7's overlay MAC, sits in a VNET jail at
 * OV_HERE/24 with a UDP listener on port 9.  OV_PEER sends two VXLAN
 * frames over lo0, each with an inner datagram to OV_HERE:9, the second
 * with a payload byte changed after its checksum was computed: the
 * node delivers both, the listener gets exactly one, and the jail's UDP
 * counts one bad checksum.
 */
static int
test_rx_inner_csum_verified(struct vpc_ctx *c)
{
	uint8_t in[VPC_MAXFRAME], d[VPC_MAXFRAME];
	long long bad0, bad1;
	size_t ilen, dlen;
	int pfd[2], jid, got;
	char r;

	if (ov_setup(c, OV_NOO) != 0)
		return (1);
	if (ov_jail_up(c, c->path, "ovl-7", &jid) != 0)
		return (1);

	ASSERT_SYS(pipe(pfd));
	(void)ov_fd(pfd[0]);
	(void)ov_fd(pfd[1]);
	ASSERT_SYS(ov.lpid = ov_jail_listen(jid, OV_HERE, 9, pfd[1]));
	ASSERT_OK(ov_read_within(pfd[0], &r, 1, 5000));
	ASSERT_EQ((bad0 = ov_jail_udp_badsum(ov.jail)) >= 0, 1);

	ilen = ov_rx_inner_udp(in, 64);
	dlen = ov_vxlan(d, 0x08, OV_VNI, in, ilen);
	ASSERT_OK(ov_udp_send(OV_PEER, 0, d, dlen));
	in[42] ^= 0xff;
	dlen = ov_vxlan(d, 0x08, OV_VNI, in, ilen);
	ASSERT_OK(ov_udp_send(OV_PEER, 0, d, dlen));

	ASSERT_OK(ov_read_within(pfd[0], &got, sizeof(got), 10000));
	ASSERT_EQ(waitpid(ov.lpid, NULL, 0), ov.lpid);
	ov.lpid = 0;
	bad1 = ov_jail_udp_badsum(ov.jail);
	printf("[listener got %d; bad checksum %lld -> %lld] ", got, bad0,
	    bad1);
	ASSERT_EQ(ov_vctr(c, OV_VPC, VC(ovl_tx_packets)), 2);
	ASSERT_EQ(got, 1);
	ASSERT_EQ(bad1 - bad0, 1);
	return (0);
}

/*
 * One datagram from the jail's router to OV_THERE:9, sent with sender
 * (ov_jail_send()'s fib), reaches the VTEP receiver fd as VXLAN with
 * the router's frame, and the host counts it sent, not refused.
 */
static int
ov_jail_to_vtep(struct vpc_ctx *c, int jid, int fib, int fd)
{
	uint8_t r[VPC_MAXFRAME];
	struct ng_vpc_stats s0, s1;
	struct sockaddr_in from;
	uint32_t a;
	ssize_t n;

	ASSERT_OK(vpc_get_stats(c, &s0));
	ASSERT_OK(ov_jail_send(jid, fib, OV_THERE, 9));
	n = ov_rx_recv(fd, r, sizeof(r), 3000, &from);
	ASSERT_EQ(n, 8 + 14 + 20 + 8 + 32);
	ASSERT_EQ(be32dec(r + 4), OV_VNI << 8);
	ASSERT_EQ(be16dec(r + 8 + 12), ETHERTYPE_IP);
	memcpy(&a, r + 8 + 14 + 12, 4);
	ASSERT_EQ(a, OV_HERE);
	memcpy(&a, r + 8 + 14 + 16, 4);
	ASSERT_EQ(a, OV_THERE);
	ASSERT_NO_DGRAM(fd, 100);
	ASSERT_OK(vpc_get_stats(c, &s1));
	ASSERT_EQ(s1.tx_error - s0.tx_error, 0);
	ASSERT_EQ(s1.underlay_tx_packets - s0.underlay_tx_packets, 1);
	return (0);
}

/*
 * The send scrub sets FIB 0, the host's default: the router sends
 * through its FIB 1, and the frame reaches ng_vpc carrying FIB 1.  The
 * host's FIB 1 rejects the VTEP, so a datagram that kept FIB 1 would be
 * refused (tx_error).  net.fibs is raised to 2 if it is lower, on the host and
 * in the jail (it only grows; it stays at 2).
 */
static int
test_tx_scrub_fib(struct vpc_ctx *c)
{
	uint32_t fibs, two = 2;
	size_t sz;
	int fd, jid;

	sz = sizeof(fibs);
	ASSERT_SYS(sysctlbyname("net.fibs", &fibs, &sz, NULL, 0));
	if (fibs < 2 &&
	    sysctlbyname("net.fibs", NULL, NULL, &two, sizeof(two)) < 0) {
		printf("[net.fibs %u and cannot be raised (%s); skipped] ",
		    fibs, strerror(errno));
		return (0);
	}
	if (ov_setup(c, OV_NOO) != 0)
		return (1);
	if (ov_jail_up(c, c->path, "ovl-7", &jid) != 0)
		return (1);
	ASSERT_OK(ov_sh("jexec %s sysctl net.fibs=2 > /dev/null", ov.jail));
	ASSERT_OK(ov_sh("jexec %s route -q add -fib 1 -net 10.20.1.0/24 "
	    "-iface %s", ov.jail, ov.ifn));
	ASSERT_OK(ov_sh("jexec %s route -q add -fib 1 default 10.20.1.1",
	    ov.jail));
	ov_undo("route -q delete -fib 1 -host 198.18.0.9 > /dev/null 2>&1");
	ASSERT_OK(ov_sh("route -q add -fib 1 -host 198.18.0.9 127.0.0.1 "
	    "-reject"));
	ASSERT_SYS(fd = ov_rx_open(OV_VTEP));
	return (ov_jail_to_vtep(c, jid, 1, fd));
}

/* The PF mbuf tag's data, as sys/netpfil/pf/pf_mtag.h lays it out. */
struct ov_pf_mtag {
	void		*hdr;
	uint16_t	qid;
	uint32_t	qid_hash;
	uint16_t	tag;
	uint8_t		flags;
	uint8_t		routed;
	uint16_t	dnpipe;
	uint32_t	dnflags;
	uint16_t	if_index;
	uint16_t	if_idxgen;
	struct sockaddr_storage dst;
};
#ifdef __amd64__
/* sizeof(struct pf_mtag) in sys/netpfil/pf/pf_mtag.h on FreeBSD 15.1. */
_Static_assert(sizeof(struct ov_pf_mtag) == 160,
    "struct ov_pf_mtag no longer matches struct pf_mtag");
#endif
#define	OV_PACKET_TAG_PF	21	/* sys/mbuf.h */

/*
 * The ng_tag node at, between the router's eiface ("a") and ovl-7
 * ("b"), both connected: frames pass both ways, and each one towards
 * ovl-7 gets a PF tag (MTAG_ABI_COMPAT, PACKET_TAG_PF) naming PF tag
 * id 1.
 */
static int
ov_pf_tagger(struct vpc_ctx *c, const char *at)
{
	union {
		struct ng_tag_hookin	in;
		struct ng_tag_hookout	out;
		uint8_t			b[sizeof(struct ng_tag_hookout) +
					    sizeof(struct ov_pf_mtag)];
	} u;
	struct ov_pf_mtag pt;

	memset(&u, 0, sizeof(u));
	strlcpy(u.in.thisHook, "a", sizeof(u.in.thisHook));
	strlcpy(u.in.ifNotMatch, "b", sizeof(u.in.ifNotMatch));
	ASSERT_SYS(NgSendMsg(c->cs, at, NGM_TAG_COOKIE, NGM_TAG_SET_HOOKIN,
	    &u.in, sizeof(u.in)));
	memset(&u, 0, sizeof(u));
	strlcpy(u.in.thisHook, "b", sizeof(u.in.thisHook));
	strlcpy(u.in.ifNotMatch, "a", sizeof(u.in.ifNotMatch));
	ASSERT_SYS(NgSendMsg(c->cs, at, NGM_TAG_COOKIE, NGM_TAG_SET_HOOKIN,
	    &u.in, sizeof(u.in)));
	memset(&u, 0, sizeof(u));
	memset(&pt, 0, sizeof(pt));
	pt.tag = 1;
	strlcpy(u.out.thisHook, "b", sizeof(u.out.thisHook));
	u.out.tag_cookie = 0;			/* MTAG_ABI_COMPAT */
	u.out.tag_id = OV_PACKET_TAG_PF;
	u.out.tag_len = sizeof(pt);
	memcpy(u.out.tag_data, &pt, sizeof(pt));
	ASSERT_SYS(NgSendMsg(c->cs, at, NGM_TAG_COOKIE, NGM_TAG_SET_HOOKOUT,
	    &u.out, sizeof(u.out) + sizeof(pt)));
	return (0);
}

/*
 * The send scrub drops every mbuf tag, PF's among them.  The router's
 * PF tags what leaves its eiface RTR, the host's PF blocks UDP out
 * tagged RTR, and the datagram reaches the VTEP all the same.
 *
 * ng_eiface drops every tag of a frame it sends, so the router's own
 * tag never reaches ng_vpc.  An ng_tag node between the eiface and
 * ovl-7 puts it back: a PF tag with id 1, which is RTR in both VNETs
 * (each PF's first tag name).  Without the scrub the host's PF would
 * block the datagram and the node count it as tx_error.
 *
 * Only on a host whose PF is off with no rules, which is how it is
 * left: rules flushed, PF disabled, and pf.ko unloaded if this case
 * loaded it.  The jail's PF is flushed and disabled at the end, and
 * goes with the jail in any case.
 */
static int
test_tx_scrub_pf_tag(struct vpc_ctx *c)
{
	char at[NG_PATHSIZ], name[NG_NODESIZ];
	int fd, jid;

	if (ov_sh("kldstat -q -m pf") != 0) {
		ov_undo("kldunload pf");
		ASSERT_OK(ov_sh("kldload pf"));
	}
	if (ov_sh("pfctl -s info 2>/dev/null | grep -q 'Status: Disabled'")
	    != 0 || ov_sh("[ -z \"$(pfctl -s rules 2>/dev/null)\" ]") != 0) {
		printf("[the host's PF is on or has rules; skipped] ");
		return (0);
	}
	if (ov_setup(c, OV_NOO) != 0)
		return (1);
	snprintf(name, sizeof(name), "%s_pft", c->node);
	snprintf(at, sizeof(at), "%s:", name);
	ASSERT_OK(ov_sh("ngctl mkpeer %s tag ovl-7 b", c->path));
	ASSERT_OK(ov_sh("ngctl name %sovl-7 %s", c->path, name));
	ov_node("%s", at);
	if (ov_jail_up(c, at, "a", &jid) != 0)
		return (1);
	if (ov_pf_tagger(c, at) != 0)
		return (1);
	ASSERT_OK(ov_sh("jexec %s route -q add default 10.20.1.1", ov.jail));
	ASSERT_OK(ov_sh("echo 'pass out on %s tag RTR' | "
	    "jexec %s pfctl -q -f -", ov.ifn, ov.jail));
	ASSERT_OK(ov_sh("jexec %s pfctl -q -e", ov.jail));
	ov_undo("pfctl -q -d > /dev/null 2>&1; pfctl -q -F all > /dev/null "
	    "2>&1");
	ASSERT_OK(ov_sh("printf 'block drop out quick proto udp tagged RTR\\n"
	    "pass all\\n' | pfctl -q -f -"));
	ASSERT_OK(ov_sh("pfctl -q -e"));
	ASSERT_SYS(fd = ov_rx_open(OV_VTEP));
	if (ov_jail_to_vtep(c, jid, -1, fd) != 0)
		return (1);
	ASSERT_OK(ov_sh("jexec %s pfctl -q -d", ov.jail));
	ASSERT_OK(ov_sh("jexec %s pfctl -q -F all > /dev/null 2>&1",
	    ov.jail));
	return (0);
}

/*
 * Both paths with the inner frame in a chain of three mbufs.  A socket
 * copies anything over a page into page-sized clusters
 * (m_uiotombuf()), so 8200 bytes sent into ovl-7, and an 8208-byte
 * datagram arriving at the underlay socket, are three mbufs each.  VPC 7's
 * inner_mtu is raised to let the frame through.
 */
#define	OV_BIG	8200

static int
test_chained_mbufs(struct vpc_ctx *c)
{
	static uint8_t f[OV_BIG], d[OV_BIG + 8], r[OV_BIG + 64];
	struct ng_vpc_tx_begin_resp b;
	struct sockaddr_in from;
	struct ng_vpc_vpc v;
	char h[NG_HOOKSIZ];
	size_t len, dlen;
	int fd, n;

	if (ov_setup(c, 0) != 0)
		return (1);
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	mk_vpc(&v, OV_VPC, OV_VNI);
	v.inner_mtu = 9000;
	ASSERT_OK(put_vpc(c, b.tx_id, &v));
	ASSERT_OK(tx_commit(c, b.tx_id, 1, 0, NULL));
	ASSERT_SYS(fd = ov_rx_open(OV_VTEP));

	/* Send. */
	len = pp_ipv4(f, OV_BIG, ov_gw, ov_ovl, OV_HERE, OV_THERE);
	ASSERT_OK(vpc_send(c, "o", f, len));
	ASSERT_EQ(ov_rx_recv(fd, r, sizeof(r), 1000, &from), 8 + len);
	ASSERT_EQ(be32dec(r + 4), OV_VNI << 8);
	ASSERT_EQ(memcmp(r + 8, f, len), 0);

	/* Receive. */
	len = ov_rx_inner(f, OV_BIG, OV_THERE);
	dlen = ov_vxlan(d, 0x08, OV_VNI, f, len);
	ASSERT_OK(ov_udp_send(OV_PEER, 0, d, dlen));
	n = vpc_recv(c, h, sizeof(h), r, sizeof(r), 1000);
	ASSERT_EQ(n, len);
	ASSERT_EQ(strcmp(h, "o"), 0);
	ASSERT_EQ(memcmp(r, ov_ovl, 6), 0);
	ASSERT_EQ(memcmp(r + 6, ov_gw, 6), 0);
	ASSERT_EQ(memcmp(r + 12, f + 12, len - 12), 0);
	ASSERT_NO_DGRAM(fd, 100);
	return (0);
}

/*
 * Two nodes, two "hosts" in one VM: A at OV_LOCAL, B at OV_PEER, each
 * with the underlay socket its commit binds, VPC 7 on both; a frame
 * each way.
 */
static int
ov_host(struct vpc_ctx *c, uint32_t self, uint32_t other, uint32_t remote,
    uint8_t macbyte)
{
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_bind bd;
	struct ng_vpc_map mp;
	struct ng_vpc_vpc v;

	ASSERT_OK(tx_begin(c, 0, 0, &b));
	mk_vpc(&v, OV_VPC, OV_VNI);
	v.ovl_mac[4] = macbyte;
	ASSERT_OK(put_vpc(c, b.tx_id, &v));
	ASSERT_OK(set_local(c, b.tx_id, self));
	ASSERT_OK(set_peers(c, b.tx_id, &other, 1));
	memset(&mp, 0, sizeof(mp));
	mp.vpc_id = OV_VPC;
	mp.dst = remote;
	mp.vtep = other;
	ASSERT_OK(tx_maps(c, NGM_VPC_TX_ADDMAP, b.tx_id, &mp, 1));
	memset(&bd, 0, sizeof(bd));
	bd.outer_src = other;
	bd.vni = OV_VNI;
	bd.inner_src = remote;
	ASSERT_OK(tx_binds(c, NGM_VPC_TX_ADDBIND, b.tx_id, &bd, 1));
	ASSERT_OK(tx_commit(c, b.tx_id, 0, 0, NULL));
	return (0);
}

static int
test_ovl_two_nodes(struct vpc_ctx *c)
{
	uint8_t f[VPC_MAXFRAME], r[VPC_MAXFRAME];
	uint8_t amac[6], bmac[6];
	struct vpc_ctx *c2 = &ov.c2;
	size_t len;
	int n;

	ASSERT_OK(ov_net_up());
	ASSERT_OK(vpc_setup(c2));
	ov.c2_up = 1;
	ASSERT_OK(ov_host(c, OV_LOCAL, OV_PEER, OV_THERE, 0x0a));
	ASSERT_OK(ov_host(c2, OV_PEER, OV_LOCAL, OV_HERE, 0x0b));
	memcpy(amac, ov_ovl, 6);
	amac[4] = 0x0a;
	memcpy(bmac, ov_ovl, 6);
	bmac[4] = 0x0b;
	ASSERT_OK(vpc_hook(c, "oa", "ovl-7"));
	ASSERT_OK(vpc_hook(c2, "ob", "ovl-7"));

	/* A's router sends to B's guest. */
	len = pp_ipv4(f, 300, ov_gw, amac, OV_HERE, OV_THERE);
	ASSERT_OK(vpc_send(c, "oa", f, len));
	ASSERT_RECV(c2, "ob", r, &n);
	ASSERT_EQ(n, len);
	ASSERT_EQ(memcmp(r, bmac, 6), 0);
	ASSERT_EQ(memcmp(r + 6, ov_gw, 6), 0);
	ASSERT_EQ(memcmp(r + 12, f + 12, len - 12), 0);
	/* And B's router answers. */
	len = pp_ipv4(f, 200, ov_gw, bmac, OV_THERE, OV_HERE);
	ASSERT_OK(vpc_send(c2, "ob", f, len));
	ASSERT_RECV(c, "oa", r, &n);
	ASSERT_EQ(n, len);
	ASSERT_EQ(memcmp(r, amac, 6), 0);
	ASSERT_EQ(memcmp(r + 6, ov_gw, 6), 0);
	ASSERT_EQ(memcmp(r + 12, f + 12, len - 12), 0);
	ASSERT_NONE(c, 100);
	ASSERT_NONE(c2, 50);
	return (0);
}

/*
 * ovl- hooks come and go, on a second node, without leaking
 * the hook index or a hook's private data once that node is gone.
 */
static int
test_ovl_hooks_no_leak(struct vpc_ctx *c)
{
	char sh[NG_HOOKSIZ], nh[NG_HOOKSIZ];
	struct vpc_ctx *c2 = &ov.c2;
	long long before, after;
	int i, round;

	before = settle_inuse();
	ASSERT_EQ(before >= 0, 1);
	ASSERT_OK(vpc_setup(c2));
	ov.c2_up = 1;
	for (round = 0; round < 3; round++) {
		for (i = 1; i <= 64; i++) {
			snprintf(sh, sizeof(sh), "h%d", i);
			snprintf(nh, sizeof(nh), "ovl-%d", (i * 37) % 97 + 1);
			ASSERT_OK(vpc_hook(c2, sh, nh));
		}
		for (i = 1; i <= 64; i += 2) {
			snprintf(sh, sizeof(sh), "h%d", i);
			ASSERT_OK(vpc_unhook(c2, sh));
		}
		for (i = 1; i <= 64; i += 2) {
			snprintf(sh, sizeof(sh), "h%d", i);
			snprintf(nh, sizeof(nh), "ovl-%d", (i * 37) % 97 + 1);
			ASSERT_OK(vpc_hook(c2, sh, nh));
		}
		/* The last round leaves the even ones for shutdown. */
		for (i = 1; i <= 64; i += round < 2 ? 1 : 2) {
			snprintf(sh, sizeof(sh), "h%d", i);
			ASSERT_OK(vpc_unhook(c2, sh));
		}
	}
	/* Half the hooks still connected: shutdown takes them. */
	vpc_teardown(c2);
	ov.c2_up = 0;
	after = settle_inuse();
	ASSERT_EQ(after, before);
	(void)c;
	return (0);
}

/* ---- The underlay socket: it follows the generation's local ------- */

/*
 * A userland bind of addr:4789 without SO_REUSEADDR or SO_REUSEPORT: 0
 * if the port is free there, else bind's errno (EADDRINUSE while the
 * node's socket holds it).  The node's socket is a kernel socket with no
 * file, so this is how a test sees it.
 */
static int
ul_bind_errno(uint32_t addr)
{
	struct sockaddr_in sin;
	int fd, rc;

	if ((fd = socket(AF_INET, SOCK_DGRAM, 0)) < 0)
		return (errno);
	ov_sin(&sin, addr, OV_PORT);
	rc = bind(fd, (struct sockaddr *)&sin, sizeof(sin)) < 0 ? errno : 0;
	close(fd);
	return (rc);
}

/* ul_bind_errno(addr) once it equals want, within 2 s; else the last. */
static int
ul_bind_wait(uint32_t addr, int want)
{
	int i, rc;

	for (i = 0; i < 40; i++) {
		if ((rc = ul_bind_errno(addr)) == want)
			break;
		usleep(50000);
	}
	return (rc);
}

/*
 * One commit that sets local to addr over the active generation.  On
 * failure the transaction is aborted and errno is the commit's.
 */
static int
ul_commit_local(struct vpc_ctx *c, uint32_t addr)
{
	struct ng_vpc_tx_begin_resp b;
	int err;

	if (tx_begin(c, 0, 0, &b) != 0)
		return (-1);
	if (set_local(c, b.tx_id, addr) == 0 &&
	    tx_commit(c, b.tx_id, b.active_generation, 0, NULL) == 0)
		return (0);
	err = errno;
	(void)tx_abort(c, b.tx_id);
	errno = err;
	return (-1);
}

/*
 * One datagram of len bytes of UDP payload from OV_PEER to the underlay
 * socket, and the node's stats once underlay_rx_packets has moved past
 * s0's (within 2 s; loopback delivers through the netisr).
 */
static int
ul_rx_one(struct vpc_ctx *c, size_t len, const struct ng_vpc_stats *s0,
    struct ng_vpc_stats *s1)
{
	uint8_t d[VPC_MAXFRAME];
	int i;

	memset(d, 0x5a, len);
	if (ov_udp_send(OV_PEER, 0, d, len) != 0)
		return (-1);
	for (i = 0; i < 40; i++) {
		if (vpc_get_stats(c, s1) != 0)
			return (-1);
		if (s1->underlay_rx_packets != s0->underlay_rx_packets)
			break;
		usleep(50000);
	}
	return (0);
}

/* A commit with local opens the socket: userland cannot bind there. */
static int
test_ul_open_on_commit(struct vpc_ctx *c)
{

	ASSERT_OK(ov_net_up());
	ASSERT_EQ(ul_bind_errno(OV_LOCAL), 0);
	ASSERT_OK(ul_commit_local(c, OV_LOCAL));
	ASSERT_EQ(ul_bind_errno(OV_LOCAL), EADDRINUSE);
	return (0);
}

/*
 * A commit that leaves local as it is leaves the socket alone: still
 * bound, and still receiving.
 */
static int
test_ul_unchanged_local_noop(struct vpc_ctx *c)
{
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_stats s0, s1, s2;
	uint32_t peer = OV_PEER;

	ASSERT_OK(ov_net_up());
	ASSERT_OK(ul_commit_local(c, OV_LOCAL));
	ASSERT_OK(vpc_get_stats(c, &s0));
	ASSERT_OK(ul_rx_one(c, 64, &s0, &s1));
	ASSERT_EQ(s1.underlay_rx_packets - s0.underlay_rx_packets, 1);
	/* Another change, local untouched. */
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(set_peers(c, b.tx_id, &peer, 1));
	ASSERT_OK(tx_commit(c, b.tx_id, b.active_generation, 0, NULL));
	ASSERT_EQ(ul_bind_errno(OV_LOCAL), EADDRINUSE);
	ASSERT_OK(ul_rx_one(c, 64, &s1, &s2));
	ASSERT_EQ(s2.underlay_rx_packets - s0.underlay_rx_packets, 2);
	ASSERT_EQ(s2.commits - s0.commits, 1);
	ASSERT_EQ(s2.commits_failed - s0.commits_failed, 0);
	return (0);
}

/* A new local moves the socket: the old address is free, the new held. */
static int
test_ul_rebind(struct vpc_ctx *c)
{

	ASSERT_OK(ov_net_up());
	ASSERT_OK(ul_commit_local(c, OV_LOCAL));
	ASSERT_EQ(ul_bind_errno(OV_LOCAL), EADDRINUSE);
	ASSERT_EQ(ul_bind_errno(OV_LOCAL2), 0);
	ASSERT_OK(ul_commit_local(c, OV_LOCAL2));
	ASSERT_EQ(ul_bind_errno(OV_LOCAL), 0);
	ASSERT_EQ(ul_bind_errno(OV_LOCAL2), EADDRINUSE);
	return (0);
}

/*
 * A local the socket cannot bind fails the commit and changes nothing:
 * an address on no interface (EADDRNOTAVAIL), and one whose port 4789
 * userland holds (EADDRINUSE).  The old socket stays bound, the
 * generation and its local stay.
 */
static int
test_ul_rebind_absent_addr(struct vpc_ctx *c)
{
	struct ng_vpc_stats s0, s1;
	struct sockaddr_in sin;
	union vpc_rawbuf u;
	uint64_t gen;
	int fd;

	ASSERT_OK(ov_net_up());
	ASSERT_OK(ul_commit_local(c, OV_LOCAL));
	ASSERT_OK(get_config(c, NG_VPC_CFG_NONE, 0, 0, &u, NULL));
	gen = CFG_RESP(&u)->generation;
	ASSERT_OK(vpc_get_stats(c, &s0));
	ASSERT_ERRNO(ul_commit_local(c, OV_ABSENT), EADDRNOTAVAIL);
	ASSERT_OK(vpc_get_stats(c, &s1));
	ASSERT_EQ(s1.commits_failed - s0.commits_failed, 1);
	ASSERT_EQ(s1.commits - s0.commits, 0);
	ASSERT_OK(get_config(c, NG_VPC_CFG_NONE, 0, 0, &u, NULL));
	ASSERT_EQ(CFG_RESP(&u)->local, OV_LOCAL);
	ASSERT_EQ(CFG_RESP(&u)->generation, gen);
	ASSERT_EQ(ul_bind_errno(OV_LOCAL), EADDRINUSE);

	/* Busy: userland holds OV_LOCAL2:4789. */
	ASSERT_SYS(fd = ov_fd(socket(AF_INET, SOCK_DGRAM, 0)));
	ov_sin(&sin, OV_LOCAL2, OV_PORT);
	ASSERT_SYS(bind(fd, (struct sockaddr *)&sin, sizeof(sin)));
	ASSERT_ERRNO(ul_commit_local(c, OV_LOCAL2), EADDRINUSE);
	ASSERT_OK(vpc_get_stats(c, &s1));
	ASSERT_EQ(s1.commits_failed - s0.commits_failed, 2);
	ASSERT_OK(get_config(c, NG_VPC_CFG_NONE, 0, 0, &u, NULL));
	ASSERT_EQ(CFG_RESP(&u)->local, OV_LOCAL);
	ASSERT_EQ(CFG_RESP(&u)->generation, gen);
	ASSERT_EQ(ul_bind_errno(OV_LOCAL), EADDRINUSE);
	return (0);
}

/* local 0 closes the socket. */
static int
test_ul_close_on_zero(struct vpc_ctx *c)
{

	ASSERT_OK(ov_net_up());
	ASSERT_OK(ul_commit_local(c, OV_LOCAL));
	ASSERT_EQ(ul_bind_errno(OV_LOCAL), EADDRINUSE);
	ASSERT_OK(ul_commit_local(c, 0));
	ASSERT_EQ(ul_bind_errno(OV_LOCAL), 0);
	return (0);
}

/* Node shutdown closes the socket. */
static int
test_ul_close_on_shutdown(struct vpc_ctx *c)
{

	ASSERT_OK(ov_net_up());
	ASSERT_OK(ul_commit_local(c, OV_LOCAL));
	ASSERT_EQ(ul_bind_errno(OV_LOCAL), EADDRINUSE);
	vpc_teardown(c);
	ASSERT_EQ(ul_bind_wait(OV_LOCAL, 0), 0);
	return (0);
}

/* The flood for ul_close_under_rx: datagrams to both locals until stop. */
struct ul_flood {
	int		fd;
	atomic_int	stop;
	unsigned long	sent;
};

static void *
ul_flooder(void *arg)
{
	struct ul_flood *f = arg;
	struct sockaddr_in to[2];
	uint8_t d[64];
	unsigned long i;

	memset(d, 0x5a, sizeof(d));
	ov_sin(&to[0], OV_LOCAL, OV_PORT);
	ov_sin(&to[1], OV_LOCAL2, OV_PORT);
	for (i = 0; atomic_load(&f->stop) == 0; i++)
		if (sendto(f->fd, d, sizeof(d), 0,
		    (struct sockaddr *)&to[i & 1], sizeof(to[0])) > 0)
			f->sent++;
	return (NULL);
}

/*
 * Close and rebind under receive load (close order: see ul_destroy()
 * in ng_vpc_ul.c): a thread floods both locals' 4789 while the
 * control thread moves local between OV_LOCAL, OV_LOCAL2 and 0, each
 * move closing a socket datagrams are reaching, then shuts the node
 * down with the flood still running.  The debug kernel must survive it
 * (the run's dmesg check covers WITNESS and panics), and both ports
 * are free after.
 */
static int
test_ul_close_under_rx(struct vpc_ctx *c)
{
	static const uint32_t locals[] = { OV_LOCAL, OV_LOCAL2, 0 };
	struct ng_vpc_stats s0, s1;
	struct sockaddr_in sin;
	struct ul_flood f;
	pthread_t t;
	int i, on = 1, rc;

	ASSERT_OK(ov_net_up());
	memset(&f, 0, sizeof(f));
	ASSERT_SYS(f.fd = ov_fd(socket(AF_INET, SOCK_DGRAM, 0)));
	ov_sin(&sin, OV_PEER, 0);
	ASSERT_SYS(setsockopt(f.fd, IPPROTO_IP, IP_BINDANY, &on,
	    sizeof(on)));
	ASSERT_SYS(bind(f.fd, (struct sockaddr *)&sin, sizeof(sin)));
	ASSERT_OK(vpc_get_stats(c, &s0));
	ASSERT_OK(pthread_create(&t, NULL, ul_flooder, &f));
	rc = 0;
	for (i = 0; i < 300 && rc == 0; i++)
		rc = ul_commit_local(c, locals[i % nitems(locals)]);
	if (rc == 0)
		rc = vpc_get_stats(c, &s1);
	if (rc == 0)
		rc = ul_commit_local(c, OV_LOCAL);
	/* The node goes with its socket still receiving. */
	if (rc == 0) {
		vpc_teardown(c);
		/* The shutdown message is queued: let it run under load. */
		usleep(200000);
	}
	atomic_store(&f.stop, 1);
	(void)pthread_join(t, NULL);
	ASSERT_OK(rc);
	printf("    %lu datagrams sent, %ju received\n", f.sent,
	    (uintmax_t)(s1.underlay_rx_packets - s0.underlay_rx_packets));
	ASSERT_EQ(s1.underlay_rx_packets > s0.underlay_rx_packets, 1);
	ASSERT_EQ(ul_bind_wait(OV_LOCAL, 0), 0);
	ASSERT_EQ(ul_bind_wait(OV_LOCAL2, 0), 0);
	return (0);
}

/*
 * Load on both paths at once, for ul_rebind_under_load and
 * ul_shutdown_under_load:
 *
 *   receive  UL_RX_THREADS threads send VXLAN from OV_PEER to port 4789
 *            of whichever local is current (l->local).  VNI 8, bound
 *            behind OV_PEER: decapsulated and sent out ovl-8 into a
 *            sink hub, so the receive path never counts nomem.
 *   send     UL_TX_THREADS threads send frames to OV_THERE2 into ovl-7,
 *            through a tee: the node can go while they send without a
 *            socket hook going (disconnect_race).  OV_THERE2 is mapped
 *            to UL_VTEP, which a blackhole route sends nowhere:
 *            ip_output() succeeds, and nothing the node sends enters
 *            the loopback's netisr queue.
 *
 * Loopback delivers through the IP netisr queue, and if_simloop()
 * ignores a full queue: a datagram sendto() took may be dropped there,
 * counted only in the queue's drops (net.isr.work).  While the load
 * runs, net.inet.udp.blackhole and blackhole_local are set, so a
 * datagram to a closed local draws no ICMP error, and the receive
 * side's datagrams are all the queue carries.
 */
#define	UL_RX_THREADS	4
#define	UL_TX_THREADS	2
#define	UL_FLIPS	200
#define	UL_DWELL_US	5000		/* between flips, under load */
#define	UL_VTEP		IP4(192, 0, 2, 98)

struct ul_load {
	struct vpc_ctx	*c;
	_Atomic uint32_t local;		/* where the receive side sends */
	atomic_int	stop;
	atomic_int	errs;		/* a sender could not start */
	atomic_llong	rx_sent;	/* datagrams the stack took */
	atomic_llong	tx_sent;	/* frames ovl-7 took */
	uint8_t		d[VPC_MAXFRAME];
	size_t		dlen;
	uint8_t		f[VPC_MAXFRAME];
	size_t		flen;
	pthread_t	t[UL_RX_THREADS + UL_TX_THREADS];
	int		nt;
};

static void *
ul_rx_sender(void *arg)
{
	struct ul_load *l = arg;
	struct sockaddr_in sin;
	unsigned long n;
	int fd;

	if ((fd = socket(AF_INET, SOCK_DGRAM, 0)) < 0) {
		atomic_fetch_add(&l->errs, 1);
		return (NULL);
	}
	ov_sin(&sin, OV_PEER, 0);
	if (bind(fd, (struct sockaddr *)&sin, sizeof(sin)) < 0) {
		atomic_fetch_add(&l->errs, 1);
		close(fd);
		return (NULL);
	}
	for (n = 1; atomic_load(&l->stop) == 0; n++) {
		ov_sin(&sin, atomic_load(&l->local), OV_PORT);
		if (sendto(fd, l->d, l->dlen, 0, (struct sockaddr *)&sin,
		    sizeof(sin)) == (ssize_t)l->dlen)
			atomic_fetch_add(&l->rx_sent, 1);
		if (n % 16 == 0)	/* leave the control thread some CPU */
			usleep(100);
	}
	close(fd);
	return (NULL);
}

static void *
ul_tx_sender(void *arg)
{
	struct ul_load *l = arg;

	unsigned long n;

	for (n = 1; atomic_load(&l->stop) == 0; n++) {
		if (vpc_send(l->c, "t", l->f, l->flen) == 0)
			atomic_fetch_add(&l->tx_sent, 1);
		if (n % 16 == 0)
			usleep(100);
	}
	return (NULL);
}

/* Set the int sysctl name to v at once, and back after the case. */
static int
ul_sysctl_set(const char *name, int v)
{
	size_t sz = sizeof(int);
	int old;

	if (sysctlbyname(name, &old, &sz, &v, sizeof(v)) < 0)
		return (-1);
	ov_undo("sysctl %s=%d > /dev/null", name, old);
	return (0);
}

/*
 * The node, the hub, the tee, the blackhole route and the UDP
 * blackhole; no traffic yet.
 */
static int
ul_load_setup(struct vpc_ctx *c, struct ul_load *l)
{
	uint8_t in[VPC_MAXFRAME];
	size_t ilen;

	memset(l, 0, sizeof(*l));
	l->c = c;
	if (ov_setup(c, OV_NOO | OV_VPC8 | OV_BIND8) != 0)
		return (1);
	ASSERT_OK(ov_map2(c, UL_VTEP));
	ov_undo("route -q delete -host 192.0.2.98 > /dev/null 2>&1");
	ASSERT_OK(ov_sh("route -q add -host 192.0.2.98 127.0.0.1 "
	    "-blackhole"));
	ASSERT_OK(ul_sysctl_set("net.inet.udp.blackhole", 1));
	ASSERT_OK(ul_sysctl_set("net.inet.udp.blackhole_local", 1));
	ASSERT_OK(vpc_unhook(c, "o8"));
	ASSERT_SYS(NgSendAsciiMsg(c->cs, c->path, "mkpeer { type=\"hub\" "
	    "ourhook=\"ovl-8\" peerhook=\"v\" }"));
	ASSERT_SYS(NgSendAsciiMsg(c->cs, ".:", "mkpeer { type=\"tee\" "
	    "ourhook=\"t\" peerhook=\"left\" }"));
	ASSERT_OK(dr_connect(c, "t", "ovl-7"));
	ilen = ov_rx_inner(in, 120, OV_THERE);
	l->dlen = ov_vxlan(l->d, 0x08, 8, in, ilen);
	l->flen = pp_ipv4(l->f, 100, ov_gw, ov_ovl, OV_HERE, OV_THERE2);
	atomic_store(&l->local, OV_LOCAL);
	return (0);
}

static int
ul_load_go(struct ul_load *l)
{
	int i;

	for (i = 0; i < UL_RX_THREADS + UL_TX_THREADS; i++) {
		if (pthread_create(&l->t[l->nt], NULL, i < UL_RX_THREADS ?
		    ul_rx_sender : ul_tx_sender, l) != 0)
			return (-1);
		l->nt++;
	}
	return (0);
}

static void
ul_load_stop(struct ul_load *l)
{
	int i;

	atomic_store(&l->stop, 1);
	for (i = 0; i < l->nt; i++)
		(void)pthread_join(l->t[i], NULL);
	l->nt = 0;
}

/* The stack's count of UDP datagrams to a port no socket holds. */
static int
ul_noport(uint64_t *v)
{
	struct udpstat us;
	size_t sz = sizeof(us);

	if (sysctlbyname("net.inet.udp.stats", &us, &sz, NULL, 0) < 0)
		return (-1);
	*v = us.udps_noport;
	return (0);
}

/* The drops of the IP netisr queue, over every workstream. */
static int
ul_isr_drops(uint64_t *v)
{
	struct sysctl_netisr_work *w;
	size_t sz, i;

	if (sysctlbyname("net.isr.work", NULL, &sz, NULL, 0) < 0)
		return (-1);
	sz += 16 * sizeof(*w);
	if ((w = malloc(sz)) == NULL)
		return (-1);
	if (sysctlbyname("net.isr.work", w, &sz, NULL, 0) < 0 ||
	    sz % sizeof(*w) != 0 || w[0].snw_version != sizeof(*w)) {
		free(w);
		return (-1);
	}
	for (*v = 0, i = 0; i < sz / sizeof(*w); i++)
		if (w[i].snw_proto == NETISR_IP)
			*v += w[i].snw_qdrops;
	free(w);
	return (0);
}

/* What the receive side's datagrams can end in, outside the node. */
struct ul_host {
	uint64_t	noport;
	uint64_t	qdrops;
};

static int
ul_host_ctrs(struct ul_host *h)
{

	return (ul_noport(&h->noport) != 0 || ul_isr_drops(&h->qdrops) != 0 ?
	    -1 : 0);
}

/*
 * The node's stats and the host's counters once none of
 * underlay_rx_packets, noport and the queue's drops has moved for
 * 200 ms (the netisr queue drained), within 5 s.
 */
static int
ul_settled(struct vpc_ctx *c, struct ng_vpc_stats *s, struct ul_host *h)
{
	struct ng_vpc_stats t;
	struct ul_host k;
	int i;

	if (vpc_get_stats(c, s) != 0 || ul_host_ctrs(h) != 0)
		return (-1);
	for (i = 0; i < 25; i++) {
		usleep(200000);
		if (vpc_get_stats(c, &t) != 0 || ul_host_ctrs(&k) != 0)
			return (-1);
		if (t.underlay_rx_packets == s->underlay_rx_packets &&
		    k.noport == h->noport && k.qdrops == h->qdrops) {
			*s = t;
			return (0);
		}
		*s = t;
		*h = k;
	}
	return (-1);
}

/*
 * Rebind under load on both paths (spec section 4.4): with the load
 * above running, the control thread moves local between OV_LOCAL and
 * OV_LOCAL2 UL_FLIPS times, UL_DWELL_US apart; the receive side
 * follows each move once its commit returned.  The debug kernel must
 * survive it (the run's dmesg check covers WITNESS and panics), and
 * nothing goes uncounted:
 *
 *   receive  every datagram sendto() took either reached the node's
 *            socket (underlay_rx_packets), or found no socket on its
 *            address (the stack's udps_noport, from the
 *            net.inet.udp.stats sysctl): sent while its local was
 *            being, or had been, closed; or was dropped by the full
 *            netisr queue before IP saw it (see above).
 *   send     ovl_rx_packets = underlay_tx_packets + nomem + tx_error +
 *            no_underlay + map_miss.
 *
 * ul_close_under_rx covers moves to local 0 under receive load; this
 * adds the send side and the two identities.
 */
static int
test_ul_rebind_under_load(struct vpc_ctx *c)
{
	struct ng_vpc_stats s0, s1;
	struct ul_host h0, h1;
	struct ul_load *l;
	long long rx, nop, qd, ovl, utx, nomem, txe, nou, miss, ovl0, miss0;
	double t0;
	uint32_t addr;
	int i, rc;

	if ((l = malloc(sizeof(*l))) == NULL)
		return (1);
	rc = ul_load_setup(c, l);
	if (rc == 0 && (vpc_get_stats(c, &s0) != 0 || ul_host_ctrs(&h0) != 0))
		rc = 1;
	ovl0 = ov_vctr(c, OV_VPC, VC(ovl_rx_packets));
	miss0 = ov_vctr(c, OV_VPC, VC(map_miss));
	t0 = now_us();
	if (rc == 0 && ul_load_go(l) != 0)
		rc = 1;
	for (i = 0; i < UL_FLIPS && rc == 0; i++) {
		addr = (i & 1) != 0 ? OV_LOCAL : OV_LOCAL2;
		if (ul_commit_local(c, addr) != 0) {
			printf("    FAIL: flip %d to %#x: errno %d\n", i, addr,
			    errno);
			rc = 1;
		} else {
			atomic_store(&l->local, addr);
			usleep(UL_DWELL_US);
		}
	}
	ul_load_stop(l);
	t0 = now_us() - t0;
	if (rc == 0 && ul_settled(c, &s1, &h1) != 0) {
		printf("    FAIL: the counters never settled\n");
		rc = 1;
	}
	if (rc != 0) {
		free(l);
		return (rc);
	}
	rx = (long long)(s1.underlay_rx_packets - s0.underlay_rx_packets);
	nop = (long long)(h1.noport - h0.noport);
	qd = (long long)(h1.qdrops - h0.qdrops);
	ovl = ov_vctr(c, OV_VPC, VC(ovl_rx_packets)) - ovl0;
	miss = ov_vctr(c, OV_VPC, VC(map_miss)) - miss0;
	utx = (long long)(s1.underlay_tx_packets - s0.underlay_tx_packets);
	nomem = (long long)(s1.nomem - s0.nomem);
	txe = (long long)(s1.tx_error - s0.tx_error);
	nou = (long long)(s1.no_underlay - s0.no_underlay);
	printf("[%d flips in %.1f s; receive: %lld sent = underlay_rx %lld "
	    "+ noport %lld + netisr drops %lld; send: %lld into ovl-7, "
	    "ovl_rx %lld = underlay_tx %lld + nomem %lld + tx_error %lld + "
	    "no_underlay %lld + map_miss %lld] ", UL_FLIPS,
	    t0 / 1e6, (long long)atomic_load(&l->rx_sent), rx, nop,
	    qd, (long long)atomic_load(&l->tx_sent), ovl, utx, nomem, txe,
	    nou, miss);
	ASSERT_EQ(atomic_load(&l->errs), 0);
	ASSERT_EQ(atomic_load(&l->rx_sent) > 0, 1);
	ASSERT_EQ(rx > 0 && nop > 0 && utx > 0, 1);
	ASSERT_EQ(atomic_load(&l->rx_sent), rx + nop + qd);
	ASSERT_EQ(ovl, utx + nomem + txe + nou + miss);
	free(l);
	return (0);
}

/*
 * Shutdown under the same load: the node goes while both paths run.
 * Afterwards port 4789 of both locals is free, no vpc node is left, and
 * dmesg has no lock order reversal (the run's check covers the rest).
 */
static int
test_ul_shutdown_under_load(struct vpc_ctx *c)
{
	struct ng_vpc_stats s0, s1;
	struct ng_vpc_version v;
	struct ul_load *l;
	int rc;

	if ((l = malloc(sizeof(*l))) == NULL)
		return (1);
	rc = ul_load_setup(c, l);
	if (rc == 0 && vpc_get_stats(c, &s0) != 0)
		rc = 1;
	if (rc == 0 && ul_load_go(l) != 0)
		rc = 1;
	if (rc == 0) {
		sleep(1);
		if (vpc_get_stats(c, &s1) != 0)
			rc = 1;
	}
	/* The node goes, its socket receiving and ovl-7 sending. */
	if (rc == 0 && NgSendAsciiMsg(c->cs, c->path, "shutdown") < 0)
		rc = 1;
	if (rc == 0)
		usleep(300000);
	ul_load_stop(l);
	if (rc != 0) {
		free(l);
		return (rc);
	}
	printf("[before the shutdown: underlay_rx %ju, underlay_tx %ju; "
	    "%lld datagrams, %lld frames sent in all] ",
	    (uintmax_t)(s1.underlay_rx_packets - s0.underlay_rx_packets),
	    (uintmax_t)(s1.underlay_tx_packets - s0.underlay_tx_packets),
	    (long long)atomic_load(&l->rx_sent),
	    (long long)atomic_load(&l->tx_sent));
	ASSERT_EQ(atomic_load(&l->errs), 0);
	free(l);
	ASSERT_EQ(s1.underlay_rx_packets > s0.underlay_rx_packets, 1);
	ASSERT_EQ(s1.underlay_tx_packets > s0.underlay_tx_packets, 1);
	ASSERT_EQ(ul_bind_wait(OV_LOCAL, 0), 0);
	ASSERT_EQ(ul_bind_wait(OV_LOCAL2, 0), 0);
	ASSERT_ERRNO(vpc_msg_resp(c, NGM_VPC_GETVERSION, NULL, 0, &v,
	    sizeof(v)), ENOENT);
	ASSERT_EQ(ov_sh("ngctl list | grep -Eq 'Type: vpc[[:space:]]'"), -1);
	ASSERT_EQ(vpc_dmesg_has("lock order reversal"), 0);
	return (0);
}

/*
 * A node with a bound underlay socket holds the module: kldunload
 * fails (EBUSY) and the socket stays bound.  Once the node is shut
 * down the unload succeeds and the port is free.  The module is loaded
 * again for the cases after this one.
 */
static int
test_unload_busy_with_socket(struct vpc_ctx *c)
{
	int i, rc, err, loaded, reload;

	ASSERT_OK(ov_net_up());
	ASSERT_OK(ul_commit_local(c, OV_LOCAL));
	ASSERT_ERRNO(vpc_kld_unload(), EBUSY);
	ASSERT_EQ(vpc_kld_loaded(), 1);
	ASSERT_EQ(ul_bind_errno(OV_LOCAL), EADDRINUSE);
	vpc_teardown(c);
	/* The shutdown message is queued: EBUSY until it has run. */
	for (i = 0; i < 40; i++) {
		if ((rc = vpc_kld_unload()) == 0 || errno != EBUSY)
			break;
		usleep(50000);
	}
	err = errno;
	loaded = vpc_kld_loaded();
	reload = vpc_kld_ensure();
	if (rc != 0)
		printf("    unload after shutdown: errno %d\n", err);
	ASSERT_EQ(rc, 0);
	ASSERT_EQ(loaded, 0);
	ASSERT_OK(reload);
	ASSERT_EQ(ul_bind_errno(OV_LOCAL), 0);
	return (0);
}

/* A datagram at the socket: one packet, its UDP payload in bytes. */
static int
test_ul_counts_rx(struct vpc_ctx *c)
{
	struct ng_vpc_stats s0, s1;

	ASSERT_OK(ov_net_up());
	ASSERT_OK(ul_commit_local(c, OV_LOCAL));
	ASSERT_OK(vpc_get_stats(c, &s0));
	ASSERT_OK(ul_rx_one(c, 100, &s0, &s1));
	ASSERT_EQ(s1.underlay_rx_packets - s0.underlay_rx_packets, 1);
	ASSERT_EQ(s1.underlay_rx_bytes - s0.underlay_rx_bytes, 100);
	ASSERT_NONE(c, 100);
	return (0);
}

/* The Internet checksum of the n (even) bytes at p, as stored. */
static uint16_t
ul_cksum(const uint8_t *p, size_t n)
{
	uint32_t sum;
	size_t i;

	for (sum = 0, i = 0; i + 1 < n; i += 2)
		sum += be16dec(p + i);
	while ((sum >> 16) != 0)
		sum = (sum & 0xffff) + (sum >> 16);
	return ((uint16_t)~sum);
}

/*
 * An ICMP port unreachable about a datagram OV_LOCAL:4789 ->
 * OV_VTEP:4789, as the VTEP's host would send it, delivered to
 * OV_LOCAL: UDP hands it to the socket's ICMP callback, which counts
 * icmp_err once, and nothing else moves.
 */
static int
test_ul_icmp_err(struct vpc_ctx *c)
{
	uint8_t m[ICMP_MINLEN + sizeof(struct ip) + 8];
	struct ng_vpc_stats s0, s1;
	struct sockaddr_in sin;
	struct ip *ip;
	int fd, i;

	ASSERT_OK(ov_net_up());
	ASSERT_OK(ul_commit_local(c, OV_LOCAL));
	memset(m, 0, sizeof(m));
	m[0] = ICMP_UNREACH;
	m[1] = ICMP_UNREACH_PORT;
	ip = (struct ip *)(void *)(m + ICMP_MINLEN);
	ip->ip_v = 4;
	ip->ip_hl = sizeof(*ip) >> 2;
	ip->ip_len = htons(sizeof(*ip) + 8 + 16);
	ip->ip_ttl = 64;
	ip->ip_p = IPPROTO_UDP;
	ip->ip_src.s_addr = OV_LOCAL;
	ip->ip_dst.s_addr = OV_VTEP;
	be16enc(m + ICMP_MINLEN + sizeof(*ip), OV_PORT);
	be16enc(m + ICMP_MINLEN + sizeof(*ip) + 2, OV_PORT);
	be16enc(m + ICMP_MINLEN + sizeof(*ip) + 4, 8 + 16);
	be16enc(m + 2, ul_cksum(m, sizeof(m)));
	ASSERT_SYS(fd = ov_fd(socket(AF_INET, SOCK_RAW, IPPROTO_ICMP)));
	ov_sin(&sin, OV_LOCAL, 0);
	ASSERT_OK(vpc_get_stats(c, &s0));
	ASSERT_EQ(sendto(fd, m, sizeof(m), 0, (struct sockaddr *)&sin,
	    sizeof(sin)), sizeof(m));
	for (i = 0; i < 40; i++) {
		ASSERT_OK(vpc_get_stats(c, &s1));
		if (s1.icmp_err != s0.icmp_err)
			break;
		usleep(50000);
	}
	usleep(100000);
	ASSERT_OK(vpc_get_stats(c, &s1));
	ASSERT_EQ(s1.icmp_err - s0.icmp_err, 1);
	ASSERT_EQ(s1.underlay_rx_packets - s0.underlay_rx_packets, 0);
	return (0);
}

/* ---- Statistics ---------------------------------------------------- */

/*
 * Every counter as one vector: the node's, then port 1's, then VPC 7's,
 * each list in ABI order.  The names come from the same X-macros as
 * the structures.
 */
#define	SV_NC		NG_VPC_NC_COUNT
#define	SV_PC		NG_VPC_PC_COUNT
#define	SV_VC		NG_VPC_VC_COUNT
#define	SV_N		(SV_NC + SV_PC + SV_VC)
#define	SV_S(n)		(NG_VPC_NC_##n)
#define	SV_P(n)		(SV_NC + NG_VPC_PC_##n)
#define	SV_V(n)		(SV_NC + SV_PC + NG_VPC_VC_##n)

#define	SV_X_NAME(n)	#n,
static const char *const sv_nc_name[] = {
	NG_VPC_NODE_COUNTERS(SV_X_NAME)
};
static const char *const sv_pc_name[] = {
	NG_VPC_PORT_COUNTERS(SV_X_NAME)
};
static const char *const sv_vc_name[] = {
	NG_VPC_VPC_COUNTERS(SV_X_NAME)
};

/* The counters close each stats structure, as uint64_t, in list order. */
_Static_assert(offsetof(struct ng_vpc_stats, underlay_rx_packets) +
    8 * NG_VPC_NC_COUNT == sizeof(struct ng_vpc_stats), "node counters");
_Static_assert(offsetof(struct ng_vpc_port_stats, port_rx_packets) +
    8 * NG_VPC_PC_COUNT == sizeof(struct ng_vpc_port_stats),
    "port counters");
_Static_assert(offsetof(struct ng_vpc_vpc_stats, ovl_rx_packets) +
    8 * NG_VPC_VC_COUNT == sizeof(struct ng_vpc_vpc_stats), "vpc counters");

static void
sv_name(int i, char *b, size_t len)
{

	if (i < SV_NC)
		snprintf(b, len, "node %s", sv_nc_name[i]);
	else if (i < SV_NC + SV_PC)
		snprintf(b, len, "port %s", sv_pc_name[i - SV_NC]);
	else
		snprintf(b, len, "vpc %s", sv_vc_name[i - SV_NC - SV_PC]);
}

static void
sv_node_vec(const struct ng_vpc_stats *s, uint64_t *v)
{

	memcpy(v, (const char *)s + offsetof(struct ng_vpc_stats,
	    underlay_rx_packets), 8 * SV_NC);
}

static void
sv_port_vec(const struct ng_vpc_port_stats *s, uint64_t *v)
{

	memcpy(v, (const char *)s + offsetof(struct ng_vpc_port_stats,
	    port_rx_packets), 8 * SV_PC);
}

static void
sv_vpc_vec(const struct ng_vpc_vpc_stats *s, uint64_t *v)
{

	memcpy(v, (const char *)s + offsetof(struct ng_vpc_vpc_stats,
	    ovl_rx_packets), 8 * SV_VC);
}

static int
sv_snap(struct vpc_ctx *c, uint64_t v[SV_N])
{
	struct ng_vpc_stats s;
	struct ng_vpc_port_stats ps;
	struct ng_vpc_vpc_stats vs;

	if (vpc_get_stats(c, &s) != 0 || port_stats(c, 1, &ps) != 0 ||
	    vpc_stats_of(c, OV_VPC, &vs) != 0)
		return (-1);
	sv_node_vec(&s, v);
	sv_port_vec(&ps, v + SV_NC);
	sv_vpc_vec(&vs, v + SV_NC + SV_PC);
	return (0);
}

struct sv_exp {
	int		i;	/* SV_S(), SV_P() or SV_V() */
	uint64_t	d;	/* how much it moves */
};

struct sv {
	uint64_t	v[SV_N];	/* before the step */
	uint8_t		seen[SV_N];	/* moved in some step */
	int		steps;
};

/*
 * One step: the counters in e move by exactly their d, every other
 * counter of the node, port 1 and VPC 7 stays as it was.  Received
 * datagrams arrive queued, so wait up to 2 s for e, then 50 ms for
 * anything that should not come; frames delivered meanwhile are read
 * and dropped.
 */
static int
sv_step(struct vpc_ctx *c, struct sv *sv, const char *what,
    const struct sv_exp *e, size_t ne)
{
	uint64_t want[SV_N], now[SV_N];
	char name[64];
	size_t k;
	int i, t, met;

	memset(want, 0, sizeof(want));
	for (k = 0; k < ne; k++)
		want[e[k].i] += e[k].d;
	for (t = 0; t < 100; t++) {
		vpc_drain(c);
		if (sv_snap(c, now) != 0) {
			printf("    FAIL %s: stats: errno %d\n", what, errno);
			return (1);
		}
		for (i = 0, met = 1; i < SV_N && met; i++)
			if (now[i] - sv->v[i] < want[i])
				met = 0;
		if (met)
			break;
		usleep(20000);
	}
	usleep(50000);
	vpc_drain(c);
	if (sv_snap(c, now) != 0) {
		printf("    FAIL %s: stats: errno %d\n", what, errno);
		return (1);
	}
	for (i = 0; i < SV_N; i++) {
		if (now[i] - sv->v[i] == want[i])
			continue;
		sv_name(i, name, sizeof(name));
		printf("    FAIL %s: %s moved %lld, expected %lld\n", what,
		    name, (long long)(now[i] - sv->v[i]),
		    (long long)want[i]);
		return (1);
	}
	for (k = 0; k < ne; k++)
		if (e[k].d != 0)
			sv->seen[e[k].i] = 1;
	memcpy(sv->v, now, sizeof(now));
	sv->steps++;
	return (0);
}

#define	SV_STEP(what, ...) do {						\
	const struct sv_exp e_[] = { __VA_ARGS__ };			\
									\
	if (sv_step(c, &sv, (what), e_, nitems(e_)) != 0)		\
		return (1);						\
} while (0)

/*
 * The graph of both earlier sections on one node: port 1 (spec 6.2,
 * 6.4) in VPC 7 / VNI 7 with its overlay (6.1, 6.3), the ARP limit at
 * 1/s burst 1, and two hooks whose objects do not exist: port-2 and
 * ovl-9.
 */
static int
sv_setup(struct vpc_ctx *c)
{
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_limits lim;
	struct ng_vpc_port p;
	struct ng_vpc_bind bd;
	struct ng_vpc_map mp;
	uint32_t peers[2] = { OV_PEER, OV_PEER2 };

	ASSERT_OK(ov_net_up());
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(set_vpc(c, b.tx_id, OV_VPC, OV_VNI));
	mk_port(&p, 1, OV_VPC, PP_IP);
	memcpy(p.mac, pp_mac, 6);
	memcpy(p.eif_mac, pp_eif, 6);
	ASSERT_OK(put_port(c, b.tx_id, &p));
	ASSERT_OK(set_local(c, b.tx_id, OV_LOCAL));
	ASSERT_OK(set_peers(c, b.tx_id, peers, 2));
	memset(&mp, 0, sizeof(mp));
	mp.vpc_id = OV_VPC;
	mp.dst = OV_THERE;
	mp.vtep = OV_VTEP;
	ASSERT_OK(tx_maps(c, NGM_VPC_TX_ADDMAP, b.tx_id, &mp, 1));
	memset(&bd, 0, sizeof(bd));
	bd.outer_src = OV_PEER;
	bd.vni = OV_VNI;
	bd.inner_src = OV_THERE;
	ASSERT_OK(tx_binds(c, NGM_VPC_TX_ADDBIND, b.tx_id, &bd, 1));
	memset(&lim, 0, sizeof(lim));
	lim.arp_rate = 1;
	lim.arp_burst = 1;
	ASSERT_OK(set_limits(c, b.tx_id, &lim));
	ASSERT_OK(tx_commit(c, b.tx_id, 0, 0, NULL));
	ASSERT_OK(vpc_hook(c, "p", "port-1"));
	ASSERT_OK(vpc_hook(c, "l", "pol-1"));
	ASSERT_OK(vpc_hook(c, "f", "fab-1"));
	ASSERT_OK(vpc_hook(c, "e", "eif-1"));
	ASSERT_OK(vpc_hook(c, "o", "ovl-7"));
	ASSERT_OK(vpc_hook(c, "q", "port-2"));
	ASSERT_OK(vpc_hook(c, "x", "ovl-9"));
	return (0);
}

/*
 * Every counter of spec section 8 and of the appended lists, driven by
 * the frames of the port and overlay tests: each step moves exactly the
 * counters it names and no other counter of the node, the port or the
 * VPC.  At the end every counter has moved in some step, except those
 * not driven here: hook_gone needs a hook to die between Netgraph's
 * check and rcvdata's load and nomem an allocation failure, which the
 * test VM cannot cause; icmp_err an ICMP error (ul_icmp_err drives it);
 * and tx_error a send the host refuses (ovl_tx_error_unreachable and
 * ovl_df_not_fragmented drive it).  All of those must still read 0.
 */
static int
test_stats_every_counter(struct vpc_ctx *c)
{
	static const int undriven[] = {
		SV_S(hook_gone), SV_S(nomem), SV_S(icmp_err), SV_S(tx_error),
	};
	uint8_t f[VPC_MAXFRAME], in[VPC_MAXFRAME], d[VPC_MAXFRAME];
	const uint32_t rtr = PP_GWIP;
	struct ng_vpc_tx_begin_resp b, b2;
	struct ng_vpc_limits lim;
	struct sockaddr_in from;
	struct sv sv;
	char name[64];
	size_t k, len, ilen, dlen;
	int fd, i, missing;

	if (sv_setup(c) != 0)
		return (1);
	ASSERT_SYS(fd = ov_rx_open(OV_VTEP));
	memset(&sv, 0, sizeof(sv));
	ASSERT_OK(sv_snap(c, sv.v));

	/* The port: what passes (6.2, 6.4). */
	len = pp_ipv4(f, 100, pp_gw, pp_mac, PP_IP, PP_PEERIP);
	ASSERT_OK(vpc_send(c, "p", f, len));
	SV_STEP("port to pol", { SV_P(port_rx_packets), 1 },
	    { SV_P(port_rx_bytes), len }, { SV_P(pol_tx_packets), 1 },
	    { SV_P(pol_tx_bytes), len });
	len = pp_ipv4(f, 110, pp_other, pp_eif, PP_PEERIP, PP_IP);
	ASSERT_OK(vpc_send(c, "l", f, len));
	SV_STEP("pol to port", { SV_P(port_tx_packets), 1 },
	    { SV_P(port_tx_bytes), len });
	len = pp_ipv4(f, 120, pp_gw, pp_mac, PP_IP, PP_PEERIP);
	ASSERT_OK(vpc_send(c, "f", f, len));
	SV_STEP("fab to eif", { SV_P(eif_tx_packets), 1 },
	    { SV_P(eif_tx_bytes), len });
	len = pp_ipv4(f, 130, pp_mac, pp_eif, PP_PEERIP, PP_IP);
	ASSERT_OK(vpc_send(c, "e", f, len));
	SV_STEP("eif to fab", { SV_P(eif_rx_packets), 1 },
	    { SV_P(eif_rx_bytes), len }, { SV_P(fab_tx_packets), 1 },
	    { SV_P(fab_tx_bytes), len });

	/* The port: every drop of the guest's side (6.2). */
#define	SV_PORT_DROP(what, ctr, l) do {					\
	ASSERT_OK(vpc_send(c, "p", f, (l)));				\
	SV_STEP((what), { SV_P(port_rx_packets), 1 },			\
	    { SV_P(port_rx_bytes), (l) }, { SV_P(ctr), 1 });		\
} while (0)
	len = pp_ipv4(f, 100, pp_gw, pp_other, PP_IP, PP_PEERIP);
	SV_PORT_DROP("eth src", spoof_src_mac, len);
	len = pp_arp(f, pp_bcast, pp_mac, 1, pp_other, PP_IP, pp_zero,
	    PP_GWIP);
	SV_PORT_DROP("arp sha", spoof_arp_sha, len);
	len = pp_arp_req(f, pp_bcast, IP4(10, 20, 1, 12), PP_GWIP);
	SV_PORT_DROP("arp spa", spoof_arp_spa, len);
	len = pp_ipv4(f, 100, pp_gw, pp_mac, IP4(10, 20, 1, 12), PP_PEERIP);
	SV_PORT_DROP("ip src", spoof_ip_src, len);
	len = pp_ipv4(f, 100, pp_gw, pp_mac, PP_IP, PP_PEERIP);
	be16enc(f + 12, 0x86dd);
	SV_PORT_DROP("ipv6", ethertype, len);
	len = pp_ipv4(f, 100, pp_bcast, pp_mac, PP_IP, PP_PEERIP);
	SV_PORT_DROP("ipv4 to bcast", ipv4_not_to_gw_mac, len);
	len = pp_arp_req(f, pp_bcast, PP_IP, PP_IP);
	SV_PORT_DROP("gratuitous arp", arp_self_unanswered, len);
	len = pp_arp(f, pp_gw, pp_mac, 2, pp_mac, PP_IP, pp_gw, PP_GWIP);
	SV_PORT_DROP("arp reply", arp_dropped, len);
	len = pp_ipv4(f, 300, pp_bcast, pp_mac, 0, IP4(255, 255, 255, 255));
	be16enc(f + 34, 68);
	be16enc(f + 36, 67);
	SV_PORT_DROP("dhcp", dhcp_reserved, len);
	len = pp_ipv4(f, 100, pp_gw, pp_mac, PP_IP, PP_PEERIP);
	f[14] = 0x65;
	SV_PORT_DROP("ip version", ipv4_malformed, len);
	/* The bucket holds one: answered, then the next one is over. */
	len = pp_arp_req(f, pp_bcast, PP_IP, PP_GWIP);
	ASSERT_OK(vpc_send(c, "p", f, len));
	SV_STEP("arp answered", { SV_P(port_rx_packets), 1 },
	    { SV_P(port_rx_bytes), len }, { SV_P(arp_answered), 1 },
	    { SV_P(port_tx_packets), 1 }, { SV_P(port_tx_bytes), 60 });
	SV_PORT_DROP("arp over the limit", arp_ratelimited, len);
#undef SV_PORT_DROP

	/* The port: the VPC router's side (6.4). */
#define	SV_EIF_DROP(what, ctr, l) do {					\
	ASSERT_OK(vpc_send(c, "e", f, (l)));				\
	SV_STEP((what), { SV_P(eif_rx_packets), 1 },			\
	    { SV_P(eif_rx_bytes), (l) }, { SV_P(ctr), 1 });		\
} while (0)
	len = pp_ipv4(f, 100, pp_mac, pp_other, PP_PEERIP, PP_IP);
	SV_EIF_DROP("eif src", eif_bad_src, len);
	len = pp_arp(f, pp_bcast, pp_eif, 1, pp_eif, PP_GWIP, pp_zero,
	    IP4(10, 20, 1, 12));
	SV_EIF_DROP("router arp, other", vpc_arp_unanswered, len);
	len = pp_ipv4(f, 100, pp_mac, pp_eif, PP_PEERIP, PP_IP);
	be16enc(f + 12, 0x86dd);
	SV_EIF_DROP("eif ipv6", vpc_ethertype, len);
	len = pp_arp(f, pp_mac, pp_eif, 2, pp_eif, PP_GWIP, pp_mac, PP_IP);
	SV_EIF_DROP("eif arp reply", vpc_arp_dropped, len);
	len = pp_arp(f, pp_bcast, pp_eif, 1, pp_eif, PP_GWIP, pp_zero,
	    PP_GWIP);
	SV_EIF_DROP("router gratuitous", vpc_arp_self_unanswered, len);
	len = pp_arp(f, pp_bcast, pp_eif, 1, pp_eif, PP_GWIP, pp_zero, PP_IP);
	ASSERT_OK(vpc_send(c, "e", f, len));
	SV_STEP("router arp, guest", { SV_P(eif_rx_packets), 1 },
	    { SV_P(eif_rx_bytes), len }, { SV_P(vpc_arp_answered), 1 },
	    { SV_P(eif_tx_packets), 1 }, { SV_P(eif_tx_bytes), 60 });
#undef SV_EIF_DROP

	/* Hooks whose object the generation lacks (6.4, last rule). */
	len = pp_ipv4(f, 100, pp_gw, pp_mac, PP_IP, PP_PEERIP);
	ASSERT_OK(vpc_send(c, "q", f, len));
	SV_STEP("no port", { SV_S(no_port_config), 1 });
	ASSERT_OK(vpc_send(c, "x", f, len));
	SV_STEP("no vpc", { SV_S(unknown_vpc), 1 });

	/* The VPC: send, the router's ARP and the drops on ovl- (6.3, 6.4). */
	len = pp_ipv4(f, 100, ov_gw, ov_ovl, OV_HERE, OV_THERE);
	ASSERT_OK(vpc_send(c, "o", f, len));
	SV_STEP("encap", { SV_V(ovl_rx_packets), 1 },
	    { SV_V(ovl_rx_bytes), len }, { SV_S(underlay_tx_packets), 1 },
	    { SV_S(underlay_tx_bytes), 8 + len });
	ASSERT_EQ(ov_rx_recv(fd, d, sizeof(d), 1000, &from), 8 + len);
#define	SV_OVL_DROP(what, ctr, l) do {					\
	ASSERT_OK(vpc_send(c, "o", f, (l)));				\
	SV_STEP((what), { SV_V(ovl_rx_packets), 1 },			\
	    { SV_V(ovl_rx_bytes), (l) }, { SV_V(ctr), 1 });		\
} while (0)
	len = pp_ipv4(f, 100, ov_gw, ov_ovl, OV_HERE, IP4(10, 20, 2, 6));
	SV_OVL_DROP("map miss", map_miss, len);
	len = pp_ipv4(f, 14 + 1391, ov_gw, ov_ovl, OV_HERE, OV_THERE);
	SV_OVL_DROP("oversize", oversize, len);
	len = pp_ipv4(f, 100, ov_gw, ov_ovl, OV_HERE, OV_THERE);
	f[14] = 0x65;
	SV_OVL_DROP("send ip version", inner_malformed, len);
	len = pp_ipv4(f, 100, ov_gw, ov_ovl, OV_HERE, OV_THERE);
	be16enc(f + 12, 0x86dd);
	SV_OVL_DROP("ovl ipv6", vpc_ethertype, len);
	len = pp_arp(f, ov_gw, ov_ovl, 2, ov_ovl, rtr, ov_gw, PP_PEERIP);
	SV_OVL_DROP("ovl arp reply", vpc_arp_dropped, len);
	len = pp_arp(f, pp_bcast, ov_ovl, 1, ov_ovl, rtr, pp_zero, rtr);
	SV_OVL_DROP("ovl gratuitous", vpc_arp_self_unanswered, len);
#undef SV_OVL_DROP
	len = pp_arp(f, pp_bcast, ov_ovl, 1, ov_ovl, rtr, pp_zero,
	    PP_PEERIP);
	ASSERT_OK(vpc_send(c, "o", f, len));
	SV_STEP("ovl arp", { SV_V(ovl_rx_packets), 1 },
	    { SV_V(ovl_rx_bytes), len }, { SV_V(vpc_arp_answered), 1 },
	    { SV_V(ovl_tx_packets), 1 }, { SV_V(ovl_tx_bytes), 60 });

	/* Receive (6.1): what passes, then each drop in step order. */
	ilen = ov_rx_inner(in, 120, OV_THERE);
	dlen = ov_vxlan(d, 0x08, OV_VNI, in, ilen);
	ASSERT_OK(ov_udp_send(OV_PEER, 0, d, dlen));
	SV_STEP("receive", { SV_S(underlay_rx_packets), 1 },
	    { SV_S(underlay_rx_bytes), dlen }, { SV_V(ovl_tx_packets), 1 },
	    { SV_V(ovl_tx_bytes), ilen });
#define	SV_RX_DROP(what, src, ctr) do {					\
	ASSERT_OK(ov_udp_send((src), 0, d, dlen));			\
	SV_STEP((what), { SV_S(underlay_rx_packets), 1 },		\
	    { SV_S(underlay_rx_bytes), dlen }, { (ctr), 1 });		\
} while (0)
	SV_RX_DROP("stranger", OV_STRANGER, SV_S(peer_unknown));
	SV_RX_DROP("own address", OV_LOCAL, SV_S(peer_unknown));
	SV_RX_DROP("other peer", OV_PEER2, SV_S(binding_miss));
	dlen = ov_vxlan(d, 0xf7, OV_VNI, in, ilen);
	SV_RX_DROP("no I flag", OV_PEER, SV_S(not_vxlan));
	dlen = ov_vxlan(d, 0x08, 8, in, ilen);
	SV_RX_DROP("vni 8", OV_PEER, SV_S(unknown_vni));
	be16enc(in + 12, 0x86dd);
	dlen = ov_vxlan(d, 0x08, OV_VNI, in, ilen);
	SV_RX_DROP("inner ipv6", OV_PEER, SV_V(inner_ethertype));
	ilen = ov_rx_inner(in, 120, OV_THERE);
	in[14] = 0x44;
	dlen = ov_vxlan(d, 0x08, OV_VNI, in, ilen);
	SV_RX_DROP("inner ihl", OV_PEER, SV_V(inner_malformed));
#undef SV_RX_DROP

	/* Control: the transaction counters. */
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	SV_STEP("begin", { SV_S(commits), 0 });
	ASSERT_OK(tx_commit(c, b.tx_id, 1, 0, NULL));
	SV_STEP("commit", { SV_S(commits), 1 });
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_ERRNO(tx_commit(c, b.tx_id, 1, 0, NULL), ESTALE);
	SV_STEP("stale", { SV_S(commits_stale), 1 });
	memset(&lim, 0, sizeof(lim));
	lim.max_peers = 1;
	ASSERT_OK(set_limits(c, b.tx_id, &lim));
	ASSERT_ERRNO(tx_commit(c, b.tx_id, 2, 0, NULL), ENOSPC);
	SV_STEP("over a limit", { SV_S(commits_failed), 1 });
	ASSERT_OK(tx_abort(c, b.tx_id));
	SV_STEP("abort", { SV_S(tx_aborts), 1 });
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(tx_begin(c, 0, NG_VPC_TXF_FORCE, &b2));
	SV_STEP("forced", { SV_S(tx_forced), 1 });
	ASSERT_OK(tx_abort(c, b2.tx_id));
	SV_STEP("abort forced", { SV_S(tx_aborts), 1 });

	/* Missing peers: pol- (5), fab-'s eif- (6.4), ovl- (6.1 step 6). */
	ASSERT_OK(vpc_unhook(c, "l"));
	len = pp_ipv4(f, 100, pp_gw, pp_mac, PP_IP, PP_PEERIP);
	ASSERT_OK(vpc_send(c, "p", f, len));
	SV_STEP("no pol", { SV_P(port_rx_packets), 1 },
	    { SV_P(port_rx_bytes), len }, { SV_P(no_policy_peer), 1 });
	ASSERT_OK(vpc_unhook(c, "e"));
	ASSERT_OK(vpc_send(c, "f", f, len));
	SV_STEP("no eif", { SV_P(no_peer), 1 });
	ASSERT_OK(vpc_unhook(c, "o"));
	ilen = ov_rx_inner(in, 120, OV_THERE);
	dlen = ov_vxlan(d, 0x08, OV_VNI, in, ilen);
	ASSERT_OK(ov_udp_send(OV_PEER, 0, d, dlen));
	SV_STEP("no ovl", { SV_S(underlay_rx_packets), 1 },
	    { SV_S(underlay_rx_bytes), dlen }, { SV_V(no_peer), 1 });
	ASSERT_OK(vpc_hook(c, "o", "ovl-7"));

	/* local 0 closes the underlay socket: a send has nowhere to go. */
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(set_local(c, b.tx_id, 0));
	ASSERT_OK(tx_commit(c, b.tx_id, b.active_generation, 0, NULL));
	SV_STEP("local 0", { SV_S(commits), 1 });
	len = pp_ipv4(f, 100, ov_gw, ov_ovl, OV_HERE, OV_THERE);
	ASSERT_OK(vpc_send(c, "o", f, len));
	SV_STEP("no underlay", { SV_V(ovl_rx_packets), 1 },
	    { SV_V(ovl_rx_bytes), len }, { SV_S(no_underlay), 1 });
	ASSERT_NO_DGRAM(fd, 50);

	/* Every counter moved somewhere, but those nothing here drives. */
	for (k = 0; k < nitems(undriven); k++)
		sv.seen[undriven[k]] = 2;
	for (i = 0, missing = 0; i < SV_N; i++) {
		if (sv.seen[i] != 0)
			continue;
		sv_name(i, name, sizeof(name));
		printf("    FAIL: %s never driven\n", name);
		missing++;
	}
	ASSERT_EQ(missing, 0);
	for (k = 0; k < nitems(undriven); k++) {
		if (sv.v[undriven[k]] == 0)
			continue;
		sv_name(undriven[k], name, sizeof(name));
		printf("    FAIL: %s moved, nothing drove it\n", name);
		return (1);
	}
	printf("[%d steps, %d counters; %zu not driven here] ", sv.steps,
	    SV_N - (int)nitems(undriven), nitems(undriven));
	return (0);
}

/*
 * GET_PORT_STATS and GET_VPC_STATS at 700 objects: no page exceeds
 * net.graph.recvspace - 34, a full page holds as many as fit, and a
 * walk by next_index returns every object exactly once, with "as many
 * as fit", a small max_entries and a far too large one.  A window past
 * the end is empty.
 */
#define	SP_OBJ	700

static int
sp_walk(struct vpc_ctx *c, int cmd, uint32_t max, size_t ceiling,
    uint32_t cap, union vpc_rawbuf *u)
{
	static uint8_t got[SP_OBJ + 1];
	struct ng_vpc_port_stats_resp *r;
	struct ng_vpc_page_req q;
	uint32_t i, id, start, seen;
	size_t n, esz;

	esz = cmd == NGM_VPC_GET_PORT_STATS ?
	    sizeof(struct ng_vpc_port_stats) : sizeof(struct ng_vpc_vpc_stats);
	memset(got, 0, sizeof(got));
	start = seen = 0;
	for (;;) {
		q.start_index = start;
		q.max_entries = max;
		ASSERT_OK(raw_call(c, cmd, &q, sizeof(q), u, &n));
		r = (struct ng_vpc_port_stats_resp *)(void *)u->m.data;
		if (n > ceiling) {
			printf("    FAIL cmd %#x page at %u: %zu bytes > %zu\n",
			    cmd, start, n, ceiling);
			return (1);
		}
		ASSERT_EQ(u->m.header.arglen, sizeof(*r) + r->returned * esz);
		ASSERT_EQ(r->total, SP_OBJ);
		if (max != 0 && max <= cap)
			ASSERT_EQ(r->returned, MIN(max, SP_OBJ - start));
		else
			ASSERT_EQ(r->returned, MIN(cap, SP_OBJ - start));
		ASSERT_EQ(r->next_index, start + r->returned);
		for (i = 0; i < r->returned; i++) {
			/* Both entries start with the object's id. */
			memcpy(&id, (const char *)r->entries + i * esz,
			    sizeof(id));
			ASSERT_EQ(id >= 1 && id <= SP_OBJ, 1);
			ASSERT_EQ(got[id], 0);
			got[id] = 1;
		}
		seen += r->returned;
		start = r->next_index;
		if (start >= r->total || r->returned == 0)
			break;
	}
	ASSERT_EQ(seen, SP_OBJ);
	/* Past the end: nothing, and next_index says done. */
	q.start_index = SP_OBJ + 5;
	q.max_entries = 0;
	ASSERT_OK(raw_call(c, cmd, &q, sizeof(q), u, &n));
	r = (struct ng_vpc_port_stats_resp *)(void *)u->m.data;
	ASSERT_EQ(r->returned, 0);
	ASSERT_EQ(r->next_index, SP_OBJ);
	ASSERT_EQ(n, sizeof(u->m) + sizeof(*r));
	return (0);
}

static int
test_stats_paged_ceiling(struct vpc_ctx *c)
{
	static const int cmds[2] = {
		NGM_VPC_GET_PORT_STATS, NGM_VPC_GET_VPC_STATS,
	};
	static const uint32_t maxes[3] = { 0, 7, 1000000 };
	struct ng_vpc_tx_begin_resp b;
	union vpc_rawbuf *u;
	size_t ceiling, rlen, esz;
	uint32_t i, cap;
	u_long rs;
	int k, m;

	rlen = sizeof(rs);
	ASSERT_SYS(sysctlbyname("net.graph.recvspace", &rs, &rlen, NULL, 0));
	ceiling = rs - sizeof(struct sockaddr_ng);
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	for (i = 1; i <= SP_OBJ; i++)
		ASSERT_OK(set_vpc(c, b.tx_id, i, 1000 + i));
	for (i = 1; i <= SP_OBJ; i++)
		ASSERT_OK(set_port(c, b.tx_id, i, i, htonl(0x0a000000 + i)));
	ASSERT_OK(tx_commit(c, b.tx_id, 0, 0, NULL));

	u = malloc(sizeof(*u));
	ASSERT_EQ(u != NULL, 1);
	for (k = 0; k < 2; k++) {
		esz = cmds[k] == NGM_VPC_GET_PORT_STATS ?
		    sizeof(struct ng_vpc_port_stats) :
		    sizeof(struct ng_vpc_vpc_stats);
		cap = (uint32_t)((NG_VPC_RESP_BYTE_BUDGET -
		    sizeof(struct ng_mesg) -
		    sizeof(struct ng_vpc_port_stats_resp)) / esz);
		printf("[%s: %u a page] ", k == 0 ? "ports" : "vpcs", cap);
		ASSERT_EQ(cap < SP_OBJ, 1);
		for (m = 0; m < 3; m++) {
			if (sp_walk(c, cmds[k], maxes[m], ceiling, cap,
			    u) != 0) {
				free(u);
				return (1);
			}
		}
	}
	free(u);
	return (0);
}

/*
 * RESET_STATS and RESET_STATS_PAGE: each scope resets what it names and
 * nothing else; an id names one port or one VPC, and whole tables go by
 * pages; counting goes on from 0, and a commit keeps the reset.  Bad
 * requests, the old whole-table form among them, are refused and reset
 * nothing.  The ASCII forms work through ngctl's path.
 */
static int
rs_reset(struct vpc_ctx *c, uint32_t what, uint32_t id)
{
	struct ng_vpc_reset_req q;

	q.what = what;
	q.id = id;
	return (vpc_msg(c, NGM_VPC_RESET_STATS, &q, sizeof(q)));
}

/* One RESET_STATS_PAGE. */
static int
rp_call(struct vpc_ctx *c, uint32_t what, uint32_t start, uint32_t max,
    struct ng_vpc_reset_page_resp *r)
{
	struct ng_vpc_reset_page_req q;

	memset(&q, 0, sizeof(q));
	q.what = what;
	q.start_index = start;
	q.max_entries = max;
	return (vpc_msg_resp(c, NGM_VPC_RESET_STATS_PAGE, &q, sizeof(q), r,
	    sizeof(*r)));
}

/*
 * Reset a whole table a page at a time, as a control plane does: by
 * next_index until it equals total, from 0 again if a commit lands
 * between two pages.  *pages, if given, counts the messages.
 */
static int
rp_walk(struct vpc_ctx *c, uint32_t what, uint32_t max, uint32_t *pages)
{
	struct ng_vpc_reset_page_resp r;
	uint32_t start = 0, n = 0, restarts = 0;
	uint64_t gen = 0;

	for (;;) {
		if (rp_call(c, what, start, max, &r) != 0)
			return (-1);
		n++;
		if (start == 0)
			gen = r.generation;
		else if (r.generation != gen) {
			if (++restarts > 3) {
				errno = EAGAIN;
				return (-1);
			}
			start = 0;
			continue;
		}
		if (r.returned == 0 || r.next_index >= r.total)
			break;
		start = r.next_index;
	}
	if (pages != NULL)
		*pages = n;
	return (0);
}

/* Everything: the node, then every port and every VPC, by pages. */
static int
rs_all(struct vpc_ctx *c)
{

	if (rs_reset(c, NG_VPC_RESET_NODE, 0) != 0 ||
	    rp_walk(c, NG_VPC_RESET_PORTS, 0, NULL) != 0 ||
	    rp_walk(c, NG_VPC_RESET_VPCS, 0, NULL) != 0)
		return (-1);
	return (0);
}

/* All counters: the node's, ports 1 and 2, VPCs 7 and 8. */
#define	RS_N	(SV_NC + 2 * SV_PC + 2 * SV_VC)
#define	RS_NODE	0
#define	RS_P1	SV_NC
#define	RS_P2	(SV_NC + SV_PC)
#define	RS_V7	(SV_NC + 2 * SV_PC)
#define	RS_V8	(SV_NC + 2 * SV_PC + SV_VC)

static int
rs_snap(struct vpc_ctx *c, uint64_t v[RS_N])
{
	struct ng_vpc_stats s;
	struct ng_vpc_port_stats ps;
	struct ng_vpc_vpc_stats vs;

	if (vpc_get_stats(c, &s) != 0)
		return (-1);
	sv_node_vec(&s, v + RS_NODE);
	if (port_stats(c, 1, &ps) != 0)
		return (-1);
	sv_port_vec(&ps, v + RS_P1);
	if (port_stats(c, 2, &ps) != 0)
		return (-1);
	sv_port_vec(&ps, v + RS_P2);
	if (vpc_stats_of(c, 7, &vs) != 0)
		return (-1);
	sv_vpc_vec(&vs, v + RS_V7);
	if (vpc_stats_of(c, 8, &vs) != 0)
		return (-1);
	sv_vpc_vec(&vs, v + RS_V8);
	return (0);
}

/* A spoofed frame into each port, IPv6 into each ovl-, one unknown. */
static int
rs_drive(struct vpc_ctx *c)
{
	uint8_t f[VPC_MAXFRAME];
	size_t len;

	len = pp_ipv4(f, 100, pp_gw, pp_other, PP_IP, PP_PEERIP);
	ASSERT_OK(vpc_send(c, "p1", f, len));
	ASSERT_OK(vpc_send(c, "p2", f, len));
	ASSERT_OK(vpc_send(c, "q", f, len));
	be16enc(f + 12, 0x86dd);
	ASSERT_OK(vpc_send(c, "o7", f, len));
	ASSERT_OK(vpc_send(c, "o8", f, len));
	ASSERT_NONE(c, 100);
	return (0);
}

/*
 * After a reset of the counters in [lo, hi) (several ranges): those
 * read 0, every other one reads as before, and before had something
 * in each range.
 */
static int
rs_check(const char *what, const uint64_t before[RS_N],
    const uint64_t after[RS_N], const int *zero, int nz)
{
	int i, k, z, any[8];

	memset(any, 0, sizeof(any));
	for (i = 0; i < RS_N; i++) {
		for (k = 0, z = -1; k < nz; k++)
			if (i >= zero[2 * k] && i < zero[2 * k + 1])
				z = k;
		if (z >= 0 && before[i] != 0)
			any[z] = 1;
		if (after[i] == (z >= 0 ? 0 : before[i]))
			continue;
		printf("    FAIL %s: counter %d reads %llu, expected %llu\n",
		    what, i, (unsigned long long)after[i],
		    (unsigned long long)(z >= 0 ? 0 : before[i]));
		return (1);
	}
	for (k = 0; k < nz; k++) {
		if (!any[k]) {
			printf("    FAIL %s: range %d was already 0\n", what,
			    k);
			return (1);
		}
	}
	return (0);
}

#define	RS_CHECK(what, ...) do {					\
	const int z_[] = { __VA_ARGS__ };				\
									\
	ASSERT_OK(rs_snap(c, a));					\
	if (rs_check((what), v, a, z_, (int)nitems(z_) / 2) != 0)	\
		return (1);						\
	memcpy(v, a, sizeof(a));					\
} while (0)

static int
test_reset_stats_scopes(struct vpc_ctx *c)
{
	static const struct {
		uint32_t	what;
		uint32_t	id;
		int		err;
	} bad[] = {
		{ 0x8, 0, EINVAL },
		{ 0x80000000U, 0, EINVAL },
		{ 0, 1, EINVAL },
		{ NG_VPC_RESET_NODE, 1, EINVAL },
		{ NG_VPC_RESET_PORTS | NG_VPC_RESET_VPCS, 1, EINVAL },
		{ NG_VPC_RESET_PORTS, 99, ENOENT },
		{ NG_VPC_RESET_VPCS, 99, ENOENT },
		{ NG_VPC_RESET_PORTS, 7, ENOENT },
		/* Whole tables only by pages (RESET_STATS_PAGE). */
		{ 0, 0, EINVAL },
		{ NG_VPC_RESET_PORTS, 0, EINVAL },
		{ NG_VPC_RESET_VPCS, 0, EINVAL },
		{ NG_VPC_RESET_PORTS | NG_VPC_RESET_VPCS, 0, EINVAL },
		{ NG_VPC_RESET_NODE | NG_VPC_RESET_PORTS, 0, EINVAL },
	};
	static const struct ng_vpc_reset_page_req badpage[] = {
		{ 0, 0, 0, 0 },
		{ NG_VPC_RESET_NODE, 0, 0, 0 },
		{ NG_VPC_RESET_PORTS | NG_VPC_RESET_VPCS, 0, 0, 0 },
		{ 0x8, 0, 0, 0 },
		{ NG_VPC_RESET_PORTS, 0, 0, 1 },
	};
	struct ng_vpc_reset_page_resp pr;
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_stats s0, s1;
	uint64_t v[RS_N], a[RS_N];
	uint8_t f[VPC_MAXFRAME];
	size_t i, len;

	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(set_vpc(c, b.tx_id, 7, 700));
	ASSERT_OK(set_vpc(c, b.tx_id, 8, 800));
	ASSERT_OK(set_port(c, b.tx_id, 1, 7, IP4(10, 20, 1, 11)));
	ASSERT_OK(set_port(c, b.tx_id, 2, 8, IP4(10, 30, 1, 11)));
	ASSERT_OK(tx_commit(c, b.tx_id, 0, 0, NULL));
	ASSERT_OK(vpc_hook(c, "p1", "port-1"));
	ASSERT_OK(vpc_hook(c, "p2", "port-2"));
	ASSERT_OK(vpc_hook(c, "o7", "ovl-7"));
	ASSERT_OK(vpc_hook(c, "o8", "ovl-8"));
	ASSERT_OK(vpc_hook(c, "q", "port-9"));

	/* One object, then all of a kind, then the node. */
	if (rs_drive(c) != 0)
		return (1);
	ASSERT_OK(rs_snap(c, v));
	ASSERT_OK(rs_reset(c, NG_VPC_RESET_PORTS, 1));
	RS_CHECK("port 1", RS_P1, RS_P2);
	ASSERT_OK(rs_reset(c, NG_VPC_RESET_VPCS, 8));
	RS_CHECK("vpc 8", RS_V8, RS_N);
	ASSERT_OK(rs_reset(c, NG_VPC_RESET_NODE, 0));
	RS_CHECK("node", RS_NODE, RS_P1);
	if (rs_drive(c) != 0)
		return (1);
	ASSERT_OK(rs_snap(c, v));
	ASSERT_OK(rp_walk(c, NG_VPC_RESET_PORTS, 0, NULL));
	RS_CHECK("ports", RS_P1, RS_V7);
	ASSERT_OK(rp_walk(c, NG_VPC_RESET_VPCS, 0, NULL));
	RS_CHECK("vpcs", RS_V7, RS_N);
	if (rs_drive(c) != 0)
		return (1);
	ASSERT_OK(rs_snap(c, v));
	ASSERT_OK(rp_walk(c, NG_VPC_RESET_PORTS, 1, NULL));
	ASSERT_OK(rp_walk(c, NG_VPC_RESET_VPCS, 1, NULL));
	RS_CHECK("ports and vpcs, a page of one", RS_P1, RS_N);
	if (rs_drive(c) != 0)
		return (1);
	ASSERT_OK(rs_snap(c, v));
	ASSERT_OK(rs_all(c));
	RS_CHECK("everything", RS_NODE, RS_N);

	/* The ASCII form, as ngctl msg sends it. */
	if (rs_drive(c) != 0)
		return (1);
	ASSERT_OK(rs_snap(c, v));
	ASSERT_SYS(NgSendAsciiMsg(c->cs, c->path,
	    "resetstats { what=0x2 id=2 }"));
	RS_CHECK("ascii port 2", RS_P2, RS_V7);
	if (rs_drive(c) != 0)
		return (1);
	ASSERT_OK(rs_snap(c, v));
	ASSERT_SYS(NgSendAsciiMsg(c->cs, c->path,
	    "resetstatspage { what=0x4 }"));
	RS_CHECK("ascii vpcs", RS_V7, RS_N);

	/* Refused, and nothing reset. */
	for (i = 0; i < nitems(bad); i++) {
		ASSERT_ERRNO(rs_reset(c, bad[i].what, bad[i].id), bad[i].err);
		ASSERT_OK(rs_snap(c, a));
		ASSERT_EQ(memcmp(v, a, sizeof(a)), 0);
	}
	ASSERT_ERRNO(vpc_msg(c, NGM_VPC_RESET_STATS, &(uint32_t){ 0 }, 4),
	    EINVAL);
	for (i = 0; i < nitems(badpage); i++) {
		ASSERT_ERRNO(vpc_msg_resp(c, NGM_VPC_RESET_STATS_PAGE,
		    &badpage[i], sizeof(badpage[i]), &pr, sizeof(pr)), EINVAL);
		ASSERT_OK(rs_snap(c, a));
		ASSERT_EQ(memcmp(v, a, sizeof(a)), 0);
	}
	ASSERT_ERRNO(vpc_msg_resp(c, NGM_VPC_RESET_STATS_PAGE, &badpage[0],
	    8, &pr, sizeof(pr)), EINVAL);

	/* Counting goes on from 0, and a commit keeps the reset. */
	ASSERT_OK(rs_all(c));
	len = pp_ipv4(f, 100, pp_gw, pp_other, PP_IP, PP_PEERIP);
	ASSERT_OK(vpc_send(c, "p1", f, len));
	ASSERT_NONE(c, 100);
	ASSERT_OK(vpc_get_stats(c, &s0));
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(set_port(c, b.tx_id, 1, 7, IP4(10, 20, 1, 11)));
	ASSERT_OK(tx_commit(c, b.tx_id, 1, 0, NULL));
	ASSERT_OK(rs_snap(c, a));
	ASSERT_EQ(a[RS_P1 + NG_VPC_PC_port_rx_packets], 1);
	ASSERT_EQ(a[RS_P1 + NG_VPC_PC_port_rx_bytes], len);
	ASSERT_EQ(a[RS_P1 + NG_VPC_PC_spoof_src_mac], 1);
	ASSERT_EQ(a[RS_P2 + NG_VPC_PC_port_rx_packets], 0);
	ASSERT_EQ(a[RS_V7 + NG_VPC_VC_ovl_rx_packets], 0);
	ASSERT_OK(vpc_get_stats(c, &s1));
	ASSERT_EQ(s1.commits, 1);
	ASSERT_EQ(s1.generation, 2);
	ASSERT_EQ(s1.nports, 2);
	return (0);
}

/*
 * RESET_STATS_PAGE over a table larger than a page.  Every counter of
 * every port and VPC in a stats page after a full reset walk reads 0
 * (the zero-check below), and the walked objects had counted traffic.
 */
#define	RP_OBJ	SP_OBJ

/*
 * A stats or reset page's capacity: (recvspace budget - message header
 * - reply header) / entry size, as the module computes it.  At the
 * default recvspace 20480: 77 ports, 181 VPCs.
 */
static uint32_t
rp_pcap(void)
{

	return ((uint32_t)((NG_VPC_RESP_BYTE_BUDGET - sizeof(struct ng_mesg) -
	    sizeof(struct ng_vpc_port_stats_resp)) /
	    sizeof(struct ng_vpc_port_stats)));
}

static uint32_t
rp_vcap(void)
{

	return ((uint32_t)((NG_VPC_RESP_BYTE_BUDGET - sizeof(struct ng_mesg) -
	    sizeof(struct ng_vpc_vpc_stats_resp)) /
	    sizeof(struct ng_vpc_vpc_stats)));
}

/*
 * The objects that get traffic: the first two, the edges of a page of
 * 7, of a full port page and of a full VPC page (cap - 1, cap, cap + 1,
 * and the second page's end), the middle and the last two.  Derived
 * from the caps, so the edges follow the entry sizes; ids are unique
 * and within the table.  Their number.
 */
#define	RP_HOT_MAX	20

static uint32_t
rp_hot_ids(uint32_t *ids)
{
	uint32_t c[RP_HOT_MAX], pc, vc, i, j, n, m;

	pc = rp_pcap();
	vc = rp_vcap();
	n = 0;
	c[n++] = 1;
	c[n++] = 2;
	c[n++] = 7;
	c[n++] = 8;
	c[n++] = pc - 1;
	c[n++] = pc;
	c[n++] = pc + 1;
	c[n++] = 2 * pc;
	c[n++] = vc - 1;
	c[n++] = vc;
	c[n++] = vc + 1;
	c[n++] = 2 * vc;
	c[n++] = RP_OBJ / 2;
	c[n++] = RP_OBJ - 1;
	c[n++] = RP_OBJ;
	for (i = m = 0; i < n; i++) {
		if (c[i] < 1 || c[i] > RP_OBJ)
			continue;
		for (j = 0; j < m && ids[j] != c[i]; j++)
			continue;
		if (j == m)
			ids[m++] = c[i];
	}
	return (m);
}

static int
rp_load(struct vpc_ctx *c, uint32_t nobj, int vpcs_too)
{
	struct ng_vpc_tx_begin_resp b;
	uint32_t i;

	ASSERT_OK(tx_begin(c, 0, 0, &b));
	if (vpcs_too) {
		for (i = 1; i <= nobj; i++)
			ASSERT_OK(set_vpc(c, b.tx_id, i, 1000 + i));
		for (i = 1; i <= nobj; i++)
			ASSERT_OK(set_port(c, b.tx_id, i, i,
			    htonl(0x0a000000 + i)));
	} else {
		ASSERT_OK(set_vpc(c, b.tx_id, 1, 1000));
		for (i = 1; i <= nobj; i++)
			ASSERT_OK(set_port(c, b.tx_id, i, 1,
			    htonl(0x0a000000 + i)));
	}
	ASSERT_OK(tx_commit(c, b.tx_id, 0, 0, NULL));
	return (0);
}

/*
 * One spoofed frame into port-<id>, and IPv6 into ovl-<id> if ovl; the
 * socket's hooks p<id> and o<id> are made on first use (conn).
 */
static int
rp_drive(struct vpc_ctx *c, uint32_t id, int ovl, int conn)
{
	uint8_t f[VPC_MAXFRAME];
	char sh[NG_HOOKSIZ], nh[NG_HOOKSIZ];
	size_t len;

	snprintf(sh, sizeof(sh), "p%u", id);
	snprintf(nh, sizeof(nh), "port-%u", id);
	if (conn && vpc_hook(c, sh, nh) != 0)
		return (-1);
	len = pp_ipv4(f, 100, pp_gw, pp_other, PP_IP, PP_PEERIP);
	if (vpc_send(c, sh, f, len) != 0)
		return (-1);
	if (!ovl)
		return (0);
	snprintf(sh, sizeof(sh), "o%u", id);
	snprintf(nh, sizeof(nh), "ovl-%u", id);
	if (conn && vpc_hook(c, sh, nh) != 0)
		return (-1);
	be16enc(f + 12, 0x86dd);
	return (vpc_send(c, sh, f, len));
}

/*
 * Every entry of every stats page: how many have a counter that is not
 * 0 (*hot), and how many there are.
 */
static int
rp_count_hot(struct vpc_ctx *c, int cmd, uint32_t *hot, uint32_t *all)
{
	static const uint8_t zero[sizeof(struct ng_vpc_port_stats)];
	struct ng_vpc_port_stats_resp *r;
	struct ng_vpc_page_req q;
	union vpc_rawbuf *u;
	const char *e;
	size_t n, esz;
	uint32_t i;

	esz = cmd == NGM_VPC_GET_PORT_STATS ?
	    sizeof(struct ng_vpc_port_stats) : sizeof(struct ng_vpc_vpc_stats);
	u = malloc(sizeof(*u));
	if (u == NULL)
		return (-1);
	*hot = *all = 0;
	memset(&q, 0, sizeof(q));
	for (;;) {
		if (raw_call(c, cmd, &q, sizeof(q), u, &n) != 0) {
			free(u);
			return (-1);
		}
		r = (struct ng_vpc_port_stats_resp *)(void *)u->m.data;
		for (i = 0; i < r->returned; i++) {
			/* Past the 8-byte ids, only counters. */
			e = (const char *)r->entries + i * esz;
			if (memcmp(e + 8, zero, esz - 8) != 0)
				(*hot)++;
		}
		*all += r->returned;
		if (r->returned == 0 || r->next_index >= r->total)
			break;
		q.start_index = r->next_index;
	}
	free(u);
	return (0);
}

/* A walk by pages of max entries: each page's header, then the end. */
static int
rp_check_walk(struct vpc_ctx *c, uint32_t what, uint32_t max, uint32_t cap,
    uint32_t total)
{
	struct ng_vpc_reset_page_resp r;
	uint32_t start = 0, want = 1, pages = 0;
	uint64_t gen = 0;

	do {
		ASSERT_OK(rp_call(c, what, start, max, &r));
		if (pages++ == 0)
			gen = r.generation;
		ASSERT_EQ(r.generation, gen);
		ASSERT_EQ(r.total, total);
		want = max != 0 && max <= cap ? max : cap;
		ASSERT_EQ(r.returned, MIN(want, total - start));
		ASSERT_EQ(r.next_index, start + r.returned);
		start = r.next_index;
	} while (start < total);
	ASSERT_EQ(pages, (total + want - 1) / want);
	/* Past the end: nothing reset, and next_index says done. */
	ASSERT_OK(rp_call(c, what, total + 5, 0, &r));
	ASSERT_EQ(r.returned, 0);
	ASSERT_EQ(r.next_index, total);
	return (0);
}

static int
test_reset_page_walk(struct vpc_ctx *c)
{
	struct ng_vpc_stats s0, s1;
	uint32_t rp_hot[RP_HOT_MAX];
	uint32_t i, hot, all, pcap, vcap, nhot;

	pcap = rp_pcap();
	vcap = rp_vcap();
	nhot = rp_hot_ids(rp_hot);
	if (rp_load(c, RP_OBJ, 1) != 0)
		return (1);
	for (i = 0; i < nhot; i++)
		ASSERT_OK(rp_drive(c, rp_hot[i], 1, 1));
	ASSERT_NONE(c, 100);
	ASSERT_OK(rp_count_hot(c, NGM_VPC_GET_PORT_STATS, &hot, &all));
	ASSERT_EQ(hot, nhot);
	ASSERT_EQ(all, RP_OBJ);
	ASSERT_OK(rp_count_hot(c, NGM_VPC_GET_VPC_STATS, &hot, &all));
	ASSERT_EQ(hot, nhot);

	/* The old whole-table form is gone: refused, nothing reset. */
	ASSERT_ERRNO(rs_reset(c, NG_VPC_RESET_PORTS, 0), EINVAL);
	ASSERT_ERRNO(rs_reset(c, NG_VPC_RESET_VPCS, 0), EINVAL);
	ASSERT_ERRNO(rs_reset(c, 0, 0), EINVAL);
	ASSERT_OK(rp_count_hot(c, NGM_VPC_GET_PORT_STATS, &hot, &all));
	ASSERT_EQ(hot, nhot);

	/* Ports in pages of 7, VPCs in full pages; node untouched. */
	ASSERT_OK(vpc_get_stats(c, &s0));
	if (rp_check_walk(c, NG_VPC_RESET_PORTS, 7, pcap, RP_OBJ) != 0 ||
	    rp_check_walk(c, NG_VPC_RESET_VPCS, 0, vcap, RP_OBJ) != 0)
		return (1);
	ASSERT_OK(vpc_get_stats(c, &s1));
	ASSERT_EQ(memcmp(&s0, &s1, sizeof(s0)), 0);
	ASSERT_OK(rp_count_hot(c, NGM_VPC_GET_PORT_STATS, &hot, &all));
	ASSERT_EQ(hot, 0);
	ASSERT_OK(rp_count_hot(c, NGM_VPC_GET_VPC_STATS, &hot, &all));
	ASSERT_EQ(hot, 0);

	/* A far too large max_entries is a full page, as for stats. */
	for (i = 0; i < nhot; i++)
		ASSERT_OK(rp_drive(c, rp_hot[i], 1, 0));
	ASSERT_NONE(c, 100);
	if (rp_check_walk(c, NG_VPC_RESET_PORTS, 1000000, pcap,
	    RP_OBJ) != 0 ||
	    rp_check_walk(c, NG_VPC_RESET_VPCS, 1000000, vcap, RP_OBJ) != 0)
		return (1);
	ASSERT_OK(rp_count_hot(c, NGM_VPC_GET_PORT_STATS, &hot, &all));
	ASSERT_EQ(hot, 0);
	ASSERT_OK(rp_count_hot(c, NGM_VPC_GET_VPC_STATS, &hot, &all));
	ASSERT_EQ(hot, 0);
	printf("[%u ports in pages of 7 and %u, %u vpcs in pages of %u; "
	    "%u hot, page edges from the caps] ", RP_OBJ, pcap, RP_OBJ, vcap,
	    nhot);
	return (0);
}

/*
 * A commit between two reset pages: the walk goes on to the new
 * generation's end (index paging may skip or repeat objects there), its
 * replies say the generation changed, and a walk from 0 then resets
 * every port.  A commit that re-sets a reset port keeps the reset.
 */
static int
test_reset_page_commit_between(struct vpc_ctx *c)
{
	static const uint32_t drive[] = { 6, 9, 350, 700 };
	struct ng_vpc_reset_page_resp r;
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_port_stats ps;
	uint32_t i, hot, all, start, pages;
	uint64_t gen0;

	if (rp_load(c, RP_OBJ, 0) != 0)
		return (1);
	for (i = 0; i < nitems(drive); i++)
		ASSERT_OK(rp_drive(c, drive[i], 0, 1));
	ASSERT_NONE(c, 100);

	ASSERT_OK(rp_call(c, NG_VPC_RESET_PORTS, 0, 7, &r));
	ASSERT_EQ(r.returned, 7);
	ASSERT_EQ(r.next_index, 7);
	gen0 = r.generation;

	/* Ports 1 to 5 go, 701 to 710 come: indexes shift under the walk. */
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	for (i = 1; i <= 5; i++)
		ASSERT_OK(del_obj(c, NGM_VPC_TX_DELPORT, b.tx_id, i));
	for (i = 701; i <= 710; i++)
		ASSERT_OK(set_port(c, b.tx_id, i, 1, htonl(0x0a000000 + i)));
	ASSERT_OK(tx_commit(c, b.tx_id, gen0, 0, NULL));

	start = r.next_index;
	for (pages = 0; start < RP_OBJ + 5; pages++) {
		ASSERT_EQ(pages < 200, 1);
		ASSERT_OK(rp_call(c, NG_VPC_RESET_PORTS, start, 7, &r));
		ASSERT_EQ(r.generation, gen0 + 1);
		ASSERT_EQ(r.total, RP_OBJ + 5);
		ASSERT_EQ(r.next_index, start + r.returned);
		if (r.returned == 0)
			break;
		start = r.next_index;
	}
	ASSERT_EQ(start, RP_OBJ + 5);

	/* The client's rule: the generation moved, so walk again. */
	ASSERT_OK(rp_walk(c, NG_VPC_RESET_PORTS, 7, &pages));
	ASSERT_EQ(pages, (RP_OBJ + 5 + 6) / 7);
	ASSERT_OK(rp_count_hot(c, NGM_VPC_GET_PORT_STATS, &hot, &all));
	ASSERT_EQ(hot, 0);
	ASSERT_EQ(all, RP_OBJ + 5);

	/* A commit re-setting port 350 keeps its reset; counting goes on. */
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(set_port(c, b.tx_id, 350, 1, htonl(0x0a000000 + 350)));
	ASSERT_OK(tx_commit(c, b.tx_id, gen0 + 1, 0, NULL));
	ASSERT_OK(port_stats(c, 350, &ps));
	ASSERT_EQ(ps.port_rx_packets, 0);
	ASSERT_OK(rp_drive(c, 350, 0, 0));
	ASSERT_NONE(c, 100);
	ASSERT_OK(port_stats(c, 350, &ps));
	ASSERT_EQ(ps.port_rx_packets, 1);
	ASSERT_EQ(ps.spoof_src_mac, 1);
	return (0);
}

/*
 * The property RESET_STATS_PAGE exists for (spec section 7): the ctl
 * hold of one reset page does not grow with the table.  With 10, 1,000
 * and 100,000 ports, the longest hold of a reset page of 10 at the
 * table's end stays within 2x of the 10-port one plus 20 us (as
 * ctl_hold_flat).  A full page (rp_pcap(), 77 ports at the default
 * recvspace) is compared between 1,000
 * and 100,000 ports, the sizes where it is full: at 10 ports a "full"
 * page is 10 ports, so its hold says nothing about the table.
 */
static int
rph_run(struct vpc_ctx *n[CT_NODES])
{
	static const char *const what[2] = { "page of 10", "full page" };
	struct ng_vpc_reset_page_resp r;
	char name[CT_NODES][64];
	double mx[2][CT_NODES], us;
	uint32_t cap, rep, s, start;
	int k, rc = 0;

	for (s = 0; s < CT_NODES; s++) {
		if (rp_load(n[s], at_sizes[s], 0) != 0 ||
		    hold_name(n[s], name[s], sizeof(name[s])) != 0)
			return (1);
	}
	cap = rp_pcap();
	memset(mx, 0, sizeof(mx));
	for (rep = 0; rep < HOLD_REPS; rep++)
		for (k = 0; k < 2; k++)
			for (s = 0; s < CT_NODES; s++) {
				start = k == 0 ? at_sizes[s] - 10 : 0;
				ASSERT_OK(rp_call(n[s], NG_VPC_RESET_PORTS,
				    start, k == 0 ? 10 : 0, &r));
				ASSERT_EQ(r.total, at_sizes[s]);
				ASSERT_EQ(r.returned, k == 0 ? 10 :
				    MIN(at_sizes[s], cap));
				if (hold_last(name[s], &us) != 0)
					return (1);
				if (us > mx[k][s])
					mx[k][s] = us;
			}
	printf("\n");
	for (k = 0; k < 2; k++)
		printf("    reset %-10s max ctl hold: %.1f / %.1f / %.1f us "
		    "at 10 / 1000 / 100000 ports\n", what[k], mx[k][0],
		    mx[k][1], mx[k][2]);
	printf("  %-32s ", "reset_page_hold_flat");
	rc = at_bound(what[0], mx[0]);
	if (rc == 0 && mx[1][2] > 2 * mx[1][1] + HOLD_FLOOR_US) {
		printf("    FAIL full page at 100000 ports %.1f us > 2 x %.1f "
		    "+ %.0f us\n", mx[1][2], mx[1][1], HOLD_FLOOR_US);
		rc = 1;
	}
	return (rc);
}

static int
test_reset_page_hold_flat(struct vpc_ctx *c)
{
	int on;
	size_t len = sizeof(on);

	/* Only INVARIANTS kernels have the measurement. */
	if (sysctlbyname("kern.features.invariants", &on, &len, NULL,
	    0) < 0) {
		printf("[skipped: kernel without INVARIANTS] ");
		return (0);
	}
	return (at_nodes(c, rph_run));
}

/*
 * Four threads send while a fifth polls GET_STATS 10,000 times.  Two
 * send to ports the generation lacks (node no_port_config), two send
 * spoofed frames to ports 1 and 2 (port spoof_src_mac).  A poll never
 * sees a node counter go back, and at the end every frame the senders
 * got into the node is counted once: polling dropped none.
 */
#define	SC_POLLS	10000
#define	SC_DEADLINE_US	20e6
/*
 * Senders yield the CPU every SC_YIELD frames.  The test VM has 4 vCPUs: four
 * senders that never yield leave a fifth thread, the poller, about one
 * time slice per round trip (713 polls in 20 s measured), which says
 * nothing about the node; with one CPU spare, 10,000 polls take 0.05 s.
 */
#define	SC_YIELD	16

struct sc_arg {
	struct vpc_ctx	*c;
	const char	*sock;
	const uint8_t	*f;
	size_t		len;
	volatile int	*stop;
	long long	sent;
	long long	refused;
	int		failed;		/* poller: what went wrong */
	double		secs;		/* poller: how long it took */
};

static void *
sc_sender(void *a0)
{
	struct sc_arg *a = a0;


	while (!*a->stop) {
		if (vpc_send(a->c, a->sock, a->f, a->len) == 0)
			a->sent++;
		else
			a->refused++;
		if ((a->sent + a->refused) % SC_YIELD == 0)
			sched_yield();
	}
	return (NULL);
}

static void *
sc_poller(void *a0)
{
	struct sc_arg *a = a0;
	struct ng_vpc_stats s;
	uint64_t prev[SV_NC], now[SV_NC];
	double t0;
	int i, k;

	memset(prev, 0, sizeof(prev));
	t0 = now_us();
	for (i = 0; i < SC_POLLS; i++) {
		if (now_us() - t0 > SC_DEADLINE_US) {
			printf("    FAIL: %d polls in %.0f s\n", i,
			    SC_DEADLINE_US / 1e6);
			a->failed = -3;
			return (NULL);
		}
		if (vpc_get_stats(a->c, &s) != 0) {
			a->failed = errno != 0 ? errno : -1;
			break;
		}
		sv_node_vec(&s, now);
		for (k = 0; k < SV_NC; k++) {
			if (now[k] < prev[k]) {
				printf("    FAIL poll %d: %s went back from "
				    "%llu to %llu\n", i, sv_nc_name[k],
				    (unsigned long long)prev[k],
				    (unsigned long long)now[k]);
				a->failed = -2;
				return (NULL);
			}
		}
		memcpy(prev, now, sizeof(now));
		a->sent++;
	}
	a->secs = (now_us() - t0) / 1e6;
	return (NULL);
}

static int
test_stats_concurrent_with_traffic(struct vpc_ctx *c)
{
	static const char *const sock[4] = { "s1", "s2", "u1", "u2" };
	static const char *const node[4] = {
		"port-1", "port-2", "port-91", "port-92",
	};
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_port_stats p1, p2;
	struct ng_vpc_stats s0, s1;
	struct sc_arg a[4], pa;
	uint8_t f[100];
	volatile int stop = 0;
	pthread_t th[4], pt;
	long long into, during;
	int i, k;

	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(set_vpc(c, b.tx_id, 7, 700));
	ASSERT_OK(set_port(c, b.tx_id, 1, 7, IP4(10, 20, 1, 11)));
	ASSERT_OK(set_port(c, b.tx_id, 2, 7, IP4(10, 20, 1, 12)));
	ASSERT_OK(tx_commit(c, b.tx_id, 0, 0, NULL));
	for (i = 0; i < 4; i++)
		ASSERT_OK(vpc_hook(c, sock[i], node[i]));
	/* From neither port's MAC: dropped and counted, never sent on. */
	(void)pp_ipv4(f, sizeof(f), pp_gw, pp_other, PP_IP, PP_PEERIP);
	ASSERT_OK(vpc_get_stats(c, &s0));

	memset(a, 0, sizeof(a));
	for (i = 0; i < 4; i++) {
		a[i].c = c;
		a[i].sock = sock[i];
		a[i].f = f;
		a[i].len = sizeof(f);
		a[i].stop = &stop;
		ASSERT_OK(pthread_create(&th[i], NULL, sc_sender, &a[i]));
	}
	/* Poll only once every sender is sending. */
	for (k = 0; k < 100; k++) {
		for (i = 0; i < 4 && a[i].sent >= 1000; i++)
			continue;
		if (i == 4)
			break;
		usleep(20000);
	}
	memset(&pa, 0, sizeof(pa));
	pa.c = c;
	during = -(a[0].sent + a[1].sent + a[2].sent + a[3].sent);
	ASSERT_OK(pthread_create(&pt, NULL, sc_poller, &pa));
	(void)pthread_join(pt, NULL);
	during += a[0].sent + a[1].sent + a[2].sent + a[3].sent;
	stop = 1;
	for (i = 0; i < 4; i++)
		(void)pthread_join(th[i], NULL);
	if (pa.failed != 0) {
		printf("    FAIL: poller stopped after %lld polls (%d)\n",
		    pa.sent, pa.failed);
		return (1);
	}
	usleep(500000);		/* let queued items run */
	ASSERT_NONE(c, 100);
	ASSERT_OK(vpc_get_stats(c, &s1));
	ASSERT_OK(port_stats(c, 1, &p1));
	ASSERT_OK(port_stats(c, 2, &p2));
	into = a[0].sent + a[1].sent + a[2].sent + a[3].sent;
	printf("[%d polls in %.2f s while %lld frames went in; %lld in "
	    "all (%lld refused)] ", SC_POLLS, pa.secs, during, into,
	    a[0].refused + a[1].refused + a[2].refused + a[3].refused);
	for (i = 0; i < 4; i++)
		ASSERT_EQ(a[i].sent > 1000, 1);
	ASSERT_EQ(during > 1000, 1);
	ASSERT_EQ(pa.sent, SC_POLLS);
	ASSERT_EQ(p1.port_rx_packets, a[0].sent);
	ASSERT_EQ(p1.spoof_src_mac, a[0].sent);
	ASSERT_EQ(p2.port_rx_packets, a[1].sent);
	ASSERT_EQ(p2.spoof_src_mac, a[1].sent);
	ASSERT_EQ(s1.no_port_config - s0.no_port_config,
	    a[2].sent + a[3].sent);
	ASSERT_EQ(s1.nomem - s0.nomem, 0);
	ASSERT_EQ(s1.hook_gone - s0.hook_gone, 0);
	return (0);
}

/*
 * A commit lands while packets flow (spec G3, plan review focus 1):
 * GA_N destinations of VPC 7 are mapped to VTEP A, and each of
 * GA_COMMITS commits remaps all of them at once, to B, then back to A,
 * and so on.  A sender cycles through the destinations on ovl-7
 * without stopping, a sequence number in each frame; ng_vpc
 * encapsulates each frame and sends it by ip_output() to its VTEP.
 * Two UDP receivers, at A's and B's 4789 (aliases of lo0), sort the
 * datagrams by VTEP and record, for each sequence number, the VTEP it
 * went to.
 *
 * Each frame is handled whole in the sender's thread (ng_socket,
 * ovl-7, ip_output), so the sequence numbers are the order in which
 * ng_vpc chose the VTEPs.  The two receivers' arrivals cannot be
 * merged in that order (each socket keeps its own), so the stream is
 * judged after the run, by sequence number: it must read A...A B...B
 * A...A, one change of VTEP per commit.  A change more is a violation:
 * a frame to the old VTEP after one to the new, i.e. a packet that saw
 * part of a generation, or a generation older than one already seen.
 * Each receiver also checks that its own datagrams come in order.
 *
 * The committer waits until GA_PHASE datagrams have reached the
 * current VTEP since its last commit returned, then sends the next.
 *
 * Expected: no violation, every commit seen, no reordering, and no
 * frame dropped because of a commit: map_miss 0, every frame counted
 * in (ovl_rx) sent (underlay_tx) or counted nomem (an mbuf allocation
 * or ip_output() failing with ENOBUFS).  A full loopback queue is not
 * nomem: if_simloop() drops the datagram silently after ip_output()
 * succeeded.  Such a datagram, and one the receiving socket had no
 * room for, is lost without a trace in the order; nothing is judged
 * on it.
 */
#define	GA_N		1000
#define	GA_COMMITS	100
#define	GA_PHASE	200
#define	GA_VTEP_A	OV_VTEP
#define	GA_VTEP_B	IP4(198, 18, 0, 10)
#define	GA_LEN		100
#define	GA_SEQ_OFF	42
#define	GA_MAXSEQ	(16u << 20)	/* the record's size, in frames */
#define	GA_NONE		0xff

struct ga_state {
	struct vpc_ctx	*c;
	int		fd[2];		/* the receivers at A and B */
	uint8_t		(*f)[GA_LEN];	/* a frame per destination */
	uint8_t		*vtep;		/* by sequence number: 0, 1, none */
	atomic_int	stop;
	atomic_llong	seen[2];	/* datagrams at A, at B */
	long long	reordered;
	long long	other;
	long long	got;
	long long	sent;
	long long	refused;
	uint64_t	last_seq[2];
	uint64_t	max_seq;
};

static void *
ga_sender(void *a0)
{
	struct ga_state *s = a0;
	uint64_t seq;
	uint32_t i;

	for (seq = 1, i = 0; atomic_load(&s->stop) == 0 && seq < GA_MAXSEQ;
	    seq++, i = (i + 1) % GA_N) {
		memcpy(s->f[i] + GA_SEQ_OFF, &seq, sizeof(seq));
		if (vpc_send(s->c, "o", s->f[i], GA_LEN) == 0)
			s->sent++;
		else
			s->refused++;
	}
	return (NULL);
}

/* One datagram from receiver d: record its sequence number's VTEP. */
static void
ga_record(struct ga_state *s, int d, const uint8_t *b, ssize_t n)
{
	uint64_t seq;

	if (n != 8 + GA_LEN || b[0] != 0x08 || be32dec(b + 4) >> 8 != OV_VNI) {
		s->other++;
		return;
	}
	memcpy(&seq, b + 8 + GA_SEQ_OFF, sizeof(seq));
	if (seq == 0 || seq >= GA_MAXSEQ || s->vtep[seq] != GA_NONE) {
		s->other++;
		return;
	}
	s->got++;
	if (seq <= s->last_seq[d]) {
		if (s->reordered < 4)	/* the first few, to see */
			printf("<%ju after %ju at %c> ", (uintmax_t)seq,
			    (uintmax_t)s->last_seq[d], "AB"[d]);
		s->reordered++;
	}
	s->last_seq[d] = seq;
	s->vtep[seq] = (uint8_t)d;
	if (seq > s->max_seq)
		s->max_seq = seq;
	atomic_fetch_add(&s->seen[d], 1);
}

/* Whatever the receivers hold now, without waiting. */
static void
ga_drain(struct ga_state *s)
{
	uint8_t b[VPC_MAXFRAME];
	ssize_t n;
	int d;

	for (d = 0; d < 2; d++)
		while ((n = recv(s->fd[d], b, sizeof(b), MSG_DONTWAIT)) > 0)
			ga_record(s, d, b, n);
}

static void *
ga_receiver(void *a0)
{
	struct ga_state *s = a0;
	struct pollfd p[2];

	p[0].fd = s->fd[0];
	p[1].fd = s->fd[1];
	while (atomic_load(&s->stop) == 0) {
		p[0].events = p[1].events = POLLIN;
		if (poll(p, 2, 50) > 0)
			ga_drain(s);
	}
	return (NULL);
}

/* Until GA_PHASE datagrams past base reached VTEP d, within 10 s. */
static int
ga_wait(struct ga_state *s, int d, long long base)
{
	int i;

	for (i = 0; i < 10000; i++) {
		if (atomic_load(&s->seen[d]) - base >= GA_PHASE)
			return (0);
		usleep(1000);
	}
	return (-1);
}

static int
ga_run(struct vpc_ctx *c, struct ga_state *s, struct ng_vpc_map *m)
{
	struct ng_vpc_tx_begin_resp b;
	uint32_t i;
	int d, k;

	if (ga_wait(s, 0, 0) != 0) {
		printf("    FAIL: nothing reached VTEP A\n");
		return (1);
	}
	for (k = 1; k <= GA_COMMITS; k++) {
		d = k & 1;
		for (i = 0; i < GA_N; i++)
			m[i].vtep = d != 0 ? GA_VTEP_B : GA_VTEP_A;
		ASSERT_OK(tx_begin(c, 0, 0, &b));
		ASSERT_OK(tx_maps_batched(c, NGM_VPC_TX_ADDMAP, b.tx_id, m,
		    GA_N, 500));
		ASSERT_OK(tx_commit(c, b.tx_id, b.active_generation, 0,
		    NULL));
		if (ga_wait(s, d, atomic_load(&s->seen[d])) != 0) {
			printf("    FAIL: commit %d not seen (%lld at A, %lld "
			    "at B)\n", k, (long long)atomic_load(&s->seen[0]),
			    (long long)atomic_load(&s->seen[1]));
			return (1);
		}
	}
	return (0);
}

/* The changes of VTEP in s->vtep, in sequence order. */
static long long
ga_changes(const struct ga_state *s)
{
	long long n = 0;
	uint64_t seq;
	int last = GA_NONE;

	for (seq = 1; seq <= s->max_seq; seq++) {
		if (s->vtep[seq] == GA_NONE)
			continue;
		if (last != GA_NONE && s->vtep[seq] != last)
			n++;
		last = s->vtep[seq];
	}
	return (n);
}

static int
test_gen_atomic_under_load(struct vpc_ctx *c)
{
	static uint8_t f[GA_N][GA_LEN];
	static struct ng_vpc_map m[GA_N];
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_stats s0, s1;
	struct ga_state s;
	pthread_t ts, tr;
	long long ovl0, ovl, miss0, miss, utx, nomem, changes;
	uint32_t i;
	int d, h, rb, rc;

	if (ov_setup(c, 0) != 0)
		return (1);
	ASSERT_SYS(h = ov_has_addr("198.18.0.10"));
	if (!h) {
		ov_undo("ifconfig lo0 inet 198.18.0.10 -alias");
		ASSERT_OK(ov_sh("ifconfig lo0 inet 198.18.0.10/32 alias"));
	}
	memset(m, 0, sizeof(m));
	for (i = 0; i < GA_N; i++) {
		m[i].vpc_id = OV_VPC;
		m[i].dst = IP4(10, 30, i / 250, i % 250 + 1);
		m[i].vtep = GA_VTEP_A;
		(void)pp_ipv4(f[i], GA_LEN, ov_gw, ov_ovl, OV_HERE, m[i].dst);
	}
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	ASSERT_OK(tx_maps_batched(c, NGM_VPC_TX_ADDMAP, b.tx_id, m, GA_N,
	    500));
	ASSERT_OK(tx_commit(c, b.tx_id, b.active_generation, 0, NULL));

	memset(&s, 0, sizeof(s));
	s.c = c;
	s.f = f;
	ASSERT_SYS(s.fd[0] = ov_rx_open(GA_VTEP_A));
	ASSERT_SYS(s.fd[1] = ov_rx_open(GA_VTEP_B));
	for (d = 0; d < 2; d++) {
		rb = 4 * 1024 * 1024;	/* fewer losses; best effort */
		while (rb > 65536 && setsockopt(s.fd[d], SOL_SOCKET,
		    SO_RCVBUF, &rb, sizeof(rb)) < 0)
			rb /= 2;
	}
	if ((s.vtep = malloc(GA_MAXSEQ)) == NULL)
		return (1);
	memset(s.vtep, GA_NONE, GA_MAXSEQ);

	ASSERT_OK(vpc_get_stats(c, &s0));
	ovl0 = ov_vctr(c, OV_VPC, VC(ovl_rx_packets));
	miss0 = ov_vctr(c, OV_VPC, VC(map_miss));
	rc = pthread_create(&tr, NULL, ga_receiver, &s);
	if (rc == 0 && (rc = pthread_create(&ts, NULL, ga_sender, &s)) != 0) {
		atomic_store(&s.stop, 1);
		(void)pthread_join(tr, NULL);
	}
	if (rc != 0) {
		free(s.vtep);
		return (1);
	}
	rc = ga_run(c, &s, m);
	atomic_store(&s.stop, 1);
	(void)pthread_join(ts, NULL);
	(void)pthread_join(tr, NULL);
	usleep(200000);		/* the netisr queue drains */
	ga_drain(&s);
	changes = ga_changes(&s);
	free(s.vtep);
	if (rc != 0)
		return (rc);
	ASSERT_OK(vpc_get_stats(c, &s1));
	ovl = ov_vctr(c, OV_VPC, VC(ovl_rx_packets)) - ovl0;
	miss = ov_vctr(c, OV_VPC, VC(map_miss)) - miss0;
	utx = (long long)(s1.underlay_tx_packets - s0.underlay_tx_packets);
	nomem = (long long)(s1.nomem - s0.nomem);
	printf("[%d commits of %d mappings; %lld frames sent, %lld received "
	    "(%lld at A, %lld at B); %lld changes of VTEP, violations %lld, "
	    "reordered %lld; ovl_rx %lld = underlay_tx %lld + nomem %lld; "
	    "tx_error %ju; map_miss %lld] ", GA_COMMITS, GA_N, s.sent, s.got,
	    (long long)atomic_load(&s.seen[0]),
	    (long long)atomic_load(&s.seen[1]), changes,
	    changes - GA_COMMITS, s.reordered, ovl, utx, nomem,
	    (uintmax_t)(s1.tx_error - s0.tx_error), miss);
	ASSERT_EQ(changes - GA_COMMITS, 0);
	ASSERT_EQ(s.reordered, 0);
	ASSERT_EQ(s.other, 0);
	ASSERT_EQ(miss, 0);
	ASSERT_EQ(ovl, s.sent);
	ASSERT_EQ(ovl, utx + nomem);
	ASSERT_EQ(s.got <= utx, 1);
	ASSERT_EQ(s.refused, 0);
	return (0);
}

/* For node_lifecycle: config in every table, and an open transaction. */
static int
lifecycle_config(struct vpc_ctx *c)
{
	static struct ng_vpc_map m[MB_N];
	static struct ng_vpc_bind bd[MB_N];
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_tx_commit_resp cr;
	uint32_t i;

	for (i = 0; i < MB_N; i++) {
		mb_map(&m[i], i);
		mb_bind(&bd[i], i);
	}
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	if (load_all(c, b.tx_id, m, bd, MB_N) != 0)
		return (1);
	ASSERT_OK(tx_commit(c, b.tx_id, 0, 0, &cr));
	ASSERT_OK(tx_begin(c, 0, 0, &b));
	for (i = 0; i < MB_N / 2; i++)
		m[i].vtep = IP4(10, 98, 0, 9);
	ASSERT_OK(tx_maps_batched(c, NGM_VPC_TX_ADDMAP, b.tx_id, m, MB_N,
	    128));
	ASSERT_OK(set_port(c, b.tx_id, 3, 8, IP4(10, 0, 0, 7)));
	ASSERT_OK(del_obj(c, NGM_VPC_TX_DELPORT, b.tx_id, 1));
	return (0);
}

static const struct vpc_case vpc_cases[] = {
	{ "getversion",			test_getversion },
	{ "abi_ascii",			test_abi_ascii },
	{ "hook_names",			test_hook_names },
	{ "data_dropped_unconfigured",	test_data_dropped_unconfigured },
	{ "constructor_refused_in_vnet_jail",
	    test_constructor_refused_in_vnet_jail },
	{ "unload_busy",		test_unload_busy },
	{ "unload_busy_with_socket",	test_unload_busy_with_socket },
	{ "tx_basic",			test_tx_basic },
	{ "tx_validation",		test_tx_validation },
	{ "tx_estale",			test_tx_estale },
	{ "tx_abort",			test_tx_abort },
	{ "tx_second_begin_ebusy",	test_tx_second_begin_ebusy },
	{ "tx_abandoned_force",		test_tx_abandoned_force },
	{ "setpeers_rejects_own_and_loopback",
	    test_setpeers_rejects_own_and_loopback },
	{ "map_bind_batches",		test_map_bind_batches },
	{ "bind_hash_collision",	test_bind_hash_collision },
	{ "getconfig_recvspace_ceiling", test_getconfig_recvspace_ceiling },
	{ "limits_enospc",		test_limits_enospc },
	{ "counters_survive_commit",	test_counters_survive_commit },
	{ "commit_time_flat",		test_commit_time_flat },
	{ "abort_time_flat",		test_abort_time_flat },
	{ "ctl_hold_flat",		test_ctl_hold_flat },
	{ "force_large_then_shutdown",	test_force_large_then_shutdown },
	{ "delvpc_dependents",		test_delvpc_dependents },
	{ "readonly_flag",		test_readonly_flag },
	{ "port_to_pol_ipv4",		test_port_to_pol_ipv4 },
	{ "pol_to_port_rewrite",	test_pol_to_port_rewrite },
	{ "fab_to_eif_rewrite",		test_fab_to_eif_rewrite },
	{ "eif_to_fab",			test_eif_to_fab },
	{ "eif_bad_src",		test_eif_bad_src },
	{ "spoofs_never_reach_pol",	test_spoofs_never_reach_pol },
	{ "arp_answered_not_forwarded",	test_arp_answered_not_forwarded },
	{ "arp_self_unanswered",	test_arp_self_unanswered },
	{ "no_pol_peer",		test_no_pol_peer },
	{ "uncommitted_port_drops",	test_uncommitted_port_drops },
	{ "arp_ratelimit",		test_arp_ratelimit },
	{ "eif_router_arp",		test_eif_router_arp },
	{ "eif_ethertype",		test_eif_ethertype },
	{ "disconnect_race",		test_disconnect_race },
	{ "shutdown_peer_midtraffic",	test_shutdown_peer_midtraffic },
	{ "hook_gone_window",		test_hook_gone_window },
	{ "ovl_send_encap",		test_ovl_send_encap },
	{ "ovl_map_miss",		test_ovl_map_miss },
	{ "ovl_oversize",		test_ovl_oversize },
	{ "ovl_tx_error_unreachable",	test_ovl_tx_error_unreachable },
	{ "ovl_df_not_fragmented",	test_ovl_df_not_fragmented },
	{ "ovl_arp_any",		test_ovl_arp_any },
	{ "rx_ok",			test_rx_ok },
	{ "rx_peer_unknown",		test_rx_peer_unknown },
	{ "rx_unknown_vni",		test_rx_unknown_vni },
	{ "rx_not_vxlan",		test_rx_not_vxlan },
	{ "rx_binding_miss_each_field",	test_rx_binding_miss_each_field },
	{ "rx_inner_checks",		test_rx_inner_checks },
	{ "rx_no_ovl_hook",		test_rx_no_ovl_hook },
	{ "ovl_no_underlay",		test_ovl_no_underlay },
	{ "rx_own_addr_and_loopback",	test_rx_own_addr_and_loopback },
	{ "rx_no_transit",		test_rx_no_transit },
	{ "rx_inner_csum_verified",	test_rx_inner_csum_verified },
	{ "tx_scrub_fib",		test_tx_scrub_fib },
	{ "tx_scrub_pf_tag",		test_tx_scrub_pf_tag },
	{ "chained_mbufs",		test_chained_mbufs },
	{ "ovl_two_nodes",		test_ovl_two_nodes },
	{ "ovl_hooks_no_leak",		test_ovl_hooks_no_leak },
	{ "ul_open_on_commit",		test_ul_open_on_commit },
	{ "ul_unchanged_local_noop",	test_ul_unchanged_local_noop },
	{ "ul_rebind",			test_ul_rebind },
	{ "ul_rebind_absent_addr",	test_ul_rebind_absent_addr },
	{ "ul_close_on_zero",		test_ul_close_on_zero },
	{ "ul_close_on_shutdown",	test_ul_close_on_shutdown },
	{ "ul_counts_rx",		test_ul_counts_rx },
	{ "ul_close_under_rx",		test_ul_close_under_rx },
	{ "ul_rebind_under_load",	test_ul_rebind_under_load },
	{ "ul_shutdown_under_load",	test_ul_shutdown_under_load },
	{ "ul_icmp_err",		test_ul_icmp_err },
	{ "stats_every_counter",	test_stats_every_counter },
	{ "stats_paged_ceiling",	test_stats_paged_ceiling },
	{ "reset_stats_scopes",		test_reset_stats_scopes },
	{ "reset_page_walk",		test_reset_page_walk },
	{ "reset_page_commit_between",	test_reset_page_commit_between },
	{ "reset_page_hold_flat",	test_reset_page_hold_flat },
	{ "stats_concurrent_with_traffic",
	    test_stats_concurrent_with_traffic },
	{ "gen_atomic_under_load",	test_gen_atomic_under_load },
	{ "tx_no_leak",			test_tx_no_leak },
	{ "node_lifecycle",		test_node_lifecycle },
};

int
main(int argc, char **argv)
{
	struct vpc_ctx c;
	const char *only = (argc > 1) ? argv[1] : NULL;
	int i, rc, err, failed = 0, ran = 0;

	/*
	 * Preflight: an environment problem fails every case the same way,
	 * so name it once and exit 2 ("could not run"), not 1 ("failed").
	 */
	if (vpc_kld_ensure() < 0) {
		fprintf(stderr, "%s: cannot load %s: %s\n", argv[0],
		    vpc_kld_path(), strerror(errno));
		return (2);
	}
	if (vpc_setup(&c) < 0) {
		err = errno;
		vpc_teardown(&c);
		fprintf(stderr, "%s: cannot create a '%s' node: %s\n",
		    argv[0], NG_VPC_NODE_TYPE, strerror(err));
		if (err == EPERM || err == EACCES)
			fprintf(stderr, "  Netgraph sockets are root-only.\n");
		return (2);
	}
	vpc_teardown(&c);

	for (i = 0; i < (int)nitems(vpc_cases); i++) {
		if (only != NULL && strcmp(only, vpc_cases[i].name) != 0)
			continue;
		printf("  %-32s ", vpc_cases[i].name);
		fflush(stdout);
		if (vpc_setup(&c) < 0) {
			err = errno;
			printf("SETUP FAILED (%s)\n", strerror(err));
			vpc_teardown(&c);
			failed++;
			ran++;
			continue;
		}
		rc = vpc_cases[i].fn(&c);
		ov_cleanup(&c);
		vpc_teardown(&c);
		ran++;
		if (rc != 0)
			failed++;
		else
			printf("ok\n");
	}
	if (only != NULL && ran == 0) {
		fprintf(stderr, "%s: no case named %s\n", argv[0], only);
		return (2);
	}
	printf("%d run, %d failed\n", ran, failed);
	return (failed != 0 ? 1 : 0);
}
