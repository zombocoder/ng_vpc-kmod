/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 zombocoder <zombocoder@gmail.com>
 *
 * ng_vpc load driver for the hook churn and stress tests (spec section
 * 11, "Lifecycle under WITNESS").  Run as root inside a disposable
 * debug VM only:
 *
 *	vpc_stress churn [base_secs churn_secs]
 *	vpc_stress stress [secs]
 *
 * Both build one vpc node with VPC 7 and these endpoints:
 *
 *   flows   ports 1 to 4.  A sender socket node S feeds port-1 and
 *           port-2 (guest IPv4, out pol-) and eif-3 and eif-4 (router
 *           IPv4, out fab-); the outputs go to a receiver socket node R.
 *           Each frame carries its send time, so R measures latency.
 *           No flow hook ever changes.
 *   churn   ports 101 to 150, CH_EPS endpoints of 4 hooks each.  Each
 *           has two persistent ng_hub nodes, "hp<ep>" and "he<ep>",
 *           hooked to a third socket node T by their "s".  Attaching an
 *           endpoint connects the hubs' "v" to port-<ep> and eif-<ep>
 *           and makes a sink hub on pol-<ep> and on fab-<ep>; detaching
 *           it drops "v" from the hubs' side and shuts the sink hubs
 *           down, so every disconnect comes from the peer.  No socket
 *           hook is ever removed (never remove an ng_socket hook while
 *           sending on it).
 *
 * churn: a baseline of base_secs (default 20) with the flows alone,
 * then churn_secs (default 20) with the flows and a thread that
 * attaches and detaches the CH_EPS endpoints in a loop.  For each flow
 * it prints p50, p99 and max latency of both phases and passes if p99
 * under churn is at most 2x the baseline's.  It then checks, on the
 * counters once they are still, that no frame was lost uncounted: per
 * flow, what S sent equals what ng_vpc took in (port_rx or eif_rx),
 * and what it took in equals what R received plus the port's drop
 * counters; nomem (the only node-wide outcome) is the remainder.
 *
 * stress: secs (default 1800) of all of that at once, plus the reverse
 * flows (R into pol-1, pol-2, fab-3, fab-4), the guest's and the
 * router's ARP, the overlay both ways over the node's own underlay
 * socket, bound by the commit to local (198.18.0.1 or 198.18.0.5,
 * aliases of lo0): send to 1,000 mapped destinations through
 * ip_output(), receive VXLAN from the peer through the socket's
 * tunnelling callback; traffic into the churned endpoints through
 * their hubs, a commit every 100 ms (the 1,000 mappings flip VTEP,
 * port 1 is set again, port 200 is added or deleted; every 10th also
 * moves local to the other address, so the socket is replaced about
 * once a second under load), and a thread polling every stats and
 * config message every 10 ms, checking that no node counter goes
 * backwards.  At the end: each port's receive counters equal its
 * outcomes, up to what nomem can account for (exact when nomem is 0);
 * then every node is shut down and the ng_vpc malloc type must drop to
 * zero in use.  stress.sh checks dmesg and vmstat -m around it.
 *
 * Exit 0: pass; 1: a check failed; 2: could not run.
 */

#include <sys/param.h>
#include <sys/endian.h>
#include <sys/socket.h>

#include <netinet/in.h>
#include <netinet/ip.h>
#include <net/ethernet.h>
#include <arpa/inet.h>

#include <netgraph.h>

#include <err.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "vpc_harness.h"

#define	IP4(a, b, c, d)							\
	htonl(((uint32_t)(a) << 24) | ((uint32_t)(b) << 16) |		\
	    ((uint32_t)(c) << 8) | (uint32_t)(d))

#define	VPC		7
#define	VNI		7
#define	NFLOWS		4
#define	CH_FIRST	101
#define	CH_EPS		50
#define	EP_SPARE	200		/* added and deleted by commits */
#define	NMAPS		1000
#define	LOCAL		IP4(198, 18, 0, 1)	/* stress: the socket's */
#define	LOCAL_ALT	IP4(198, 18, 0, 5)	/* and where it moves */
#define	PEER		IP4(198, 18, 0, 2)
#define	VTEP_A		IP4(198, 18, 0, 9)
#define	VTEP_B		IP4(198, 18, 0, 10)
#define	REMOTE		IP4(10, 20, 9, 5)	/* bound behind PEER */
#define	FLEN		100		/* flow frames */
#define	TS_OFF		42		/* send time, ns */
#define	HIST_US		200000		/* latency histogram, 1 us bins */
#define	PERIOD_NS	200000		/* one frame per flow per period */

static const uint8_t gw_mac[6] = { 0x02, 0x00, 0x0a, 0x14, 0x01, 0x01 };
static const uint8_t ovl_mac[6] = { 0x02, 0x00, 0x00, 0xfd, 0x00, 0x07 };
static const uint8_t bcast[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

static struct vpc_ctx	vc;		/* the node; its socket is S */
static struct vpc_ctx	rc;		/* R: flow outputs */
static struct vpc_ctx	tc;		/* T: the churn hubs */
static volatile int	stop;
static volatile int	stop_churn;
static int		stress;
static int		failed;

/* ---- Frames and config -------------------------------------------- */

static void
ep_mac(uint8_t *m, uint32_t ep)
{

	memset(m, 0, 6);
	m[0] = 0x02;
	m[4] = (uint8_t)(ep >> 8);
	m[5] = (uint8_t)ep;
}

static void
ep_eif_mac(uint8_t *m, uint32_t ep)
{

	ep_mac(m, ep);
	m[1] = 0xee;
}

static uint32_t
ep_ip(uint32_t ep)
{

	return (IP4(10, 20, 1, ep));
}

/* Ethernet/IPv4/UDP 40000 -> 53, len >= 50 bytes in all. */
static void
mk_ipv4(uint8_t *b, size_t len, const uint8_t *dst, const uint8_t *src,
    uint32_t ipsrc, uint32_t ipdst)
{
	struct ip *ip = (struct ip *)(void *)(b + ETHER_HDR_LEN);

	memset(b, 0, len);
	memcpy(b, dst, 6);
	memcpy(b + 6, src, 6);
	be16enc(b + 12, ETHERTYPE_IP);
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
}

/* An ARP request from sha/spa for tpa, to bcast, padded to 60. */
static size_t
mk_arp(uint8_t *b, const uint8_t *sha, uint32_t spa, uint32_t tpa)
{
	uint8_t *a = b + ETHER_HDR_LEN;

	memset(b, 0, 60);
	memcpy(b, bcast, 6);
	memcpy(b + 6, sha, 6);
	be16enc(b + 12, ETHERTYPE_ARP);
	be16enc(a, 1);
	be16enc(a + 2, ETHERTYPE_IP);
	a[4] = 6;
	a[5] = 4;
	be16enc(a + 6, 1);
	memcpy(a + 8, sha, 6);
	memcpy(a + 14, &spa, 4);
	memcpy(a + 24, &tpa, 4);
	return (60);
}

static int
x_resp(struct vpc_ctx *c, int cmd, const void *a, size_t al, void *r,
    size_t rl)
{

	return (vpc_msg_resp(c, cmd, a, al, r, rl));
}

/* The base generation a commit checks: the one active at begin. */
static uint64_t tx_base;

static int
tx_begin(struct vpc_ctx *c, uint64_t *txid)
{
	struct ng_vpc_tx_begin_req q;
	struct ng_vpc_tx_begin_resp r;

	memset(&q, 0, sizeof(q));
	if (x_resp(c, NGM_VPC_TX_BEGIN, &q, sizeof(q), &r, sizeof(r)) != 0)
		return (-1);
	*txid = r.tx_id;
	tx_base = r.active_generation;
	return (0);
}

/* One committer at a time (setup, then the committer thread). */
static int
tx_commit(struct vpc_ctx *c, uint64_t txid)
{
	struct ng_vpc_tx_commit_req q;
	struct ng_vpc_tx_commit_resp r;

	memset(&q, 0, sizeof(q));
	q.tx_id = txid;
	q.base_generation = tx_base;
	return (x_resp(c, NGM_VPC_TX_COMMIT, &q, sizeof(q), &r, sizeof(r)));
}

static int
set_port(struct vpc_ctx *c, uint64_t txid, uint32_t ep)
{
	struct ng_vpc_tx_setport q;

	memset(&q, 0, sizeof(q));
	q.tx_id = txid;
	q.port.ep_id = ep;
	q.port.vpc_id = VPC;
	ep_mac(q.port.mac, ep);
	ep_eif_mac(q.port.eif_mac, ep);
	q.port.ipv4 = ep_ip(ep);
	return (vpc_msg(c, NGM_VPC_TX_SETPORT, &q, sizeof(q)));
}

static int
del_port(struct vpc_ctx *c, uint64_t txid, uint32_t ep)
{
	struct ng_vpc_tx_id_req q;

	memset(&q, 0, sizeof(q));
	q.tx_id = txid;
	q.id = ep;
	return (vpc_msg(c, NGM_VPC_TX_DELPORT, &q, sizeof(q)));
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

/* All NMAPS mappings to vtep, in batches of 500. */
static int
set_maps(struct vpc_ctx *c, uint64_t txid, uint32_t vtep)
{
	static union {
		struct ng_vpc_tx_maps	q;
		u_char			b[sizeof(struct ng_vpc_tx_maps) +
					    500 * sizeof(struct ng_vpc_map)];
	} u;
	uint32_t i, k;

	for (i = 0; i < NMAPS; i += 500) {
		memset(&u, 0, sizeof(u));
		u.q.tx_id = txid;
		u.q.nmaps = 500;
		for (k = 0; k < 500; k++) {
			u.q.maps[k].vpc_id = VPC;
			u.q.maps[k].dst = IP4(10, 30, (i + k) / 250,
			    (i + k) % 250 + 1);
			u.q.maps[k].vtep = vtep;
		}
		if (vpc_msg(c, NGM_VPC_TX_ADDMAP, &u, sizeof(u)) != 0)
			return (-1);
	}
	return (0);
}

static int
configure(struct vpc_ctx *c)
{
	union {
		struct ng_vpc_tx_setpeers	q;
		u_char				b[sizeof(struct
						    ng_vpc_tx_setpeers) +
						    sizeof(struct ng_vpc_peer)];
	} sp;
	union {
		struct ng_vpc_tx_binds		q;
		u_char				b[sizeof(struct
						    ng_vpc_tx_binds) +
						    sizeof(struct ng_vpc_bind)];
	} sb;
	struct ng_vpc_tx_setvpc sv;
	uint64_t txid;
	uint32_t ep;

	if (tx_begin(c, &txid) != 0)
		return (-1);
	memset(&sv, 0, sizeof(sv));
	sv.tx_id = txid;
	sv.vpc.vpc_id = VPC;
	sv.vpc.vni = VNI;
	memcpy(sv.vpc.gw_mac, gw_mac, 6);
	memcpy(sv.vpc.ovl_mac, ovl_mac, 6);
	sv.vpc.inner_mtu = 1390;
	if (vpc_msg(c, NGM_VPC_TX_SETVPC, &sv, sizeof(sv)) != 0)
		return (-1);
	/* stress only: the commit binds the underlay socket to it. */
	if (set_local(c, txid, stress ? LOCAL : 0) != 0)
		return (-1);
	memset(&sp, 0, sizeof(sp));
	sp.q.tx_id = txid;
	sp.q.npeers = 1;
	sp.q.peers[0].addr = PEER;
	if (vpc_msg(c, NGM_VPC_TX_SETPEERS, &sp, sizeof(sp)) != 0)
		return (-1);
	memset(&sb, 0, sizeof(sb));
	sb.q.tx_id = txid;
	sb.q.nbinds = 1;
	sb.q.binds[0].outer_src = PEER;
	sb.q.binds[0].vni = VNI;
	sb.q.binds[0].inner_src = REMOTE;
	if (vpc_msg(c, NGM_VPC_TX_ADDBIND, &sb, sizeof(sb)) != 0)
		return (-1);
	for (ep = 1; ep <= NFLOWS; ep++)
		if (set_port(c, txid, ep) != 0)
			return (-1);
	for (ep = CH_FIRST; ep < CH_FIRST + CH_EPS; ep++)
		if (set_port(c, txid, ep) != 0)
			return (-1);
	if (set_maps(c, txid, VTEP_A) != 0)
		return (-1);
	return (tx_commit(c, txid));
}

/* ---- Counters ----------------------------------------------------- */

#define	PC(n)	NG_VPC_PC_##n

/* Every port counter of ep into v[NG_VPC_PC_COUNT]; paged. */
static int
port_ctrs(struct vpc_ctx *c, uint32_t ep, uint64_t *v)
{
	static union {
		struct ng_mesg	m;
		u_char		b[NG_VPC_RESP_BYTE_BUDGET + 1024];
	} u;
	struct ng_vpc_port_stats_resp *r;
	struct ng_vpc_page_req q;
	uint32_t i;
	int token;

	memset(&q, 0, sizeof(q));
	for (;;) {
		token = NgSendMsg(c->cs, c->path, NGM_VPC_COOKIE,
		    NGM_VPC_GET_PORT_STATS, &q, sizeof(q));
		if (token < 0)
			return (-1);
		do {
			if (NgRecvMsg(c->cs, &u.m, sizeof(u), NULL) < 0)
				return (-1);
		} while ((int)u.m.header.token != token);
		r = (struct ng_vpc_port_stats_resp *)(void *)u.m.data;
		for (i = 0; i < r->returned; i++) {
			if (r->entries[i].ep_id != ep)
				continue;
			memcpy(v, (const char *)&r->entries[i] + offsetof(
			    struct ng_vpc_port_stats, port_rx_packets),
			    NG_VPC_PC_COUNT * sizeof(*v));
			return (0);
		}
		if (r->returned == 0 || r->next_index >= r->total)
			break;
		q.start_index = r->next_index;
	}
	errno = ENOENT;
	return (-1);
}

/* A guest's frame on port-: every outcome but tx. */
static const int port_out[] = {
	PC(pol_tx_packets), PC(arp_answered), PC(spoof_src_mac),
	PC(spoof_arp_sha), PC(spoof_arp_spa), PC(spoof_ip_src),
	PC(ethertype), PC(ipv4_not_to_gw_mac), PC(arp_self_unanswered),
	PC(arp_dropped), PC(arp_ratelimited), PC(dhcp_reserved),
	PC(no_policy_peer), PC(ipv4_malformed),
};
/*
 * A router's frame on eif-: handed to fab-, answered, or one drop.
 * no_peer is shared with the pol-/fab- rewrite and a failed ARP reply,
 * so it is in both sides' outcomes; the flow endpoints' pol- and fab-
 * peers never go, so it stays 0 there.
 */
static const int eif_out[] = {
	PC(fab_tx_packets), PC(vpc_arp_answered), PC(eif_bad_src),
	PC(vpc_ethertype), PC(vpc_arp_dropped), PC(vpc_arp_unanswered),
	PC(vpc_arp_self_unanswered), PC(no_peer),
};

static uint64_t
sum(const uint64_t *v, const int *idx, size_t n)
{
	uint64_t s = 0;
	size_t i;

	for (i = 0; i < n; i++)
		s += v[idx[i]];
	return (s);
}

/* The node and flow counters once two reads 200 ms apart agree. */
struct snap {
	struct ng_vpc_stats	st;
	uint64_t		p[NFLOWS + 1][NG_VPC_PC_COUNT];
};

static int
snap_take(struct vpc_ctx *c, struct snap *s)
{
	uint32_t ep;

	if (vpc_get_stats(c, &s->st) != 0)
		return (-1);
	for (ep = 1; ep <= NFLOWS; ep++)
		if (port_ctrs(c, ep, s->p[ep]) != 0)
			return (-1);
	return (0);
}

static int
snap_still(struct vpc_ctx *c, struct snap *s)
{
	static struct snap prev;
	int i;

	if (snap_take(c, &prev) != 0)
		return (-1);
	for (i = 0; i < 100; i++) {
		usleep(200000);
		if (snap_take(c, s) != 0)
			return (-1);
		/* generation and nports move with commits only */
		if (memcmp(s, &prev, sizeof(*s)) == 0)
			return (0);
		prev = *s;
	}
	errno = ETIMEDOUT;
	return (-1);
}

/* ---- Flows and latency --------------------------------------------- */

struct flow {
	const char	*shook;		/* S's hook, into ng_vpc */
	const char	*rhook;		/* R's hook, out of ng_vpc */
	uint8_t		f[FLEN];
	atomic_llong	sent;
	atomic_llong	got;
	int		phase;		/* histogram in use */
	uint32_t	*hist[2];
	double		max[2];
	long long	n[2];
};

static struct flow flows[NFLOWS + 1] = {
	[1] = { .shook = "p1", .rhook = "l1" },
	[2] = { .shook = "p2", .rhook = "l2" },
	[3] = { .shook = "e3", .rhook = "f3" },
	[4] = { .shook = "e4", .rhook = "f4" },
};
static atomic_int	cur_phase;

static uint64_t
now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ((uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec);
}

static void
flows_init(void)
{
	uint8_t m[6], e[6];
	uint32_t ep;
	int p;

	for (ep = 1; ep <= NFLOWS; ep++) {
		ep_mac(m, ep);
		ep_eif_mac(e, ep);
		if (ep <= 2)
			mk_ipv4(flows[ep].f, FLEN, gw_mac, m, ep_ip(ep),
			    IP4(10, 20, 2, 5));
		else
			mk_ipv4(flows[ep].f, FLEN, m, e, IP4(10, 20, 2, 5),
			    ep_ip(ep));
		for (p = 0; p < 2; p++) {
			flows[ep].hist[p] = calloc(HIST_US + 1,
			    sizeof(uint32_t));
			if (flows[ep].hist[p] == NULL)
				err(2, "calloc");
		}
	}
}

/* S: one frame per flow per PERIOD_NS, each with its send time. */
static void *
flow_sender(void *arg __unused)
{
	struct timespec next;
	uint64_t t;
	uint32_t ep;

	clock_gettime(CLOCK_MONOTONIC, &next);
	while (!stop) {
		for (ep = 1; ep <= NFLOWS; ep++) {
			t = now_ns();
			memcpy(flows[ep].f + TS_OFF, &t, sizeof(t));
			if (vpc_send(&vc, flows[ep].shook, flows[ep].f,
			    FLEN) == 0)
				atomic_fetch_add(&flows[ep].sent, 1);
		}
		next.tv_nsec += PERIOD_NS;
		if (next.tv_nsec >= 1000000000) {
			next.tv_sec++;
			next.tv_nsec -= 1000000000;
		}
		(void)clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next,
		    NULL);
	}
	return (NULL);
}

/* R: flow outputs, timed; anything else is only counted. */
static atomic_llong r_other;

static void *
flow_receiver(void *arg __unused)
{
	uint8_t b[VPC_MAXFRAME];
	char hook[NG_HOOKSIZ];
	uint64_t t, now;
	double us;
	uint32_t ep;
	int n, p;

	while (!stop) {
		n = vpc_recv(&rc, hook, sizeof(hook), b, sizeof(b), 50);
		if (n <= 0)
			continue;
		now = now_ns();
		for (ep = 1; ep <= NFLOWS; ep++)
			if (strcmp(hook, flows[ep].rhook) == 0)
				break;
		if (ep > NFLOWS || n != FLEN) {
			atomic_fetch_add(&r_other, 1);
			continue;
		}
		atomic_fetch_add(&flows[ep].got, 1);
		memcpy(&t, b + TS_OFF, sizeof(t));
		p = atomic_load(&cur_phase);
		if (p < 0 || t > now)
			continue;
		us = (double)(now - t) / 1000.0;
		flows[ep].hist[p][us < HIST_US ? (int)us : HIST_US]++;
		flows[ep].n[p]++;
		if (us > flows[ep].max[p])
			flows[ep].max[p] = us;
	}
	return (NULL);
}

/* The q quantile of ep's phase p, in us (bin's upper edge). */
static double
quantile(const struct flow *fl, int p, double q)
{
	long long want, acc = 0;
	int i;

	if (fl->n[p] == 0)
		return (0);
	want = (long long)(q * (double)fl->n[p] + 0.999999);
	if (want < 1)
		want = 1;
	for (i = 0; i <= HIST_US; i++) {
		acc += fl->hist[p][i];
		if (acc >= want)
			return (i + 1);
	}
	return (HIST_US);
}

/* ---- Hook churn ---------------------------------------------------- */

struct churn {
	struct vpc_ctx	k;
	long long	cycles;
	long long	ops;
	long long	overtaken;
	int		err;
};
static struct churn ch;

static int
churn_ok(struct churn *c, int r)
{

	if (r >= 0)
		return (0);
	/*
	 * Netgraph connects and removes in steps queued on the nodes, so
	 * an attach can find the last detach still pending (EEXIST) or a
	 * detach find nothing yet (ENOENT): counted, not fatal.
	 */
	if (errno == EEXIST || errno == ENOENT) {
		c->overtaken++;
		return (0);
	}
	c->err = errno;
	return (-1);
}

static int
attach(struct churn *c, uint32_t ep)
{
	char h[NG_PATHSIZ];

	snprintf(h, sizeof(h), "%s_hp%u:", vc.node, ep);
	if (churn_ok(c, NgSendAsciiMsg(c->k.cs, h, "connect { path=\"%s\" "
	    "ourhook=\"v\" peerhook=\"port-%u\" }", vc.path, ep)) != 0)
		return (-1);
	snprintf(h, sizeof(h), "%s_he%u:", vc.node, ep);
	if (churn_ok(c, NgSendAsciiMsg(c->k.cs, h, "connect { path=\"%s\" "
	    "ourhook=\"v\" peerhook=\"eif-%u\" }", vc.path, ep)) != 0)
		return (-1);
	if (churn_ok(c, NgSendAsciiMsg(c->k.cs, vc.path, "mkpeer { "
	    "type=\"hub\" ourhook=\"pol-%u\" peerhook=\"v\" }", ep)) != 0)
		return (-1);
	if (churn_ok(c, NgSendAsciiMsg(c->k.cs, vc.path, "mkpeer { "
	    "type=\"hub\" ourhook=\"fab-%u\" peerhook=\"v\" }", ep)) != 0)
		return (-1);
	c->ops += 4;
	return (0);
}

static int
detach(struct churn *c, uint32_t ep)
{
	char h[NG_PATHSIZ];

	snprintf(h, sizeof(h), "%s_hp%u:", vc.node, ep);
	if (churn_ok(c, NgSendAsciiMsg(c->k.cs, h,
	    "rmhook { hook=\"v\" }")) != 0)
		return (-1);
	snprintf(h, sizeof(h), "%s_he%u:", vc.node, ep);
	if (churn_ok(c, NgSendAsciiMsg(c->k.cs, h,
	    "rmhook { hook=\"v\" }")) != 0)
		return (-1);
	snprintf(h, sizeof(h), "%spol-%u", vc.path, ep);
	if (churn_ok(c, NgSendAsciiMsg(c->k.cs, h, "shutdown")) != 0)
		return (-1);
	snprintf(h, sizeof(h), "%sfab-%u", vc.path, ep);
	if (churn_ok(c, NgSendAsciiMsg(c->k.cs, h, "shutdown")) != 0)
		return (-1);
	c->ops += 4;
	return (0);
}

static void *
churner(void *arg)
{
	struct churn *c = arg;
	uint32_t ep;

	while (!stop && !stop_churn) {
		for (ep = CH_FIRST; ep < CH_FIRST + CH_EPS; ep++)
			if (attach(c, ep) != 0)
				return (NULL);
		for (ep = CH_FIRST; ep < CH_FIRST + CH_EPS; ep++)
			if (detach(c, ep) != 0)
				return (NULL);
		c->cycles++;
	}
	return (NULL);
}

/* The persistent hubs of the churned endpoints, on T. */
static int
churn_hubs(void)
{
	char h[NG_HOOKSIZ];
	uint32_t ep;
	int k;

	for (ep = CH_FIRST; ep < CH_FIRST + CH_EPS; ep++) {
		for (k = 0; k < 2; k++) {
			snprintf(h, sizeof(h), "h%c%u", k ? 'e' : 'p', ep);
			if (NgSendAsciiMsg(tc.cs, ".:", "mkpeer { "
			    "type=\"hub\" ourhook=\"%s\" peerhook=\"s\" }",
			    h) < 0)
				return (-1);
		}
	}
	return (0);
}

/* Name each hub, through T's hook to it. */
static int
churn_names(void)
{
	char p[NG_PATHSIZ], h[NG_HOOKSIZ];
	uint32_t ep;
	int k;

	for (ep = CH_FIRST; ep < CH_FIRST + CH_EPS; ep++) {
		for (k = 0; k < 2; k++) {
			snprintf(h, sizeof(h), "h%c%u", k ? 'e' : 'p', ep);
			snprintf(p, sizeof(p), ".:%s", h);
			if (NgSendAsciiMsg(tc.cs, p, "name { name=\"%s_%s\" }",
			    vc.node, h) < 0)
				return (-1);
		}
	}
	return (0);
}

static void
churn_cleanup(void)
{
	char h[NG_PATHSIZ];
	uint32_t ep;

	for (ep = CH_FIRST; ep < CH_FIRST + CH_EPS; ep++) {
		snprintf(h, sizeof(h), "%s_hp%u:", vc.node, ep);
		(void)NgSendAsciiMsg(tc.cs, h, "shutdown");
		snprintf(h, sizeof(h), "%s_he%u:", vc.node, ep);
		(void)NgSendAsciiMsg(tc.cs, h, "shutdown");
	}
}

/* ---- Stress only --------------------------------------------------- */

struct stress_ctrs {
	atomic_llong	rev_sent, rev_got, s_other;
	atomic_llong	t_sent, t_got;
	atomic_llong	ovl_sent, udp_sent, udp_got, ovl_got;
	atomic_llong	commits, commit_err, moves;
	atomic_llong	polls, poll_err, backwards;
};
static struct stress_ctrs sx;

/* The node's local as of the last commit; the peer sends to it. */
static _Atomic uint32_t cur_local = LOCAL;

/* R into pol-1, pol-2, fab-3, fab-4 (out port-/eif- to S); ARP; ovl. */
static void *
rev_sender(void *arg __unused)
{
	static const char *const rh[] = { "l1", "l2", "f3", "f4" };
	uint8_t f[1500], a[60], m[6];
	size_t len;
	uint64_t n;
	uint32_t i;

	for (n = 0; !stop; n++) {
		len = 60 + (n * 37) % 1300;
		mk_ipv4(f, len, bcast, gw_mac, IP4(10, 20, 2, 5),
		    ep_ip(1 + n % 4));
		if (vpc_send(&rc, rh[n % 4], f, len) == 0)
			atomic_fetch_add(&sx.rev_sent, 1);
		if (n % 64 == 0) {
			/* The guests' ARP for the gateway (rate-limited). */
			i = 1 + (uint32_t)(n / 64) % 2;
			ep_mac(m, i);
			(void)mk_arp(a, m, ep_ip(i), IP4(10, 20, 1, 1));
			(void)vpc_send(&vc, i == 1 ? "p1" : "p2", a, 60);
			/* The router's ARP for a guest, on eif-. */
			i = 3 + (uint32_t)(n / 64) % 2;
			ep_eif_mac(m, i);
			(void)mk_arp(a, m, IP4(10, 20, 1, 254), ep_ip(i));
			(void)vpc_send(&vc, i == 3 ? "e3" : "e4", a, 60);
		}
		/* The overlay: to one of the 1,000 mapped destinations. */
		i = (uint32_t)(n % NMAPS);
		mk_ipv4(f, 120, gw_mac, ovl_mac, ep_ip(1),
		    IP4(10, 30, i / 250, i % 250 + 1));
		if (vpc_send(&vc, "o", f, 120) == 0)
			atomic_fetch_add(&sx.ovl_sent, 1);
		if (n % 8 == 7)
			usleep(200);
	}
	return (NULL);
}

/* S's and T's own inputs: reverse flows, ARP replies, decapsulated. */
static void *
drain(void *arg)
{
	struct vpc_ctx *c = arg;
	uint8_t b[VPC_MAXFRAME];
	char hook[NG_HOOKSIZ];
	int n;

	while (!stop) {
		n = vpc_recv(c, hook, sizeof(hook), b, sizeof(b), 50);
		if (n <= 0)
			continue;
		if (c == &tc)
			atomic_fetch_add(&sx.t_got, 1);
		else if (strcmp(hook, "o") == 0)
			atomic_fetch_add(&sx.ovl_got, 1);
		else if (hook[0] == 'p' || hook[0] == 'e')
			atomic_fetch_add(&sx.rev_got, 1);
		else
			atomic_fetch_add(&sx.s_other, 1);
	}
	return (NULL);
}

/* Into the churned endpoints, through their hubs (T never unhooks). */
static void *
t_sender(void *arg __unused)
{
	uint8_t f[200], m[6], e[6];
	char h[NG_HOOKSIZ];
	uint32_t ep;
	uint64_t n;

	for (n = 0; !stop; n++) {
		ep = CH_FIRST + (uint32_t)(n % CH_EPS);
		ep_mac(m, ep);
		ep_eif_mac(e, ep);
		if ((n / CH_EPS) % 2 == 0) {
			snprintf(h, sizeof(h), "hp%u", ep);
			mk_ipv4(f, sizeof(f), gw_mac, m, ep_ip(ep),
			    IP4(10, 20, 2, 5));
		} else {
			snprintf(h, sizeof(h), "he%u", ep);
			mk_ipv4(f, sizeof(f), m, e, IP4(10, 20, 2, 5),
			    ep_ip(ep));
		}
		if (vpc_send(&tc, h, f, sizeof(f)) == 0)
			atomic_fetch_add(&sx.t_sent, 1);
		if (n % 16 == 15)
			usleep(200);
	}
	return (NULL);
}

static int
udp_bind(uint32_t addr, uint16_t port, int any)
{
	struct sockaddr_in s;
	int fd, on = 1;

	if ((fd = socket(AF_INET, SOCK_DGRAM, 0)) < 0)
		return (-1);
	if (any && (setsockopt(fd, IPPROTO_IP, IP_BINDANY, &on,
	    sizeof(on)) < 0))
		return (-1);
	memset(&s, 0, sizeof(s));
	s.sin_len = sizeof(s);
	s.sin_family = AF_INET;
	s.sin_port = htons(port);
	s.sin_addr.s_addr = addr;
	if (bind(fd, (struct sockaddr *)&s, sizeof(s)) < 0) {
		close(fd);
		return (-1);
	}
	return (fd);
}

static int udp_fd[3] = { -1, -1, -1 };	/* VTEP A, VTEP B, PEER */

/*
 * The peer: VXLAN, VNI 7, from REMOTE to guest 1, to the socket at the
 * node's current local.  It learns of a move only once the commit has
 * returned, and the commit closed the old socket before that: what it
 * sends in between goes to an address no socket holds any more (still
 * an lo0 alias), and the host's UDP drops it (udps_noport) and answers
 * with ICMP port unreachable, which reaches no one (the peer's socket
 * is unconnected; the node's ICMP callback sees only errors about
 * datagrams from local:4789).  None of that touches a node counter,
 * and the checks ask only that some datagrams were decapsulated, never
 * that all were, so these losses need no accounting.  Datagrams that
 * reach the old socket after the new generation is published are the
 * window the move exercises: judged by the generation loaded, they
 * pass (the peer and the binding are unchanged; the outer destination
 * is not checked).
 */
static void *
udp_sender(void *arg __unused)
{
	struct sockaddr_in to;
	uint8_t d[8 + 120];
	uint64_t n;

	memset(&to, 0, sizeof(to));
	to.sin_len = sizeof(to);
	to.sin_family = AF_INET;
	to.sin_port = htons(NG_VPC_VXLAN_PORT);
	memset(d, 0, 8);
	d[0] = 0x08;
	be32enc(d + 4, VNI << 8);
	mk_ipv4(d + 8, 120, ovl_mac, gw_mac, REMOTE, ep_ip(1));
	for (n = 0; !stop; n++) {
		to.sin_addr.s_addr = atomic_load(&cur_local);
		if (sendto(udp_fd[2], d, sizeof(d), 0,
		    (struct sockaddr *)&to, sizeof(to)) == (ssize_t)sizeof(d))
			atomic_fetch_add(&sx.udp_sent, 1);
		if (n % 8 == 7)
			usleep(500);
	}
	return (NULL);
}

static void *
udp_sink(void *arg __unused)
{
	struct pollfd p[2];
	uint8_t b[2048];
	int i;

	p[0].fd = udp_fd[0];
	p[1].fd = udp_fd[1];
	p[0].events = p[1].events = POLLIN;
	while (!stop) {
		if (poll(p, 2, 50) <= 0)
			continue;
		for (i = 0; i < 2; i++)
			if ((p[i].revents & POLLIN) != 0 &&
			    recv(p[i].fd, b, sizeof(b), 0) > 0)
				atomic_fetch_add(&sx.udp_got, 1);
	}
	return (NULL);
}

/*
 * A commit every 100 ms: mappings flip VTEP, port 1 again, port 200;
 * every 10th (about once a second) moves local between LOCAL and
 * LOCAL_ALT, which replaces the underlay socket.
 */
static void *
committer(void *arg)
{
	struct vpc_ctx *k = arg;
	uint64_t txid, n;
	uint32_t local, next;
	int bad, move;

	local = LOCAL;
	for (n = 0; !stop; n++) {
		move = n % 10 == 9;
		next = local == LOCAL ? LOCAL_ALT : LOCAL;
		bad = tx_begin(k, &txid) != 0 ||
		    set_maps(k, txid, (n & 1) ? VTEP_A : VTEP_B) != 0 ||
		    set_port(k, txid, 1) != 0 ||
		    ((n & 1) ? del_port(k, txid, EP_SPARE) :
		    set_port(k, txid, EP_SPARE)) != 0 ||
		    (move && set_local(k, txid, next) != 0) ||
		    tx_commit(k, txid) != 0;
		if (bad) {
			atomic_fetch_add(&sx.commit_err, 1);
			fprintf(stderr, "commit %ju: errno %d\n", (uintmax_t)n,
			    errno);
		} else {
			atomic_fetch_add(&sx.commits, 1);
			if (move) {
				local = next;
				atomic_store(&cur_local, local);
				atomic_fetch_add(&sx.moves, 1);
			}
		}
		usleep(100000);
	}
	return (NULL);
}

/* Every stats and config message, every 10 ms; node counters monotone. */
static void *
poller(void *arg)
{
	static union {
		struct ng_mesg	m;
		u_char		b[NG_VPC_RESP_BYTE_BUDGET + 1024];
	} u;
	struct vpc_ctx *k = arg;
	struct ng_vpc_stats prev, st;
	struct ng_vpc_page_req pq;
	struct ng_vpc_config_req cq;
	const uint64_t *a, *b;
	size_t i, n;
	int have = 0;

	n = (sizeof(st) - offsetof(struct ng_vpc_stats, underlay_rx_packets)) /
	    sizeof(uint64_t);
	while (!stop) {
		memset(&pq, 0, sizeof(pq));
		memset(&cq, 0, sizeof(cq));
		cq.kind = NG_VPC_CFG_MAPS;
		cq.max_entries = 100;
		if (vpc_get_stats(k, &st) != 0 ||
		    x_resp(k, NGM_VPC_GET_PORT_STATS, &pq, sizeof(pq), &u,
		    sizeof(struct ng_vpc_port_stats_resp)) != 0 ||
		    x_resp(k, NGM_VPC_GET_VPC_STATS, &pq, sizeof(pq), &u,
		    sizeof(struct ng_vpc_vpc_stats_resp)) != 0 ||
		    x_resp(k, NGM_VPC_GET_CONFIG, &cq, sizeof(cq), &u,
		    sizeof(struct ng_vpc_config_req)) != 0) {
			atomic_fetch_add(&sx.poll_err, 1);
			usleep(10000);
			continue;
		}
		if (have) {
			a = (const uint64_t *)(const void *)((const char *)
			    &prev + offsetof(struct ng_vpc_stats,
			    underlay_rx_packets));
			b = (const uint64_t *)(const void *)((const char *)
			    &st + offsetof(struct ng_vpc_stats,
			    underlay_rx_packets));
			for (i = 0; i < n; i++)
				if (b[i] < a[i])
					atomic_fetch_add(&sx.backwards, 1);
		}
		prev = st;
		have = 1;
		atomic_fetch_add(&sx.polls, 1);
		usleep(10000);
	}
	return (NULL);
}

/* ---- Checks -------------------------------------------------------- */

#define	CHECK(cond, ...) do {						\
	if (!(cond)) {							\
		printf("FAIL: " __VA_ARGS__);				\
		printf("\n");						\
		failed = 1;						\
	}								\
} while (0)

/*
 * Conservation on the flows, from snapshots a (before) and b (after,
 * still).  Each flow's endpoint takes frames on one side only (ports 1
 * and 2 on port-, 3 and 4 on eif-), plus in stress the guest's and the
 * router's ARP on the same side.  slack: what nomem may account for.
 */
static void
check_flows(const struct snap *a, const struct snap *b, long long *rx_all,
    long long *gap_all)
{
	const uint64_t *pa, *pb;
	long long rx, out, tx, sent, got;
	uint32_t ep;

	*rx_all = *gap_all = 0;
	for (ep = 1; ep <= NFLOWS; ep++) {
		pa = a->p[ep];
		pb = b->p[ep];
		sent = atomic_load(&flows[ep].sent);
		got = atomic_load(&flows[ep].got);
		if (ep <= 2) {
			rx = (long long)(pb[PC(port_rx_packets)] -
			    pa[PC(port_rx_packets)]);
			out = (long long)(sum(pb, port_out, nitems(port_out)) -
			    sum(pa, port_out, nitems(port_out)));
			tx = (long long)(pb[PC(pol_tx_packets)] -
			    pa[PC(pol_tx_packets)]);
		} else {
			rx = (long long)(pb[PC(eif_rx_packets)] -
			    pa[PC(eif_rx_packets)]);
			out = (long long)(sum(pb, eif_out, nitems(eif_out)) -
			    sum(pa, eif_out, nitems(eif_out)));
			tx = (long long)(pb[PC(fab_tx_packets)] -
			    pa[PC(fab_tx_packets)]);
		}
		printf("  flow %u (%s): sent %lld, %s_rx %lld = out %lld + "
		    "%lld; handed on %lld, received %lld\n", ep,
		    flows[ep].shook, sent, ep <= 2 ? "port" : "eif", rx, out,
		    rx - out, tx, got);
		if (!stress)
			CHECK(rx == sent, "flow %u: sent %lld, took in %lld",
			    ep, sent, rx);
		else
			CHECK(rx >= sent, "flow %u: sent %lld, took in %lld",
			    ep, sent, rx);
		CHECK(rx >= out, "flow %u: more out than in", ep);
		CHECK(got == tx, "flow %u: handed on %lld, received %lld",
		    ep, tx, got);
		*rx_all += rx;
		*gap_all += rx - out;
	}
}

/* ---- Modes --------------------------------------------------------- */

static int
hooks_up(void)
{
	char n[NG_PATHSIZ];
	uint32_t ep;

	for (ep = 1; ep <= NFLOWS; ep++) {
		snprintf(n, sizeof(n), "%s-%u", ep <= 2 ? "port" : "eif", ep);
		if (vpc_hook(&vc, flows[ep].shook, n) != 0)
			return (-1);
		snprintf(n, sizeof(n), "%s-%u", ep <= 2 ? "pol" : "fab", ep);
		if (vpc_hook(&rc, flows[ep].rhook, n) != 0)
			return (-1);
	}
	if (!stress)
		return (0);
	if (vpc_hook(&vc, "o", "ovl-7") != 0)
		return (-1);
	return (0);
}

static void
bufs(struct vpc_ctx *c)
{
	int rb = 4 * 1024 * 1024;

	while (rb > 65536 && setsockopt(c->ds, SOL_SOCKET, SO_RCVBUF, &rb,
	    sizeof(rb)) < 0)
		rb /= 2;
}

static void
latency_report(void)
{
	double b99, c99;
	uint32_t ep;

	for (ep = 1; ep <= NFLOWS; ep++) {
		b99 = quantile(&flows[ep], 0, 0.99);
		c99 = quantile(&flows[ep], 1, 0.99);
		printf("  flow %u (%s -> %s): baseline n=%lld p50=%.0f "
		    "p99=%.0f max=%.0f us; churn n=%lld p50=%.0f p99=%.0f "
		    "max=%.0f us; p99 ratio %.2f\n", ep, flows[ep].shook,
		    flows[ep].rhook, flows[ep].n[0],
		    quantile(&flows[ep], 0, 0.5), b99, flows[ep].max[0],
		    flows[ep].n[1], quantile(&flows[ep], 1, 0.5), c99,
		    flows[ep].max[1], b99 > 0 ? c99 / b99 : 0);
		CHECK(flows[ep].n[0] > 1000 && flows[ep].n[1] > 1000,
		    "flow %u: too few samples", ep);
		CHECK(c99 <= 2 * b99, "flow %u: p99 under churn %.0f us > "
		    "2 x baseline %.0f us", ep, c99, b99);
	}
}

static long long
inuse_settled(void)
{
	long long v = -1;
	int i;

	for (i = 0; i < 100; i++) {
		v = vpc_malloc_inuse(VPC_KMOD);
		if (v == 0)
			break;
		usleep(100000);
	}
	return (v);
}

int
main(int argc, char **argv)
{
	pthread_t tsend, trecv, tch, tx[8];
	struct snap a, b;
	long long rx_all, gap_all, nomem, gone, npc;
	int secs = 1800, base = 20, churn = 20, nt = 0, i, left;
	uint64_t t0;

	if (argc < 2)
		errx(2, "usage: vpc_stress churn [base churn] | stress [secs]");
	if (strcmp(argv[1], "stress") == 0) {
		stress = 1;
		if (argc > 2)
			secs = atoi(argv[2]);
	} else if (strcmp(argv[1], "churn") == 0) {
		if (argc > 3) {
			base = atoi(argv[2]);
			churn = atoi(argv[3]);
		}
	} else
		errx(2, "unknown mode %s", argv[1]);
	setvbuf(stdout, NULL, _IOLBF, 0);

	if (vpc_kld_ensure() < 0)
		err(2, "load %s", vpc_kld_path());
	if (vpc_setup(&vc) < 0 || configure(&vc) != 0)
		err(2, "node setup");
	rc = tc = vc;
	ch.k = vc;
	if (vpc_sockets(&rc) < 0 || vpc_sockets(&tc) < 0 ||
	    vpc_sockets(&ch.k) < 0)
		err(2, "sockets");
	bufs(&vc);
	bufs(&rc);
	bufs(&tc);
	flows_init();
	if (hooks_up() != 0 || churn_hubs() != 0 || churn_names() != 0)
		err(2, "hooks");
	printf("vpc_stress %s: node %s, %d flows, %d churned endpoints x 4 "
	    "hooks\n", argv[1], vc.node, NFLOWS, CH_EPS);

	atomic_store(&cur_phase, -1);
	if (snap_take(&vc, &a) != 0)
		err(2, "stats");
	if (pthread_create(&trecv, NULL, flow_receiver, NULL) != 0 ||
	    pthread_create(&tsend, NULL, flow_sender, NULL) != 0)
		err(2, "threads");

	if (!stress) {
		sleep(1);
		atomic_store(&cur_phase, 0);
		sleep((unsigned)base);
		atomic_store(&cur_phase, -1);
		if (pthread_create(&tch, NULL, churner, &ch) != 0)
			err(2, "churner");
		sleep(1);
		atomic_store(&cur_phase, 1);
		sleep((unsigned)churn);
		atomic_store(&cur_phase, -1);
		stop_churn = 1;
		(void)pthread_join(tch, NULL);
		sleep(1);
		stop = 1;
		(void)pthread_join(tsend, NULL);
		usleep(500000);
		(void)pthread_join(trecv, NULL);
	} else {
		udp_fd[0] = udp_bind(VTEP_A, NG_VPC_VXLAN_PORT, 0);
		udp_fd[1] = udp_bind(VTEP_B, NG_VPC_VXLAN_PORT, 0);
		udp_fd[2] = udp_bind(PEER, 40000, 1);
		if (udp_fd[0] < 0 || udp_fd[1] < 0 || udp_fd[2] < 0)
			err(2, "udp sockets (lo0 aliases?)");
		{
			static struct vpc_ctx kc, kp;

			kc = kp = vc;
			if (vpc_sockets(&kc) < 0 || vpc_sockets(&kp) < 0)
				err(2, "sockets");
			if (pthread_create(&tx[nt++], NULL, committer,
			    &kc) != 0 ||
			    pthread_create(&tx[nt++], NULL, poller, &kp) != 0)
				err(2, "threads");
		}
		if (pthread_create(&tx[nt++], NULL, drain, &vc) != 0 ||
		    pthread_create(&tx[nt++], NULL, drain, &tc) != 0 ||
		    pthread_create(&tx[nt++], NULL, rev_sender, NULL) != 0 ||
		    pthread_create(&tx[nt++], NULL, t_sender, NULL) != 0 ||
		    pthread_create(&tx[nt++], NULL, udp_sender, NULL) != 0 ||
		    pthread_create(&tx[nt++], NULL, udp_sink, NULL) != 0 ||
		    pthread_create(&tch, NULL, churner, &ch) != 0)
			err(2, "threads");
		atomic_store(&cur_phase, 1);
		t0 = now_ns();
		while ((left = secs - (int)((now_ns() - t0) /
		    1000000000ULL)) > 0) {
			sleep(left < 60 ? (unsigned)left : 60);
			if (vpc_get_stats(&rc, &b.st) != 0)
				printf("  stats: errno %d\n", errno);
			printf("  +%3jus: commits %lld (err %lld, local moved "
			    "%lld), polls %lld "
			    "(err %lld, backwards %lld), churn cycles %lld "
			    "(ops %lld, overtaken %lld, err %d); underlay tx "
			    "%ju rx %ju, nomem %ju, hook_gone %ju\n",
			    (uintmax_t)((now_ns() - t0) / 1000000000ULL),
			    (long long)atomic_load(&sx.commits),
			    (long long)atomic_load(&sx.commit_err),
			    (long long)atomic_load(&sx.moves),
			    (long long)atomic_load(&sx.polls),
			    (long long)atomic_load(&sx.poll_err),
			    (long long)atomic_load(&sx.backwards), ch.cycles,
			    ch.ops, ch.overtaken, ch.err,
			    (uintmax_t)b.st.underlay_tx_packets,
			    (uintmax_t)b.st.underlay_rx_packets,
			    (uintmax_t)b.st.nomem, (uintmax_t)b.st.hook_gone);
			if (ch.err != 0)
				break;
		}
		stop = 1;
		(void)pthread_join(tch, NULL);
		(void)pthread_join(tsend, NULL);
		for (i = 0; i < nt; i++)
			(void)pthread_join(tx[i], NULL);
		(void)pthread_join(trecv, NULL);
	}

	if (snap_still(&vc, &b) != 0)
		err(1, "counters never still");
	nomem = (long long)(b.st.nomem - a.st.nomem);
	gone = (long long)(b.st.hook_gone - a.st.hook_gone);
	npc = (long long)(b.st.no_port_config - a.st.no_port_config);
	printf("churn: %lld cycles, %lld hook operations, %lld overtaken, "
	    "error %d\n", ch.cycles, ch.ops, ch.overtaken, ch.err);
	CHECK(ch.err == 0, "churn stopped: errno %d", ch.err);
	CHECK(ch.cycles > 0, "no churn cycle completed");
	if (!stress)
		latency_report();
	check_flows(&a, &b, &rx_all, &gap_all);
	printf("node: nomem %lld, hook_gone %lld, no_port_config %lld; flows "
	    "took in %lld, %lld not counted out by a port counter\n", nomem,
	    gone, npc, rx_all, gap_all);
	if (!stress) {
		/* Only the flows carry traffic: nomem is all theirs. */
		CHECK(gap_all == nomem, "uncounted: %lld in, not out; nomem "
		    "%lld", gap_all, nomem);
		CHECK(gone == 0 && npc == 0, "hook_gone %lld, "
		    "no_port_config %lld", gone, npc);
		CHECK(atomic_load(&r_other) == 0, "R got %lld stray frames",
		    (long long)atomic_load(&r_other));
	} else {
		/* nomem is node-wide; it bounds what the flows may lack. */
		CHECK(gap_all >= 0 && gap_all <= nomem, "uncounted: %lld in, "
		    "not out; nomem %lld", gap_all, nomem);
		printf("stress: commits %lld (err %lld, local moved %lld), "
		    "polls %lld (err %lld, counters backwards %lld); "
		    "reverse sent %lld got "
		    "%lld; churn hubs sent %lld got back %lld; overlay sent "
		    "%lld, VTEPs got %lld; peer sent %lld, decapsulated %lld; "
		    "underlay tx %ju rx %ju; binding_miss %ju, no_underlay "
		    "%ju, tx_error %ju\n",
		    (long long)atomic_load(&sx.commits),
		    (long long)atomic_load(&sx.commit_err),
		    (long long)atomic_load(&sx.moves),
		    (long long)atomic_load(&sx.polls),
		    (long long)atomic_load(&sx.poll_err),
		    (long long)atomic_load(&sx.backwards),
		    (long long)atomic_load(&sx.rev_sent),
		    (long long)atomic_load(&sx.rev_got),
		    (long long)atomic_load(&sx.t_sent),
		    (long long)atomic_load(&sx.t_got),
		    (long long)atomic_load(&sx.ovl_sent),
		    (long long)atomic_load(&sx.udp_got),
		    (long long)atomic_load(&sx.udp_sent),
		    (long long)atomic_load(&sx.ovl_got),
		    (uintmax_t)(b.st.underlay_tx_packets -
		    a.st.underlay_tx_packets),
		    (uintmax_t)(b.st.underlay_rx_packets -
		    a.st.underlay_rx_packets),
		    (uintmax_t)(b.st.binding_miss - a.st.binding_miss),
		    (uintmax_t)(b.st.no_underlay - a.st.no_underlay),
		    (uintmax_t)(b.st.tx_error - a.st.tx_error));
		CHECK(atomic_load(&sx.commit_err) == 0, "commits failed");
		CHECK(atomic_load(&sx.commits) >= secs * 5, "too few commits");
		CHECK(atomic_load(&sx.moves) >= secs / 2, "local moved %lld "
		    "times", (long long)atomic_load(&sx.moves));
		CHECK(atomic_load(&sx.poll_err) == 0, "polls failed");
		CHECK(atomic_load(&sx.backwards) == 0, "a counter went back");
		CHECK(atomic_load(&sx.ovl_got) > 0 &&
		    atomic_load(&sx.udp_got) > 0 &&
		    atomic_load(&sx.rev_got) > 0, "a direction never worked");
		CHECK(b.st.binding_miss == a.st.binding_miss,
		    "binding_miss moved");
		/*
		 * The socket is bound throughout, local moving or not (the
		 * new one is bound before the generation naming it is
		 * published, the old one closed after); both VTEPs listen.
		 */
		CHECK(b.st.no_underlay == a.st.no_underlay,
		    "no_underlay moved");
		CHECK(b.st.tx_error == a.st.tx_error, "tx_error moved");
	}

	/* Shut everything down; the type must drop to zero in use. */
	churn_cleanup();
	if (stress)
		for (i = 0; i < 3; i++)
			close(udp_fd[i]);
	vpc_teardown(&ch.k);
	vpc_teardown(&rc);
	vpc_teardown(&tc);
	vpc_teardown(&vc);
	t0 = now_ns();
	npc = inuse_settled();
	printf("ng_vpc malloc type in use after shutdown: %lld (%.1f s)\n",
	    npc, (double)(now_ns() - t0) / 1e9);
	CHECK(npc == 0, "ng_vpc memory left in use: %lld", npc);
	printf("%s\n", failed ? "FAIL" : "PASS");
	return (failed ? 1 : 0);
}
