/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 zombocoder <zombocoder@gmail.com>
 *
 * vpc_bench - control-path measurements on a live ng_vpc node:
 * loading the mapping and binding tables, commit time against table
 * size, and a commit storm.  Run as root on a host whose node already
 * has its VPC, peer and port committed.
 *
 *   vpc_bench [options] fill <from> <to>
 *	One transaction that makes the synthetic tables hold entries
 *	[0, to): adds [from, to) or deletes [to, from), in batches, maps
 *	and bindings alike, then commits.  Prints the round trip of every
 *	batch message (on a kernel without INVARIANTS the round trip of a
 *	message is the bound on the time it held the node's ctl lock), the
 *	commit's, and the totals.
 *   vpc_bench [options] commit <rounds> <size>
 *	<rounds> small transactions, each re-adding one synthetic mapping
 *	(index r * 7919 mod size, same VTEP, so traffic is not disturbed);
 *	prints each commit's round trip and their percentiles.
 *   vpc_bench [options] storm <seconds> <size>
 *	The same small transactions back to back for <seconds>.
 *
 * Synthetic entry i: mapping (vpc, base + i) -> vtep, binding (outer,
 * vni, base + i).  Options: -n node (t9vpc), -v vpc id (100), -V vni
 * (100), -t vtep, -o outer source (both required), -a base (10.32.0.0),
 * -b batch (1024).
 */

#include <sys/param.h>
#include <sys/socket.h>

#include <netinet/in.h>
#include <arpa/inet.h>

#include <netgraph.h>
#include <netgraph/ng_message.h>
#include <netgraph/ng_vpc/ng_vpc.h>

#include <err.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int cs = -1, ds = -1;
static char path[NG_PATHSIZ];
static uint32_t o_vpc = 100, o_vni = 100, o_vtep, o_outer, o_base;
static uint32_t o_batch = 1024;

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

/* Percentile p (0..100) of n sorted values. */
static double
pct(const double *v, size_t n, double p)
{
	size_t i;

	if (n == 0)
		return (0);
	i = (size_t)(p / 100.0 * (double)(n - 1) + 0.5);
	return (v[i < n ? i : n - 1]);
}

static void
summary(const char *what, double *v, size_t n)
{

	qsort(v, n, sizeof(v[0]), dbl_cmp);
	printf("%s: n %zu min %.1f p50 %.1f p90 %.1f p99 %.1f max %.1f us\n",
	    what, n, n ? v[0] : 0, pct(v, n, 50), pct(v, n, 90),
	    pct(v, n, 99), n ? v[n - 1] : 0);
}

/* A message with no reply; its round trip in *t. */
static int
msg(int cmd, const void *arg, size_t len, double *t)
{
	double t0;
	int rc;

	t0 = now_us();
	rc = NgSendMsg(cs, path, NGM_VPC_COOKIE, cmd, arg, len);
	if (t != NULL)
		*t = now_us() - t0;
	return (rc < 0 ? -1 : 0);
}

/* A message with a reply of resplen bytes; round trip in *t. */
static int
msg_resp(int cmd, const void *arg, size_t len, void *resp, size_t resplen,
    double *t)
{
	union {
		struct ng_mesg	m;
		u_char		buf[NG_VPC_RESP_BYTE_BUDGET];
	} u;
	double t0;
	int token;

	t0 = now_us();
	token = NgSendMsg(cs, path, NGM_VPC_COOKIE, cmd, arg, len);
	if (token < 0)
		return (-1);
	for (;;) {
		if (NgRecvMsg(cs, &u.m, sizeof(u), NULL) < 0)
			return (-1);
		if ((int)u.m.header.token == token)
			break;
	}
	if (t != NULL)
		*t = now_us() - t0;
	if (u.m.header.arglen < resplen) {
		errno = EPROTO;
		return (-1);
	}
	memcpy(resp, u.m.data, resplen);
	return (0);
}

static int
tx_begin(struct ng_vpc_tx_begin_resp *r)
{
	struct ng_vpc_tx_begin_req q;

	memset(&q, 0, sizeof(q));
	return (msg_resp(NGM_VPC_TX_BEGIN, &q, sizeof(q), r, sizeof(*r),
	    NULL));
}

static int
tx_commit(uint64_t txid, uint64_t base, struct ng_vpc_tx_commit_resp *r,
    double *t)
{
	struct ng_vpc_tx_commit_req q;

	memset(&q, 0, sizeof(q));
	q.tx_id = txid;
	q.base_generation = base;
	return (msg_resp(NGM_VPC_TX_COMMIT, &q, sizeof(q), r, sizeof(*r), t));
}

static void
tx_abort(uint64_t txid)
{
	struct ng_vpc_tx_abort q;

	q.tx_id = txid;
	(void)msg(NGM_VPC_TX_ABORT, &q, sizeof(q), NULL);
}

static void
mk_map(struct ng_vpc_map *m, uint32_t i, bool add)
{

	memset(m, 0, sizeof(*m));
	m->vpc_id = o_vpc;
	m->dst = htonl(ntohl(o_base) + i);
	m->vtep = add ? o_vtep : 0;
}

static void
mk_bind(struct ng_vpc_bind *b, uint32_t i)
{

	memset(b, 0, sizeof(*b));
	b->outer_src = o_outer;
	b->vni = o_vni;
	b->inner_src = htonl(ntohl(o_base) + i);
}

/* One batch [lo, lo + n) of maps or bindings, added or deleted. */
static int
batch(bool maps, bool add, uint64_t txid, uint32_t lo, uint32_t n,
    double *t)
{
	static u_char buf[sizeof(struct ng_vpc_tx_maps) +
	    65536 * sizeof(struct ng_vpc_map)];
	struct ng_vpc_tx_maps *qm = (struct ng_vpc_tx_maps *)(void *)buf;
	struct ng_vpc_tx_binds *qb = (struct ng_vpc_tx_binds *)(void *)buf;
	uint32_t j;
	int cmd;

	memset(buf, 0, sizeof(struct ng_vpc_tx_maps));
	if (maps) {
		qm->tx_id = txid;
		qm->nmaps = n;
		for (j = 0; j < n; j++)
			mk_map(&qm->maps[j], lo + j, add);
		cmd = add ? NGM_VPC_TX_ADDMAP : NGM_VPC_TX_DELMAP;
	} else {
		qb->tx_id = txid;
		qb->nbinds = n;
		for (j = 0; j < n; j++)
			mk_bind(&qb->binds[j], lo + j);
		cmd = add ? NGM_VPC_TX_ADDBIND : NGM_VPC_TX_DELBIND;
	}
	return (msg(cmd, buf, sizeof(struct ng_vpc_tx_maps) +
	    n * sizeof(struct ng_vpc_map), t));
}

static int
do_fill(uint32_t from, uint32_t to)
{
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_tx_commit_resp cr;
	double *tm, *tb, t0, t1, tc, sm = 0, sb = 0;
	uint32_t lo, hi, i, k, nb = 0;
	bool add = to > from;

	lo = add ? from : to;
	hi = add ? to : from;
	tm = calloc((hi - lo) / o_batch + 2, sizeof(*tm));
	tb = calloc((hi - lo) / o_batch + 2, sizeof(*tb));
	if (tm == NULL || tb == NULL)
		err(1, "calloc");
	t0 = now_us();
	if (tx_begin(&b) < 0)
		err(1, "txbegin");
	for (i = lo; i < hi; i += k) {
		k = hi - i < o_batch ? hi - i : o_batch;
		if (batch(true, add, b.tx_id, i, k, &tm[nb]) < 0 ||
		    batch(false, add, b.tx_id, i, k, &tb[nb]) < 0) {
			warn("%s batch at %u", add ? "add" : "delete", i);
			tx_abort(b.tx_id);
			return (1);
		}
		sm += tm[nb];
		sb += tb[nb];
		nb++;
	}
	if (tx_commit(b.tx_id, b.active_generation, &cr, &tc) < 0) {
		warn("txcommit");
		tx_abort(b.tx_id);
		return (1);
	}
	t1 = now_us();
	printf("fill %u -> %u: %s %u maps and %u bindings in %u batches of "
	    "<= %u; generation %ju; table now %u maps, %u bindings\n",
	    from, to, add ? "added" : "deleted", hi - lo, hi - lo, nb,
	    o_batch, (uintmax_t)cr.generation, cr.nmaps, cr.nbinds);
	printf("fill total %.1f ms (map batches %.1f ms, bind batches %.1f "
	    "ms, commit %.1f us); %.3f us per entry\n", (t1 - t0) / 1000,
	    sm / 1000, sb / 1000, tc, hi > lo ? (sm + sb) / (2.0 *
	    (hi - lo)) : 0);
	summary("map batch round trip", tm, nb);
	summary("bind batch round trip", tb, nb);
	free(tm);
	free(tb);
	return (0);
}

/* One small transaction: re-add synthetic mapping idx; commit time *t. */
static int
small(uint32_t idx, double *t)
{
	struct ng_vpc_tx_begin_resp b;
	struct ng_vpc_tx_commit_resp cr;

	if (tx_begin(&b) < 0) {
		warn("txbegin");
		return (1);
	}
	if (batch(true, true, b.tx_id, idx, 1, NULL) < 0) {
		warn("addmap");
		tx_abort(b.tx_id);
		return (1);
	}
	if (tx_commit(b.tx_id, b.active_generation, &cr, t) < 0) {
		warn("txcommit");
		tx_abort(b.tx_id);
		return (1);
	}
	return (0);
}

static int
do_commit(uint32_t rounds, uint32_t size)
{
	double *t;
	uint32_t r;

	if ((t = calloc(rounds, sizeof(*t))) == NULL)
		err(1, "calloc");
	for (r = 0; r < rounds; r++) {
		if (small((uint32_t)(((uint64_t)r * 7919) % size), &t[r]) != 0)
			return (1);
		printf("commit %u %.1f\n", r, t[r]);
	}
	printf("size %u: ", size);
	summary("commit round trip", t, rounds);
	free(t);
	return (0);
}

static int
do_storm(uint32_t secs, uint32_t size)
{
	static double t[1 << 20];
	double t0, end;
	size_t n = 0;

	t0 = now_us();
	end = t0 + secs * 1e6;
	while (now_us() < end && n < nitems(t)) {
		if (small((uint32_t)(((uint64_t)n * 7919) % size), &t[n]) != 0)
			return (1);
		n++;
	}
	printf("storm %u s at size %u: %zu commits, %.0f/s\n", secs, size, n,
	    n / ((now_us() - t0) / 1e6));
	summary("storm commit round trip", t, n);
	return (0);
}

static uint32_t
addr(const char *s)
{
	struct in_addr a;

	if (inet_pton(AF_INET, s, &a) != 1)
		errx(2, "bad IPv4 address %s", s);
	return (a.s_addr);
}

static uint32_t
num(const char *s)
{
	char *e;
	unsigned long v;

	errno = 0;
	v = strtoul(s, &e, 10);
	if (errno != 0 || *e != '\0' || e == s || v > UINT32_MAX)
		errx(2, "bad number %s", s);
	return ((uint32_t)v);
}

static void
usage(void)
{

	fprintf(stderr, "usage: vpc_bench [-n node] [-v vpc] [-V vni] -t vtep "
	    "-o outer [-a base] [-b batch]\n"
	    "    fill <from> <to> | commit <rounds> <size> | "
	    "storm <seconds> <size>\n");
	exit(2);
}

int
main(int argc, char **argv)
{
	struct timeval tv = { .tv_sec = 30 };
	const char *node = "t9vpc";
	uint32_t a1, a2;
	int ch;

	o_base = addr("10.32.0.0");
	while ((ch = getopt(argc, argv, "n:v:V:t:o:a:b:")) != -1) {
		switch (ch) {
		case 'n':
			node = optarg;
			break;
		case 'v':
			o_vpc = num(optarg);
			break;
		case 'V':
			o_vni = num(optarg);
			break;
		case 't':
			o_vtep = addr(optarg);
			break;
		case 'o':
			o_outer = addr(optarg);
			break;
		case 'a':
			o_base = addr(optarg);
			break;
		case 'b':
			o_batch = num(optarg);
			break;
		default:
			usage();
		}
	}
	argc -= optind;
	argv += optind;
	if (argc != 3 || o_vtep == 0 || o_outer == 0 || o_batch == 0 ||
	    o_batch > 65536)
		usage();
	a1 = num(argv[1]);
	a2 = num(argv[2]);
	snprintf(path, sizeof(path), "%s:", node);
	if (NgMkSockNode(NULL, &cs, &ds) < 0)
		err(1, "NgMkSockNode");
	if (setsockopt(cs, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0)
		err(1, "SO_RCVTIMEO");
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (strcmp(argv[0], "fill") == 0)
		return (do_fill(a1, a2));
	if (a2 == 0)
		usage();
	if (strcmp(argv[0], "commit") == 0)
		return (do_commit(a1, a2));
	if (strcmp(argv[0], "storm") == 0)
		return (do_storm(a1, a2));
	usage();
	return (2);
}
