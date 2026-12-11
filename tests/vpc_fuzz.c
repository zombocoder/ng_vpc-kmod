/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 zombocoder <zombocoder@gmail.com>
 *
 * ng_vpc - fuzzer for the pure frame code (ng_vpc_frame.c).
 *
 * One entry point per frame function.  Each feeds the input, in a heap
 * buffer of exactly its size, to its function and then asserts what the
 * verdict promises (abort() on a broken promise), so a fuzzer finds
 * wrong answers as well as bad reads.  Where a function takes
 * configuration, the input's first bytes are that configuration, so the
 * fuzzer can steer past the binding check.
 *
 * Two builds of this one file:
 *
 *   vpc_fuzz      (PROGS, WARNS=6) a deterministic driver: built-in
 *                 seeds mutated with xorshift32, or replay of files.
 *                   vpc_fuzz [-t target] [-s seed] [-n iterations]
 *                   vpc_fuzz -t target file ...     replay inputs
 *                   vpc_fuzz -S dir                 write seed corpora,
 *                                                   dir/<target>/
 *   vpc_fuzz_lf   (make vpc_fuzz_lf) libFuzzer with ASan and UBSan; the
 *                 target comes from VPC_FUZZ_TARGET in the environment.
 *
 * Targets: port, arp_reply, eif, ovl, vxlan, inner, outer.
 */

#include <sys/param.h>
#include <sys/endian.h>
#include <sys/socket.h>
#include <sys/stat.h>

#include <netinet/in.h>

#include <netgraph/ng_vpc/ng_vpc_frame.h>

#include <err.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define	MAXIN	2048

typedef void	fuzz_fn(const uint8_t *, size_t);

static void
promise(int ok, const char *what)
{

	if (!ok) {
		fprintf(stderr, "vpc_fuzz: broken promise: %s\n", what);
		abort();
	}
}

static uint32_t
get32(const uint8_t *p)
{
	uint32_t v;

	memcpy(&v, p, sizeof(v));
	return (v);
}

static int
is_bcast(const uint8_t *m)
{
	static const uint8_t b[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

	return (memcmp(m, b, 6) == 0);
}

/*
 * port: 16 bytes of struct ngvpc_portcfg (mac, gw_mac, ip), then the
 * frame.
 */
static void
fz_port(const uint8_t *d, size_t n)
{
	struct ngvpc_portcfg pc;
	struct ngvpc_portinfo pi, ph;
	const uint8_t *f;
	uint8_t *hdr;
	size_t cap, hl, len;
	int v;

	if (n < 16)
		return;
	memcpy(pc.mac, d, 6);
	memcpy(pc.gw_mac, d + 6, 6);
	pc.ip = get32(d + 12);
	f = d + 16;
	len = n - 16;
	v = ngvpc_classify_port(f, len, &pc, &pi);
	promise(NGVPC_V_IS_PC(v) || v == NGVPC_PASS_IPV4 ||
	    v == NGVPC_ARP_ANSWER, "port: verdict");
	/*
	 * The kernel's form: only the headers, in a buffer of exactly
	 * their size (the sanitizer sees any read past them), decide the
	 * same.
	 */
	cap = MIN(len, NGVPC_PORT_HDR_MAX);
	hdr = malloc(cap != 0 ? cap : 1);
	if (hdr == NULL)
		abort();
	memcpy(hdr, f, cap);
	promise((int)ngvpc_classify_port_hdr(hdr, cap, len, &pc, &ph) == v &&
	    memcmp(&pi, &ph, sizeof(pi)) == 0, "port: headers only");
	free(hdr);
	if (len < NGVPC_ETHER_HDR_LEN)
		promise(v == NGVPC_DROP_ETHERTYPE, "port: runt");
	else
		promise((memcmp(f + 6, pc.mac, 6) != 0) ==
		    (v == NGVPC_DROP_SPOOF_SRC_MAC), "port: src mac first");
	switch (v) {
	case NGVPC_PASS_IPV4:
		promise(len >= 34 && be16dec(f + 12) == 0x0800,
		    "port pass: IPv4");
		promise(get32(f + 26) == pc.ip && pi.src == pc.ip,
		    "port pass: bound source");
		promise(memcmp(f, pc.gw_mac, 6) == 0, "port pass: to gw");
		promise(pi.totlen >= 20 && pi.totlen <= len - 14,
		    "port pass: totlen");
		break;
	case NGVPC_DHCP_RESERVED:
		promise(len >= 34 && get32(f + 26) == 0 &&
		    get32(f + 30) == 0xffffffffU, "dhcp: addresses");
		hl = (size_t)(f[14] & 0x0f) * 4;
		promise(f[23] == 17 && (be16dec(f + 20) & 0x1fff) == 0,
		    "dhcp: UDP, first fragment");
		promise(hl >= 20 && 14 + hl + 4 <= len &&
		    hl + 4 <= be16dec(f + 16) &&
		    be16dec(f + 14 + hl) == 68 &&
		    be16dec(f + 14 + hl + 2) == 67, "dhcp: ports 68 -> 67");
		break;
	case NGVPC_ARP_ANSWER:
	case NGVPC_ARP_SELF:
		promise(len >= NGVPC_ARP_FRAME_LEN &&
		    be16dec(f + 12) == 0x0806 && be16dec(f + 20) == 1,
		    "arp: a request");
		promise(memcmp(f + 22, pc.mac, 6) == 0, "arp: sha bound");
		promise(get32(f + 28) == pc.ip || get32(f + 28) == 0,
		    "arp: spa bound or 0");
		promise(is_bcast(f) || memcmp(f, pc.gw_mac, 6) == 0,
		    "arp: to broadcast or gw");
		promise((get32(f + 38) == pc.ip ||
		    get32(f + 38) == get32(f + 28)) == (v == NGVPC_ARP_SELF),
		    "arp: self iff tpa bound or tpa = spa");
		promise(pi.tpa == get32(f + 38) && pi.spa == get32(f + 28),
		    "arp: info");
		break;
	default:
		break;
	}
}

/* arp_reply: 6 sha, 4 spa, 4 tpa, 6 reply mac, 6 dst mac. */
static void
fz_arp_reply(const uint8_t *d, size_t n)
{
	uint8_t out[NGVPC_ARP_REPLY_LEN + 1];
	uint32_t spa, tpa;
	size_t i;

	if (n < 26)
		return;
	spa = get32(d + 6);
	tpa = get32(d + 10);
	out[NGVPC_ARP_REPLY_LEN] = 0x5a;
	promise(ngvpc_build_arp_reply(out, d, spa, tpa, d + 14, d + 20) ==
	    NGVPC_ARP_REPLY_LEN, "arp_reply: 60");
	promise(out[NGVPC_ARP_REPLY_LEN] == 0x5a, "arp_reply: overrun");
	promise(memcmp(out, d + 20, 6) == 0 && memcmp(out + 6, d + 14, 6) ==
	    0 && be16dec(out + 12) == 0x0806, "arp_reply: ethernet");
	promise(be16dec(out + 20) == 2 && memcmp(out + 22, d + 14, 6) == 0 &&
	    get32(out + 28) == tpa && memcmp(out + 32, d, 6) == 0 &&
	    get32(out + 38) == spa, "arp_reply: arp");
	for (i = NGVPC_ARP_FRAME_LEN; i < NGVPC_ARP_REPLY_LEN; i++)
		promise(out[i] == 0, "arp_reply: padding");
}

/* eif / ovl: 4 bytes of bound IPv4, then the frame. */
static void
fz_vpcside(const uint8_t *d, size_t n, int is_ovl)
{
	struct ngvpc_portinfo pi;
	const uint8_t *f;
	uint32_t bound;
	size_t len;
	int v;

	if (n < 4)
		return;
	bound = get32(d);
	f = d + 4;
	len = n - 4;
	v = ngvpc_classify_vpcside(f, len, is_ovl, bound, &pi);
	if (is_ovl)
		promise(NGVPC_V_IS_VC(v) || v == NGVPC_PASS_IPV4 ||
		    v == NGVPC_OVL_ARP_ANSWER, "ovl: verdict");
	else
		promise(NGVPC_V_IS_PC(v) || v == NGVPC_PASS_IPV4 ||
		    v == NGVPC_VPC_ARP_ANSWER, "eif: verdict");
	if (v == NGVPC_PASS_IPV4)
		promise(len >= 14 && be16dec(f + 12) == 0x0800, "vpc: IPv4");
	if (v == NGVPC_VPC_ARP_ANSWER || v == NGVPC_OVL_ARP_ANSWER) {
		promise(len >= NGVPC_ARP_FRAME_LEN &&
		    be16dec(f + 20) == 1, "vpc arp: a request");
		promise(pi.tpa == get32(f + 38) && pi.spa == get32(f + 28) &&
		    memcmp(pi.sha, f + 22, 6) == 0, "vpc arp: info");
	}
	if (v == NGVPC_VPC_ARP_ANSWER || v == NGVPC_OVL_ARP_ANSWER)
		promise(pi.tpa != pi.spa, "vpc arp: never self (gratuitous)");
	if (v == NGVPC_VPC_ARP_ANSWER)
		promise(!is_ovl && pi.tpa == bound, "eif arp: bound only");
	if (v == NGVPC_OVL_ARP_ANSWER)
		promise(is_ovl && pi.spa != 0, "ovl arp: never a probe");
}

static void
fz_eif(const uint8_t *d, size_t n)
{

	fz_vpcside(d, n, 0);
}

static void
fz_ovl(const uint8_t *d, size_t n)
{

	fz_vpcside(d, n, 1);
}

/* vxlan: a UDP payload; on success the inner frame is checked as well. */
static void
fz_vxlan(const uint8_t *d, size_t n)
{
	uint8_t h[NGVPC_VXLAN_HDR_LEN];
	uint32_t vni, vni2, s, t;
	uint16_t tl;
	size_t off, off2;
	int rc;

	rc = ngvpc_vxlan_parse(d, n, &vni, &off);
	promise(rc == 0 || rc == NGVPC_E_SHORT || rc == NGVPC_E_NOTVXLAN,
	    "vxlan: rc");
	promise((rc == NGVPC_E_SHORT) == (n < NGVPC_VXLAN_HDR_LEN),
	    "vxlan: short iff < 8");
	if (rc != 0)
		return;
	promise((d[0] & 0x08) != 0, "vxlan: I flag");
	promise(vni <= NG_VPC_VNI_MAX && off == NGVPC_VXLAN_HDR_LEN &&
	    off <= n, "vxlan: vni, offset");
	ngvpc_vxlan_build(h, vni);
	promise(ngvpc_vxlan_parse(h, sizeof(h), &vni2, &off2) == 0 &&
	    vni2 == vni, "vxlan: roundtrip");
	(void)ngvpc_inner_check(d + off, n - off, &s, &t, &tl);
}

static void
fz_inner(const uint8_t *d, size_t n)
{
	uint32_t s, t, s2, t2;
	uint16_t tl, tl2;
	uint8_t *hdr;
	size_t cap;
	int v;

	v = ngvpc_inner_check(d, n, &s, &t, &tl);
	promise(v == NGVPC_PASS_IPV4 || v == NGVPC_DROP_INNER_ETHERTYPE ||
	    v == NGVPC_DROP_INNER_MALFORMED, "inner: verdict");
	/* The kernel's form: the headers alone, in a buffer of their size. */
	cap = MIN(n, NGVPC_INNER_HDR_MAX);
	hdr = malloc(cap != 0 ? cap : 1);
	if (hdr == NULL)
		abort();
	memcpy(hdr, d, cap);
	promise((int)ngvpc_inner_check_hdr(hdr, cap, n, &s2, &t2, &tl2) == v,
	    "inner: headers only");
	if (v == NGVPC_PASS_IPV4)
		promise(s2 == s && t2 == t && tl2 == tl,
		    "inner: headers only, fields");
	free(hdr);
	if (v != NGVPC_PASS_IPV4)
		return;
	promise(n >= 34 && be16dec(d + 12) == 0x0800 && (d[14] >> 4) == 4,
	    "inner: IPv4");
	promise((size_t)(d[14] & 0x0f) * 4 >= 20 &&
	    (size_t)(d[14] & 0x0f) * 4 <= tl && tl <= n - 14 &&
	    tl == be16dec(d + 16), "inner: lengths");
	promise(s == get32(d + 26) && t == get32(d + 30), "inner: addrs");
}

/*
 * outer: 2 bytes of buffer length (big-endian, taken modulo 64), 2 of
 * payload length, 1 of TTL, then 4 of source and 4 of destination; the
 * header is built into a heap buffer of exactly that length.
 */
static void
fz_outer(const uint8_t *d, size_t n)
{
	uint8_t *hdr;
	uint32_t src, dst;
	uint16_t plen;
	size_t hlen;
	int ok, rc;

	if (n < 13)
		return;
	hlen = be16dec(d) % 64;
	plen = be16dec(d + 2);
	src = get32(d + 5);
	dst = get32(d + 9);
	hdr = malloc(hlen != 0 ? hlen : 1);
	if (hdr == NULL)
		abort();
	rc = ngvpc_outer_build(hdr, hlen, src, dst, plen, d[4]);
	ok = hlen >= NGVPC_OUTER_HDR_LEN &&
	    NGVPC_OUTER_HDR_LEN + (uint32_t)plen <= 0xffff;
	promise(rc == (ok ? 0 : EINVAL), "outer: EINVAL iff short or long");
	if (rc == 0) {
		promise(hdr[0] == 0x45 && hdr[1] == 0 &&
		    be16dec(hdr + 2) == NGVPC_OUTER_HDR_LEN + plen &&
		    be16dec(hdr + 4) == 0 && be16dec(hdr + 6) == 0x4000 &&
		    hdr[8] == d[4] && hdr[9] == 17 && be16dec(hdr + 10) == 0,
		    "outer: IPv4 fields");
		promise(get32(hdr + 12) == src && get32(hdr + 16) == dst,
		    "outer: addresses");
		promise(be16dec(hdr + 20) == NG_VPC_VXLAN_PORT &&
		    be16dec(hdr + 22) == NG_VPC_VXLAN_PORT &&
		    be16dec(hdr + 24) == 8 + plen && be16dec(hdr + 26) == 0,
		    "outer: UDP fields");
	}
	free(hdr);
}

static const struct target {
	const char	*name;
	fuzz_fn		*fn;
} targets[] = {
	{ "port",	fz_port },
	{ "arp_reply",	fz_arp_reply },
	{ "eif",	fz_eif },
	{ "ovl",	fz_ovl },
	{ "vxlan",	fz_vxlan },
	{ "inner",	fz_inner },
	{ "outer",	fz_outer },
};

static const struct target *
find_target(const char *name)
{
	size_t i;

	for (i = 0; i < nitems(targets); i++)
		if (strcmp(targets[i].name, name) == 0)
			return (&targets[i]);
	errx(2, "unknown target %s", name);
}

#ifdef VPC_LIBFUZZER

int	LLVMFuzzerInitialize(int *, char ***);
int	LLVMFuzzerTestOneInput(const uint8_t *, size_t);

static const struct target *lf_target;

int
LLVMFuzzerInitialize(int *argc __unused, char ***argv __unused)
{
	const char *name;

	name = getenv("VPC_FUZZ_TARGET");
	if (name == NULL)
		errx(2, "set VPC_FUZZ_TARGET to one of port, arp_reply, eif, "
		    "ovl, vxlan, inner, outer");
	lf_target = find_target(name);
	return (0);
}

int
LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)
{

	/* libFuzzer's buffer is already exactly n bytes. */
	lf_target->fn(d, n);
	return (0);
}

#else /* !VPC_LIBFUZZER */

/* Run one input from a heap copy of exactly its size. */
static void
run_one(const struct target *t, const uint8_t *d, size_t n)
{
	uint8_t *b;

	b = malloc(n != 0 ? n : 1);
	if (b == NULL)
		err(1, "malloc");
	memcpy(b, d, n);
	t->fn(b, n);
	free(b);
}

static uint32_t rng_state;

static uint32_t
rnd(void)
{

	/* xorshift32: tiny and reproducible. */
	rng_state ^= rng_state << 13;
	rng_state ^= rng_state >> 17;
	rng_state ^= rng_state << 5;
	return (rng_state);
}

static uint32_t
rnd_below(uint32_t n)
{

	return (n != 0 ? rnd() % n : 0);
}

static const uint8_t S_MAC[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x0b };
static const uint8_t S_GW[6] = { 0x02, 0x00, 0x0a, 0x14, 0x01, 0x01 };
static const uint8_t S_BC[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
static const uint8_t S_IP[4] = { 10, 20, 1, 11 };

static size_t
s_arp(uint8_t *f, const uint8_t *dst, uint16_t op, const uint8_t *spa,
    const uint8_t *tpa)
{

	memcpy(f, dst, 6);
	memcpy(f + 6, S_MAC, 6);
	be16enc(f + 12, 0x0806);
	be16enc(f + 14, 1);
	be16enc(f + 16, 0x0800);
	f[18] = 6;
	f[19] = 4;
	be16enc(f + 20, op);
	memcpy(f + 22, S_MAC, 6);
	memcpy(f + 28, spa, 4);
	memset(f + 32, 0, 6);
	memcpy(f + 38, tpa, 4);
	return (42);
}

static size_t
s_ipv4(uint8_t *f, const uint8_t *dst, const uint8_t *src,
    const uint8_t *ipdst, uint16_t sport, uint16_t dport)
{

	memcpy(f, dst, 6);
	memcpy(f + 6, S_MAC, 6);
	be16enc(f + 12, 0x0800);
	memset(f + 14, 0, 28);
	f[14] = 0x45;
	be16enc(f + 16, 28);
	f[22] = 64;
	f[23] = 17;
	memcpy(f + 26, src, 4);
	memcpy(f + 30, ipdst, 4);
	be16enc(f + 34, sport);
	be16enc(f + 36, dport);
	be16enc(f + 38, 8);
	return (42);
}

/* Write seed number k for target t into buf; 0 when there are no more. */
static size_t
seed(const struct target *t, int k, uint8_t *buf)
{
	static const uint8_t gw_ip[4] = { 10, 20, 1, 1 };
	static const uint8_t zero[4] = { 0, 0, 0, 0 };
	static const uint8_t ones[4] = { 255, 255, 255, 255 };
	size_t n;

	if (strcmp(t->name, "port") == 0) {
		memcpy(buf, S_MAC, 6);
		memcpy(buf + 6, S_GW, 6);
		memcpy(buf + 12, S_IP, 4);
		switch (k) {
		case 0:
			return (16 + s_ipv4(buf + 16, S_GW, S_IP, gw_ip, 1, 2));
		case 1:
			return (16 + s_ipv4(buf + 16, S_BC, zero, ones, 68,
			    67));
		case 2:
			return (16 + s_arp(buf + 16, S_BC, 1, S_IP, gw_ip));
		case 3:
			return (16 + s_arp(buf + 16, S_GW, 1, zero, S_IP));
		default:
			return (0);
		}
	}
	if (strcmp(t->name, "arp_reply") == 0) {
		if (k != 0)
			return (0);
		memcpy(buf, S_MAC, 6);
		memcpy(buf + 6, S_IP, 4);
		memcpy(buf + 10, gw_ip, 4);
		memcpy(buf + 14, S_GW, 6);
		memcpy(buf + 20, S_MAC, 6);
		return (26);
	}
	if (strcmp(t->name, "eif") == 0 || strcmp(t->name, "ovl") == 0) {
		memcpy(buf, S_IP, 4);
		switch (k) {
		case 0:
			return (4 + s_arp(buf + 4, S_BC, 1, gw_ip, S_IP));
		case 1:
			return (4 + s_ipv4(buf + 4, S_MAC, gw_ip, S_IP, 1, 2));
		default:
			return (0);
		}
	}
	if (strcmp(t->name, "vxlan") == 0 || strcmp(t->name, "inner") == 0) {
		if (k != 0)
			return (0);
		n = 0;
		if (strcmp(t->name, "vxlan") == 0) {
			ngvpc_vxlan_build(buf, 7);
			n = NGVPC_VXLAN_HDR_LEN;
		}
		return (n + s_ipv4(buf + n, S_GW, gw_ip, S_IP, 1, 2));
	}
	if (strcmp(t->name, "outer") == 0) {
		static const uint8_t src[4] = { 198, 18, 0, 1 };
		static const uint8_t dst[4] = { 198, 18, 0, 9 };

		if (k != 0)
			return (0);
		be16enc(buf, NGVPC_OUTER_HDR_LEN);
		be16enc(buf + 2, 100);
		buf[4] = 64;
		memcpy(buf + 5, src, 4);
		memcpy(buf + 9, dst, 4);
		return (13);
	}
	return (0);
}

static int
nseeds(const struct target *t)
{
	uint8_t buf[MAXIN];
	int k;

	for (k = 0; seed(t, k, buf) != 0; k++)
		;
	return (k);
}

static void
write_seeds(const char *dir)
{
	char path[PATH_MAX];
	uint8_t buf[MAXIN];
	FILE *fp;
	size_t i, n;
	int k;

	if (mkdir(dir, 0755) == -1 && access(dir, W_OK) == -1)
		err(1, "%s", dir);
	for (i = 0; i < nitems(targets); i++) {
		snprintf(path, sizeof(path), "%s/%s", dir, targets[i].name);
		if (mkdir(path, 0755) == -1 && access(path, W_OK) == -1)
			err(1, "%s", path);
		for (k = 0; (n = seed(&targets[i], k, buf)) != 0; k++) {
			snprintf(path, sizeof(path), "%s/%s/seed%d", dir,
			    targets[i].name, k);
			if ((fp = fopen(path, "w")) == NULL)
				err(1, "%s", path);
			if (fwrite(buf, 1, n, fp) != n || fclose(fp) != 0)
				err(1, "%s", path);
		}
	}
}

/* A seed, then a few mutations: truncate, flip, overwrite, extend. */
static void
mutate_run(const struct target *t)
{
	uint8_t buf[MAXIN];
	size_t n, i, nmut;

	n = seed(t, (int)rnd_below((uint32_t)nseeds(t)), buf);
	nmut = rnd_below(8);
	for (i = 0; i < nmut; i++) {
		switch (rnd_below(5)) {
		case 0:
			n = rnd_below((uint32_t)n + 1);
			break;
		case 1:
			if (n > 0)
				buf[rnd_below((uint32_t)n)] ^=
				    (uint8_t)(1U << rnd_below(8));
			break;
		case 2:
			if (n > 0)
				buf[rnd_below((uint32_t)n)] = (uint8_t)rnd();
			break;
		case 3:
			/* Interesting values for length and type fields. */
			if (n > 1) {
				static const uint16_t iv[] = { 0, 1, 4, 5,
				    0x0f, 0x1b, 0x1c, 0x45, 0x4f, 0x0800, 0x0806,
				    0xffe3, 0xffe4, 0xffff };
				be16enc(buf + rnd_below((uint32_t)n - 1),
				    iv[rnd_below(nitems(iv))]);
			}
			break;
		default:
			while (n < sizeof(buf) && rnd_below(4) != 0)
				buf[n++] = (uint8_t)rnd();
			break;
		}
	}
	run_one(t, buf, n);
}

static void
replay(const struct target *t, const char *path)
{
	uint8_t buf[MAXIN];
	FILE *fp;
	size_t n;

	if ((fp = fopen(path, "r")) == NULL)
		err(1, "%s", path);
	n = fread(buf, 1, sizeof(buf), fp);
	fclose(fp);
	run_one(t, buf, n);
}

static void
usage(void)
{

	fprintf(stderr, "usage: vpc_fuzz [-t target] [-s seed] "
	    "[-n iterations] [file ...]\n       vpc_fuzz -S dir\n");
	exit(2);
}

int
main(int argc, char **argv)
{
	const struct target *only;
	unsigned long iters, it;
	uint32_t s0;
	size_t i;
	int ch;

	only = NULL;
	s0 = 1;
	iters = 1000000;
	while ((ch = getopt(argc, argv, "n:s:S:t:")) != -1) {
		switch (ch) {
		case 'n':
			iters = strtoul(optarg, NULL, 0);
			break;
		case 's':
			s0 = (uint32_t)strtoul(optarg, NULL, 0);
			break;
		case 'S':
			write_seeds(optarg);
			return (0);
		case 't':
			only = find_target(optarg);
			break;
		default:
			usage();
		}
	}
	argc -= optind;
	argv += optind;
	if (argc > 0) {
		if (only == NULL)
			usage();
		for (; argc > 0; argc--, argv++)
			replay(only, *argv);
		printf("vpc_fuzz: replayed, no broken promise\n");
		return (0);
	}
	for (i = 0; i < nitems(targets); i++) {
		if (only != NULL && only != &targets[i])
			continue;
		rng_state = s0 != 0 ? s0 : 1;
		for (it = 0; it < iters; it++)
			mutate_run(&targets[i]);
		printf("vpc_fuzz: %-9s %lu iterations, seed %u, ok\n",
		    targets[i].name, iters, s0);
	}
	return (0);
}

#endif /* VPC_LIBFUZZER */
