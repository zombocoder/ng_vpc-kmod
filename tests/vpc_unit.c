/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 zombocoder <zombocoder@gmail.com>
 *
 * ng_vpc - userland unit tests of the pure frame code (ng_vpc_frame.c).
 *
 * One test per rule of the design spec, sections 6.1 to 6.4.  Nothing
 * here loads the module.  Build it with the sanitizers through
 * "make vpc_unit_san" as well: ut_truncations feeds every prefix of
 * every sample frame, in a buffer of exactly that size, to every
 * classifier.
 *
 * Usage: vpc_unit [test-name]
 */

#include <sys/param.h>
#include <sys/endian.h>
#include <sys/socket.h>

#include <netinet/in.h>
#include <arpa/inet.h>

#include <netgraph/ng_vpc/ng_vpc_frame.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

#define	CHECK(cond) do {						\
	if (!(cond)) {							\
		printf("    FAIL %s:%d: %s\n", __func__, __LINE__,	\
		    #cond);						\
		failures++;						\
	}								\
} while (0)

#define	CHECK_V(got, want) do {						\
	int g_ = (int)(got), w_ = (int)(want);				\
	if (g_ != w_) {							\
		printf("    FAIL %s:%d: %s = %d, want %s (%d)\n",	\
		    __func__, __LINE__, #got, g_, #want, w_);		\
		failures++;						\
	}								\
} while (0)

/* The spec's values. */
static const uint8_t BOUND_MAC[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x0b };
static const uint8_t GW_MAC[6] = { 0x02, 0x00, 0x0a, 0x14, 0x01, 0x01 };
static const uint8_t OTHER_MAC[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x0c };
static const uint8_t ROUTER_MAC[6] = { 0x02, 0x00, 0x0a, 0x14, 0x01, 0xfe };
static const uint8_t BCAST_MAC[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
static const uint8_t MCAST_MAC[6] = { 0x01, 0x00, 0x5e, 0x00, 0x00, 0x01 };
static const uint8_t ZERO_MAC[6] = { 0 };

#define	ETHERTYPE_IP_	0x0800
#define	ETHERTYPE_ARP_	0x0806
#define	ETHERTYPE_IPV6_	0x86dd
#define	ETHERTYPE_VLAN_	0x8100

static uint32_t
ip(const char *s)
{
	struct in_addr a;

	if (inet_pton(AF_INET, s, &a) != 1)
		abort();
	return (a.s_addr);	/* network order */
}

static struct ngvpc_portcfg
portcfg(void)
{
	struct ngvpc_portcfg pc;

	memset(&pc, 0, sizeof(pc));
	memcpy(pc.mac, BOUND_MAC, 6);
	memcpy(pc.gw_mac, GW_MAC, 6);
	pc.ip = ip("10.20.1.11");
	return (pc);
}

static size_t
mk_eth(uint8_t *f, const uint8_t dst[6], const uint8_t src[6],
    uint16_t type)
{

	memcpy(f, dst, 6);
	memcpy(f + 6, src, 6);
	be16enc(f + 12, type);
	return (14);
}

/* An Ethernet/IPv4 ARP frame, 42 bytes. */
static size_t
mk_arp(uint8_t *f, const uint8_t edst[6], const uint8_t esrc[6],
    uint16_t op, const uint8_t sha[6], uint32_t spa, const uint8_t tha[6],
    uint32_t tpa)
{
	uint8_t *a;

	mk_eth(f, edst, esrc, ETHERTYPE_ARP_);
	a = f + 14;
	be16enc(a, 1);			/* htype Ethernet */
	be16enc(a + 2, ETHERTYPE_IP_);	/* ptype IPv4 */
	a[4] = 6;
	a[5] = 4;
	be16enc(a + 6, op);
	memcpy(a + 8, sha, 6);
	memcpy(a + 14, &spa, 4);
	memcpy(a + 18, tha, 6);
	memcpy(a + 24, &tpa, 4);
	return (42);
}

/* A guest's ARP request: Ethernet and ARP sender both the bound MAC. */
static size_t
mk_arp_req(uint8_t *f, const uint8_t edst[6], uint32_t spa, uint32_t tpa)
{

	return (mk_arp(f, edst, BOUND_MAC, 1, BOUND_MAC, spa, ZERO_MAC,
	    tpa));
}

/* An Ethernet/IPv4/UDP frame with an 8-byte payload, IHL 5. */
static size_t
mk_udp(uint8_t *f, const uint8_t edst[6], const uint8_t esrc[6],
    uint32_t src, uint32_t dst, uint16_t sport, uint16_t dport)
{
	uint8_t *h;

	mk_eth(f, edst, esrc, ETHERTYPE_IP_);
	h = f + 14;
	memset(h, 0, 36);
	h[0] = 0x45;
	be16enc(h + 2, 36);		/* 20 IP + 8 UDP + 8 payload */
	h[8] = 64;
	h[9] = 17;
	memcpy(h + 12, &src, 4);
	memcpy(h + 16, &dst, 4);
	be16enc(h + 20, sport);
	be16enc(h + 22, dport);
	be16enc(h + 24, 16);
	return (14 + 36);
}

/* A guest's IPv4 frame to the gateway, from the bound addresses. */
static size_t
mk_ipv4(uint8_t *f, uint32_t src, uint32_t dst)
{

	return (mk_udp(f, GW_MAC, BOUND_MAC, src, dst, 40000, 53));
}

static enum ngvpc_verdict
port(const uint8_t *f, size_t len, struct ngvpc_portinfo *pi)
{
	struct ngvpc_portcfg pc = portcfg();
	struct ngvpc_portinfo dummy;

	return (ngvpc_classify_port(f, len, &pc, pi != NULL ? pi : &dummy));
}

/* ---- spec 6.2: binding check ------------------------------------------ */

static void
ut_port_spoof_src_mac(void)
{
	uint8_t f[64];
	size_t n;

	n = mk_udp(f, GW_MAC, OTHER_MAC, ip("10.20.1.11"), ip("10.20.2.5"),
	    1, 2);
	CHECK_V(port(f, n, NULL), NGVPC_DROP_SPOOF_SRC_MAC);
	/* ARP too, even when the ARP sender is the bound MAC. */
	n = mk_arp(f, BCAST_MAC, OTHER_MAC, 1, BOUND_MAC, ip("10.20.1.11"),
	    ZERO_MAC, ip("10.20.1.1"));
	CHECK_V(port(f, n, NULL), NGVPC_DROP_SPOOF_SRC_MAC);
	/* And any other ethertype: the binding check comes first. */
	n = mk_eth(f, GW_MAC, OTHER_MAC, ETHERTYPE_IPV6_);
	memset(f + n, 0, 40);
	CHECK_V(port(f, n + 40, NULL), NGVPC_DROP_SPOOF_SRC_MAC);
}

static void
ut_port_spoof_arp_sha(void)
{
	uint8_t f[64];
	size_t n;

	n = mk_arp(f, BCAST_MAC, BOUND_MAC, 1, OTHER_MAC, ip("10.20.1.11"),
	    ZERO_MAC, ip("10.20.1.1"));
	CHECK_V(port(f, n, NULL), NGVPC_DROP_SPOOF_ARP_SHA);
	/* A forged reply is a spoof before it is a reply. */
	n = mk_arp(f, GW_MAC, BOUND_MAC, 2, OTHER_MAC, ip("10.20.1.11"),
	    GW_MAC, ip("10.20.1.1"));
	CHECK_V(port(f, n, NULL), NGVPC_DROP_SPOOF_ARP_SHA);
}

static void
ut_port_spoof_arp_spa(void)
{
	uint8_t f[64];
	size_t n;

	/* spa not in { bound, 0.0.0.0 } */
	n = mk_arp_req(f, BCAST_MAC, ip("10.20.1.12"), ip("10.20.1.1"));
	CHECK_V(port(f, n, NULL), NGVPC_DROP_SPOOF_ARP_SPA);
	n = mk_arp_req(f, BCAST_MAC, ip("255.255.255.255"), ip("10.20.1.1"));
	CHECK_V(port(f, n, NULL), NGVPC_DROP_SPOOF_ARP_SPA);
	/* Both allowed values pass the binding check. */
	n = mk_arp_req(f, BCAST_MAC, ip("10.20.1.11"), ip("10.20.1.1"));
	CHECK_V(port(f, n, NULL), NGVPC_ARP_ANSWER);
	n = mk_arp_req(f, BCAST_MAC, ip("0.0.0.0"), ip("10.20.1.1"));
	CHECK_V(port(f, n, NULL), NGVPC_ARP_ANSWER);
}

static void
ut_port_spoof_ip_src(void)
{
	struct ngvpc_portinfo pi;
	uint8_t f[64];
	size_t n;

	n = mk_ipv4(f, ip("10.20.1.12"), ip("10.20.2.5"));
	CHECK_V(port(f, n, NULL), NGVPC_DROP_SPOOF_IP_SRC);
	/* 0.0.0.0 outside the exact DHCP shape is a spoof. */
	n = mk_udp(f, BCAST_MAC, BOUND_MAC, 0, ip("255.255.255.255"), 68, 68);
	CHECK_V(port(f, n, NULL), NGVPC_DROP_SPOOF_IP_SRC);
	n = mk_ipv4(f, 0, ip("10.20.2.5"));
	CHECK_V(port(f, n, NULL), NGVPC_DROP_SPOOF_IP_SRC);
	/* The bound source passes, and the classifier reports it. */
	n = mk_ipv4(f, ip("10.20.1.11"), ip("10.20.2.5"));
	memset(&pi, 0, sizeof(pi));
	CHECK_V(port(f, n, &pi), NGVPC_PASS_IPV4);
	CHECK(pi.ethertype == ETHERTYPE_IP_);
	CHECK(pi.src == ip("10.20.1.11"));
	CHECK(pi.dst == ip("10.20.2.5"));
	CHECK(pi.totlen == 36);
}

static void
ut_port_ethertype_ipv6(void)
{
	uint8_t f[80];
	size_t n;

	n = mk_eth(f, GW_MAC, BOUND_MAC, ETHERTYPE_IPV6_);
	memset(f + n, 0, 40);
	f[n] = 0x60;
	CHECK_V(port(f, n + 40, NULL), NGVPC_DROP_ETHERTYPE);
	/* Multicast IPv6, as guest firmware sends before the OS. */
	n = mk_eth(f, MCAST_MAC, BOUND_MAC, ETHERTYPE_IPV6_);
	CHECK_V(port(f, n + 40, NULL), NGVPC_DROP_ETHERTYPE);
	/* A runt with no ethertype at all. */
	CHECK_V(port(f, 13, NULL), NGVPC_DROP_ETHERTYPE);
	CHECK_V(port(f, 0, NULL), NGVPC_DROP_ETHERTYPE);
}

static void
ut_port_ethertype_vlan(void)
{
	uint8_t f[80];
	size_t n;

	/* An 802.1Q tag around otherwise valid IPv4: never looked into. */
	n = mk_eth(f, GW_MAC, BOUND_MAC, ETHERTYPE_VLAN_);
	be16enc(f + n, 5);
	be16enc(f + n + 2, ETHERTYPE_IP_);
	memset(f + n + 4, 0, 20);
	f[n + 4] = 0x45;
	CHECK_V(port(f, n + 24, NULL), NGVPC_DROP_ETHERTYPE);
	n = mk_eth(f, GW_MAC, BOUND_MAC, 0x88a8);	/* 802.1ad */
	CHECK_V(port(f, n + 24, NULL), NGVPC_DROP_ETHERTYPE);
}

static void
ut_port_ipv4_not_to_gw_mac(void)
{
	uint8_t f[64];
	size_t n;

	n = mk_udp(f, BCAST_MAC, BOUND_MAC, ip("10.20.1.11"),
	    ip("10.20.1.255"), 1, 2);
	CHECK_V(port(f, n, NULL), NGVPC_DROP_IPV4_NOT_TO_GW_MAC);
	n = mk_udp(f, MCAST_MAC, BOUND_MAC, ip("10.20.1.11"),
	    ip("224.0.0.1"), 1, 2);
	CHECK_V(port(f, n, NULL), NGVPC_DROP_IPV4_NOT_TO_GW_MAC);
	n = mk_udp(f, OTHER_MAC, BOUND_MAC, ip("10.20.1.11"),
	    ip("10.20.1.12"), 1, 2);
	CHECK_V(port(f, n, NULL), NGVPC_DROP_IPV4_NOT_TO_GW_MAC);
}

static void
ut_port_dhcp_reserved(void)
{
	uint8_t f[64];
	size_t n;

	n = mk_udp(f, BCAST_MAC, BOUND_MAC, 0, ip("255.255.255.255"), 68, 67);
	CHECK_V(port(f, n, NULL), NGVPC_DHCP_RESERVED);
	/* The binding check still applies to the Ethernet source. */
	n = mk_udp(f, BCAST_MAC, OTHER_MAC, 0, ip("255.255.255.255"), 68, 67);
	CHECK_V(port(f, n, NULL), NGVPC_DROP_SPOOF_SRC_MAC);
	/* Not TCP. */
	n = mk_udp(f, BCAST_MAC, BOUND_MAC, 0, ip("255.255.255.255"), 68, 67);
	f[14 + 9] = 6;
	CHECK_V(port(f, n, NULL), NGVPC_DROP_SPOOF_IP_SRC);
	/* Not a later fragment, which has no UDP header. */
	n = mk_udp(f, BCAST_MAC, BOUND_MAC, 0, ip("255.255.255.255"), 68, 67);
	be16enc(f + 14 + 6, 1);
	CHECK_V(port(f, n, NULL), NGVPC_DROP_SPOOF_IP_SRC);
	/* Not to a unicast address. */
	n = mk_udp(f, BCAST_MAC, BOUND_MAC, 0, ip("10.20.1.1"), 68, 67);
	CHECK_V(port(f, n, NULL), NGVPC_DROP_SPOOF_IP_SRC);
	/* Not cut short before the UDP ports. */
	n = mk_udp(f, BCAST_MAC, BOUND_MAC, 0, ip("255.255.255.255"), 68, 67);
	be16enc(f + 14 + 2, 22);
	CHECK_V(port(f, 14 + 22, NULL), NGVPC_DROP_SPOOF_IP_SRC);
}

static void
ut_port_ipv4_malformed(void)
{
	uint8_t f[64];
	size_t n;

	n = mk_ipv4(f, ip("10.20.1.11"), ip("10.20.2.5"));
	CHECK_V(port(f, 14 + 19, NULL), NGVPC_DROP_IPV4_MALFORMED);
	f[14] = 0x65;			/* version 6 */
	CHECK_V(port(f, n, NULL), NGVPC_DROP_IPV4_MALFORMED);
	f[14] = 0x44;			/* IHL 4 */
	CHECK_V(port(f, n, NULL), NGVPC_DROP_IPV4_MALFORMED);
	f[14] = 0x4f;			/* IHL 15: 60 bytes, beyond the frame */
	CHECK_V(port(f, n, NULL), NGVPC_DROP_IPV4_MALFORMED);
	f[14] = 0x45;
	be16enc(f + 14 + 2, 37);	/* total length beyond the frame */
	CHECK_V(port(f, n, NULL), NGVPC_DROP_IPV4_MALFORMED);
	be16enc(f + 14 + 2, 19);	/* total length below the header */
	CHECK_V(port(f, n, NULL), NGVPC_DROP_IPV4_MALFORMED);
	/* Ethernet padding after the datagram is fine. */
	be16enc(f + 14 + 2, 28);
	CHECK_V(port(f, n, NULL), NGVPC_PASS_IPV4);
}

/* ---- spec 6.2: ARP responder ------------------------------------------ */

static void
ut_arp_answer_any_target(void)
{
	static const char *const targets[] = {
		"10.20.1.1", "10.20.1.0", "10.20.1.255", "255.255.255.255",
		"169.254.169.254", "192.168.7.7", "10.20.1.12", "0.0.0.0",
	};
	struct ngvpc_portinfo pi;
	uint8_t f[64];
	size_t i, n;

	for (i = 0; i < nitems(targets); i++) {
		n = mk_arp_req(f, BCAST_MAC, ip("10.20.1.11"), ip(targets[i]));
		memset(&pi, 0, sizeof(pi));
		CHECK_V(port(f, n, &pi), NGVPC_ARP_ANSWER);
		CHECK(pi.ethertype == ETHERTYPE_ARP_);
		CHECK(memcmp(pi.sha, BOUND_MAC, 6) == 0);
		CHECK(pi.spa == ip("10.20.1.11"));
		CHECK(pi.tpa == ip(targets[i]));
	}
}

static void
ut_arp_self_gratuitous(void)
{
	uint8_t f[64];
	size_t n;

	n = mk_arp_req(f, BCAST_MAC, ip("10.20.1.11"), ip("10.20.1.11"));
	CHECK_V(port(f, n, NULL), NGVPC_ARP_SELF);
}

static void
ut_arp_self_probe(void)
{
	uint8_t f[64];
	size_t n;

	n = mk_arp_req(f, BCAST_MAC, ip("0.0.0.0"), ip("10.20.1.11"));
	CHECK_V(port(f, n, NULL), NGVPC_ARP_SELF);
	/* Target = sender's own (unspecified) address: not answered. */
	n = mk_arp_req(f, BCAST_MAC, ip("0.0.0.0"), ip("0.0.0.0"));
	CHECK_V(port(f, n, NULL), NGVPC_ARP_SELF);
}

static void
ut_arp_reply_from_guest_dropped(void)
{
	uint8_t f[64];
	size_t n;

	/* A well-formed, unspoofed reply. */
	n = mk_arp(f, GW_MAC, BOUND_MAC, 2, BOUND_MAC, ip("10.20.1.11"),
	    GW_MAC, ip("10.20.1.1"));
	CHECK_V(port(f, n, NULL), NGVPC_DROP_ARP_DROPPED);
	/* A gratuitous reply. */
	n = mk_arp(f, BCAST_MAC, BOUND_MAC, 2, BOUND_MAC, ip("10.20.1.11"),
	    BCAST_MAC, ip("10.20.1.11"));
	CHECK_V(port(f, n, NULL), NGVPC_DROP_ARP_DROPPED);
	/* Other ops (RARP request 3, InARP 8). */
	n = mk_arp(f, BCAST_MAC, BOUND_MAC, 3, BOUND_MAC, ip("10.20.1.11"),
	    ZERO_MAC, ip("10.20.1.1"));
	CHECK_V(port(f, n, NULL), NGVPC_DROP_ARP_DROPPED);
	n = mk_arp(f, BCAST_MAC, BOUND_MAC, 8, BOUND_MAC, ip("10.20.1.11"),
	    ZERO_MAC, ip("10.20.1.1"));
	CHECK_V(port(f, n, NULL), NGVPC_DROP_ARP_DROPPED);
	/* Not Ethernet/IPv4 ARP. */
	n = mk_arp_req(f, BCAST_MAC, ip("10.20.1.11"), ip("10.20.1.1"));
	f[14 + 4] = 8;
	CHECK_V(port(f, n, NULL), NGVPC_DROP_ARP_DROPPED);
	n = mk_arp_req(f, BCAST_MAC, ip("10.20.1.11"), ip("10.20.1.1"));
	be16enc(f + 14, 6);		/* htype IEEE 802 */
	CHECK_V(port(f, n, NULL), NGVPC_DROP_ARP_DROPPED);
	/* Cut short. */
	CHECK_V(port(f, 41, NULL), NGVPC_DROP_ARP_DROPPED);
}

static void
ut_arp_unicast_to_gw_accepted(void)
{
	uint8_t f[64];
	size_t n;

	n = mk_arp_req(f, GW_MAC, ip("10.20.1.11"), ip("10.20.1.1"));
	CHECK_V(port(f, n, NULL), NGVPC_ARP_ANSWER);
	/* Unicast anywhere else is not a request to the port. */
	n = mk_arp_req(f, OTHER_MAC, ip("10.20.1.11"), ip("10.20.1.12"));
	CHECK_V(port(f, n, NULL), NGVPC_DROP_ARP_DROPPED);
	n = mk_arp_req(f, MCAST_MAC, ip("10.20.1.11"), ip("10.20.1.1"));
	CHECK_V(port(f, n, NULL), NGVPC_DROP_ARP_DROPPED);
}

static void
ut_arp_reply_format(void)
{
	static const uint8_t want[60] = {
		/* Ethernet dst = guest MAC, src = gateway MAC, ARP */
		0x02, 0x00, 0x00, 0x00, 0x00, 0x0b,
		0x02, 0x00, 0x0a, 0x14, 0x01, 0x01,
		0x08, 0x06,
		/* htype 1, ptype 0x0800, hlen 6, plen 4, op 2 */
		0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x02,
		/* sha = gateway MAC, spa = requested 10.20.1.1 */
		0x02, 0x00, 0x0a, 0x14, 0x01, 0x01, 10, 20, 1, 1,
		/* tha = request's sha, tpa = request's spa 10.20.1.11 */
		0x02, 0x00, 0x00, 0x00, 0x00, 0x0b, 10, 20, 1, 11,
		/* padding to 60 */
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	};
	uint8_t out[64];
	size_t n;

	memset(out, 0xa5, sizeof(out));
	n = ngvpc_build_arp_reply(out, BOUND_MAC, ip("10.20.1.11"),
	    ip("10.20.1.1"), GW_MAC, BOUND_MAC);
	CHECK(n == 60);
	CHECK(memcmp(out, want, 60) == 0);
	CHECK(out[60] == 0xa5);		/* nothing written past 60 */

	/* A probe's reply goes to 0.0.0.0: tpa = request's spa, as sent. */
	n = ngvpc_build_arp_reply(out, BOUND_MAC, 0, ip("10.20.1.1"),
	    GW_MAC, BOUND_MAC);
	CHECK(n == 60);
	CHECK(be16dec(out + 20) == 2);
	CHECK(memcmp(out + 38, "\0\0\0\0", 4) == 0);
}

/* ---- spec 6.4: the VPC side ------------------------------------------- */

static size_t
mk_router_arp(uint8_t *f, uint16_t op, uint32_t tpa)
{

	return (mk_arp(f, BCAST_MAC, ROUTER_MAC, op, ROUTER_MAC,
	    ip("10.20.1.1"), ZERO_MAC, tpa));
}

static void
ut_vpcside_eif_arp_bound_only(void)
{
	struct ngvpc_portinfo pi;
	uint8_t f[64], out[64];
	uint32_t bound = ip("10.20.1.11");
	size_t n;

	n = mk_router_arp(f, 1, bound);
	memset(&pi, 0, sizeof(pi));
	CHECK_V(ngvpc_classify_vpcside(f, n, 0, bound, &pi),
	    NGVPC_VPC_ARP_ANSWER);
	CHECK(memcmp(pi.sha, ROUTER_MAC, 6) == 0);
	CHECK(pi.spa == ip("10.20.1.1"));
	CHECK(pi.tpa == bound);
	/* The reply the caller builds: sha = the bound guest MAC. */
	n = ngvpc_build_arp_reply(out, pi.sha, pi.spa, pi.tpa, BOUND_MAC,
	    pi.sha);
	CHECK(n == 60);
	CHECK(memcmp(out, ROUTER_MAC, 6) == 0);
	CHECK(memcmp(out + 6, BOUND_MAC, 6) == 0);
	CHECK(memcmp(out + 22, BOUND_MAC, 6) == 0);
	CHECK(memcmp(out + 28, &bound, 4) == 0);

	n = mk_router_arp(f, 1, ip("10.20.1.12"));
	CHECK_V(ngvpc_classify_vpcside(f, n, 0, bound, &pi),
	    NGVPC_DROP_VPC_ARP_UNANSWERED);
	n = mk_router_arp(f, 1, ip("10.20.9.9"));
	CHECK_V(ngvpc_classify_vpcside(f, n, 0, bound, &pi),
	    NGVPC_DROP_VPC_ARP_UNANSWERED);
	/* Replies and other ops are dropped, never forwarded. */
	n = mk_router_arp(f, 2, bound);
	CHECK_V(ngvpc_classify_vpcside(f, n, 0, bound, &pi),
	    NGVPC_DROP_VPC_ARP_DROPPED);
	CHECK_V(ngvpc_classify_vpcside(f, 41, 0, bound, &pi),
	    NGVPC_DROP_VPC_ARP_DROPPED);
}

/* The router's own announcements (spec section 2): never answered. */
static size_t
mk_router_arp_from(uint8_t *f, uint32_t spa, uint32_t tpa)
{

	return (mk_arp(f, BCAST_MAC, ROUTER_MAC, 1, ROUTER_MAC, spa,
	    ZERO_MAC, tpa));
}

static void
ut_vpcside_eif_self_gratuitous(void)
{
	struct ngvpc_portinfo pi;
	uint32_t bound = ip("10.20.1.11");
	uint8_t f[64];
	size_t n;

	n = mk_router_arp_from(f, ip("10.20.1.1"), ip("10.20.1.1"));
	CHECK_V(ngvpc_classify_vpcside(f, n, 0, bound, &pi),
	    NGVPC_VPC_ARP_SELF);
	/* Even when the router announces the bound address itself. */
	n = mk_router_arp_from(f, bound, bound);
	CHECK_V(ngvpc_classify_vpcside(f, n, 0, bound, &pi),
	    NGVPC_VPC_ARP_SELF);
	CHECK(NGVPC_V_IS_PC(NGVPC_VPC_ARP_SELF));
	CHECK_V(NGVPC_VPC_ARP_SELF, NG_VPC_PC_vpc_arp_self_unanswered);
}

static void
ut_vpcside_eif_self_probe(void)
{
	struct ngvpc_portinfo pi;
	uint32_t bound = ip("10.20.1.11");
	uint8_t f[64];
	size_t n;

	/* The router probing for its own address. */
	n = mk_router_arp_from(f, 0, ip("10.20.1.1"));
	CHECK_V(ngvpc_classify_vpcside(f, n, 0, bound, &pi),
	    NGVPC_VPC_ARP_SELF);
	n = mk_router_arp_from(f, 0, ip("10.20.9.9"));
	CHECK_V(ngvpc_classify_vpcside(f, n, 0, bound, &pi),
	    NGVPC_VPC_ARP_SELF);
	/* A probe for the guest's address: the guest holds it, answer. */
	n = mk_router_arp_from(f, 0, bound);
	CHECK_V(ngvpc_classify_vpcside(f, n, 0, bound, &pi),
	    NGVPC_VPC_ARP_ANSWER);
}

static void
ut_vpcside_ovl_self_gratuitous(void)
{
	struct ngvpc_portinfo pi;
	uint8_t f[64];
	size_t n;

	n = mk_router_arp_from(f, ip("10.20.1.1"), ip("10.20.1.1"));
	CHECK_V(ngvpc_classify_vpcside(f, n, 1, 0, &pi), NGVPC_OVL_ARP_SELF);
	n = mk_router_arp_from(f, ip("10.20.1.11"), ip("10.20.1.11"));
	CHECK_V(ngvpc_classify_vpcside(f, n, 1, 0, &pi), NGVPC_OVL_ARP_SELF);
	CHECK(NGVPC_V_IS_VC(NGVPC_OVL_ARP_SELF));
	CHECK(NGVPC_V_VC(NGVPC_OVL_ARP_SELF) ==
	    NG_VPC_VC_vpc_arp_self_unanswered);
}

static void
ut_vpcside_ovl_self_probe(void)
{
	struct ngvpc_portinfo pi;
	uint8_t f[64];
	size_t n;

	/* The router's addresses are unknown on ovl-: every probe is self. */
	n = mk_router_arp_from(f, 0, ip("10.20.1.1"));
	CHECK_V(ngvpc_classify_vpcside(f, n, 1, 0, &pi), NGVPC_OVL_ARP_SELF);
	n = mk_router_arp_from(f, 0, ip("10.20.2.5"));
	CHECK_V(ngvpc_classify_vpcside(f, n, 1, 0, &pi), NGVPC_OVL_ARP_SELF);
	n = mk_router_arp_from(f, 0, 0);
	CHECK_V(ngvpc_classify_vpcside(f, n, 1, 0, &pi), NGVPC_OVL_ARP_SELF);
}

static void
ut_vpcside_ovl_arp_any(void)
{
	static const char *const targets[] = {
		"10.20.1.11", "10.20.1.12", "10.20.9.9", "169.254.169.254",
	};
	struct ngvpc_portinfo pi;
	uint8_t f[64];
	size_t i, n;

	for (i = 0; i < nitems(targets); i++) {
		n = mk_router_arp(f, 1, ip(targets[i]));
		memset(&pi, 0, sizeof(pi));
		CHECK_V(ngvpc_classify_vpcside(f, n, 1, 0, &pi),
		    NGVPC_OVL_ARP_ANSWER);
		CHECK(pi.tpa == ip(targets[i]));
		CHECK(memcmp(pi.sha, ROUTER_MAC, 6) == 0);
	}
	n = mk_router_arp(f, 2, ip("10.20.1.11"));
	CHECK_V(ngvpc_classify_vpcside(f, n, 1, 0, &pi),
	    NGVPC_DROP_OVL_ARP_DROPPED);
}

static void
ut_vpcside_ethertype(void)
{
	struct ngvpc_portinfo pi;
	uint8_t f[80];
	size_t n;

	n = mk_eth(f, OTHER_MAC, ROUTER_MAC, ETHERTYPE_IPV6_);
	memset(f + n, 0, 40);
	CHECK_V(ngvpc_classify_vpcside(f, n + 40, 0, ip("10.20.1.11"), &pi),
	    NGVPC_DROP_VPC_ETHERTYPE);
	CHECK_V(ngvpc_classify_vpcside(f, n + 40, 1, 0, &pi),
	    NGVPC_DROP_OVL_ETHERTYPE);
	CHECK_V(ngvpc_classify_vpcside(f, 13, 0, 0, &pi),
	    NGVPC_DROP_VPC_ETHERTYPE);
	CHECK_V(ngvpc_classify_vpcside(f, 0, 1, 0, &pi),
	    NGVPC_DROP_OVL_ETHERTYPE);
	n = mk_udp(f, OTHER_MAC, ROUTER_MAC, ip("10.20.2.5"),
	    ip("10.20.1.11"), 1, 2);
	CHECK_V(ngvpc_classify_vpcside(f, n, 0, ip("10.20.1.11"), &pi),
	    NGVPC_PASS_IPV4);
	CHECK(pi.ethertype == ETHERTYPE_IP_);
	CHECK_V(ngvpc_classify_vpcside(f, n, 1, 0, &pi), NGVPC_PASS_IPV4);
}

/* ---- spec 6.1 / 6.3: VXLAN and the inner frame ------------------------ */

static void
ut_vxlan_parse_ok(void)
{
	static const uint8_t h[8] = { 0x08, 0, 0, 0, 0x12, 0x34, 0x56, 0 };
	uint32_t vni = 0;
	size_t off = 0;

	CHECK_V(ngvpc_vxlan_parse(h, sizeof(h), &vni, &off), 0);
	CHECK(vni == 0x123456);
	CHECK(off == 8);
}

static void
ut_vxlan_no_iflag(void)
{
	static const uint8_t h[8] = { 0xf7, 0xff, 0xff, 0xff, 0, 0, 7, 0xff };
	uint32_t vni;
	size_t off;

	CHECK_V(ngvpc_vxlan_parse(h, sizeof(h), &vni, &off),
	    NGVPC_E_NOTVXLAN);
}

static void
ut_vxlan_short(void)
{
	static const uint8_t h[8] = { 0x08, 0, 0, 0, 0, 0, 7, 0 };
	uint32_t vni;
	size_t off, n;

	for (n = 0; n < sizeof(h); n++)
		CHECK_V(ngvpc_vxlan_parse(h, n, &vni, &off), NGVPC_E_SHORT);
}

static void
ut_vxlan_reserved_ignored(void)
{
	/* RFC 7348: reserved bits are ignored on receive. */
	static const uint8_t h[8] = { 0xff, 0xff, 0xff, 0xff, 0, 0, 7, 0xff };
	uint32_t vni = 0;
	size_t off = 0;

	CHECK_V(ngvpc_vxlan_parse(h, sizeof(h), &vni, &off), 0);
	CHECK(vni == 7);
	CHECK(off == 8);
}

static void
ut_vxlan_roundtrip(void)
{
	static const uint32_t vnis[] = { 1, 7, 0x123456, NG_VPC_VNI_MAX };
	static const uint8_t want7[8] = { 0x08, 0, 0, 0, 0, 0, 7, 0 };
	uint8_t h[8];
	uint32_t vni;
	size_t i, off;

	for (i = 0; i < nitems(vnis); i++) {
		memset(h, 0xa5, sizeof(h));
		ngvpc_vxlan_build(h, vnis[i]);
		CHECK(h[0] == 0x08 && h[1] == 0 && h[2] == 0 && h[3] == 0);
		CHECK(h[7] == 0);
		CHECK_V(ngvpc_vxlan_parse(h, sizeof(h), &vni, &off), 0);
		CHECK(vni == vnis[i]);
	}
	ngvpc_vxlan_build(h, 7);
	CHECK(memcmp(h, want7, 8) == 0);
}

static enum ngvpc_verdict
inner(const uint8_t *f, size_t len)
{
	uint32_t s, d;
	uint16_t t;

	return (ngvpc_inner_check(f, len, &s, &d, &t));
}

static void
ut_inner_ok_and_ethertype(void)
{
	uint8_t f[64];
	uint32_t s, d;
	uint16_t t;
	size_t n;

	n = mk_udp(f, GW_MAC, OTHER_MAC, ip("10.20.2.5"), ip("10.20.1.11"),
	    1, 2);
	CHECK_V(ngvpc_inner_check(f, n, &s, &d, &t), NGVPC_PASS_IPV4);
	CHECK(s == ip("10.20.2.5"));
	CHECK(d == ip("10.20.1.11"));
	CHECK(t == 36);
	n = mk_arp_req(f, BCAST_MAC, ip("10.20.1.11"), ip("10.20.1.1"));
	CHECK_V(inner(f, n), NGVPC_DROP_INNER_ETHERTYPE);
	CHECK_V(inner(f, 13), NGVPC_DROP_INNER_ETHERTYPE);
	CHECK_V(inner(f, 0), NGVPC_DROP_INNER_ETHERTYPE);
	CHECK(NGVPC_V_IS_VC(NGVPC_DROP_INNER_ETHERTYPE));
	CHECK(NGVPC_V_VC(NGVPC_DROP_INNER_MALFORMED) ==
	    NG_VPC_VC_inner_malformed);
}

static void
ut_inner_bad_version(void)
{
	uint8_t f[64];
	size_t n;

	n = mk_udp(f, GW_MAC, OTHER_MAC, ip("10.20.2.5"), ip("10.20.1.11"),
	    1, 2);
	f[14] = 0x65;
	CHECK_V(inner(f, n), NGVPC_DROP_INNER_MALFORMED);
	f[14] = 0x05;
	CHECK_V(inner(f, n), NGVPC_DROP_INNER_MALFORMED);
}

static void
ut_inner_bad_ihl(void)
{
	uint8_t f[64];
	size_t n;

	n = mk_udp(f, GW_MAC, OTHER_MAC, ip("10.20.2.5"), ip("10.20.1.11"),
	    1, 2);
	f[14] = 0x44;
	CHECK_V(inner(f, n), NGVPC_DROP_INNER_MALFORMED);
	f[14] = 0x40;
	CHECK_V(inner(f, n), NGVPC_DROP_INNER_MALFORMED);
	f[14] = 0x4f;			/* 60-byte header in a 36-byte packet */
	CHECK_V(inner(f, n), NGVPC_DROP_INNER_MALFORMED);
	f[14] = 0x46;			/* 24 bytes, still inside totlen 36 */
	CHECK_V(inner(f, n), NGVPC_PASS_IPV4);
	f[14] = 0x45;
	CHECK_V(inner(f, 14 + 19), NGVPC_DROP_INNER_MALFORMED);
}

static void
ut_inner_totlen_gt_frame(void)
{
	uint8_t f[64];
	size_t n;

	n = mk_udp(f, GW_MAC, OTHER_MAC, ip("10.20.2.5"), ip("10.20.1.11"),
	    1, 2);
	be16enc(f + 16, 37);
	CHECK_V(inner(f, n), NGVPC_DROP_INNER_MALFORMED);
	be16enc(f + 16, 0xffff);
	CHECK_V(inner(f, n), NGVPC_DROP_INNER_MALFORMED);
	be16enc(f + 16, 19);		/* shorter than its own header */
	CHECK_V(inner(f, n), NGVPC_DROP_INNER_MALFORMED);
	be16enc(f + 16, 36);
	CHECK_V(inner(f, n), NGVPC_PASS_IPV4);
	CHECK_V(inner(f, n - 1), NGVPC_DROP_INNER_MALFORMED);
}

/* ---- spec 6.1 step 2: the ng_ksocket sockaddr tag --------------------- */

#define	KSOCK_ID	0x2a

/* The tag payload as ng_ksocket lays it out: ng_ID_t, then sockaddr. */
static size_t
mk_tag(uint8_t *t, ng_ID_t id, uint8_t salen, uint8_t family,
    uint32_t addr, uint16_t port)
{
	struct sockaddr_in sin;

	memset(&sin, 0, sizeof(sin));
	sin.sin_len = salen;
	sin.sin_family = family;
	sin.sin_port = htons(port);
	sin.sin_addr.s_addr = addr;
	memcpy(t, &id, sizeof(id));
	memcpy(t + sizeof(id), &sin, sizeof(sin));
	return (sizeof(id) + sizeof(sin));
}

static void
ut_tag_short(void)
{
	struct sockaddr_in out;
	uint8_t t[64];
	size_t n, i;

	n = mk_tag(t, KSOCK_ID, sizeof(struct sockaddr_in), AF_INET,
	    ip("192.0.2.2"), 4789);
	for (i = 0; i < n; i++)
		CHECK_V(ngvpc_tag_check(t, i, KSOCK_ID, &out), NGVPC_E_BADTAG);
	CHECK_V(ngvpc_tag_check(NULL, 0, KSOCK_ID, &out), NGVPC_E_BADTAG);
}

static void
ut_tag_family(void)
{
	struct sockaddr_in out;
	uint8_t t[64];
	size_t n;

	n = mk_tag(t, KSOCK_ID, sizeof(struct sockaddr_in), AF_INET6,
	    ip("192.0.2.2"), 4789);
	CHECK_V(ngvpc_tag_check(t, n, KSOCK_ID, &out), NGVPC_E_BADTAG);
	n = mk_tag(t, KSOCK_ID, sizeof(struct sockaddr_in), AF_UNSPEC,
	    ip("192.0.2.2"), 4789);
	CHECK_V(ngvpc_tag_check(t, n, KSOCK_ID, &out), NGVPC_E_BADTAG);
}

static void
ut_tag_salen(void)
{
	struct sockaddr_in out;
	uint8_t t[64];
	size_t n;

	n = mk_tag(t, KSOCK_ID, 15, AF_INET, ip("192.0.2.2"), 4789);
	CHECK_V(ngvpc_tag_check(t, n, KSOCK_ID, &out), NGVPC_E_BADTAG);
	n = mk_tag(t, KSOCK_ID, 28, AF_INET, ip("192.0.2.2"), 4789);
	memset(t + n, 0, 12);
	CHECK_V(ngvpc_tag_check(t, n + 12, KSOCK_ID, &out), NGVPC_E_BADTAG);
	n = mk_tag(t, KSOCK_ID, 0, AF_INET, ip("192.0.2.2"), 4789);
	CHECK_V(ngvpc_tag_check(t, n, KSOCK_ID, &out), NGVPC_E_BADTAG);
}

static void
ut_tag_foreign_id(void)
{
	struct sockaddr_in out;
	uint8_t t[64];
	size_t n;

	n = mk_tag(t, KSOCK_ID + 1, sizeof(struct sockaddr_in), AF_INET,
	    ip("192.0.2.2"), 4789);
	CHECK_V(ngvpc_tag_check(t, n, KSOCK_ID, &out), NGVPC_E_BADTAG);
	/* Id 0 is a send tag ("any ksocket"), never a received one. */
	n = mk_tag(t, 0, sizeof(struct sockaddr_in), AF_INET,
	    ip("192.0.2.2"), 4789);
	CHECK_V(ngvpc_tag_check(t, n, KSOCK_ID, &out), NGVPC_E_BADTAG);
	/* Not even when the caller has no ksock peer (id 0) either. */
	CHECK_V(ngvpc_tag_check(t, n, 0, &out), NGVPC_E_BADTAG);
}

static void
ut_tag_ok(void)
{
	struct sockaddr_in out;
	uint8_t t[64 + 1];
	size_t n;

	n = mk_tag(t, KSOCK_ID, sizeof(struct sockaddr_in), AF_INET,
	    ip("192.0.2.2"), 4789);
	memset(&out, 0, sizeof(out));
	CHECK_V(ngvpc_tag_check(t, n, KSOCK_ID, &out), 0);
	CHECK(out.sin_family == AF_INET);
	CHECK(out.sin_len == sizeof(struct sockaddr_in));
	CHECK(out.sin_addr.s_addr == ip("192.0.2.2"));
	CHECK(ntohs(out.sin_port) == 4789);
	/* A longer tag is fine (length >= the minimum); so is misalignment. */
	t[n] = 0;
	CHECK_V(ngvpc_tag_check(t, n + 1, KSOCK_ID, &out), 0);
	memmove(t + 1, t, n);
	CHECK_V(ngvpc_tag_check(t + 1, n, KSOCK_ID, &out), 0);
	CHECK(out.sin_addr.s_addr == ip("192.0.2.2"));
}

/* ---- every classifier at every length --------------------------------- */

/*
 * Feed each prefix of each sample, copied into a heap buffer of exactly
 * that many bytes, to every classifier: under -fsanitize=address any
 * read past len is fatal.  A prefix too short for what its verdict
 * implies must not get that verdict.
 */
static void
ut_truncations(void)
{
	struct ngvpc_portcfg pc = portcfg();
	struct ngvpc_portinfo pi;
	struct sockaddr_in sin;
	uint8_t samples[8][80], *b;
	size_t lens[8], s, len;
	uint32_t vni, src, dst;
	uint16_t tl;
	size_t off;
	int v;

	lens[0] = mk_ipv4(samples[0], ip("10.20.1.11"), ip("10.20.2.5"));
	lens[1] = mk_udp(samples[1], BCAST_MAC, BOUND_MAC, 0,
	    ip("255.255.255.255"), 68, 67);
	lens[2] = mk_arp_req(samples[2], BCAST_MAC, ip("10.20.1.11"),
	    ip("10.20.1.1"));
	lens[3] = mk_arp_req(samples[3], BCAST_MAC, 0, ip("10.20.1.11"));
	lens[4] = mk_router_arp(samples[4], 1, ip("10.20.1.11"));
	samples[5][0] = 0x08;
	memset(samples[5] + 1, 0, 7);
	samples[5][6] = 7;
	lens[5] = 8 + mk_udp(samples[5] + 8, GW_MAC, OTHER_MAC,
	    ip("10.20.2.5"), ip("10.20.1.11"), 1, 2);
	lens[6] = mk_tag(samples[6], KSOCK_ID, sizeof(struct sockaddr_in),
	    AF_INET, ip("192.0.2.2"), 4789);
	lens[7] = mk_eth(samples[7], GW_MAC, BOUND_MAC, ETHERTYPE_IPV6_) + 40;
	memset(samples[7] + 14, 0, 40);

	for (s = 0; s < nitems(lens); s++) {
		for (len = 0; len <= lens[s]; len++) {
			b = malloc(len != 0 ? len : 1);
			if (b == NULL)
				abort();
			memcpy(b, samples[s], len);
			v = ngvpc_classify_port(b, len, &pc, &pi);
			if (len < 34)
				CHECK(v != NGVPC_PASS_IPV4 &&
				    v != NGVPC_DHCP_RESERVED);
			if (len < 42)
				CHECK(v != NGVPC_ARP_ANSWER &&
				    v != NGVPC_ARP_SELF);
			if (len < 14)
				CHECK_V(v, NGVPC_DROP_ETHERTYPE);
			v = ngvpc_classify_vpcside(b, len, 0, pc.ip, &pi);
			if (len < 42)
				CHECK(v != NGVPC_VPC_ARP_ANSWER);
			v = ngvpc_classify_vpcside(b, len, 1, 0, &pi);
			if (len < 42)
				CHECK(v != NGVPC_OVL_ARP_ANSWER);
			v = ngvpc_vxlan_parse(b, len, &vni, &off);
			if (len < 8)
				CHECK_V(v, NGVPC_E_SHORT);
			v = ngvpc_inner_check(b, len, &src, &dst, &tl);
			if (len < 34)
				CHECK(v != NGVPC_PASS_IPV4);
			v = ngvpc_tag_check(b, len, KSOCK_ID, &sin);
			if (len < sizeof(ng_ID_t) + sizeof(sin))
				CHECK_V(v, NGVPC_E_BADTAG);
			free(b);
		}
	}
	/* The full samples get their intended verdicts. */
	CHECK_V(ngvpc_classify_port(samples[0], lens[0], &pc, &pi),
	    NGVPC_PASS_IPV4);
	CHECK_V(ngvpc_classify_port(samples[1], lens[1], &pc, &pi),
	    NGVPC_DHCP_RESERVED);
	CHECK_V(ngvpc_classify_port(samples[2], lens[2], &pc, &pi),
	    NGVPC_ARP_ANSWER);
	CHECK_V(ngvpc_classify_port(samples[3], lens[3], &pc, &pi),
	    NGVPC_ARP_SELF);
	CHECK_V(ngvpc_classify_vpcside(samples[4], lens[4], 0, pc.ip, &pi),
	    NGVPC_VPC_ARP_ANSWER);
	CHECK_V(ngvpc_vxlan_parse(samples[5], lens[5], &vni, &off), 0);
	CHECK_V(ngvpc_inner_check(samples[5] + off, lens[5] - off, &src,
	    &dst, &tl), NGVPC_PASS_IPV4);
	CHECK_V(ngvpc_tag_check(samples[6], lens[6], KSOCK_ID, &sin), 0);
}

/*
 * The kernel pulls up only the headers (NGVPC_PORT_HDR_MAX bytes) of a
 * frame that may be far longer.  ngvpc_classify_port_hdr() on those
 * bytes, told the whole length, decides as ngvpc_classify_port() on
 * the whole frame; given fewer bytes than that, it decides as if the
 * frame ended there.  Each buffer is exactly as long as the bytes it
 * holds, so the sanitizer build catches any read past them.
 */
static void
ut_port_hdr_split(void)
{
	struct ngvpc_portcfg pc = portcfg();
	struct ngvpc_portinfo pw, ph;
	static uint8_t fr[4][1500];
	size_t lens[4], s, len, cap, full, step;
	uint8_t *b;
	int vw, vh;

	/* IPv4 of 1400 bytes, IHL 5. */
	(void)mk_ipv4(fr[0], ip("10.20.1.11"), ip("10.20.2.5"));
	be16enc(fr[0] + 16, 1400);
	lens[0] = 14 + 1400;
	/* IPv4 with a 60-byte header, 1000 bytes. */
	(void)mk_ipv4(fr[1], ip("10.20.1.11"), ip("10.20.2.5"));
	fr[1][14] = 0x4f;
	be16enc(fr[1] + 16, 1000);
	lens[1] = 14 + 1000;
	/* The DHCP shape behind a 60-byte header: the ports at 74..77. */
	(void)mk_udp(fr[2], BCAST_MAC, BOUND_MAC, 0, ip("255.255.255.255"),
	    1, 2);
	fr[2][14] = 0x4f;
	be16enc(fr[2] + 16, 600);
	be16enc(fr[2] + 14 + 60, 68);
	be16enc(fr[2] + 14 + 62, 67);
	lens[2] = 14 + 600;
	/* An ARP request, padded to 60. */
	(void)mk_arp_req(fr[3], BCAST_MAC, ip("10.20.1.11"), ip("10.20.1.1"));
	lens[3] = 60;

	CHECK_V(ngvpc_classify_port(fr[0], lens[0], &pc, &pw),
	    NGVPC_PASS_IPV4);
	CHECK_V(ngvpc_classify_port(fr[1], lens[1], &pc, &pw),
	    NGVPC_PASS_IPV4);
	CHECK_V(ngvpc_classify_port(fr[2], lens[2], &pc, &pw),
	    NGVPC_DHCP_RESERVED);
	CHECK_V(ngvpc_classify_port(fr[3], lens[3], &pc, &pw),
	    NGVPC_ARP_ANSWER);
	CHECK(NGVPC_PORT_HDR_MAX == 14 + 60 + 4);

	for (s = 0; s < nitems(lens); s++) {
		full = lens[s];
		for (len = 0; len <= full; len++) {
			cap = MIN(len, NGVPC_PORT_HDR_MAX);
			b = malloc(cap != 0 ? cap : 1);
			if (b == NULL)
				abort();
			memcpy(b, fr[s], cap);
			vw = ngvpc_classify_port(fr[s], len, &pc, &pw);
			vh = ngvpc_classify_port_hdr(b, cap, len, &pc, &ph);
			CHECK_V(vh, vw);
			CHECK(memcmp(&pw, &ph, sizeof(pw)) == 0);
			free(b);
			/* Short of the headers: as if the frame ended. */
			step = len > 100 ? 7 : 1;
			for (cap = 0; cap < MIN(len, NGVPC_PORT_HDR_MAX);
			    cap += step) {
				b = malloc(cap != 0 ? cap : 1);
				if (b == NULL)
					abort();
				memcpy(b, fr[s], cap);
				vw = ngvpc_classify_port(fr[s], cap, &pc, &pw);
				vh = ngvpc_classify_port_hdr(b, cap, len, &pc,
				    &ph);
				CHECK_V(vh, vw);
				free(b);
			}
		}
	}
}

/*
 * The overlay paths pull up only the inner frame's headers
 * (NGVPC_INNER_HDR_MAX bytes: Ethernet and the fixed IPv4 header).
 * ngvpc_inner_check_hdr() on those bytes, told the whole length,
 * decides and fills as ngvpc_inner_check() on the whole frame; given
 * fewer, as if the frame ended there.  Exact-size buffers, as above.
 */
static void
ut_inner_hdr_split(void)
{
	static uint8_t fr[5][1500];
	uint32_t sw, dw, sh, dh;
	uint16_t tw, th;
	size_t lens[5], s, len, cap, full, step;
	uint8_t *b;
	int vw, vh;

	/* IPv4 of 1390 bytes, IHL 5. */
	(void)mk_ipv4(fr[0], ip("10.20.2.5"), ip("10.20.1.11"));
	be16enc(fr[0] + 16, 1390);
	lens[0] = 14 + 1390;
	/* IPv4 with a 60-byte header, 700 bytes, padded by 40. */
	(void)mk_ipv4(fr[1], ip("10.20.2.5"), ip("10.20.1.11"));
	fr[1][14] = 0x4f;
	be16enc(fr[1] + 16, 700);
	lens[1] = 14 + 740;
	/* Total length beyond the frame: malformed only when whole. */
	(void)mk_ipv4(fr[2], ip("10.20.2.5"), ip("10.20.1.11"));
	be16enc(fr[2] + 16, 1000);
	lens[2] = 14 + 999;
	/* IPv6: an inner ethertype. */
	lens[3] = mk_eth(fr[3], GW_MAC, OTHER_MAC, ETHERTYPE_IPV6_) + 100;
	/* Version 6 in an IPv4 frame. */
	(void)mk_ipv4(fr[4], ip("10.20.2.5"), ip("10.20.1.11"));
	fr[4][14] = 0x65;
	lens[4] = 14 + 28;

	CHECK_V(ngvpc_inner_check(fr[0], lens[0], &sw, &dw, &tw),
	    NGVPC_PASS_IPV4);
	CHECK_V(ngvpc_inner_check(fr[1], lens[1], &sw, &dw, &tw),
	    NGVPC_PASS_IPV4);
	CHECK_V(ngvpc_inner_check(fr[2], lens[2], &sw, &dw, &tw),
	    NGVPC_DROP_INNER_MALFORMED);
	CHECK_V(ngvpc_inner_check(fr[3], lens[3], &sw, &dw, &tw),
	    NGVPC_DROP_INNER_ETHERTYPE);
	CHECK_V(ngvpc_inner_check(fr[4], lens[4], &sw, &dw, &tw),
	    NGVPC_DROP_INNER_MALFORMED);
	CHECK(NGVPC_INNER_HDR_MAX == 14 + 20);

	for (s = 0; s < nitems(lens); s++) {
		full = lens[s];
		for (len = 0; len <= full; len++) {
			cap = MIN(len, NGVPC_INNER_HDR_MAX);
			b = malloc(cap != 0 ? cap : 1);
			if (b == NULL)
				abort();
			memcpy(b, fr[s], cap);
			sw = dw = sh = dh = 0xdeadbeef;
			tw = th = 0xbeef;
			vw = ngvpc_inner_check(fr[s], len, &sw, &dw, &tw);
			vh = ngvpc_inner_check_hdr(b, cap, len, &sh, &dh, &th);
			CHECK_V(vh, vw);
			if (vw == NGVPC_PASS_IPV4)
				CHECK(sw == sh && dw == dh && tw == th);
			free(b);
			/* Short of the headers: as if the frame ended. */
			step = len > 100 ? 7 : 1;
			for (cap = 0; cap < MIN(len, NGVPC_INNER_HDR_MAX);
			    cap += step) {
				b = malloc(cap != 0 ? cap : 1);
				if (b == NULL)
					abort();
				memcpy(b, fr[s], cap);
				vw = ngvpc_inner_check(fr[s], cap, &sw, &dw,
				    &tw);
				vh = ngvpc_inner_check_hdr(b, cap, len, &sh,
				    &dh, &th);
				CHECK_V(vh, vw);
				free(b);
			}
			/* More than the headers: the same verdict. */
			if (len > NGVPC_INNER_HDR_MAX) {
				vh = ngvpc_inner_check_hdr(fr[s],
				    NGVPC_INNER_HDR_MAX + 1, len, &sh, &dh,
				    &th);
				CHECK_V(vh, ngvpc_inner_check(fr[s], len, &sw,
				    &dw, &tw));
			}
		}
	}
}

/*
 * Drop verdicts are their counter's index (Tasks 4 and 5 count them
 * directly); action verdicts are never counter indices.
 */
static void
ut_verdict_counters(void)
{
	static const int actions[] = { NGVPC_PASS_IPV4, NGVPC_ARP_ANSWER,
	    NGVPC_VPC_ARP_ANSWER, NGVPC_OVL_ARP_ANSWER };
	size_t i;

	/* Port counters. */
	CHECK_V(NGVPC_DROP_SPOOF_SRC_MAC, NG_VPC_PC_spoof_src_mac);
	CHECK_V(NGVPC_DROP_SPOOF_ARP_SHA, NG_VPC_PC_spoof_arp_sha);
	CHECK_V(NGVPC_DROP_SPOOF_ARP_SPA, NG_VPC_PC_spoof_arp_spa);
	CHECK_V(NGVPC_DROP_SPOOF_IP_SRC, NG_VPC_PC_spoof_ip_src);
	CHECK_V(NGVPC_DROP_ETHERTYPE, NG_VPC_PC_ethertype);
	CHECK_V(NGVPC_DROP_IPV4_NOT_TO_GW_MAC, NG_VPC_PC_ipv4_not_to_gw_mac);
	CHECK_V(NGVPC_DROP_ARP_DROPPED, NG_VPC_PC_arp_dropped);
	CHECK_V(NGVPC_DROP_IPV4_MALFORMED, NG_VPC_PC_ipv4_malformed);
	CHECK_V(NGVPC_ARP_SELF, NG_VPC_PC_arp_self_unanswered);
	CHECK_V(NGVPC_DHCP_RESERVED, NG_VPC_PC_dhcp_reserved);
	CHECK_V(NGVPC_DROP_VPC_ARP_UNANSWERED, NG_VPC_PC_vpc_arp_unanswered);
	CHECK_V(NGVPC_DROP_VPC_ETHERTYPE, NG_VPC_PC_vpc_ethertype);
	CHECK_V(NGVPC_DROP_VPC_ARP_DROPPED, NG_VPC_PC_vpc_arp_dropped);
	CHECK_V(NGVPC_VPC_ARP_SELF, NG_VPC_PC_vpc_arp_self_unanswered);
	CHECK(NGVPC_V_IS_PC(NGVPC_DROP_SPOOF_SRC_MAC));
	CHECK(NGVPC_V_IS_PC(NGVPC_VPC_ARP_SELF));

	/* VPC counters. */
	CHECK_V(NGVPC_V_VC(NGVPC_OVL_ARP_SELF),
	    NG_VPC_VC_vpc_arp_self_unanswered);
	CHECK_V(NGVPC_V_VC(NGVPC_DROP_OVL_ETHERTYPE), NG_VPC_VC_vpc_ethertype);
	CHECK_V(NGVPC_V_VC(NGVPC_DROP_OVL_ARP_DROPPED),
	    NG_VPC_VC_vpc_arp_dropped);
	CHECK_V(NGVPC_V_VC(NGVPC_DROP_INNER_ETHERTYPE),
	    NG_VPC_VC_inner_ethertype);
	CHECK_V(NGVPC_V_VC(NGVPC_DROP_INNER_MALFORMED),
	    NG_VPC_VC_inner_malformed);
	CHECK(NGVPC_V_IS_VC(NGVPC_DROP_OVL_ETHERTYPE));
	CHECK(!NGVPC_V_IS_PC(NGVPC_DROP_OVL_ETHERTYPE));

	/* Actions. */
	for (i = 0; i < nitems(actions); i++) {
		CHECK(NGVPC_V_IS_ACTION(actions[i]));
		CHECK(!NGVPC_V_IS_PC(actions[i]));
		CHECK(!NGVPC_V_IS_VC(actions[i]));
	}
	CHECK(!NGVPC_V_IS_ACTION(NGVPC_ARP_SELF));
	CHECK(!NGVPC_V_IS_ACTION(NGVPC_OVL_ARP_SELF));
}

static const struct {
	const char	*name;
	void		(*fn)(void);
} tests[] = {
#define	T(n)	{ #n, n }
	T(ut_port_spoof_src_mac),
	T(ut_port_spoof_arp_sha),
	T(ut_port_spoof_arp_spa),
	T(ut_port_spoof_ip_src),
	T(ut_port_ethertype_ipv6),
	T(ut_port_ethertype_vlan),
	T(ut_port_ipv4_not_to_gw_mac),
	T(ut_port_dhcp_reserved),
	T(ut_port_ipv4_malformed),
	T(ut_arp_answer_any_target),
	T(ut_arp_self_gratuitous),
	T(ut_arp_self_probe),
	T(ut_arp_reply_from_guest_dropped),
	T(ut_arp_unicast_to_gw_accepted),
	T(ut_arp_reply_format),
	T(ut_vpcside_eif_arp_bound_only),
	T(ut_vpcside_eif_self_gratuitous),
	T(ut_vpcside_eif_self_probe),
	T(ut_vpcside_ovl_self_gratuitous),
	T(ut_vpcside_ovl_self_probe),
	T(ut_vpcside_ovl_arp_any),
	T(ut_vpcside_ethertype),
	T(ut_vxlan_parse_ok),
	T(ut_vxlan_no_iflag),
	T(ut_vxlan_short),
	T(ut_vxlan_reserved_ignored),
	T(ut_vxlan_roundtrip),
	T(ut_inner_ok_and_ethertype),
	T(ut_inner_bad_version),
	T(ut_inner_bad_ihl),
	T(ut_inner_totlen_gt_frame),
	T(ut_tag_short),
	T(ut_tag_family),
	T(ut_tag_salen),
	T(ut_tag_foreign_id),
	T(ut_tag_ok),
	T(ut_truncations),
	T(ut_port_hdr_split),
	T(ut_inner_hdr_split),
	T(ut_verdict_counters),
#undef T
};

int
main(int argc, char **argv)
{
	size_t i;
	int before, ran, failed;

	ran = failed = 0;
	for (i = 0; i < nitems(tests); i++) {
		if (argc > 1 && strcmp(argv[1], tests[i].name) != 0)
			continue;
		before = failures;
		tests[i].fn();
		ran++;
		if (failures != before)
			failed++;
		printf("%s %s\n", failures != before ? "FAIL" : "ok  ",
		    tests[i].name);
	}
	if (ran == 0) {
		fprintf(stderr, "vpc_unit: no test named %s\n", argv[1]);
		return (2);
	}
	printf("vpc_unit: %d tests, %d failed, %d checks failed\n", ran,
	    failed, failures);
	return (failed != 0 ? 1 : 0);
}
