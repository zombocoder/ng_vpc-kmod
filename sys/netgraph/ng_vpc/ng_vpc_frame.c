/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 zombocoder <zombocoder@gmail.com>
 *
 * ng_vpc - pure frame code, built into the module and into the userland
 * unit and fuzz tests (tests/vpc_unit.c, tests/vpc_fuzz.c).
 *
 * Rules: every read is bounds-checked against len first; multi-byte
 * fields are read with be16dec()/be32dec(), except IPv4 addresses,
 * which are copied as they are (network order, as in the control ABI)
 * with memcpy(), so nothing depends on alignment; nothing allocates;
 * only the includes differ between kernel and userland.  See
 * ng_vpc_frame.h for the interface and spec section 6 for the rules.
 */

#ifdef _KERNEL
#include <sys/param.h>
#include <sys/systm.h>
#else
#include <sys/types.h>
#include <string.h>
#endif
#include <sys/endian.h>
#include <sys/errno.h>
#include <sys/socket.h>

#include <netinet/in.h>

#include <netgraph/ng_vpc/ng_vpc_frame.h>

/* Ethernet. */
#define	ETH_DST		0
#define	ETH_SRC		6
#define	ETH_TYPE	12
#define	ETYPE_IPV4	0x0800
#define	ETYPE_ARP	0x0806

/* ARP for Ethernet/IPv4, offsets from the start of the frame. */
#define	ARP_HTYPE	(NGVPC_ETHER_HDR_LEN + 0)
#define	ARP_PTYPE	(NGVPC_ETHER_HDR_LEN + 2)
#define	ARP_HLEN	(NGVPC_ETHER_HDR_LEN + 4)
#define	ARP_PLEN	(NGVPC_ETHER_HDR_LEN + 5)
#define	ARP_OP		(NGVPC_ETHER_HDR_LEN + 6)
#define	ARP_SHA		(NGVPC_ETHER_HDR_LEN + 8)
#define	ARP_SPA		(NGVPC_ETHER_HDR_LEN + 14)
#define	ARP_THA		(NGVPC_ETHER_HDR_LEN + 18)
#define	ARP_TPA		(NGVPC_ETHER_HDR_LEN + 24)
#define	ARP_HRD_ETHER	1
#define	ARP_OP_REQUEST	1
#define	ARP_OP_REPLY	2

/* IPv4, offsets from the start of the frame. */
#define	IP_VHL		(NGVPC_ETHER_HDR_LEN + 0)
#define	IP_LEN		(NGVPC_ETHER_HDR_LEN + 2)
#define	IP_OFF		(NGVPC_ETHER_HDR_LEN + 6)
#define	IP_PROTO	(NGVPC_ETHER_HDR_LEN + 9)
#define	IP_SRC		(NGVPC_ETHER_HDR_LEN + 12)
#define	IP_DST		(NGVPC_ETHER_HDR_LEN + 16)
#define	IP_MINHDR	20
#define	IP_MINFRAME	(NGVPC_ETHER_HDR_LEN + IP_MINHDR)	/* 34 */
_Static_assert(IP_MINFRAME == NGVPC_INNER_HDR_MAX,
    "the inner check reads exactly the headers it is given");
#define	IP_FRAGOFF	0x1fff
#define	IP_PROTO_UDP	17
#define	IP_OFF_DF	0x4000

/* The reserved DHCP shape (spec section 6.2). */
#define	DHCP_CLIENT	68
#define	DHCP_SERVER	67

/* VXLAN (RFC 7348). */
#define	VXLAN_FLAG_I	0x08

static const uint8_t bcast_mac[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

/* An IPv4 address, kept in network order; p must have 4 readable bytes. */
static uint32_t
ip_get(const uint8_t *p)
{
	uint32_t a;

	memcpy(&a, p, sizeof(a));
	return (a);
}

/* Is this a complete Ethernet/IPv4 ARP packet? */
static int
arp_wellformed(const uint8_t *f, size_t len)
{

	return (len >= NGVPC_ARP_FRAME_LEN &&
	    be16dec(f + ARP_HTYPE) == ARP_HRD_ETHER &&
	    be16dec(f + ARP_PTYPE) == ETYPE_IPV4 &&
	    f[ARP_HLEN] == 6 && f[ARP_PLEN] == 4);
}

/* f is a well-formed ARP frame. */
static void
arp_info(const uint8_t *f, struct ngvpc_portinfo *out)
{

	memcpy(out->sha, f + ARP_SHA, 6);
	out->spa = ip_get(f + ARP_SPA);
	out->tpa = ip_get(f + ARP_TPA);
}

/*
 * A sane IPv4 header: version 4, IHL >= 5, and IHL <= total length <=
 * what the frame holds after Ethernet (padding may follow).  f holds
 * caplen bytes of a frame len bytes long (caplen <= len); only the
 * first IP_MINFRAME are read.  Returns the header length in bytes, or 0.
 */
static size_t
ipv4_header(const uint8_t *f, size_t caplen, size_t len, uint16_t *totlen)
{
	size_t hl, tl;

	if (caplen < IP_MINFRAME)
		return (0);
	if ((f[IP_VHL] >> 4) != 4)
		return (0);
	hl = (size_t)(f[IP_VHL] & 0x0f) * 4;
	if (hl < IP_MINHDR)
		return (0);
	tl = be16dec(f + IP_LEN);
	if (tl < hl || tl > len - NGVPC_ETHER_HDR_LEN)
		return (0);
	*totlen = (uint16_t)tl;
	return (hl);
}

/*
 * The reserved DHCP shape: 0.0.0.0 -> 255.255.255.255, UDP 68 -> 67, in
 * a datagram at fragment offset 0 that holds the UDP ports.  The header
 * is sane (ipv4_header()); hl and tl are its lengths, and f holds
 * caplen bytes, which reach the UDP ports whenever tl does (the
 * caller's caplen rule).
 */
static int
is_dhcp_shape(const uint8_t *f, size_t caplen, size_t hl, size_t tl)
{
	const uint8_t *udp;

	if (ip_get(f + IP_SRC) != 0 || ip_get(f + IP_DST) != 0xffffffffU)
		return (0);
	if (f[IP_PROTO] != IP_PROTO_UDP ||
	    (be16dec(f + IP_OFF) & IP_FRAGOFF) != 0)
		return (0);
	if (tl < hl + 4 || caplen < NGVPC_ETHER_HDR_LEN + hl + 4)
		return (0);
	udp = f + NGVPC_ETHER_HDR_LEN + hl;
	return (be16dec(udp) == DHCP_CLIENT &&
	    be16dec(udp + 2) == DHCP_SERVER);
}

enum ngvpc_verdict
ngvpc_classify_port(const uint8_t *f, size_t len,
    const struct ngvpc_portcfg *pc, struct ngvpc_portinfo *out)
{

	return (ngvpc_classify_port_hdr(f, len, len, pc, out));
}

/*
 * Reads are bounded by caplen.  A caller that passes fewer bytes than
 * the headers it has gets the verdict for a frame that ends there
 * (len := caplen), so nothing ever depends on bytes it was not given.
 * With caplen >= MIN(len, NGVPC_PORT_HDR_MAX) every read below is
 * within caplen: Ethernet 14, ARP 42, IPv4 34, and the UDP ports at
 * most 14 + 60 + 4 and within the total length.
 */
enum ngvpc_verdict
ngvpc_classify_port_hdr(const uint8_t *f, size_t caplen, size_t len,
    const struct ngvpc_portcfg *pc, struct ngvpc_portinfo *out)
{
	size_t hl;

	memset(out, 0, sizeof(*out));
	if (caplen > len)
		caplen = len;
	if (caplen < len && caplen < NGVPC_PORT_HDR_MAX)
		len = caplen;
	if (caplen < NGVPC_ETHER_HDR_LEN)
		return (NGVPC_DROP_ETHERTYPE);
	memcpy(out->dmac, f + ETH_DST, 6);
	out->ethertype = be16dec(f + ETH_TYPE);

	/* The binding check comes first, on every frame. */
	if (memcmp(f + ETH_SRC, pc->mac, 6) != 0)
		return (NGVPC_DROP_SPOOF_SRC_MAC);

	switch (out->ethertype) {
	case ETYPE_ARP:
		if (!arp_wellformed(f, caplen))
			return (NGVPC_DROP_ARP_DROPPED);
		arp_info(f, out);
		if (memcmp(out->sha, pc->mac, 6) != 0)
			return (NGVPC_DROP_SPOOF_ARP_SHA);
		if (out->spa != pc->ip && out->spa != 0)
			return (NGVPC_DROP_SPOOF_ARP_SPA);
		/* Only requests, broadcast or unicast to the gateway. */
		if (be16dec(f + ARP_OP) != ARP_OP_REQUEST)
			return (NGVPC_DROP_ARP_DROPPED);
		if (memcmp(f + ETH_DST, bcast_mac, 6) != 0 &&
		    memcmp(f + ETH_DST, pc->gw_mac, 6) != 0)
			return (NGVPC_DROP_ARP_DROPPED);
		/*
		 * Gratuitous ARP or an RFC 5227 probe for the guest's own
		 * address, or any request whose target is the sender's own
		 * address (spa = tpa = 0.0.0.0 too): never answered.
		 */
		if (out->tpa == pc->ip || out->tpa == out->spa)
			return (NGVPC_ARP_SELF);
		return (NGVPC_ARP_ANSWER);

	case ETYPE_IPV4:
		hl = ipv4_header(f, caplen, len, &out->totlen);
		if (hl == 0)
			return (NGVPC_DROP_IPV4_MALFORMED);
		out->src = ip_get(f + IP_SRC);
		out->dst = ip_get(f + IP_DST);
		if (is_dhcp_shape(f, caplen, hl, out->totlen))
			return (NGVPC_DHCP_RESERVED);
		if (out->src != pc->ip)
			return (NGVPC_DROP_SPOOF_IP_SRC);
		if (memcmp(f + ETH_DST, pc->gw_mac, 6) != 0)
			return (NGVPC_DROP_IPV4_NOT_TO_GW_MAC);
		return (NGVPC_PASS_IPV4);

	default:
		/* IPv6, VLAN tags and everything else. */
		return (NGVPC_DROP_ETHERTYPE);
	}
}

size_t
ngvpc_build_arp_reply(uint8_t *out60, const uint8_t req_sha[6],
    uint32_t req_spa, uint32_t tpa, const uint8_t reply_mac[6],
    const uint8_t dst_mac[6])
{

	memcpy(out60 + ETH_DST, dst_mac, 6);
	memcpy(out60 + ETH_SRC, reply_mac, 6);
	be16enc(out60 + ETH_TYPE, ETYPE_ARP);
	be16enc(out60 + ARP_HTYPE, ARP_HRD_ETHER);
	be16enc(out60 + ARP_PTYPE, ETYPE_IPV4);
	out60[ARP_HLEN] = 6;
	out60[ARP_PLEN] = 4;
	be16enc(out60 + ARP_OP, ARP_OP_REPLY);
	memcpy(out60 + ARP_SHA, reply_mac, 6);
	memcpy(out60 + ARP_SPA, &tpa, 4);	/* the address asked for */
	memcpy(out60 + ARP_THA, req_sha, 6);
	memcpy(out60 + ARP_TPA, &req_spa, 4);
	memset(out60 + NGVPC_ARP_FRAME_LEN, 0,
	    NGVPC_ARP_REPLY_LEN - NGVPC_ARP_FRAME_LEN);
	return (NGVPC_ARP_REPLY_LEN);
}

enum ngvpc_verdict
ngvpc_classify_vpcside(const uint8_t *f, size_t len, int is_ovl,
    uint32_t bound_ip, struct ngvpc_portinfo *out)
{

	memset(out, 0, sizeof(*out));
	if (len < NGVPC_ETHER_HDR_LEN)
		return (is_ovl ? NGVPC_DROP_OVL_ETHERTYPE :
		    NGVPC_DROP_VPC_ETHERTYPE);
	memcpy(out->dmac, f + ETH_DST, 6);
	out->ethertype = be16dec(f + ETH_TYPE);

	switch (out->ethertype) {
	case ETYPE_IPV4:
		return (NGVPC_PASS_IPV4);

	case ETYPE_ARP:
		/* No ARP crosses ng_vpc: requests are answered or dropped. */
		if (!arp_wellformed(f, len) ||
		    be16dec(f + ARP_OP) != ARP_OP_REQUEST)
			return (is_ovl ? NGVPC_DROP_OVL_ARP_DROPPED :
			    NGVPC_DROP_VPC_ARP_DROPPED);
		arp_info(f, out);
		/* The router's own gratuitous ARP or probe (spec section 2). */
		if (is_ovl) {
			if (out->tpa == out->spa || out->spa == 0)
				return (NGVPC_OVL_ARP_SELF);
			return (NGVPC_OVL_ARP_ANSWER);
		}
		if (out->tpa == out->spa ||
		    (out->spa == 0 && out->tpa != bound_ip))
			return (NGVPC_VPC_ARP_SELF);
		if (out->tpa == bound_ip)
			return (NGVPC_VPC_ARP_ANSWER);
		return (NGVPC_DROP_VPC_ARP_UNANSWERED);

	default:
		return (is_ovl ? NGVPC_DROP_OVL_ETHERTYPE :
		    NGVPC_DROP_VPC_ETHERTYPE);
	}
}

int
ngvpc_vxlan_parse(const uint8_t *f, size_t len, uint32_t *vni,
    size_t *inner_off)
{

	if (len < NGVPC_VXLAN_HDR_LEN)
		return (NGVPC_E_SHORT);
	/* Only the I flag matters; reserved bits are ignored on receive. */
	if ((f[0] & VXLAN_FLAG_I) == 0)
		return (NGVPC_E_NOTVXLAN);
	*vni = be32dec(f + 4) >> 8;
	*inner_off = NGVPC_VXLAN_HDR_LEN;
	return (0);
}

void
ngvpc_vxlan_build(uint8_t hdr8[8], uint32_t vni)
{

	hdr8[0] = VXLAN_FLAG_I;
	hdr8[1] = 0;
	hdr8[2] = 0;
	hdr8[3] = 0;
	be32enc(hdr8 + 4, (vni & NG_VPC_VNI_MAX) << 8);
}

int
ngvpc_outer_build(uint8_t *hdr, size_t hdrlen, uint32_t src, uint32_t dst,
    uint16_t payload_len, uint8_t ttl)
{
	uint8_t *uh;

	if (hdrlen < NGVPC_OUTER_HDR_LEN ||
	    NGVPC_OUTER_HDR_LEN + (uint32_t)payload_len > 0xffff)
		return (EINVAL);
	hdr[0] = 0x45;				/* version 4, IHL 5 */
	hdr[1] = 0;				/* TOS */
	be16enc(hdr + 2, NGVPC_OUTER_HDR_LEN + payload_len);
	be16enc(hdr + 4, 0);			/* id: ip_output() */
	be16enc(hdr + 6, IP_OFF_DF);
	hdr[8] = ttl;
	hdr[9] = IP_PROTO_UDP;
	be16enc(hdr + 10, 0);			/* checksum: ip_output() */
	memcpy(hdr + 12, &src, 4);
	memcpy(hdr + 16, &dst, 4);
	uh = hdr + 20;
	be16enc(uh, NG_VPC_VXLAN_PORT);
	be16enc(uh + 2, NG_VPC_VXLAN_PORT);
	be16enc(uh + 4, 8 + payload_len);
	be16enc(uh + 6, 0);			/* no UDP checksum */
	return (0);
}

enum ngvpc_verdict
ngvpc_inner_check(const uint8_t *f, size_t len, uint32_t *src,
    uint32_t *dst, uint16_t *totlen)
{

	return (ngvpc_inner_check_hdr(f, len, len, src, dst, totlen));
}

/*
 * As ngvpc_classify_port_hdr(): fewer bytes than the headers decide as
 * a frame that ends there.  With caplen >= MIN(len, NGVPC_INNER_HDR_MAX)
 * every read is within caplen: the ethertype at 12, and ipv4_header()
 * reads only the first IP_MINFRAME (= NGVPC_INNER_HDR_MAX) bytes.
 */
enum ngvpc_verdict
ngvpc_inner_check_hdr(const uint8_t *f, size_t caplen, size_t len,
    uint32_t *src, uint32_t *dst, uint16_t *totlen)
{

	if (caplen > len)
		caplen = len;
	if (caplen < len && caplen < NGVPC_INNER_HDR_MAX)
		len = caplen;
	if (caplen < NGVPC_ETHER_HDR_LEN ||
	    be16dec(f + ETH_TYPE) != ETYPE_IPV4)
		return (NGVPC_DROP_INNER_ETHERTYPE);
	if (ipv4_header(f, caplen, len, totlen) == 0)
		return (NGVPC_DROP_INNER_MALFORMED);
	*src = ip_get(f + IP_SRC);
	*dst = ip_get(f + IP_DST);
	return (NGVPC_PASS_IPV4);
}
