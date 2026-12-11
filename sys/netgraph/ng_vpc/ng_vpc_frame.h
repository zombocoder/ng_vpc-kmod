/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 zombocoder <zombocoder@gmail.com>
 *
 * ng_vpc - pure frame code: port and VPC-side classifiers, the ARP
 * reply builder, VXLAN parse and build, inner IPv4 check and the outer
 * IPv4/UDP header builder.
 *
 * Everything here works on one contiguous buffer and its length, reads
 * nothing it has not bounds-checked, allocates nothing and keeps no
 * state, so the same source builds into the module and into the
 * userland unit and fuzz tests.  The callers make the bytes contiguous
 * (m_pullup) first.
 *
 * Byte order: every IPv4 address passed in or out is in network byte
 * order, as in the control ABI (ng_vpc.h), so it compares directly
 * against configuration.  Every other multi-byte value (VNI, total
 * length) is in host order.
 */

#ifndef _NETGRAPH_NG_VPC_FRAME_H_
#define _NETGRAPH_NG_VPC_FRAME_H_

#include <netgraph/ng_vpc/ng_vpc.h>

#define	NGVPC_ETHER_HDR_LEN	14
#define	NGVPC_ARP_FRAME_LEN	(NGVPC_ETHER_HDR_LEN + 28)	/* 42 */
#define	NGVPC_ARP_REPLY_LEN	60		/* padded to the minimum */
#define	NGVPC_VXLAN_HDR_LEN	8
#define	NGVPC_OUTER_HDR_LEN	28		/* IPv4 (IHL 5) + UDP */

/*
 * Verdicts come in two kinds.
 *
 * Drops: the frame is dropped, and the verdict is the index of the
 * counter that counts it, so the caller counts it directly:
 *
 *   NGVPC_V_IS_PC(v)  v is an index into the port counters
 *                     (enum ng_vpc_port_counter);
 *   NGVPC_V_IS_VC(v)  NGVPC_V_VC(v) is an index into the VPC counters
 *                     (enum ng_vpc_vpc_counter).
 *
 * Every NGVPC_DROP_* is one, and so are NGVPC_ARP_SELF,
 * NGVPC_VPC_ARP_SELF, NGVPC_OVL_ARP_SELF (never answered, spec section 2)
 * and NGVPC_DHCP_RESERVED (dropped in P3b).
 *
 * Actions (NGVPC_V_IS_ACTION(v)): the caller acts and then counts what
 * happened.  They are never counter indices, so a generic "count every
 * PC/VC verdict" cannot count an answer before it is sent.
 *   NGVPC_PASS_IPV4       forward; no counter of its own;
 *   NGVPC_ARP_ANSWER      answer out port-; then arp_answered (or
 *                         arp_ratelimited, or nomem);
 *   NGVPC_VPC_ARP_ANSWER  answer out eif-; then port vpc_arp_answered;
 *   NGVPC_OVL_ARP_ANSWER  answer out ovl-; then VPC vpc_arp_answered.
 */
#define	NGVPC_V_VC_BASE		0x100
#define	NGVPC_V_ACT_BASE	0x200

enum ngvpc_verdict {
	/* Port counters: the guest side, spec section 6.2. */
	NGVPC_DROP_SPOOF_SRC_MAC	= NG_VPC_PC_spoof_src_mac,
	NGVPC_DROP_SPOOF_ARP_SHA	= NG_VPC_PC_spoof_arp_sha,
	NGVPC_DROP_SPOOF_ARP_SPA	= NG_VPC_PC_spoof_arp_spa,
	NGVPC_DROP_SPOOF_IP_SRC		= NG_VPC_PC_spoof_ip_src,
	NGVPC_DROP_ETHERTYPE		= NG_VPC_PC_ethertype,
	NGVPC_DROP_IPV4_NOT_TO_GW_MAC	= NG_VPC_PC_ipv4_not_to_gw_mac,
	NGVPC_DROP_ARP_DROPPED		= NG_VPC_PC_arp_dropped,
	NGVPC_DROP_IPV4_MALFORMED	= NG_VPC_PC_ipv4_malformed,
	NGVPC_ARP_SELF			= NG_VPC_PC_arp_self_unanswered,
	NGVPC_DHCP_RESERVED		= NG_VPC_PC_dhcp_reserved,

	/* Port counters: the VPC side of a port (eif-), section 6.4. */
	NGVPC_DROP_VPC_ARP_UNANSWERED	= NG_VPC_PC_vpc_arp_unanswered,
	NGVPC_DROP_VPC_ETHERTYPE	= NG_VPC_PC_vpc_ethertype,
	NGVPC_DROP_VPC_ARP_DROPPED	= NG_VPC_PC_vpc_arp_dropped,
	NGVPC_VPC_ARP_SELF		= NG_VPC_PC_vpc_arp_self_unanswered,

	/* VPC counters: ovl- (section 6.4) and inner frames (6.1, 6.3). */
	NGVPC_OVL_ARP_SELF		=
	    NGVPC_V_VC_BASE + NG_VPC_VC_vpc_arp_self_unanswered,
	NGVPC_DROP_OVL_ETHERTYPE	=
	    NGVPC_V_VC_BASE + NG_VPC_VC_vpc_ethertype,
	NGVPC_DROP_OVL_ARP_DROPPED	=
	    NGVPC_V_VC_BASE + NG_VPC_VC_vpc_arp_dropped,
	NGVPC_DROP_INNER_ETHERTYPE	=
	    NGVPC_V_VC_BASE + NG_VPC_VC_inner_ethertype,
	NGVPC_DROP_INNER_MALFORMED	=
	    NGVPC_V_VC_BASE + NG_VPC_VC_inner_malformed,

	/* Actions: never counter indices.  New ones go above the end. */
	NGVPC_PASS_IPV4			= NGVPC_V_ACT_BASE,
	NGVPC_ARP_ANSWER,
	NGVPC_VPC_ARP_ANSWER,
	NGVPC_OVL_ARP_ANSWER,
	NGVPC_V_ACT_END			/* marker: not a verdict */
};

#define	NGVPC_V_IS_PC(v)	((unsigned int)(v) < NG_VPC_PC_COUNT)
#define	NGVPC_V_IS_VC(v)						\
	((unsigned int)(v) >= NGVPC_V_VC_BASE &&			\
	 (unsigned int)(v) < NGVPC_V_VC_BASE + NG_VPC_VC_COUNT)
#define	NGVPC_V_VC(v)		((unsigned int)(v) - NGVPC_V_VC_BASE)
#define	NGVPC_V_IS_ACTION(v)						\
	((unsigned int)(v) >= NGVPC_V_ACT_BASE &&			\
	 (unsigned int)(v) < NGVPC_V_ACT_END)

_Static_assert(NG_VPC_PC_COUNT <= NGVPC_V_VC_BASE,
    "port counters overlap the VPC verdict range");
_Static_assert(NGVPC_V_VC_BASE + NG_VPC_VC_COUNT <= NGVPC_V_ACT_BASE,
    "VPC counters overlap the action verdict range");
/*
 * The action range is [NGVPC_V_ACT_BASE, NGVPC_V_ACT_END): an action
 * added before the marker is inside it by construction.  These pin the
 * four that exist, so the range cannot shrink past one of them.
 */
_Static_assert(NGVPC_V_IS_ACTION(NGVPC_PASS_IPV4) &&
    NGVPC_V_IS_ACTION(NGVPC_ARP_ANSWER) &&
    NGVPC_V_IS_ACTION(NGVPC_VPC_ARP_ANSWER) &&
    NGVPC_V_IS_ACTION(NGVPC_OVL_ARP_ANSWER),
    "every action verdict is NGVPC_V_IS_ACTION");
_Static_assert(!NGVPC_V_IS_ACTION(NGVPC_V_ACT_END) &&
    !NGVPC_V_IS_ACTION(NGVPC_V_ACT_BASE - 1),
    "NGVPC_V_IS_ACTION holds actions only");

/* Return codes of ngvpc_vxlan_parse(). */
#define	NGVPC_E_SHORT		1	/* fewer than 8 bytes */
#define	NGVPC_E_NOTVXLAN	2	/* I flag clear */

/* What a port classifier needs: the port's binding and its gateway. */
struct ngvpc_portcfg {
	uint8_t		mac[6];		/* bound guest MAC */
	uint8_t		gw_mac[6];	/* the port's VPC's gateway MAC */
	uint32_t	ip;		/* bound guest IPv4, network order */
};

/*
 * What a classifier found.  Filled as far as the verdict needs:
 * ethertype always once the frame has an Ethernet header; sha, spa and
 * tpa for the ARP verdicts; src, dst and totlen for NGVPC_PASS_IPV4 and
 * NGVPC_DHCP_RESERVED from the port classifier.
 */
struct ngvpc_portinfo {
	uint16_t	ethertype;	/* host order */
	uint16_t	totlen;		/* IPv4 total length, host order */
	uint8_t		sha[6];		/* ARP sender MAC */
	uint8_t		dmac[6];	/* Ethernet destination */
	uint32_t	spa;		/* ARP sender IPv4 */
	uint32_t	tpa;		/* ARP target IPv4 */
	uint32_t	src;		/* IPv4 source */
	uint32_t	dst;		/* IPv4 destination */
};

/* port-<ep> in: spec section 6.2, in its order. */
enum ngvpc_verdict ngvpc_classify_port(const uint8_t *f, size_t len,
	    const struct ngvpc_portcfg *pc, struct ngvpc_portinfo *out);

/*
 * The same decision from the frame's headers only, for an mbuf whose
 * first NGVPC_PORT_HDR_MAX bytes alone are made contiguous: f holds
 * caplen bytes of a frame len bytes long.  Every read stays within
 * caplen; the IPv4 total length is checked against len.  With caplen
 * >= MIN(len, NGVPC_PORT_HDR_MAX) the verdict and *out are those of
 * ngvpc_classify_port(f, len); with fewer, those of
 * ngvpc_classify_port(f, caplen), as if the frame ended there.
 */
#define	NGVPC_PORT_HDR_MAX	(NGVPC_ETHER_HDR_LEN + 60 + 4)	/* 78 */
enum ngvpc_verdict ngvpc_classify_port_hdr(const uint8_t *f, size_t caplen,
	    size_t len, const struct ngvpc_portcfg *pc,
	    struct ngvpc_portinfo *out);

/*
 * An ARP reply (spec section 6.2): Ethernet dst = dst_mac, src =
 * reply_mac; op 2, sha = reply_mac, spa = tpa (the address asked for),
 * tha = req_sha, tpa = req_spa; zero-padded to 60 bytes.  Returns 60.
 */
size_t	ngvpc_build_arp_reply(uint8_t *out60, const uint8_t req_sha[6],
	    uint32_t req_spa, uint32_t tpa, const uint8_t reply_mac[6],
	    const uint8_t dst_mac[6]);

/*
 * eif-<ep> in (is_ovl 0) or ovl-<vpc> in (is_ovl 1): spec section 6.4.
 * bound_ip is the port's bound IPv4 (unused for ovl-).  IPv4 passes;
 * the eif_mac source check is the caller's.
 *
 * The router's own announcements are never answered (spec section 2):
 * a request with tpa == spa (gratuitous), or an RFC 5227 probe (spa
 * 0.0.0.0) for an address the router may use, is NGVPC_VPC_ARP_SELF /
 * NGVPC_OVL_ARP_SELF.  On eif- the router never uses the guest's bound
 * address, so a probe for it is answered (the guest holds it); on ovl-
 * the router's addresses are unknown, so every probe counts as self.
 */
enum ngvpc_verdict ngvpc_classify_vpcside(const uint8_t *f, size_t len,
	    int is_ovl, uint32_t bound_ip, struct ngvpc_portinfo *out);

/* f is the UDP payload.  On 0, *inner_off is where the inner frame starts. */
int	ngvpc_vxlan_parse(const uint8_t *f, size_t len, uint32_t *vni,
	    size_t *inner_off);
void	ngvpc_vxlan_build(uint8_t hdr8[8], uint32_t vni);

/*
 * The outer headers of a VXLAN datagram (spec section 6.3) into hdr:
 * IPv4 (version 4, IHL 5, TOS 0, total length NGVPC_OUTER_HDR_LEN +
 * payload_len, id 0, DF, ttl, protocol UDP, checksum 0, src, dst) and
 * UDP (NG_VPC_VXLAN_PORT both ways, length 8 + payload_len, checksum
 * 0).  payload_len is the UDP payload: VXLAN and the inner frame.  src
 * and dst in network order.  ip_output() fills the IPv4 id and
 * checksum.  0, or EINVAL if hdrlen < NGVPC_OUTER_HDR_LEN or the
 * datagram would be longer than 65535.
 */
int	ngvpc_outer_build(uint8_t *hdr, size_t hdrlen, uint32_t src,
	    uint32_t dst, uint16_t payload_len, uint8_t ttl);

/*
 * An inner Ethernet frame (spec sections 6.1 and 6.3): Ethernet + IPv4
 * only, and a sane IPv4 header (version 4, IHL >= 5, header and total
 * length within the frame).  NGVPC_PASS_IPV4 fills src, dst (network
 * order) and totlen (host order).
 */
enum ngvpc_verdict ngvpc_inner_check(const uint8_t *f, size_t len,
	    uint32_t *src, uint32_t *dst, uint16_t *totlen);

/*
 * The same decision from the inner frame's headers only (Ethernet and
 * the fixed 20 bytes of IPv4), for an mbuf whose first
 * NGVPC_INNER_HDR_MAX bytes alone are made contiguous: f holds caplen
 * bytes of a frame len bytes long.  Every read stays within caplen; the
 * IPv4 lengths are checked against len.  With caplen >= MIN(len,
 * NGVPC_INNER_HDR_MAX) the verdict and the fields filled are those of
 * ngvpc_inner_check(f, len); with fewer, those of
 * ngvpc_inner_check(f, caplen), as if the frame ended there.
 */
#define	NGVPC_INNER_HDR_MAX	(NGVPC_ETHER_HDR_LEN + 20)	/* 34 */
enum ngvpc_verdict ngvpc_inner_check_hdr(const uint8_t *f, size_t caplen,
	    size_t len, uint32_t *src, uint32_t *dst, uint16_t *totlen);

#endif /* _NETGRAPH_NG_VPC_FRAME_H_ */
