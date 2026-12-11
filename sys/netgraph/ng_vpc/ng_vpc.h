/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 zombocoder <zombocoder@gmail.com>
 *
 * ng_vpc - port guard, ARP responder and VXLAN overlay for one host's
 * VPCs, as one Netgraph node.
 *
 * The public control ABI: node type, cookie, hook names, message ids,
 * wire structures, their ng_parse field lists and the counter lists.
 * Safe to include from userland; it pulls in <sys/socket.h> and
 * <netgraph/ng_socket.h> for struct sockaddr_ng, which
 * NG_VPC_RESP_BYTE_BUDGET is derived from.
 *
 * ABI rule: append only.  New messages take the next id, new fields and
 * counters go at the end of a structure or list, and nothing already
 * here is renumbered, reordered or resized.  v0.2.0 broke ABI once: ABI
 * 2 (the ksock hook and the ng_ksocket counters went, the node counter
 * list was reordered); append only again from here.
 */

#ifndef _NETGRAPH_NG_VPC_H_
#define _NETGRAPH_NG_VPC_H_

#include <sys/types.h>
#include <sys/socket.h>
#include <netgraph/ng_message.h>
#include <netgraph/ng_socket.h>

#define	NG_VPC_NODE_TYPE	"vpc"
#define	NGM_VPC_COOKIE		1796774400
#define	NG_VPC_ABI_VERSION	2
/* Module version; reported in the build id, never an ABI key. */
#define	NG_VPC_VERSION		"0.2.0"

/*
 * Hook names.  Ids are decimal uint32 with no leading zeros, in
 * [NG_VPC_ID_MIN, NG_VPC_ID_MAX]: "port-17", never "port-017" or
 * "port-0".  port-, pol-, fab- and eif- take an endpoint id, ovl- a VPC
 * id.  The hook name is the hook's only binding: the object it names is
 * looked up in the active generation per packet.  The underlay is no
 * hook: the node owns a UDP socket bound to local:NG_VPC_VXLAN_PORT
 * (TX_SETLOCAL), opened, moved and closed by the commits that change
 * local.
 */
#define	NG_VPC_HOOK_PORT	"port-"
#define	NG_VPC_HOOK_POL		"pol-"
#define	NG_VPC_HOOK_FAB		"fab-"
#define	NG_VPC_HOOK_EIF		"eif-"
#define	NG_VPC_HOOK_OVL		"ovl-"
#define	NG_VPC_ID_MIN		1U
#define	NG_VPC_ID_MAX		4294967294U

/* Protocol constants and configurable defaults. */
#define	NG_VPC_VXLAN_PORT		4789
#define	NG_VPC_VNI_MAX			0xffffffU
#define	NG_VPC_INNER_MTU_DEFAULT	1390
#define	NG_VPC_ARP_RATE_DEFAULT		50	/* requests/s per port */
#define	NG_VPC_ARP_BURST_DEFAULT	100
#define	NG_VPC_BUILD_ID_LEN		64

/*
 * Replies.  A control socket queues each reply with its source address
 * (struct sockaddr_ng, 34 bytes on 15.x) against net.graph.recvspace
 * (20480 by default), so no reply may exceed
 * net.graph.recvspace - sizeof(struct sockaddr_ng), struct ng_mesg
 * header included.  Paged replies clamp their entry count to this.  It
 * uses sizeof, so it cannot be used in #if.
 *
 * The budget is built from the default recvspace, not read from the
 * sysctl: the node cannot see a caller's socket buffer.  A raised
 * recvspace just means more pages than necessary; a recvspace lowered
 * below the default is unsupported (replies may not fit).
 */
#define	NG_VPC_RECVSPACE_DEFAULT	(20 * 1024)
#define	NG_VPC_RESP_BYTE_BUDGET					\
	(NG_VPC_RECVSPACE_DEFAULT - sizeof(struct sockaddr_ng))

/*
 * Message ids.  Every message is NGM_READONLY: Netgraph runs it as a
 * reader, so no control message excludes packets.  Every message that
 * replies carries NGM_HASREPLY, so generic clients know to wait for the
 * reply.  Both flags are part of the command number.
 */
#define	NG_VPC_RO	NGM_READONLY
#define	NG_VPC_RR	(NGM_READONLY | NGM_HASREPLY)
enum {
	NGM_VPC_GETVERSION	= (1 | NG_VPC_RR),
	NGM_VPC_TX_BEGIN	= (2 | NG_VPC_RR),
	NGM_VPC_TX_SETPORT	= (3 | NG_VPC_RO),
	NGM_VPC_TX_DELPORT	= (4 | NG_VPC_RO),
	NGM_VPC_TX_SETVPC	= (5 | NG_VPC_RO),
	NGM_VPC_TX_DELVPC	= (6 | NG_VPC_RO),
	NGM_VPC_TX_SETPEERS	= (7 | NG_VPC_RO),
	NGM_VPC_TX_SETLOCAL	= (8 | NG_VPC_RO),
	NGM_VPC_TX_ADDMAP	= (9 | NG_VPC_RO),
	NGM_VPC_TX_DELMAP	= (10 | NG_VPC_RO),
	NGM_VPC_TX_ADDBIND	= (11 | NG_VPC_RO),
	NGM_VPC_TX_DELBIND	= (12 | NG_VPC_RO),
	NGM_VPC_TX_SETLIMITS	= (13 | NG_VPC_RO),
	NGM_VPC_TX_COMMIT	= (14 | NG_VPC_RR),
	NGM_VPC_TX_ABORT	= (15 | NG_VPC_RO),
	NGM_VPC_GET_STATS	= (16 | NG_VPC_RR),
	NGM_VPC_GET_PORT_STATS	= (17 | NG_VPC_RR),
	NGM_VPC_GET_VPC_STATS	= (18 | NG_VPC_RR),
	NGM_VPC_GET_CONFIG	= (19 | NG_VPC_RR),
	NGM_VPC_RESET_STATS	= (20 | NG_VPC_RO),
	NGM_VPC_RESET_STATS_PAGE = (21 | NG_VPC_RR),
};

/*
 * Field conventions.  IPv4 addresses are uint32_t in network byte
 * order (ng_parse_ipaddr_type: "10.0.0.1").  MAC addresses are
 * uint8_t[6] (ng_parse_enaddr_type: "02:00:00:00:00:01").  Every
 * structure is laid out without implicit padding, and every reserved
 * field must be zero.  Ids are as for hook names.
 *
 * Every array entry is a multiple of 8 bytes.  ng_parse pads a
 * structure to its alignment, 8 for anything holding a uint64_t, so a
 * batch of odd-sized entries typed into ngctl would arrive longer than
 * its exact size, and a reply of them would not print.  Messages are
 * therefore always exactly header + n * entry bytes.
 */

/* NGM_VPC_GETVERSION: no request. */
struct ng_vpc_version {
	uint32_t	abi_version;	/* NG_VPC_ABI_VERSION */
	uint32_t	cookie;		/* NGM_VPC_COOKIE */
	char		build_id[NG_VPC_BUILD_ID_LEN];	/* NUL-terminated */
};

/* btype: a fixed string of NG_VPC_BUILD_ID_LEN bytes. */
#define	NG_VPC_VERSION_TYPE_INFO(btype) {			\
	{ "abi_version",	&ng_parse_uint32_type	},	\
	{ "cookie",		&ng_parse_uint32_type	},	\
	{ "build_id",		(btype)			},	\
	{ NULL }						\
}

/*
 * Transactions.  One open transaction per node: a second TX_BEGIN
 * returns EBUSY unless it carries NG_VPC_TXF_FORCE, which aborts the
 * open one (left by a control process that died).  TX_COMMIT applies
 * only if base_generation is the active generation (else ESTALE),
 * unless NG_VPC_TXF_FORCE.
 */
#define	NG_VPC_TXF_FORCE	0x0001
#define	NG_VPC_TXF_MASK		0x0001

struct ng_vpc_tx_begin_req {
	uint64_t	generation;	/* requested; 0 = active + 1 */
	uint32_t	flags;		/* NG_VPC_TXF_* */
	uint32_t	reserved;
};

#define	NG_VPC_TX_BEGIN_REQ_TYPE_INFO {				\
	{ "generation",		&ng_parse_uint64_type	},	\
	{ "flags",		&ng_parse_hint32_type	},	\
	{ "reserved",		&ng_parse_uint32_type	},	\
	{ NULL }						\
}

struct ng_vpc_tx_begin_resp {
	uint64_t	tx_id;
	uint64_t	generation;		/* the one commit will make */
	uint64_t	active_generation;
};

#define	NG_VPC_TX_BEGIN_RESP_TYPE_INFO {			\
	{ "tx_id",		&ng_parse_uint64_type	},	\
	{ "generation",		&ng_parse_uint64_type	},	\
	{ "active_generation",	&ng_parse_uint64_type	},	\
	{ NULL }						\
}

/* Every TX_* message that names only an object: TX_DELPORT, TX_DELVPC. */
struct ng_vpc_tx_id_req {
	uint64_t	tx_id;
	uint32_t	id;		/* ep id or vpc id */
	uint32_t	reserved;
};

#define	NG_VPC_TX_ID_REQ_TYPE_INFO {				\
	{ "tx_id",		&ng_parse_uint64_type	},	\
	{ "id",			&ng_parse_uint32_type	},	\
	{ "reserved",		&ng_parse_uint32_type	},	\
	{ NULL }						\
}

/*
 * A port: one workload endpoint.  The gateway MAC is the port's VPC's
 * (TX_SETVPC), never the port's own.  NG_VPC_PORTF_DHCP is reserved for
 * P5 (DHCP through policy); in P3b the DHCP shape is dropped and counted
 * dhcp_reserved whatever the flag.
 */
#define	NG_VPC_PORTF_DHCP	0x0001
#define	NG_VPC_PORTF_MASK	0x0001

struct ng_vpc_port {
	uint32_t	ep_id;
	uint32_t	vpc_id;
	uint8_t		mac[6];		/* bound guest MAC */
	uint8_t		eif_mac[6];	/* the endpoint eiface's MAC */
	uint32_t	ipv4;		/* bound guest IPv4 */
	uint32_t	flags;		/* NG_VPC_PORTF_* */
	uint32_t	reserved;
};

#define	NG_VPC_PORT_TYPE_INFO {					\
	{ "ep_id",		&ng_parse_uint32_type	},	\
	{ "vpc_id",		&ng_parse_uint32_type	},	\
	{ "mac",		&ng_parse_enaddr_type	},	\
	{ "eif_mac",		&ng_parse_enaddr_type	},	\
	{ "ipv4",		&ng_parse_ipaddr_type	},	\
	{ "flags",		&ng_parse_hint32_type	},	\
	{ "reserved",		&ng_parse_uint32_type	},	\
	{ NULL }						\
}

struct ng_vpc_tx_setport {
	uint64_t		tx_id;
	struct ng_vpc_port	port;
};

/* ptype: the struct ng_vpc_port parse type. */
#define	NG_VPC_TX_SETPORT_TYPE_INFO(ptype) {			\
	{ "tx_id",		&ng_parse_uint64_type	},	\
	{ "port",		(ptype)			},	\
	{ NULL }						\
}

/* A VPC.  inner_mtu 0 means NG_VPC_INNER_MTU_DEFAULT. */
struct ng_vpc_vpc {
	uint32_t	vpc_id;
	uint32_t	vni;		/* 1..NG_VPC_VNI_MAX */
	uint8_t		gw_mac[6];	/* the router's MAC, as guests see it */
	uint8_t		ovl_mac[6];	/* the overlay eiface's MAC */
	uint32_t	inner_mtu;
	uint32_t	flags;		/* none defined; must be 0 */
	uint32_t	reserved;
};

#define	NG_VPC_VPC_TYPE_INFO {					\
	{ "vpc_id",		&ng_parse_uint32_type	},	\
	{ "vni",		&ng_parse_uint32_type	},	\
	{ "gw_mac",		&ng_parse_enaddr_type	},	\
	{ "ovl_mac",		&ng_parse_enaddr_type	},	\
	{ "inner_mtu",		&ng_parse_uint32_type	},	\
	{ "flags",		&ng_parse_hint32_type	},	\
	{ "reserved",		&ng_parse_uint32_type	},	\
	{ NULL }						\
}

struct ng_vpc_tx_setvpc {
	uint64_t		tx_id;
	struct ng_vpc_vpc	vpc;
};

/* vtype: the struct ng_vpc_vpc parse type. */
#define	NG_VPC_TX_SETVPC_TYPE_INFO(vtype) {			\
	{ "tx_id",		&ng_parse_uint64_type	},	\
	{ "vpc",		(vtype)			},	\
	{ NULL }						\
}

/*
 * A peer: a host whose wg address may be the outer source of received
 * VXLAN.  TX_SETPEERS replaces the whole peer set (npeers may be 0).
 * The host's own wg address (TX_SETLOCAL) and 127.0.0.0/8 are refused
 * with EINVAL.
 */
struct ng_vpc_peer {
	uint32_t	addr;		/* IPv4 */
	uint32_t	reserved;
};

#define	NG_VPC_PEER_TYPE_INFO {					\
	{ "addr",		&ng_parse_ipaddr_type	},	\
	{ "reserved",		&ng_parse_uint32_type	},	\
	{ NULL }						\
}

struct ng_vpc_tx_setpeers {
	uint64_t		tx_id;
	uint32_t		npeers;
	uint32_t		reserved;
	struct ng_vpc_peer	peers[];
};

/* atype: an array of struct ng_vpc_peer, npeers long. */
#define	NG_VPC_TX_SETPEERS_TYPE_INFO(atype) {			\
	{ "tx_id",		&ng_parse_uint64_type	},	\
	{ "npeers",		&ng_parse_uint32_type	},	\
	{ "reserved",		&ng_parse_uint32_type	},	\
	{ "peers",		(atype)			},	\
	{ NULL }						\
}

struct ng_vpc_tx_setlocal {
	uint64_t	tx_id;
	uint32_t	local;		/* the host's wg IPv4 */
	uint32_t	reserved;
};

#define	NG_VPC_TX_SETLOCAL_TYPE_INFO {				\
	{ "tx_id",		&ng_parse_uint64_type	},	\
	{ "local",		&ng_parse_ipaddr_type	},	\
	{ "reserved",		&ng_parse_uint32_type	},	\
	{ NULL }						\
}

/*
 * A mapping: (VPC, inner destination /32) -> VTEP.  TX_DELMAP matches
 * on (vpc_id, dst); its vtep must be 0.
 */
struct ng_vpc_map {
	uint32_t	vpc_id;
	uint32_t	dst;		/* inner IPv4 */
	uint32_t	vtep;		/* outer IPv4 */
	uint32_t	reserved;
};

#define	NG_VPC_MAP_TYPE_INFO {					\
	{ "vpc_id",		&ng_parse_uint32_type	},	\
	{ "dst",		&ng_parse_ipaddr_type	},	\
	{ "vtep",		&ng_parse_ipaddr_type	},	\
	{ "reserved",		&ng_parse_uint32_type	},	\
	{ NULL }						\
}

/* TX_ADDMAP and TX_DELMAP: a batch; nmaps >= 1. */
struct ng_vpc_tx_maps {
	uint64_t		tx_id;
	uint32_t		nmaps;
	uint32_t		reserved;
	struct ng_vpc_map	maps[];
};

/* atype: an array of struct ng_vpc_map, nmaps long. */
#define	NG_VPC_TX_MAPS_TYPE_INFO(atype) {			\
	{ "tx_id",		&ng_parse_uint64_type	},	\
	{ "nmaps",		&ng_parse_uint32_type	},	\
	{ "reserved",		&ng_parse_uint32_type	},	\
	{ "maps",		(atype)			},	\
	{ NULL }						\
}

/* A receive binding: (outer source, VNI, inner source) admitted. */
struct ng_vpc_bind {
	uint32_t	outer_src;	/* IPv4: a peer */
	uint32_t	vni;
	uint32_t	inner_src;	/* IPv4 */
	uint32_t	reserved;
};

#define	NG_VPC_BIND_TYPE_INFO {					\
	{ "outer_src",		&ng_parse_ipaddr_type	},	\
	{ "vni",		&ng_parse_uint32_type	},	\
	{ "inner_src",		&ng_parse_ipaddr_type	},	\
	{ "reserved",		&ng_parse_uint32_type	},	\
	{ NULL }						\
}

/* TX_ADDBIND and TX_DELBIND: a batch; nbinds >= 1. */
struct ng_vpc_tx_binds {
	uint64_t		tx_id;
	uint32_t		nbinds;
	uint32_t		reserved;
	struct ng_vpc_bind	binds[];
};

/* atype: an array of struct ng_vpc_bind, nbinds long. */
#define	NG_VPC_TX_BINDS_TYPE_INFO(atype) {			\
	{ "tx_id",		&ng_parse_uint64_type	},	\
	{ "nbinds",		&ng_parse_uint32_type	},	\
	{ "reserved",		&ng_parse_uint32_type	},	\
	{ "binds",		(atype)			},	\
	{ NULL }						\
}

/*
 * Limits.  arp_rate/arp_burst: per-port ARP token bucket (0 means the
 * NG_VPC_ARP_*_DEFAULT).  max_*: table size caps for a generation;
 * 0 = bounded by memory only.  Over a cap: ENOSPC.
 */
struct ng_vpc_limits {
	uint32_t	arp_rate;	/* requests per second */
	uint32_t	arp_burst;
	uint32_t	max_ports;
	uint32_t	max_vpcs;
	uint32_t	max_peers;
	uint32_t	max_maps;
	uint32_t	max_binds;
	uint32_t	reserved;
};

#define	NG_VPC_LIMITS_TYPE_INFO {				\
	{ "arp_rate",		&ng_parse_uint32_type	},	\
	{ "arp_burst",		&ng_parse_uint32_type	},	\
	{ "max_ports",		&ng_parse_uint32_type	},	\
	{ "max_vpcs",		&ng_parse_uint32_type	},	\
	{ "max_peers",		&ng_parse_uint32_type	},	\
	{ "max_maps",		&ng_parse_uint32_type	},	\
	{ "max_binds",		&ng_parse_uint32_type	},	\
	{ "reserved",		&ng_parse_uint32_type	},	\
	{ NULL }						\
}

struct ng_vpc_tx_setlimits {
	uint64_t		tx_id;
	struct ng_vpc_limits	limits;
};

/* ltype: the struct ng_vpc_limits parse type. */
#define	NG_VPC_TX_SETLIMITS_TYPE_INFO(ltype) {			\
	{ "tx_id",		&ng_parse_uint64_type	},	\
	{ "limits",		(ltype)			},	\
	{ NULL }						\
}

struct ng_vpc_tx_commit_req {
	uint64_t	tx_id;
	uint64_t	base_generation;
	uint32_t	flags;		/* NG_VPC_TXF_* */
	uint32_t	reserved;
};

#define	NG_VPC_TX_COMMIT_REQ_TYPE_INFO {			\
	{ "tx_id",		&ng_parse_uint64_type	},	\
	{ "base_generation",	&ng_parse_uint64_type	},	\
	{ "flags",		&ng_parse_hint32_type	},	\
	{ "reserved",		&ng_parse_uint32_type	},	\
	{ NULL }						\
}

/* Object counts of the generation the commit made active. */
struct ng_vpc_tx_commit_resp {
	uint64_t	generation;
	uint32_t	nports;
	uint32_t	nvpcs;
	uint32_t	npeers;
	uint32_t	nmaps;
	uint32_t	nbinds;
	uint32_t	reserved;
};

#define	NG_VPC_TX_COMMIT_RESP_TYPE_INFO {			\
	{ "generation",		&ng_parse_uint64_type	},	\
	{ "nports",		&ng_parse_uint32_type	},	\
	{ "nvpcs",		&ng_parse_uint32_type	},	\
	{ "npeers",		&ng_parse_uint32_type	},	\
	{ "nmaps",		&ng_parse_uint32_type	},	\
	{ "nbinds",		&ng_parse_uint32_type	},	\
	{ "reserved",		&ng_parse_uint32_type	},	\
	{ NULL }						\
}

/* TX_ABORT */
struct ng_vpc_tx_abort {
	uint64_t	tx_id;
};

#define	NG_VPC_TX_ABORT_TYPE_INFO {				\
	{ "tx_id",		&ng_parse_uint64_type	},	\
	{ NULL }						\
}

/*
 * Counters.  Each list is an X-macro: X(name) once per counter, in ABI
 * order.  The kernel indexes its counter(9) arrays with the
 * NG_VPC_{NC,PC,VC}_<name> enums below; the stats replies carry them as
 * uint64_t fields of the same names, in the same order; the parse field
 * lists are generated from the same lists.  Append only.
 *
 * Directions are seen from ng_vpc: _rx is what arrives on the hook,
 * _tx what ng_vpc sends out of it.
 *
 * Added with the frame code: ipv4_malformed counts IPv4 from a guest
 * whose header cannot be read (short, version not 4, bad IHL or total
 * length), so the binding check cannot run on it; vpc_arp_dropped
 * counts ARP on eif-/ovl- that is not a well-formed request (spec
 * section 6.4, "ARP replies and other ops -> drop");
 * vpc_arp_self_unanswered counts the VPC router's own gratuitous ARP and
 * RFC 5227 probes on eif-/ovl-, never answered (spec section 2).
 *
 * Added with the port paths: hook_gone counts a frame that reached
 * rcvdata on a hook whose private data was already gone; the frame is
 * dropped.  On FreeBSD 15.1 it cannot move: a disconnect runs as a
 * writer on the node and excludes rcvdata.
 *
 * Added with the overlay paths: the VPC's no_peer counts a received
 * frame that passed every check but found no ovl-<vpc> hook to leave
 * by (unconnected, or disconnected meanwhile); it is dropped, as with
 * a port's no_peer.
 *
 * Added with the injection tests: pol_tx_packets/bytes count frames
 * from the guest handed to the policy peer (pol-), fab_tx_packets/bytes
 * frames from the VPC router handed to it (fab-), so that every frame
 * a port takes in is either counted out or counted as one drop.
 *
 * ABI 2: the node's underlay_rx_* and underlay_tx_* count the UDP
 * payload (VXLAN header and inner frame) received on and sent from the
 * node's underlay socket; no_underlay counts a frame to send while the
 * node has no socket (local 0); tx_error a send the underlay refused
 * for any reason but memory; icmp_err an ICMP error about a datagram
 * from the socket's address and port.  zero_len_eof, no_tag, bad_tag,
 * no_ksock and the ksock_* counters went with the ksock hook.
 */

/* Node: the underlay socket, shared drop reasons, control. */
#define	NG_VPC_NODE_COUNTERS(X)					\
	X(underlay_rx_packets)					\
	X(underlay_rx_bytes)					\
	X(underlay_tx_packets)					\
	X(underlay_tx_bytes)					\
	X(peer_unknown)						\
	X(not_vxlan)						\
	X(unknown_vni)						\
	X(binding_miss)						\
	X(no_port_config)					\
	X(unknown_vpc)						\
	X(nomem)						\
	X(no_underlay)						\
	X(tx_error)						\
	X(icmp_err)						\
	X(commits)						\
	X(commits_stale)					\
	X(commits_failed)					\
	X(tx_aborts)						\
	X(tx_forced)						\
	X(hook_gone)

/* Per port: the guest side (port-) and the VPC side (eif-). */
#define	NG_VPC_PORT_COUNTERS(X)					\
	X(port_rx_packets)					\
	X(port_rx_bytes)					\
	X(port_tx_packets)					\
	X(port_tx_bytes)					\
	X(eif_rx_packets)					\
	X(eif_rx_bytes)						\
	X(eif_tx_packets)					\
	X(eif_tx_bytes)						\
	X(spoof_src_mac)					\
	X(spoof_arp_sha)					\
	X(spoof_arp_spa)					\
	X(spoof_ip_src)						\
	X(ethertype)						\
	X(ipv4_not_to_gw_mac)					\
	X(arp_self_unanswered)					\
	X(arp_answered)						\
	X(arp_dropped)						\
	X(arp_ratelimited)					\
	X(dhcp_reserved)					\
	X(no_policy_peer)					\
	X(no_peer)						\
	X(eif_bad_src)						\
	X(vpc_arp_answered)					\
	X(vpc_arp_unanswered)					\
	X(vpc_ethertype)					\
	X(ipv4_malformed)					\
	X(vpc_arp_dropped)					\
	X(vpc_arp_self_unanswered)				\
	X(pol_tx_packets)					\
	X(pol_tx_bytes)						\
	X(fab_tx_packets)					\
	X(fab_tx_bytes)

/* Per VPC: the overlay side (ovl-). */
#define	NG_VPC_VPC_COUNTERS(X)					\
	X(ovl_rx_packets)					\
	X(ovl_rx_bytes)						\
	X(ovl_tx_packets)					\
	X(ovl_tx_bytes)						\
	X(map_miss)						\
	X(oversize)						\
	X(inner_ethertype)					\
	X(inner_malformed)					\
	X(vpc_arp_answered)					\
	X(vpc_ethertype)					\
	X(vpc_arp_dropped)					\
	X(vpc_arp_self_unanswered)				\
	X(no_peer)

#define	NG_VPC_X_NC_ENUM(n)	NG_VPC_NC_##n,
#define	NG_VPC_X_PC_ENUM(n)	NG_VPC_PC_##n,
#define	NG_VPC_X_VC_ENUM(n)	NG_VPC_VC_##n,
#define	NG_VPC_X_U64_FIELD(n)	uint64_t n;
#define	NG_VPC_X_U64_PARSE(n)	{ #n, &ng_parse_uint64_type },

enum ng_vpc_node_counter {
	NG_VPC_NODE_COUNTERS(NG_VPC_X_NC_ENUM)
	NG_VPC_NC_COUNT
};

enum ng_vpc_port_counter {
	NG_VPC_PORT_COUNTERS(NG_VPC_X_PC_ENUM)
	NG_VPC_PC_COUNT
};

enum ng_vpc_vpc_counter {
	NG_VPC_VPC_COUNTERS(NG_VPC_X_VC_ENUM)
	NG_VPC_VC_COUNT
};

/* NGM_VPC_GET_STATS: no request. */
struct ng_vpc_stats {
	uint64_t	generation;	/* active; 0 = nothing committed */
	uint32_t	nports;
	uint32_t	nvpcs;
	uint32_t	npeers;
	uint32_t	nmaps;
	uint32_t	nbinds;
	uint32_t	tx_open;	/* 1 while a transaction is open */
	NG_VPC_NODE_COUNTERS(NG_VPC_X_U64_FIELD)
};

#define	NG_VPC_STATS_TYPE_INFO {				\
	{ "generation",		&ng_parse_uint64_type	},	\
	{ "nports",		&ng_parse_uint32_type	},	\
	{ "nvpcs",		&ng_parse_uint32_type	},	\
	{ "npeers",		&ng_parse_uint32_type	},	\
	{ "nmaps",		&ng_parse_uint32_type	},	\
	{ "nbinds",		&ng_parse_uint32_type	},	\
	{ "tx_open",		&ng_parse_uint32_type	},	\
	NG_VPC_NODE_COUNTERS(NG_VPC_X_U64_PARSE)		\
	{ NULL }						\
}

/*
 * Paged replies.  A request names a window; max_entries 0 means as many
 * as fit in NG_VPC_RESP_BYTE_BUDGET.  The reply says how many entries
 * exist (total), how many follow (returned) and where the next page
 * starts (next_index; equal to total when done).
 */
struct ng_vpc_page_req {
	uint32_t	start_index;
	uint32_t	max_entries;
};

#define	NG_VPC_PAGE_REQ_TYPE_INFO {				\
	{ "start_index",	&ng_parse_uint32_type	},	\
	{ "max_entries",	&ng_parse_uint32_type	},	\
	{ NULL }						\
}

struct ng_vpc_port_stats {
	uint32_t	ep_id;
	uint32_t	vpc_id;
	NG_VPC_PORT_COUNTERS(NG_VPC_X_U64_FIELD)
};

#define	NG_VPC_PORT_STATS_TYPE_INFO {				\
	{ "ep_id",		&ng_parse_uint32_type	},	\
	{ "vpc_id",		&ng_parse_uint32_type	},	\
	NG_VPC_PORT_COUNTERS(NG_VPC_X_U64_PARSE)		\
	{ NULL }						\
}

/* NGM_VPC_GET_PORT_STATS reply. */
struct ng_vpc_port_stats_resp {
	uint64_t	generation;
	uint32_t	total;
	uint32_t	returned;
	uint32_t	next_index;
	uint32_t	reserved;
	struct ng_vpc_port_stats entries[];
};

/* atype: an array of struct ng_vpc_port_stats, returned long. */
#define	NG_VPC_PORT_STATS_RESP_TYPE_INFO(atype) {		\
	{ "generation",		&ng_parse_uint64_type	},	\
	{ "total",		&ng_parse_uint32_type	},	\
	{ "returned",		&ng_parse_uint32_type	},	\
	{ "next_index",		&ng_parse_uint32_type	},	\
	{ "reserved",		&ng_parse_uint32_type	},	\
	{ "entries",		(atype)			},	\
	{ NULL }						\
}

struct ng_vpc_vpc_stats {
	uint32_t	vpc_id;
	uint32_t	vni;
	NG_VPC_VPC_COUNTERS(NG_VPC_X_U64_FIELD)
};

#define	NG_VPC_VPC_STATS_TYPE_INFO {				\
	{ "vpc_id",		&ng_parse_uint32_type	},	\
	{ "vni",		&ng_parse_uint32_type	},	\
	NG_VPC_VPC_COUNTERS(NG_VPC_X_U64_PARSE)			\
	{ NULL }						\
}

/* NGM_VPC_GET_VPC_STATS reply. */
struct ng_vpc_vpc_stats_resp {
	uint64_t	generation;
	uint32_t	total;
	uint32_t	returned;
	uint32_t	next_index;
	uint32_t	reserved;
	struct ng_vpc_vpc_stats entries[];
};

/* atype: an array of struct ng_vpc_vpc_stats, returned long. */
#define	NG_VPC_VPC_STATS_RESP_TYPE_INFO(atype) {		\
	{ "generation",		&ng_parse_uint64_type	},	\
	{ "total",		&ng_parse_uint32_type	},	\
	{ "returned",		&ng_parse_uint32_type	},	\
	{ "next_index",		&ng_parse_uint32_type	},	\
	{ "reserved",		&ng_parse_uint32_type	},	\
	{ "entries",		(atype)			},	\
	{ NULL }						\
}

/*
 * NGM_VPC_GET_CONFIG: the active generation, for reconciling.  kind
 * NONE returns only the header (local address and limits); every other
 * kind returns a page of that kind's entries.
 */
enum ng_vpc_cfg_kind {
	NG_VPC_CFG_NONE		= 0,
	NG_VPC_CFG_PORTS	= 1,	/* struct ng_vpc_port */
	NG_VPC_CFG_VPCS		= 2,	/* struct ng_vpc_vpc */
	NG_VPC_CFG_PEERS	= 3,	/* struct ng_vpc_peer */
	NG_VPC_CFG_MAPS		= 4,	/* struct ng_vpc_map */
	NG_VPC_CFG_BINDS	= 5,	/* struct ng_vpc_bind */
};

struct ng_vpc_config_req {
	uint32_t	kind;		/* enum ng_vpc_cfg_kind */
	uint32_t	start_index;
	uint32_t	max_entries;
	uint32_t	reserved;
};

#define	NG_VPC_CONFIG_REQ_TYPE_INFO {				\
	{ "kind",		&ng_parse_uint32_type	},	\
	{ "start_index",	&ng_parse_uint32_type	},	\
	{ "max_entries",	&ng_parse_uint32_type	},	\
	{ "reserved",		&ng_parse_uint32_type	},	\
	{ NULL }						\
}

/*
 * The reply header is followed by `returned` entries of kind's type
 * (NG_VPC_CONFIG_ENTRIES()).  For ng_parse the reply is the header and
 * one array per kind, each empty unless it is kind's, so ngctl prints
 * the entries with their field names.
 */
struct ng_vpc_config_resp {
	uint64_t		generation;
	uint32_t		kind;
	uint32_t		total;
	uint32_t		returned;
	uint32_t		next_index;
	uint32_t		local;		/* IPv4; 0 = unset */
	uint32_t		reserved;
	struct ng_vpc_limits	limits;
};

#define	NG_VPC_CONFIG_ENTRIES(r)	((void *)((r) + 1))

/*
 * ltype: struct ng_vpc_limits; port/vpc/peer/map/bind_atype: arrays of
 * each kind, each `returned` long when kind is theirs and 0 otherwise.
 */
#define	NG_VPC_CONFIG_RESP_TYPE_INFO(ltype, port_atype, vpc_atype,	\
    peer_atype, map_atype, bind_atype) {			\
	{ "generation",		&ng_parse_uint64_type	},	\
	{ "kind",		&ng_parse_uint32_type	},	\
	{ "total",		&ng_parse_uint32_type	},	\
	{ "returned",		&ng_parse_uint32_type	},	\
	{ "next_index",		&ng_parse_uint32_type	},	\
	{ "local",		&ng_parse_ipaddr_type	},	\
	{ "reserved",		&ng_parse_uint32_type	},	\
	{ "limits",		(ltype)			},	\
	{ "ports",		(port_atype)		},	\
	{ "vpcs",		(vpc_atype)		},	\
	{ "peers",		(peer_atype)		},	\
	{ "maps",		(map_atype)		},	\
	{ "binds",		(bind_atype)		},	\
	{ NULL }						\
}

/*
 * NGM_VPC_RESET_STATS: the node's counters (what = NODE, id = 0), or one
 * object's (what = PORTS with an ep id, or VPCS with a vpc id).  Every
 * other combination is EINVAL: a whole table is reset a page at a time
 * with NGM_VPC_RESET_STATS_PAGE, so no control message does work that
 * grows with the table (spec section 7).
 */
#define	NG_VPC_RESET_NODE	0x0001
#define	NG_VPC_RESET_PORTS	0x0002
#define	NG_VPC_RESET_VPCS	0x0004
#define	NG_VPC_RESET_MASK	0x0007

struct ng_vpc_reset_req {
	uint32_t	what;
	uint32_t	id;
};

#define	NG_VPC_RESET_REQ_TYPE_INFO {				\
	{ "what",		&ng_parse_hint32_type	},	\
	{ "id",			&ng_parse_uint32_type	},	\
	{ NULL }						\
}

/*
 * NGM_VPC_RESET_STATS_PAGE: reset one page of the active generation's
 * ports (what = PORTS) or VPCs (what = VPCS), in table order.  The page
 * is the one GET_PORT_STATS or GET_VPC_STATS would return for the same
 * window, so a reset page costs what a stats page costs.  The reply is
 * that page's header: walk by next_index until it equals total.  A
 * commit between pages shows as a new generation; a client that needs
 * every object of one generation reset restarts from 0 then (resetting
 * an object twice is harmless).
 */
struct ng_vpc_reset_page_req {
	uint32_t	what;		/* NG_VPC_RESET_PORTS or _VPCS */
	uint32_t	start_index;
	uint32_t	max_entries;	/* 0 = a full page */
	uint32_t	reserved;
};

#define	NG_VPC_RESET_PAGE_REQ_TYPE_INFO {			\
	{ "what",		&ng_parse_hint32_type	},	\
	{ "start_index",	&ng_parse_uint32_type	},	\
	{ "max_entries",	&ng_parse_uint32_type	},	\
	{ "reserved",		&ng_parse_uint32_type	},	\
	{ NULL }						\
}

struct ng_vpc_reset_page_resp {
	uint64_t	generation;
	uint32_t	total;
	uint32_t	returned;	/* objects reset by this page */
	uint32_t	next_index;
	uint32_t	reserved;
};

#define	NG_VPC_RESET_PAGE_RESP_TYPE_INFO {			\
	{ "generation",		&ng_parse_uint64_type	},	\
	{ "total",		&ng_parse_uint32_type	},	\
	{ "returned",		&ng_parse_uint32_type	},	\
	{ "next_index",		&ng_parse_uint32_type	},	\
	{ "reserved",		&ng_parse_uint32_type	},	\
	{ NULL }						\
}

/* The wire layout is ABI: no implicit padding anywhere. */
_Static_assert(sizeof(struct ng_vpc_version) == 72, "ng_vpc_version");
_Static_assert(sizeof(struct ng_vpc_tx_begin_req) == 16, "tx_begin_req");
_Static_assert(sizeof(struct ng_vpc_tx_begin_resp) == 24, "tx_begin_resp");
_Static_assert(sizeof(struct ng_vpc_tx_id_req) == 16, "tx_id_req");
_Static_assert(sizeof(struct ng_vpc_port) == 32, "ng_vpc_port");
_Static_assert(sizeof(struct ng_vpc_tx_setport) == 40, "tx_setport");
_Static_assert(sizeof(struct ng_vpc_vpc) == 32, "ng_vpc_vpc");
_Static_assert(sizeof(struct ng_vpc_tx_setvpc) == 40, "tx_setvpc");
_Static_assert(sizeof(struct ng_vpc_peer) == 8, "ng_vpc_peer");
_Static_assert(sizeof(struct ng_vpc_tx_setpeers) == 16, "tx_setpeers");
_Static_assert(sizeof(struct ng_vpc_tx_setlocal) == 16, "tx_setlocal");
_Static_assert(sizeof(struct ng_vpc_map) == 16, "ng_vpc_map");
_Static_assert(sizeof(struct ng_vpc_tx_maps) == 16, "tx_maps");
_Static_assert(sizeof(struct ng_vpc_bind) == 16, "ng_vpc_bind");
_Static_assert(sizeof(struct ng_vpc_tx_binds) == 16, "tx_binds");
_Static_assert(sizeof(struct ng_vpc_limits) == 32, "ng_vpc_limits");
_Static_assert(sizeof(struct ng_vpc_tx_setlimits) == 40, "tx_setlimits");
_Static_assert(sizeof(struct ng_vpc_tx_commit_req) == 24, "tx_commit_req");
_Static_assert(sizeof(struct ng_vpc_tx_commit_resp) == 32, "tx_commit_resp");
_Static_assert(sizeof(struct ng_vpc_tx_abort) == 8, "tx_abort");
_Static_assert(sizeof(struct ng_vpc_stats) ==
    32 + 8 * NG_VPC_NC_COUNT, "ng_vpc_stats");
_Static_assert(sizeof(struct ng_vpc_port_stats) ==
    8 + 8 * NG_VPC_PC_COUNT, "ng_vpc_port_stats");
_Static_assert(sizeof(struct ng_vpc_vpc_stats) ==
    8 + 8 * NG_VPC_VC_COUNT, "ng_vpc_vpc_stats");
_Static_assert(sizeof(struct ng_vpc_page_req) == 8, "page_req");
_Static_assert(sizeof(struct ng_vpc_port_stats_resp) == 24, "port_stats_resp");
_Static_assert(sizeof(struct ng_vpc_vpc_stats_resp) == 24, "vpc_stats_resp");
_Static_assert(sizeof(struct ng_vpc_config_req) == 16, "config_req");
_Static_assert(sizeof(struct ng_vpc_config_resp) == 64, "config_resp");
_Static_assert(sizeof(struct ng_vpc_reset_req) == 8, "reset_req");
_Static_assert(sizeof(struct ng_vpc_reset_page_req) == 16, "reset_page_req");
_Static_assert(sizeof(struct ng_vpc_reset_page_resp) == 24,
    "reset_page_resp");

#endif /* _NETGRAPH_NG_VPC_H_ */
