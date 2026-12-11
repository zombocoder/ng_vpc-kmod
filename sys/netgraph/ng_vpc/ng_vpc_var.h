/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 zombocoder <zombocoder@gmail.com>
 *
 * ng_vpc - private kernel structures shared across the module.
 */

#ifndef _NETGRAPH_NG_VPC_VAR_H_
#define _NETGRAPH_NG_VPC_VAR_H_

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mbuf.h>
#include <sys/epoch.h>
#include <sys/counter.h>
#include <sys/mutex.h>
#include <sys/sx.h>
#include <sys/sysctl.h>
#include <sys/tree.h>

#include <machine/atomic.h>

#include <sys/socket.h>

#include <net/vnet.h>

#include <netinet/in.h>
#include <netinet/udp_var.h>

#include <netgraph/ng_message.h>
#include <netgraph/netgraph.h>
#include <netgraph/ng_parse.h>

#include <netgraph/ng_vpc/ng_vpc.h>

MALLOC_DECLARE(M_NG_VPC);

/* What a hook name says: its kind and an id. */
enum {
	NGVPC_HK_PORT = 1,
	NGVPC_HK_POL,
	NGVPC_HK_FAB,
	NGVPC_HK_EIF,
	NGVPC_HK_OVL,
};

struct ng_vpc_hookinfo {
	uint8_t		kind;		/* NGVPC_HK_* */
	uint32_t	id;		/* ep or vpc id */
};

int	ng_vpc_parse_hookname(const char *name, struct ng_vpc_hookinfo *out);

/*
 * An endpoint's hooks (ng_vpc_port.c): port-, pol-, fab- and eif- with
 * the same id share one of these, so a packet finds its way out
 * without searching the node's hooks.  The slots are written only in
 * newhook and disconnect, under priv->eph_mtx, and read by packets
 * with an acquire load inside the net epoch.  A hook in a slot holds a
 * reference (NG_HOOK_REF), dropped through the net epoch after its
 * disconnect, so a packet that loaded it may still send to it: a
 * disconnected hook refuses with ENETDOWN.  The object itself is freed
 * through the net epoch once no hook names its id.
 */
enum {
	NGVPC_EPH_PORT,
	NGVPC_EPH_POL,
	NGVPC_EPH_FAB,
	NGVPC_EPH_EIF,
	NGVPC_EPH_COUNT
};
_Static_assert(NGVPC_HK_POL - NGVPC_HK_PORT == NGVPC_EPH_POL &&
    NGVPC_HK_FAB - NGVPC_HK_PORT == NGVPC_EPH_FAB &&
    NGVPC_HK_EIF - NGVPC_HK_PORT == NGVPC_EPH_EIF,
    "endpoint hook slots follow the hook kinds");

struct ngvpc_ephooks {
	RB_ENTRY(ngvpc_ephooks)	link;		/* eph_mtx */
	uint32_t		ep;
	u_int			nhooks;		/* eph_mtx */
	hook_p			h[NGVPC_EPH_COUNT];
	struct epoch_context	ectx;
};
RB_HEAD(ngvpc_eph_tree, ngvpc_ephooks);

/*
 * A hook's private data: what its name says, fixed at newhook.  held:
 * a set or index below holds a reference on the hook, dropped after
 * the net epoch once the hook is disconnected.
 */
struct ng_vpc_hookpriv {
	struct ng_vpc_hookinfo	info;
	hook_p			hook;
	struct ngvpc_ephooks	*eph;		/* port, pol, fab, eif */
	bool			held;
	struct epoch_context	ectx;
};

/*
 * The overlay hooks (ng_vpc_ovl.c).  The receive path leaves by
 * ovl-<vpc> for a VPC it found by VNI, so it needs that hook by id.
 * priv->ovl is an index sorted by VPC id: packets load it with an
 * acquire load inside the net epoch and bisect it, lock-free.  Only
 * newhook and disconnect change it, under priv->eph_mtx:
 *
 *   newhook of an id in the index stores the hook into its slot;
 *   newhook of a new id publishes a copy with the id added (dropping
 *   empty slots), and retires the old copy through the net epoch;
 *   disconnect empties the hook's slot if it still holds that hook,
 *   in place: it never allocates, so it cannot fail.
 *
 * Each slot's hook holds a reference, as in the endpoint sets.
 */
struct ngvpc_ovlent {
	uint32_t		vpc;
	hook_p			hook;
};

struct ngvpc_ovlidx {
	uint32_t		n;
	struct epoch_context	ectx;
	struct ngvpc_ovlent	e[];
};

/*
 * Generations (ng_vpc_gen.c).
 *
 * All configuration lives in one immutable struct ngvpc_gen, reached by
 * one pointer, priv->active.  Packets load it once, inside the net
 * epoch, and read only through it; control builds the next generation
 * beside it and publishes it with one release store.  Each table is a
 * persistent hash trie: a transaction copies only the path to what it
 * changes and shares the rest with the active generation, so a commit
 * is O(1) in table size and the generation it replaces is reclaimed
 * through the net epoch.
 */
enum ngvpc_table {
	NGVPC_T_PORT,		/* ep id -> struct ngvpc_port */
	NGVPC_T_VPC,		/* vpc id -> struct ngvpc_vpc */
	NGVPC_T_VNI,		/* VNI -> struct ngvpc_vni (index of VPCs) */
	NGVPC_T_MAP,		/* (vpc id, inner dst) -> struct ngvpc_map */
	NGVPC_T_BIND,		/* (outer src, VNI, inner src) */
	NGVPC_T_COUNT
};

/*
 * Every object of a generation starts with this.  stamp is the id of
 * the transaction that made it: that transaction, and only while it is
 * open, may change the object in place, because no published generation
 * reaches it yet.  Everything else is immutable.
 *
 * gc_next links two lists, never both at once: while the object is the
 * open transaction's own, its list of made objects (own_prev points at
 * the link to it, for O(1) removal); once published and replaced, the
 * retire list it is reclaimed from.
 */
struct ngvpc_obj {
	uint64_t		stamp;
	struct ngvpc_obj	*gc_next;
	struct ngvpc_obj	**own_prev;
	uint8_t			type;
};

/* A trie entry: its key and the key's hash. */
struct ngvpc_ent {
	struct ngvpc_obj	o;
	uint64_t		hash;
	uint64_t		k0;
	uint64_t		k1;
};

/*
 * A port's ARP token bucket (ng_vpc_port.c), kept as GCRA: tat is the
 * theoretical arrival time, in sbintime, of the next request that
 * conforms.  Lock-free: one 64-bit word, compare-and-set when a request
 * conforms, a plain load when it does not.
 */
struct ngvpc_tb {
	volatile uint64_t	tat;
};

/*
 * A counter block, owned by a port or VPC rather than by a generation:
 * every generation's object for the same id shares it, so a commit
 * never resets it.  Freed with the last object that holds it.  It is
 * also where a port's other live state lives, its ARP token bucket, for
 * the same reason (unused by a VPC).
 *
 * base[i] is what c[i] read at the last RESET_STATS of the object
 * (ng_vpc_stats.c): a counter reads as its fetch minus its base, so a
 * reset writes no per-CPU slot and interrupts no CPU.  Written and read
 * under priv->ctl only.  It lives in the same allocation, after c[].
 */
struct ngvpc_ctrs {
	volatile u_int		refs;
	u_int			n;
	struct ngvpc_tb		tb;
	uint64_t		*base;		/* n entries; ctl */
	counter_u64_t		c[];
};

struct ngvpc_port {
	struct ngvpc_ent	e;
	struct ng_vpc_port	cfg;
	struct ngvpc_ctrs	*ctrs;		/* NG_VPC_PC_COUNT */
};

/*
 * A VPC.  The dependent counts are what in the same generation names
 * it: ports and maps by id, bindings by its VNI.  A VPC with any goes
 * neither away nor off its VNI (EBUSY), so a VPC made later with the
 * same id or VNI never inherits another's objects.
 */
struct ngvpc_vpc {
	struct ngvpc_ent	e;
	struct ng_vpc_vpc	cfg;
	struct ngvpc_ctrs	*ctrs;		/* NG_VPC_VC_COUNT */
	uint32_t		nports;
	uint32_t		nmaps;
	uint32_t		nbinds;
};

struct ngvpc_vni {
	struct ngvpc_ent	e;
	const struct ngvpc_vpc	*vpc;		/* same generation */
};

struct ngvpc_map {
	struct ngvpc_ent	e;
	uint32_t		vtep;
};

struct ngvpc_bind {
	struct ngvpc_ent	e;
};

/* The peer set: sorted, without duplicates. */
struct ngvpc_peers {
	struct ngvpc_obj	o;
	uint32_t		n;
	uint32_t		addr[];
};

struct ngvpc_node;
struct ngvpc_tx;

struct ngvpc_gen {
	uint64_t		number;
	struct ngvpc_node	*root[NGVPC_T_COUNT];
	struct ngvpc_peers	*peers;		/* NULL: no peers */
	uint32_t		local;		/* host wg IPv4; 0 = unset */
	struct ng_vpc_limits	limits;		/* as set; 0 = default */
	/* Reclamation: what dies with this generation. */
	struct ngvpc_obj	*garbage;
	bool			whole;
	struct epoch_context	ectx;
};

/*
 * The underlay socket (ng_vpc_ul.c): one kernel UDP socket per node,
 * bound to the active generation's local:NG_VPC_VXLAN_PORT, or none
 * while local is 0.  ul_so is published with a release store and read
 * by packets with an acquire load inside the net epoch
 * (ngvpc_ul_get()); a socket it no longer names is closed between two
 * waits for the net epoch (ng_vpc_ul.c).  ul_addr is the address ul_so
 * is bound to, written and read under ctl only: it equals the active
 * generation's local whenever ctl is free.
 */
struct ng_vpc_priv {
	node_p		node;
	struct socket	*ul_so;		/* release store / acquire load */
	uint32_t	ul_addr;	/* ul_so's address, or 0; ctl */
	struct ngvpc_ovlidx *ovl;	/* ovl- hooks by VPC id; eph_mtx */
	struct ngvpc_gen *active;	/* release store / acquire load */
	struct sx	ctl;		/* serialises control messages */
	struct ngvpc_tx	*tx;		/* the open transaction; ctl */
	uint64_t	tx_seq;		/* the last transaction id; ctl */
	struct mtx	eph_mtx;	/* hook sets; newhook, disconnect */
	struct ngvpc_eph_tree eph_tree;
	counter_u64_t	nc[NG_VPC_NC_COUNT];
	/* The node counters' reset baselines (ng_vpc_stats.c). */
	volatile uint64_t nc_base[NG_VPC_NC_COUNT];
#ifdef INVARIANTS
	struct sysctl_ctx_list dbg_sysctl;	/* debug.ng_vpc.n<id> */
	uint64_t	dbg_hold_last_ns;	/* written under ctl */
	uint64_t	dbg_hold_max_ns;
#endif
};
typedef struct ng_vpc_priv *priv_p;

#ifdef INVARIANTS
/* debug.ng_vpc: debug kernels only (ng_vpc_gen.c, ng_vpc.c). */
SYSCTL_DECL(_debug_ng_vpc);
#endif

#define	NGV_CTR(priv, name, n)						\
	counter_u64_add((priv)->nc[NG_VPC_NC_##name], (n))
#define	NGV_PCTR(p, name, n)						\
	counter_u64_add((p)->ctrs->c[NG_VPC_PC_##name], (n))
#define	NGV_VCTR(v, name, n)						\
	counter_u64_add((v)->ctrs->c[NG_VPC_VC_##name], (n))

/*
 * The active generation, for the data path: the caller is inside the
 * net epoch and uses the one pointer it got for the whole packet.
 */
static __inline struct ngvpc_gen *
ngvpc_gen_active(priv_p priv)
{

	NET_EPOCH_ASSERT();
	return ((struct ngvpc_gen *)atomic_load_acq_ptr(
	    (volatile uintptr_t *)&priv->active));
}

/* Lookups in one generation; lock-free, never sleep. */
const struct ngvpc_port *ngvpc_port_lookup(const struct ngvpc_gen *g,
	    uint32_t ep);
const struct ngvpc_vpc *ngvpc_vpc_lookup(const struct ngvpc_gen *g,
	    uint32_t vpc);
const struct ngvpc_vpc *ngvpc_vpc_by_vni(const struct ngvpc_gen *g,
	    uint32_t vni);
bool	ngvpc_peer_ok(const struct ngvpc_gen *g, uint32_t outer_src);
bool	ngvpc_bind_ok(const struct ngvpc_gen *g, uint32_t outer_src,
	    uint32_t vni, uint32_t inner_src);
int	ngvpc_map_lookup(const struct ngvpc_gen *g, uint32_t vpc,
	    uint32_t dst, uint32_t *vtep);
uint32_t ngvpc_gen_count(const struct ngvpc_gen *g, enum ngvpc_table t);
uint32_t ngvpc_gen_npeers(const struct ngvpc_gen *g);

/*
 * Control's view of the active generation (ng_vpc_gen.c): the caller
 * holds priv->ctl, so no commit can replace it while it is read.
 */
struct ngvpc_gen *ngvpc_gen_active_ctl(priv_p priv);

/*
 * Paging a table: entries [start, start + n) in trie order, each passed
 * to emit(entry, out, index in the page).  O(depth x 64 + n).  Returns
 * how many were emitted.
 */
typedef void ngvpc_emit_t(const struct ngvpc_ent *e, void *out, u_int i);
uint32_t ngvpc_gen_page(const struct ngvpc_gen *g, enum ngvpc_table t,
	    uint32_t start, uint32_t n, ngvpc_emit_t *emit, void *out);

/* A message's argument as type, or NULL if its length is not exact. */
#define	NGVPC_ARG(msg, type)						\
	((msg)->header.arglen == sizeof(type) ?				\
	    (const type *)(const void *)(msg)->data : NULL)

/* Reply room: a reply never exceeds NG_VPC_RESP_BYTE_BUDGET. */
#define	NGVPC_PAGE_CAP(hdr, esz)					\
	((uint32_t)((NG_VPC_RESP_BYTE_BUDGET - sizeof(struct ng_mesg) -	\
	    (hdr)) / (esz)))

/*
 * One page of a table of total entries: how many from start, at most
 * max (0 = as many as fit) and at most cap, the reply budget's room.
 */
static __inline uint32_t
ngvpc_page_len(uint32_t total, uint32_t start, uint32_t max, uint32_t cap)
{

	if (max == 0 || max > cap)
		max = cap;
	if (start >= total)
		return (0);
	return (MIN(max, total - start));
}

/*
 * The port paths (ng_vpc_port.c): port-, pol-, fab- and eif- in.  The
 * caller (rcvdata) has entered the net epoch, set curvnet to the node's
 * VNET and loaded hp, the hook's private data, once and non-NULL.  A
 * handler uses that hp and never reads NG_HOOK_PRIVATE(hook) again:
 * one load is the rule that keeps the handlers right whatever runs
 * disconnect (on 15.1 always a writer on this node, see rcvdata), and
 * hp stays valid until the epoch ends.  Each handler consumes m.
 */
int	ngvpc_rx_port(priv_p priv, struct ng_vpc_hookpriv *hp, hook_p hook,
	    struct mbuf *m);
int	ngvpc_rx_pol(priv_p priv, struct ng_vpc_hookpriv *hp, hook_p hook,
	    struct mbuf *m);
int	ngvpc_rx_fab(priv_p priv, struct ng_vpc_hookpriv *hp, hook_p hook,
	    struct mbuf *m);
int	ngvpc_rx_eif(priv_p priv, struct ng_vpc_hookpriv *hp, hook_p hook,
	    struct mbuf *m);

/*
 * The overlay paths (ng_vpc_ovl.c): ovl- in (send, spec section 6.3,
 * and the router's ARP, 6.4), called as the port paths are, above; the
 * receive path (6.1) is the underlay socket's callback, ngvpc_ul_input()
 * below.  ngvpc_mbuf_scrub() clears a packet header of the VNET it
 * leaves (tags, checksum state, rcvif, flow id and hash, protocol and
 * link-level flags) and sets FIB 0.
 */
int	ngvpc_rx_ovl(priv_p priv, struct ng_vpc_hookpriv *hp, hook_p hook,
	    struct mbuf *m);
void	ngvpc_mbuf_scrub(struct mbuf *m);

/* Endpoint hook sets: node life, newhook, disconnect. */
void	ngvpc_eph_init(priv_p priv);
void	ngvpc_eph_fini(priv_p priv);
int	ngvpc_eph_attach(priv_p priv, struct ng_vpc_hookpriv *hp);
void	ngvpc_eph_detach(priv_p priv, struct ng_vpc_hookpriv *hp);

/* The overlay hooks (ovl-): newhook, disconnect, shutdown. */
int	ngvpc_ovl_attach(priv_p priv, struct ng_vpc_hookpriv *hp);
void	ngvpc_ovl_detach(priv_p priv, struct ng_vpc_hookpriv *hp);
void	ngvpc_ovl_fini(priv_p priv);

/*
 * The underlay socket (ng_vpc_ul.c).  Control side, outside the net
 * epoch (each may sleep), under priv->ctl or from shutdown (a writer:
 * no control message runs beside it):
 *   ngvpc_ul_prepare: a new socket in the node's VNET, its tunnelling
 *                     callbacks registered, bound to addr:4789; *sop is
 *                     NULL for addr 0.  Nothing is published.
 *   ngvpc_ul_publish: make so (bound to addr) the node's socket, then
 *                     close the one it replaces; on return no packet
 *                     and no callback can still use that one.
 *   ngvpc_ul_abort:   close a prepared socket that was never published.
 *   ngvpc_ul_close:   ngvpc_ul_publish(priv, NULL, 0).
 * Data side, inside the net epoch:
 *   ngvpc_ul_get:     the node's socket, or NULL; one load per packet.
 *   ngvpc_ul_input:   the tunnelling callback (udp_tun_func_t), the
 *                     receive path, in ng_vpc_ovl.c: the mbuf starts at
 *                     the outer IPv4 header, off is its length; always
 *                     consumes it.
 *   ngvpc_ul_icmp:    the ICMP error callback (udp_tun_icmp_t).
 */
int	ngvpc_ul_prepare(priv_p priv, uint32_t addr, struct socket **sop);
void	ngvpc_ul_publish(priv_p priv, struct socket *so, uint32_t addr);
void	ngvpc_ul_abort(struct socket *so);
void	ngvpc_ul_close(priv_p priv);
struct socket *ngvpc_ul_get(priv_p priv);
bool	ngvpc_ul_input(struct mbuf *m, int off, struct inpcb *inp,
	    const struct sockaddr *sa, void *ctx);
void	ngvpc_ul_icmp(udp_tun_icmp_param_t p);

/*
 * Data path helpers (ng_vpc_port.c), shared by both paths.  Each frees
 * m and counts nomem when it fails, and returns NULL then.
 *   ngvpc_pullup:       the first len (<= m's length) bytes contiguous;
 *   ngvpc_eth_writable: the 14-byte Ethernet header contiguous and
 *                       writable, m holding at least that much.
 */
struct mbuf *ngvpc_pullup(priv_p priv, struct mbuf *m, int len);
struct mbuf *ngvpc_eth_writable(priv_p priv, struct mbuf *m);

/* The ARP token bucket: true if one more request may be answered now. */
bool	ngvpc_tb_take(struct ngvpc_tb *tb, uint32_t rate, uint32_t burst);

/* Module unload: wait for the task that frees aborted transactions. */
void	ngvpc_reap_fini(void);

/* Node life (constructor, shutdown) and control messages. */
void	ngvpc_gen_init(priv_p priv);
void	ngvpc_gen_fini(priv_p priv);
bool	ngvpc_tx_open(priv_p priv);
int	ngvpc_ctl_msg(priv_p priv, struct ng_mesg *msg,
	    struct ng_mesg **resp);

/*
 * Statistics (ng_vpc_stats.c).  GET_STATS takes no lock and runs from
 * rcvmsg; the others run from ngvpc_ctl_msg, under priv->ctl.
 */
int	ngvpc_stats_get(priv_p priv, struct ng_mesg *msg,
	    struct ng_mesg **resp);
int	ngvpc_stats_objects(priv_p priv, struct ng_mesg *msg,
	    struct ng_mesg **resp, enum ngvpc_table t);
int	ngvpc_stats_reset(priv_p priv, struct ng_mesg *msg);
int	ngvpc_stats_reset_page(priv_p priv, struct ng_mesg *msg,
	    struct ng_mesg **rp);

#endif /* _NETGRAPH_NG_VPC_VAR_H_ */
