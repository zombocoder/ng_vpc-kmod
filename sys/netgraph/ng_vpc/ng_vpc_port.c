/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 zombocoder <zombocoder@gmail.com>
 *
 * ng_vpc - the port paths (spec sections 5, 6.2 and 6.4):
 *
 *   port-<ep> in  the guest's tap: binding check, ARP answered back out
 *                 port-<ep>, IPv4 out pol-<ep> unchanged;
 *   pol-<ep> in   from ng_policy toward the guest: out port-<ep> with
 *                 destination := bound guest MAC, source := gateway MAC;
 *   fab-<ep> in   from ng_policy toward the VPC: out eif-<ep> with
 *                 destination := eif_mac;
 *   eif-<ep> in   from the endpoint's eiface in the VPC router's VNET:
 *                 the router's ARP for the guest's address answered back
 *                 out eif-<ep>, IPv4 from eif_mac out fab-<ep> unchanged.
 *
 * Rules every handler follows.  rcvdata has entered the net epoch, set
 * curvnet and loaded the hook's private data (hp) once; the handler uses
 * that hp and never reads NG_HOOK_PRIVATE() again (one load, inside
 * the epoch, whatever runs disconnect; ng_vpc_var.h, rcvdata).  It
 * loads the active generation once and decides from it alone.  It
 * pulls up only the bytes its classifier reads.  It never forwards
 * without a peer hook, and drops and counts anything it cannot do (an
 * unknown port, a missing peer, malformed input, a failed allocation).
 * It consumes the mbuf and returns 0: a drop is the node's to count,
 * not an error for whoever sent the frame.  Replies go out the hook
 * the request came in on.
 *
 * The rest: the per-endpoint hook sets that let a packet find its way
 * out, and the per-port ARP token bucket.
 */

#include <sys/time.h>

#include <netgraph/ng_vpc/ng_vpc_var.h>
#include <netgraph/ng_vpc/ng_vpc_frame.h>

_Static_assert(NGVPC_ARP_REPLY_LEN <= MHLEN,
    "an ARP reply fits one header mbuf");
_Static_assert(NGVPC_PORT_HDR_MAX <= MHLEN,
    "the port classifier's headers fit m_pullup");

/* ---- Endpoint hook sets ------------------------------------------- */

static int
eph_cmp(const struct ngvpc_ephooks *a, const struct ngvpc_ephooks *b)
{

	return (a->ep < b->ep ? -1 : a->ep > b->ep);
}

RB_GENERATE_STATIC(ngvpc_eph_tree, ngvpc_ephooks, link, eph_cmp);

void
ngvpc_eph_init(priv_p priv)
{

	mtx_init(&priv->eph_mtx, "ng_vpc hooks", NULL, MTX_DEF);
	RB_INIT(&priv->eph_tree);
}

/* Shutdown: Netgraph has destroyed every hook, so the tree is empty. */
void
ngvpc_eph_fini(priv_p priv)
{

	KASSERT(RB_EMPTY(&priv->eph_tree),
	    ("%s: endpoint hook sets left", __func__));
	mtx_destroy(&priv->eph_mtx);
}

static bool
eph_kind(uint8_t kind)
{

	return (kind >= NGVPC_HK_PORT && kind <= NGVPC_HK_EIF);
}

/*
 * newhook: put a port-, pol-, fab- or eif- hook in its endpoint's set,
 * making the set if this is the endpoint's first hook.  Other kinds
 * have no set.  The slot holds a hook reference, released through the
 * net epoch after disconnect (ng_vpc.c).  Netgraph refuses a duplicate
 * name, but it removes a hook from the node's list before it calls
 * disconnect, so a hook of the same name may be added while the old one
 * is still in its slot: the new one takes the slot, and the old one's
 * detach leaves it alone.
 */
int
ngvpc_eph_attach(priv_p priv, struct ng_vpc_hookpriv *hp)
{
	struct ngvpc_ephooks key, *eph, *fresh;
	u_int slot;

	if (!eph_kind(hp->info.kind))
		return (0);
	slot = hp->info.kind - NGVPC_HK_PORT;
	/* newhook may not sleep (ng_vpc.c), so M_NOWAIT, before the lock. */
	fresh = malloc(sizeof(*fresh), M_NG_VPC, M_NOWAIT | M_ZERO);
	if (fresh == NULL)
		return (ENOMEM);
	key.ep = hp->info.id;
	mtx_lock(&priv->eph_mtx);
	eph = RB_FIND(ngvpc_eph_tree, &priv->eph_tree, &key);
	if (eph == NULL) {
		eph = fresh;
		fresh = NULL;
		eph->ep = hp->info.id;
		RB_INSERT(ngvpc_eph_tree, &priv->eph_tree, eph);
	}
	eph->nhooks++;
	NG_HOOK_REF(hp->hook);
	hp->held = true;
	atomic_store_rel_ptr((volatile uintptr_t *)&eph->h[slot],
	    (uintptr_t)hp->hook);
	hp->eph = eph;
	mtx_unlock(&priv->eph_mtx);
	free(fresh, M_NG_VPC);
	return (0);
}

static void
eph_free(epoch_context_t ctx)
{

	free(__containerof(ctx, struct ngvpc_ephooks, ectx), M_NG_VPC);
}

/*
 * disconnect: empty the hook's slot.  A packet that loaded the hook
 * before may still send to it; the reference keeps it allocated and
 * Netgraph refuses a disconnected hook (ENETDOWN).  hp->eph stays set:
 * the set outlives every packet that can reach it through hp, as it is
 * freed through the net epoch too.
 */
void
ngvpc_eph_detach(priv_p priv, struct ng_vpc_hookpriv *hp)
{
	struct ngvpc_ephooks *eph = hp->eph;
	u_int slot;

	if (eph == NULL)
		return;
	slot = hp->info.kind - NGVPC_HK_PORT;
	mtx_lock(&priv->eph_mtx);
	if (eph->h[slot] == hp->hook)
		atomic_store_rel_ptr((volatile uintptr_t *)&eph->h[slot], 0);
	KASSERT(eph->nhooks > 0, ("%s: set of ep %u has no hooks", __func__,
	    eph->ep));
	if (--eph->nhooks == 0) {
		RB_REMOVE(ngvpc_eph_tree, &priv->eph_tree, eph);
		NET_EPOCH_CALL(eph_free, &eph->ectx);
	}
	mtx_unlock(&priv->eph_mtx);
}

/* The endpoint's hook in slot, or NULL; inside the net epoch. */
static hook_p
eph_hook(const struct ng_vpc_hookpriv *hp, u_int slot)
{

	NET_EPOCH_ASSERT();
	return ((hook_p)atomic_load_acq_ptr(
	    (volatile uintptr_t *)&hp->eph->h[slot]));
}

/* ---- ARP token bucket -------------------------------------------- */

/* Far beyond any useful burst, and far from wrapping uptime. */
#define	NGVPC_TB_SPAN_MAX	((uint64_t)1 << 62)

/*
 * GCRA, the token bucket as one timestamp.  A request conforms if,
 * counting it, the bucket's theoretical arrival time tat stays within
 * burst emission intervals of now; it then moves tat on by one
 * interval.  So up to burst requests pass at once, then one per
 * 1/rate s.  rate and burst 0 mean the defaults (TX_SETLIMITS).
 *
 * Lock-free: a conforming request publishes the new tat with one
 * compare-and-set and retries if another CPU moved it first; a request
 * over the limit only loads tat, so a flood of them leaves the cache
 * line shared.  Time is getsbinuptime(): no timecounter read, at tick
 * resolution, which only delays a refill by up to one tick.
 */
bool
ngvpc_tb_take(struct ngvpc_tb *tb, uint32_t rate, uint32_t burst)
{
	uint64_t base, now, span, t, tat;

	if (rate == 0)
		rate = NG_VPC_ARP_RATE_DEFAULT;
	if (burst == 0)
		burst = NG_VPC_ARP_BURST_DEFAULT;
	t = (uint64_t)SBT_1S / rate;		/* >= 1: rate < 2^32 */
	span = (uint64_t)burst * t;		/* < 2^64 */
	if (span > NGVPC_TB_SPAN_MAX)
		span = NGVPC_TB_SPAN_MAX;
	now = (uint64_t)getsbinuptime();
	tat = atomic_load_64(&tb->tat);
	do {
		base = tat > now ? tat : now;
		/* base - now <= an earlier span <= 2^62: no wrap. */
		if (base - now + t > span)
			return (false);
	} while (!atomic_fcmpset_64(&tb->tat, &tat, base + t));
	return (true);
}

/* ---- Common steps ------------------------------------------------ */

/* A port and its VPC in g; NULL if either is missing. */
static const struct ngvpc_port *
port_get(const struct ngvpc_gen *g, uint32_t ep, const struct ngvpc_vpc **vp)
{
	const struct ngvpc_port *port;

	port = ngvpc_port_lookup(g, ep);
	if (port == NULL)
		return (NULL);
	/* A VPC with ports is never deleted; fail closed all the same. */
	*vp = ngvpc_vpc_lookup(g, port->cfg.vpc_id);
	return (*vp != NULL ? port : NULL);
}

/*
 * A send that failed: Netgraph or the peer refused it and freed it.
 * No buffer or item is a memory failure; anything else (a hook
 * disconnected since it was loaded: ENETDOWN) means there was no peer
 * to take it.
 */
static void
count_send_error(priv_p priv, const struct ngvpc_port *port, int error,
    int nopeer_ctr)
{

	if (error == ENOMEM || error == ENOBUFS)
		NGV_CTR(priv, nomem, 1);
	else
		counter_u64_add(port->ctrs->c[nopeer_ctr], 1);
}

/* A side's tx packet counter; its bytes counter is the next one. */
_Static_assert(NG_VPC_PC_port_tx_bytes == NG_VPC_PC_port_tx_packets + 1 &&
    NG_VPC_PC_eif_tx_bytes == NG_VPC_PC_eif_tx_packets + 1 &&
    NG_VPC_PC_pol_tx_bytes == NG_VPC_PC_pol_tx_packets + 1 &&
    NG_VPC_PC_fab_tx_bytes == NG_VPC_PC_fab_tx_packets + 1,
    "tx bytes follow tx packets");

/*
 * Send m out of hook.  On success count it as tx on that hook (tx_ctr);
 * else count the failure.
 */
static void
send_out(priv_p priv, const struct ngvpc_port *port, hook_p hook,
    struct mbuf *m, int tx_ctr, int nopeer_ctr)
{
	int error, len;

	len = m->m_pkthdr.len;
	NG_SEND_DATA_ONLY(error, hook, m);
	if (error != 0) {
		count_send_error(priv, port, error, nopeer_ctr);
		return;
	}
	counter_u64_add(port->ctrs->c[tx_ctr], 1);
	counter_u64_add(port->ctrs->c[tx_ctr + 1], len);
}

/*
 * An ARP reply (ngvpc_build_arp_reply()) to the request described by
 * pi, for the address tpa, from reply_mac to dst_mac, out of hook.  On
 * success counts answered_ctr and the reply as tx (tx_ctr); else the
 * failure.  Answers are counted only once Netgraph has taken them.
 */
static void
arp_reply(priv_p priv, const struct ngvpc_port *port, hook_p hook,
    const struct ngvpc_portinfo *pi, uint32_t tpa, const uint8_t *reply_mac,
    const uint8_t *dst_mac, int answered_ctr, int tx_ctr)
{
	struct mbuf *r;
	int error;

	r = m_gethdr(M_NOWAIT, MT_DATA);
	if (r == NULL) {
		NGV_CTR(priv, nomem, 1);
		return;
	}
	r->m_len = r->m_pkthdr.len = NGVPC_ARP_REPLY_LEN;
	(void)ngvpc_build_arp_reply(mtod(r, uint8_t *), pi->sha, pi->spa, tpa,
	    reply_mac, dst_mac);
	NG_SEND_DATA_ONLY(error, hook, r);
	if (error != 0) {
		count_send_error(priv, port, error, NG_VPC_PC_no_peer);
		return;
	}
	counter_u64_add(port->ctrs->c[answered_ctr], 1);
	counter_u64_add(port->ctrs->c[tx_ctr], 1);
	counter_u64_add(port->ctrs->c[tx_ctr + 1], NGVPC_ARP_REPLY_LEN);
}

/*
 * Make the first len bytes of m contiguous.  NULL (m freed, nomem
 * counted) if that fails; len <= m's length.
 */
struct mbuf *
ngvpc_pullup(priv_p priv, struct mbuf *m, int len)
{

	if (m->m_len < len && (m = m_pullup(m, len)) == NULL)
		NGV_CTR(priv, nomem, 1);
	return (m);
}

/*
 * Make m's Ethernet header contiguous and writable, to rewrite its
 * addresses.  A first mbuf that shares its storage (M_WRITABLE false)
 * gets a fresh header mbuf in front of it instead of a copy of the
 * frame.  NULL (m freed, nomem counted) on failure; m holds at least
 * an Ethernet header.
 */
struct mbuf *
ngvpc_eth_writable(priv_p priv, struct mbuf *m)
{
	uint8_t eh[NGVPC_ETHER_HDR_LEN];

	if ((m = ngvpc_pullup(priv, m, sizeof(eh))) == NULL)
		return (NULL);
	if (M_WRITABLE(m))
		return (m);
	m_copydata(m, 0, sizeof(eh), (caddr_t)eh);
	m_adj(m, sizeof(eh));
	M_PREPEND(m, sizeof(eh), M_NOWAIT);
	if (m == NULL) {
		NGV_CTR(priv, nomem, 1);
		return (NULL);
	}
	memcpy(mtod(m, uint8_t *), eh, sizeof(eh));
	return (m);
}

/* ---- Handlers ---------------------------------------------------- */

/* port-<ep> in: spec section 6.2. */
int
ngvpc_rx_port(priv_p priv, struct ng_vpc_hookpriv *hp, hook_p hook,
    struct mbuf *m)
{
	const struct ngvpc_port *port;
	const struct ngvpc_vpc *vpc;
	struct ngvpc_portinfo pi;
	struct ngvpc_portcfg pc;
	enum ngvpc_verdict v;
	struct ngvpc_gen *g;
	hook_p out;
	int caplen, len;

	NET_EPOCH_ASSERT();
	g = ngvpc_gen_active(priv);
	port = port_get(g, hp->info.id, &vpc);
	if (port == NULL) {
		NGV_CTR(priv, no_port_config, 1);
		goto drop;
	}
	len = m->m_pkthdr.len;
	NGV_PCTR(port, port_rx_packets, 1);
	NGV_PCTR(port, port_rx_bytes, len);
	caplen = imin(len, NGVPC_PORT_HDR_MAX);
	if ((m = ngvpc_pullup(priv, m, caplen)) == NULL)
		return (0);
	memcpy(pc.mac, port->cfg.mac, sizeof(pc.mac));
	memcpy(pc.gw_mac, vpc->cfg.gw_mac, sizeof(pc.gw_mac));
	pc.ip = port->cfg.ipv4;
	v = ngvpc_classify_port_hdr(mtod(m, const uint8_t *), caplen, len,
	    &pc, &pi);
	switch (v) {
	case NGVPC_PASS_IPV4:
		/* Fail closed: without a policy peer, nothing passes. */
		out = eph_hook(hp, NGVPC_EPH_POL);
		if (out == NULL) {
			NGV_PCTR(port, no_policy_peer, 1);
			goto drop;
		}
		send_out(priv, port, out, m, NG_VPC_PC_pol_tx_packets,
		    NG_VPC_PC_no_policy_peer);
		return (0);
	case NGVPC_ARP_ANSWER:
		NG_FREE_M(m);
		if (!ngvpc_tb_take(&port->ctrs->tb, g->limits.arp_rate,
		    g->limits.arp_burst)) {
			NGV_PCTR(port, arp_ratelimited, 1);
			return (0);
		}
		arp_reply(priv, port, hook, &pi, pi.tpa, vpc->cfg.gw_mac,
		    port->cfg.mac, NG_VPC_PC_arp_answered,
		    NG_VPC_PC_port_tx_packets);
		return (0);
	default:
		/* Every other verdict is a drop and its counter's index. */
		KASSERT(NGVPC_V_IS_PC(v), ("%s: verdict %d", __func__, v));
		if (NGVPC_V_IS_PC(v))
			counter_u64_add(port->ctrs->c[v], 1);
		goto drop;
	}
drop:
	NG_FREE_M(m);
	return (0);
}

/*
 * pol-<ep> in, toward the guest, and fab-<ep> in, toward the VPC:
 * rewrite the Ethernet addresses and send out of the port's other
 * hook.  A frame too short to have an Ethernet header counts as
 * ethertype.
 */
static int
rx_rewrite(priv_p priv, struct ng_vpc_hookpriv *hp, struct mbuf *m,
    bool to_guest)
{
	const struct ngvpc_port *port;
	const struct ngvpc_vpc *vpc;
	struct ngvpc_gen *g;
	uint8_t *eh;
	hook_p out;

	NET_EPOCH_ASSERT();
	g = ngvpc_gen_active(priv);
	port = port_get(g, hp->info.id, &vpc);
	if (port == NULL) {
		NGV_CTR(priv, no_port_config, 1);
		goto drop;
	}
	if (m->m_pkthdr.len < NGVPC_ETHER_HDR_LEN) {
		NGV_PCTR(port, ethertype, 1);
		goto drop;
	}
	out = eph_hook(hp, to_guest ? NGVPC_EPH_PORT : NGVPC_EPH_EIF);
	if (out == NULL) {
		NGV_PCTR(port, no_peer, 1);
		goto drop;
	}
	if ((m = ngvpc_eth_writable(priv, m)) == NULL)
		return (0);
	eh = mtod(m, uint8_t *);
	if (to_guest) {
		memcpy(eh, port->cfg.mac, 6);
		memcpy(eh + 6, vpc->cfg.gw_mac, 6);
		send_out(priv, port, out, m, NG_VPC_PC_port_tx_packets,
		    NG_VPC_PC_no_peer);
	} else {
		memcpy(eh, port->cfg.eif_mac, 6);
		send_out(priv, port, out, m, NG_VPC_PC_eif_tx_packets,
		    NG_VPC_PC_no_peer);
	}
	return (0);
drop:
	NG_FREE_M(m);
	return (0);
}

/* pol-<ep> in: out port-<ep>, dst := bound guest MAC, src := gw MAC. */
int
ngvpc_rx_pol(priv_p priv, struct ng_vpc_hookpriv *hp, hook_p hook __unused,
    struct mbuf *m)
{

	return (rx_rewrite(priv, hp, m, true));
}

/* fab-<ep> in: out eif-<ep>, dst := eif_mac. */
int
ngvpc_rx_fab(priv_p priv, struct ng_vpc_hookpriv *hp, hook_p hook __unused,
    struct mbuf *m)
{

	return (rx_rewrite(priv, hp, m, false));
}

/* eif-<ep> in: spec section 6.4. */
int
ngvpc_rx_eif(priv_p priv, struct ng_vpc_hookpriv *hp, hook_p hook,
    struct mbuf *m)
{
	const struct ngvpc_port *port;
	const struct ngvpc_vpc *vpc;
	struct ngvpc_portinfo pi;
	enum ngvpc_verdict v;
	struct ngvpc_gen *g;
	hook_p out;
	int caplen, len;

	NET_EPOCH_ASSERT();
	g = ngvpc_gen_active(priv);
	port = port_get(g, hp->info.id, &vpc);
	if (port == NULL) {
		NGV_CTR(priv, no_port_config, 1);
		goto drop;
	}
	len = m->m_pkthdr.len;
	NGV_PCTR(port, eif_rx_packets, 1);
	NGV_PCTR(port, eif_rx_bytes, len);
	/* The classifier reads at most a whole ARP packet. */
	caplen = imin(len, NGVPC_ARP_FRAME_LEN);
	if ((m = ngvpc_pullup(priv, m, caplen)) == NULL)
		return (0);
	v = ngvpc_classify_vpcside(mtod(m, const uint8_t *), caplen, 0,
	    port->cfg.ipv4, &pi);
	switch (v) {
	case NGVPC_PASS_IPV4:
		/* Only the eiface itself may send into the port. */
		if (memcmp(mtod(m, const uint8_t *) + 6, port->cfg.eif_mac,
		    6) != 0) {
			NGV_PCTR(port, eif_bad_src, 1);
			goto drop;
		}
		out = eph_hook(hp, NGVPC_EPH_FAB);
		if (out == NULL) {
			NGV_PCTR(port, no_peer, 1);
			goto drop;
		}
		send_out(priv, port, out, m, NG_VPC_PC_fab_tx_packets,
		    NG_VPC_PC_no_peer);
		return (0);
	case NGVPC_VPC_ARP_ANSWER:
		/* The guest answers for its address: sha = bound MAC. */
		NG_FREE_M(m);
		arp_reply(priv, port, hook, &pi, port->cfg.ipv4, port->cfg.mac,
		    pi.sha, NG_VPC_PC_vpc_arp_answered,
		    NG_VPC_PC_eif_tx_packets);
		return (0);
	default:
		KASSERT(NGVPC_V_IS_PC(v), ("%s: verdict %d", __func__, v));
		if (NGVPC_V_IS_PC(v))
			counter_u64_add(port->ctrs->c[v], 1);
		goto drop;
	}
drop:
	NG_FREE_M(m);
	return (0);
}
