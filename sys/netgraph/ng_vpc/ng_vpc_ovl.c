/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 zombocoder <zombocoder@gmail.com>
 *
 * ng_vpc - the overlay paths (spec sections 5, 6.1, 6.3 and 6.4):
 *
 *   ovl-<vpc> in  from the VPC's overlay eiface: the router's ARP
 *                 answered back out ovl-<vpc>; IPv4 to a mapped remote
 *                 destination encapsulated in VXLAN and sent out ksock
 *                 with a sockaddr tag naming its VTEP, port 4789;
 *   ksock in      from the host's ng_ksocket: the receive binding, in
 *                 the spec's order, then decapsulated out ovl-<vpc> of
 *                 the VPC the VNI names, never out ksock again.
 *
 * The handlers follow the port paths' rules (ng_vpc_port.c): rcvdata
 * has entered the net epoch and set curvnet itself, because the receive
 * path comes from ng_ksocket's queued upcall (ng_ksocket_incoming2), run
 * by a Netgraph thread outside the epoch (ng_base.c:3443-3453 on 15.1); each handler
 * uses the hp rcvdata loaded, loads the generation once, pulls up only
 * the headers it reads, drops and counts anything it cannot do, and
 * consumes the mbuf.
 *
 * The rest: the overlay hooks' index (ng_vpc_var.h) and the ksock slot.
 */

#include <netgraph/ng_vpc/ng_vpc_var.h>
#include <netgraph/ng_vpc/ng_vpc_frame.h>

#include <netinet/in.h>

#include <netgraph/ng_ksocket.h>

/* What the receive path reads: VXLAN, Ethernet and the fixed IPv4. */
#define	NGVPC_RX_HDR_MAX	(NGVPC_VXLAN_HDR_LEN + NGVPC_INNER_HDR_MAX)
/* What the send path reads: an ARP packet, or Ethernet and IPv4. */
#define	NGVPC_TX_HDR_MAX	MAX(NGVPC_ARP_FRAME_LEN, NGVPC_INNER_HDR_MAX)

_Static_assert(NGVPC_RX_HDR_MAX <= MHLEN && NGVPC_TX_HDR_MAX <= MHLEN,
    "the overlay headers fit m_pullup");
_Static_assert(offsetof(struct sa_tag, id) == sizeof(struct m_tag) &&
    offsetof(struct sa_tag, sa) == sizeof(struct m_tag) + sizeof(ng_ID_t),
    "a sockaddr tag's payload is its id, then the sockaddr");

/* ---- Overlay hooks ----------------------------------------------- */

static void
ovlidx_free(epoch_context_t ctx)
{

	free(__containerof(ctx, struct ngvpc_ovlidx, ectx), M_NG_VPC);
}

/* The slot of vpc in idx, or NULL; idx sorted by vpc. */
static struct ngvpc_ovlent *
ovlidx_find(struct ngvpc_ovlidx *idx, uint32_t vpc)
{
	uint32_t lo, hi, mid;

	if (idx == NULL)
		return (NULL);
	for (lo = 0, hi = idx->n; lo < hi;) {
		mid = lo + (hi - lo) / 2;
		if (idx->e[mid].vpc == vpc)
			return (&idx->e[mid]);
		if (idx->e[mid].vpc < vpc)
			lo = mid + 1;
		else
			hi = mid;
	}
	return (NULL);
}

/*
 * A copy of old with vpc's slot holding hook, and without the slots no
 * hook holds; NULL if there is no memory.  eph_mtx held, so M_NOWAIT.
 */
static struct ngvpc_ovlidx *
ovlidx_add(struct ngvpc_ovlidx *old, uint32_t vpc, hook_p hook)
{
	struct ngvpc_ovlidx *idx;
	uint32_t i, n, on;
	bool done;

	on = old != NULL ? old->n : 0;
	idx = malloc(sizeof(*idx) + (on + 1) * sizeof(idx->e[0]), M_NG_VPC,
	    M_NOWAIT | M_ZERO);
	if (idx == NULL)
		return (NULL);
	for (i = n = 0, done = false; i < on; i++) {
		if (old->e[i].hook == NULL)
			continue;
		if (!done && old->e[i].vpc > vpc) {
			idx->e[n].vpc = vpc;
			idx->e[n++].hook = hook;
			done = true;
		}
		idx->e[n++] = old->e[i];
	}
	if (!done) {
		idx->e[n].vpc = vpc;
		idx->e[n++].hook = hook;
	}
	idx->n = n;
	return (idx);
}

/*
 * newhook: an ovl- hook takes its VPC's slot in the index, ksock the
 * ksock slot; each holds a reference on the hook, dropped through the
 * net epoch after disconnect (ng_vpc.c).  As with the endpoint sets, a
 * hook of the same name may arrive while the old one, already off the
 * node's list, still waits for its disconnect: the new one takes the
 * slot and the old one's detach leaves it alone.
 */
int
ngvpc_ovl_attach(priv_p priv, struct ng_vpc_hookpriv *hp)
{
	struct ngvpc_ovlidx *idx, *nidx;
	struct ngvpc_ovlent *e;

	switch (hp->info.kind) {
	case NGVPC_HK_KSOCK:
		mtx_lock(&priv->eph_mtx);
		NG_HOOK_REF(hp->hook);
		hp->held = true;
		atomic_store_rel_ptr((volatile uintptr_t *)&priv->ksock,
		    (uintptr_t)hp->hook);
		mtx_unlock(&priv->eph_mtx);
		return (0);
	case NGVPC_HK_OVL:
		break;
	default:
		return (0);
	}
	mtx_lock(&priv->eph_mtx);
	idx = priv->ovl;
	e = ovlidx_find(idx, hp->info.id);
	if (e != NULL) {
		NG_HOOK_REF(hp->hook);
		hp->held = true;
		atomic_store_rel_ptr((volatile uintptr_t *)&e->hook,
		    (uintptr_t)hp->hook);
		mtx_unlock(&priv->eph_mtx);
		return (0);
	}
	nidx = ovlidx_add(idx, hp->info.id, hp->hook);
	if (nidx == NULL) {
		mtx_unlock(&priv->eph_mtx);
		return (ENOMEM);
	}
	NG_HOOK_REF(hp->hook);
	hp->held = true;
	atomic_store_rel_ptr((volatile uintptr_t *)&priv->ovl,
	    (uintptr_t)nidx);
	mtx_unlock(&priv->eph_mtx);
	if (idx != NULL)
		NET_EPOCH_CALL(ovlidx_free, &idx->ectx);
	return (0);
}

/*
 * connect: ksock's peer is now known.  Its node id is what a received
 * tag must carry; it is written before Netgraph lets data through the
 * hook, and never changes while the hook lives.
 */
void
ngvpc_ovl_connect(struct ng_vpc_hookpriv *hp, ng_ID_t peer)
{

	if (hp->info.kind == NGVPC_HK_KSOCK)
		atomic_store_rel_32(&hp->peer_id, peer);
}

/*
 * disconnect: empty the hook's slot, in place, if it still holds this
 * hook.  A packet that loaded the hook may still send to it: the
 * reference keeps it, and Netgraph refuses it (ENETDOWN).  Nothing is
 * allocated, so nothing can fail; the next attach of a new id drops
 * the empty slots.
 */
void
ngvpc_ovl_detach(priv_p priv, struct ng_vpc_hookpriv *hp)
{
	struct ngvpc_ovlent *e;

	if (!hp->held || (hp->info.kind != NGVPC_HK_KSOCK &&
	    hp->info.kind != NGVPC_HK_OVL))
		return;
	mtx_lock(&priv->eph_mtx);
	if (hp->info.kind == NGVPC_HK_KSOCK) {
		if (priv->ksock == hp->hook)
			atomic_store_rel_ptr((volatile uintptr_t *)&priv->ksock,
			    0);
	} else {
		e = ovlidx_find(priv->ovl, hp->info.id);
		if (e != NULL && e->hook == hp->hook)
			atomic_store_rel_ptr((volatile uintptr_t *)&e->hook, 0);
	}
	mtx_unlock(&priv->eph_mtx);
}

/*
 * Shutdown: Netgraph has destroyed every hook, and no packet is inside
 * the node, so the last index goes at once.
 */
void
ngvpc_ovl_fini(priv_p priv)
{
	uint32_t i;

	KASSERT(priv->ksock == NULL, ("%s: ksock left", __func__));
	if (priv->ovl == NULL)
		return;
	for (i = 0; i < priv->ovl->n; i++)
		KASSERT(priv->ovl->e[i].hook == NULL,
		    ("%s: ovl-%u left", __func__, priv->ovl->e[i].vpc));
	free(priv->ovl, M_NG_VPC);
	priv->ovl = NULL;
}

/* The ovl- hook of vpc, or NULL; inside the net epoch. */
static hook_p
ovl_hook(priv_p priv, uint32_t vpc)
{
	struct ngvpc_ovlidx *idx;
	struct ngvpc_ovlent *e;

	NET_EPOCH_ASSERT();
	idx = (struct ngvpc_ovlidx *)atomic_load_acq_ptr(
	    (volatile uintptr_t *)&priv->ovl);
	e = ovlidx_find(idx, vpc);
	if (e == NULL)
		return (NULL);
	return ((hook_p)atomic_load_acq_ptr((volatile uintptr_t *)&e->hook));
}

/* ---- Common steps ------------------------------------------------ */

/* Every ksocket sockaddr tag on m: received, stale, or forged. */
static void
sockaddr_tags_delete(struct mbuf *m)
{
	struct m_tag *t;

	while ((t = m_tag_locate(m, NGM_KSOCKET_COOKIE,
	    NG_KSOCKET_TAG_SOCKADDR, NULL)) != NULL)
		m_tag_delete(m, t);
}

/*
 * A send that failed: no buffer or item is a memory failure; anything
 * else is the hook gone since it was loaded (ENETDOWN, ENOTCONN), which
 * the caller counts as its missing peer (no_peer, no_ksock).
 *
 * The socket's own errors never get here.  ng_ksocket marks its hook
 * NG_HOOK_FORCE_QUEUE (ng_ksocket.c:682 on 15.1); Netgraph queues any
 * item whose receiving hook is so marked and returns 0 (ng_base.c:2277,
 * 2301-2303), and ng_ksocket_rcvdata's sosend() error (ng_ksocket.c:
 * 1011-1013) goes back to the queue thread, not to us.  An unreachable
 * VTEP is visible only as the socket's own drop, not in ng_vpc.
 */
static bool
send_nomem(priv_p priv, int error)
{

	if (error == ENOMEM || error == ENOBUFS) {
		NGV_CTR(priv, nomem, 1);
		return (true);
	}
	return (false);
}

/*
 * The router's ARP request on ovl-, described by pi: answered out of
 * hook with the gateway MAC (spec section 6.4).  The overlay is looked
 * up by inner IPv4, so which MAC the router holds does not matter.
 */
static void
ovl_arp_reply(priv_p priv, const struct ngvpc_vpc *vpc, hook_p hook,
    const struct ngvpc_portinfo *pi)
{
	struct mbuf *r;
	int error;

	r = m_gethdr(M_NOWAIT, MT_DATA);
	if (r == NULL) {
		NGV_CTR(priv, nomem, 1);
		return;
	}
	r->m_len = r->m_pkthdr.len = NGVPC_ARP_REPLY_LEN;
	(void)ngvpc_build_arp_reply(mtod(r, uint8_t *), pi->sha, pi->spa,
	    pi->tpa, vpc->cfg.gw_mac, pi->sha);
	NG_SEND_DATA_ONLY(error, hook, r);
	if (error != 0) {
		if (!send_nomem(priv, error))
			NGV_VCTR(vpc, no_peer, 1);
		return;
	}
	NGV_VCTR(vpc, vpc_arp_answered, 1);
	NGV_VCTR(vpc, ovl_tx_packets, 1);
	NGV_VCTR(vpc, ovl_tx_bytes, NGVPC_ARP_REPLY_LEN);
}

/*
 * Encapsulate m for vtep: VXLAN with vni in front, and the sockaddr tag
 * ng_ksocket sends by (id 0: whichever ksocket gets it; VTEP:4789).
 * NULL (m freed, nomem counted) on failure.
 */
static struct mbuf *
ovl_encap(priv_p priv, struct mbuf *m, uint32_t vni, uint32_t vtep)
{
	struct sockaddr_in sin;
	struct sa_tag *st;
	struct m_tag *t;

	/* Only our tag may steer the datagram. */
	sockaddr_tags_delete(m);
	t = m_tag_alloc(NGM_KSOCKET_COOKIE, NG_KSOCKET_TAG_SOCKADDR,
	    sizeof(ng_ID_t) + sizeof(sin), M_NOWAIT);
	if (t == NULL)
		goto nomem;
	st = (struct sa_tag *)t;
	st->id = 0;
	memset(&sin, 0, sizeof(sin));
	sin.sin_len = sizeof(sin);
	sin.sin_family = AF_INET;
	sin.sin_port = htons(NG_VPC_VXLAN_PORT);
	sin.sin_addr.s_addr = vtep;
	memcpy(&st->sa, &sin, sizeof(sin));
	m_tag_prepend(m, t);
	M_PREPEND(m, NGVPC_VXLAN_HDR_LEN, M_NOWAIT);
	if (m == NULL) {
		NGV_CTR(priv, nomem, 1);
		return (NULL);
	}
	ngvpc_vxlan_build(mtod(m, uint8_t *), vni);
	return (m);
nomem:
	NGV_CTR(priv, nomem, 1);
	NG_FREE_M(m);
	return (NULL);
}

/* ---- Handlers ---------------------------------------------------- */

/* ovl-<vpc> in: spec sections 6.3 (send) and 6.4 (the router's ARP). */
int
ngvpc_rx_ovl(priv_p priv, struct ng_vpc_hookpriv *hp, hook_p hook,
    struct mbuf *m)
{
	const struct ngvpc_vpc *vpc;
	struct ngvpc_portinfo pi;
	enum ngvpc_verdict v;
	struct ngvpc_gen *g;
	const uint8_t *f;
	uint32_t mtu, src, dst, vtep;
	uint16_t totlen;
	hook_p ks;
	int caplen, error, len;

	NET_EPOCH_ASSERT();
	g = ngvpc_gen_active(priv);
	vpc = ngvpc_vpc_lookup(g, hp->info.id);
	if (vpc == NULL) {
		NGV_CTR(priv, unknown_vpc, 1);
		goto drop;
	}
	len = m->m_pkthdr.len;
	NGV_VCTR(vpc, ovl_rx_packets, 1);
	NGV_VCTR(vpc, ovl_rx_bytes, len);
	caplen = imin(len, NGVPC_TX_HDR_MAX);
	if ((m = ngvpc_pullup(priv, m, caplen)) == NULL)
		return (0);
	f = mtod(m, const uint8_t *);
	v = ngvpc_classify_vpcside(f, caplen, 1, 0, &pi);
	if (v == NGVPC_OVL_ARP_ANSWER) {
		NG_FREE_M(m);
		ovl_arp_reply(priv, vpc, hook, &pi);
		return (0);
	}
	/* Inner Ethernet + IPv4 only, with a sane header (6.3). */
	if (v == NGVPC_PASS_IPV4)
		v = ngvpc_inner_check_hdr(f, caplen, len, &src, &dst,
		    &totlen);
	if (v != NGVPC_PASS_IPV4) {
		/* Every other verdict is a drop and a VPC counter. */
		KASSERT(NGVPC_V_IS_VC(v), ("%s: verdict %d", __func__, v));
		if (NGVPC_V_IS_VC(v))
			counter_u64_add(vpc->ctrs->c[NGVPC_V_VC(v)], 1);
		goto drop;
	}
	if (ngvpc_map_lookup(g, vpc->cfg.vpc_id, dst, &vtep) != 0) {
		NGV_VCTR(vpc, map_miss, 1);
		goto drop;
	}
	/*
	 * Never fragment: the inner datagram, and the frame
	 * itself, padding included, fit the VPC's inner MTU.
	 */
	mtu = vpc->cfg.inner_mtu != 0 ? vpc->cfg.inner_mtu :
	    NG_VPC_INNER_MTU_DEFAULT;
	if (totlen > mtu || (uint32_t)(len - NGVPC_ETHER_HDR_LEN) > mtu) {
		NGV_VCTR(vpc, oversize, 1);
		goto drop;
	}
	ks = (hook_p)atomic_load_acq_ptr((volatile uintptr_t *)&priv->ksock);
	if (ks == NULL) {
		NGV_CTR(priv, no_ksock, 1);
		goto drop;
	}
	if ((m = ovl_encap(priv, m, vpc->cfg.vni, vtep)) == NULL)
		return (0);
	len = m->m_pkthdr.len;
	NG_SEND_DATA_ONLY(error, ks, m);
	if (error != 0) {
		if (!send_nomem(priv, error))
			NGV_CTR(priv, no_ksock, 1);
		return (0);
	}
	NGV_CTR(priv, ksock_tx_packets, 1);
	NGV_CTR(priv, ksock_tx_bytes, len);
	return (0);
drop:
	NG_FREE_M(m);
	return (0);
}

/* ksock in: spec section 6.1, steps 1 to 6 in order. */
int
ngvpc_rx_ksock(priv_p priv, struct ng_vpc_hookpriv *hp,
    hook_p hook __unused, struct mbuf *m)
{
	const struct ngvpc_vpc *vpc;
	struct sockaddr_in sin;
	enum ngvpc_verdict v;
	struct ngvpc_gen *g;
	struct m_tag *t;
	const uint8_t *f;
	uint32_t outer, src, dst, vni;
	uint16_t totlen;
	size_t off;
	uint8_t *eh;
	hook_p out;
	int caplen, error, len;

	NET_EPOCH_ASSERT();
	len = m->m_pkthdr.len;
	NGV_CTR(priv, ksock_rx_packets, 1);
	NGV_CTR(priv, ksock_rx_bytes, len);

	/* 1. The ksocket's end-of-file marker: not an attack. */
	if (len == 0) {
		NGV_CTR(priv, zero_len_eof, 1);
		goto drop;
	}

	/* 2. The sockaddr tag of the ksocket on ksock, and no other. */
	t = m_tag_locate(m, NGM_KSOCKET_COOKIE, NG_KSOCKET_TAG_SOCKADDR,
	    NULL);
	if (t == NULL) {
		NGV_CTR(priv, no_tag, 1);
		goto drop;
	}
	if (ngvpc_tag_check(t + 1, t->m_tag_len,
	    atomic_load_acq_32(&hp->peer_id), &sin) != 0) {
		NGV_CTR(priv, bad_tag, 1);
		goto drop;
	}
	/* Nothing past here reads a tag; none leaves with the frame. */
	sockaddr_tags_delete(m);

	/*
	 * 3. The outer source is an installed peer; never the host itself
	 * or loopback (setpeers refuses both; checked again here).  The
	 * outer source port plays no part.
	 */
	g = ngvpc_gen_active(priv);
	outer = sin.sin_addr.s_addr;
	if (IN_LOOPBACK(ntohl(outer)) ||
	    (g->local != 0 && outer == g->local) ||
	    !ngvpc_peer_ok(g, outer)) {
		NGV_CTR(priv, peer_unknown, 1);
		goto drop;
	}

	/* 4. VXLAN, its VNI naming a VPC. */
	caplen = imin(len, NGVPC_RX_HDR_MAX);
	if ((m = ngvpc_pullup(priv, m, caplen)) == NULL)
		return (0);
	f = mtod(m, const uint8_t *);
	if (ngvpc_vxlan_parse(f, caplen, &vni, &off) != 0) {
		NGV_CTR(priv, not_vxlan, 1);
		goto drop;
	}
	vpc = ngvpc_vpc_by_vni(g, vni);
	if (vpc == NULL) {
		NGV_CTR(priv, unknown_vni, 1);
		goto drop;
	}

	/* 5. Inner Ethernet + sane IPv4, and the binding. */
	v = ngvpc_inner_check_hdr(f + off, caplen - off, len - off, &src,
	    &dst, &totlen);
	if (v != NGVPC_PASS_IPV4) {
		KASSERT(NGVPC_V_IS_VC(v), ("%s: verdict %d", __func__, v));
		if (NGVPC_V_IS_VC(v))
			counter_u64_add(vpc->ctrs->c[NGVPC_V_VC(v)], 1);
		goto drop;
	}
	if (!ngvpc_bind_ok(g, outer, vni, src)) {
		NGV_CTR(priv, binding_miss, 1);
		goto drop;
	}

	/*
	 * 6. Out ovl-<vpc> of that VNI only, from the gateway to the
	 * overlay eiface.
	 */
	out = ovl_hook(priv, vpc->cfg.vpc_id);
	if (out == NULL) {
		NGV_VCTR(vpc, no_peer, 1);
		goto drop;
	}
	m_adj(m, (int)off);
	if ((m = ngvpc_eth_writable(priv, m)) == NULL)
		return (0);
	eh = mtod(m, uint8_t *);
	memcpy(eh, vpc->cfg.ovl_mac, 6);
	memcpy(eh + 6, vpc->cfg.gw_mac, 6);
	m->m_flags &= ~(M_BCAST | M_MCAST);
	len = m->m_pkthdr.len;
	NG_SEND_DATA_ONLY(error, out, m);
	if (error != 0) {
		if (!send_nomem(priv, error))
			NGV_VCTR(vpc, no_peer, 1);
		return (0);
	}
	NGV_VCTR(vpc, ovl_tx_packets, 1);
	NGV_VCTR(vpc, ovl_tx_bytes, len);
	return (0);
drop:
	NG_FREE_M(m);
	return (0);
}
