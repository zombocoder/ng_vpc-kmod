/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 zombocoder <zombocoder@gmail.com>
 *
 * ng_vpc - the overlay path (spec sections 5, 6.3 and 6.4):
 *
 *   ovl-<vpc> in  from the VPC's overlay eiface: the router's ARP
 *                 answered back out ovl-<vpc>; IPv4 to a mapped remote
 *                 destination, for the underlay socket (ng_vpc_ul.c).
 *
 * The handler follows the port paths' rules (ng_vpc_port.c): rcvdata
 * has entered the net epoch and set curvnet itself; the handler uses
 * the hp rcvdata loaded, loads the generation once, pulls up only the
 * headers it reads, drops and counts anything it cannot do, and
 * consumes the mbuf.
 *
 * The rest: the overlay hooks' index (ng_vpc_var.h).
 */

#include <netgraph/ng_vpc/ng_vpc_var.h>
#include <netgraph/ng_vpc/ng_vpc_frame.h>

/* What the send path reads: an ARP packet, or Ethernet and IPv4. */
#define	NGVPC_TX_HDR_MAX	MAX(NGVPC_ARP_FRAME_LEN, NGVPC_INNER_HDR_MAX)

_Static_assert(NGVPC_TX_HDR_MAX <= MHLEN, "the overlay headers fit m_pullup");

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
 * newhook: an ovl- hook takes its VPC's slot in the index and holds a
 * reference on the hook, dropped through the net epoch after
 * disconnect (ng_vpc.c).  As with the endpoint sets, a
 * hook of the same name may arrive while the old one, already off the
 * node's list, still waits for its disconnect: the new one takes the
 * slot and the old one's detach leaves it alone.
 */
int
ngvpc_ovl_attach(priv_p priv, struct ng_vpc_hookpriv *hp)
{
	struct ngvpc_ovlidx *idx, *nidx;
	struct ngvpc_ovlent *e;

	if (hp->info.kind != NGVPC_HK_OVL)
		return (0);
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

	if (!hp->held || hp->info.kind != NGVPC_HK_OVL)
		return;
	mtx_lock(&priv->eph_mtx);
	e = ovlidx_find(priv->ovl, hp->info.id);
	if (e != NULL && e->hook == hp->hook)
		atomic_store_rel_ptr((volatile uintptr_t *)&e->hook, 0);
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

	if (priv->ovl == NULL)
		return;
	for (i = 0; i < priv->ovl->n; i++)
		KASSERT(priv->ovl->e[i].hook == NULL,
		    ("%s: ovl-%u left", __func__, priv->ovl->e[i].vpc));
	free(priv->ovl, M_NG_VPC);
	priv->ovl = NULL;
}

/*
 * The ovl- hook of vpc, or NULL; inside the net epoch.  The receive
 * path's way out; unused until that path is built on the underlay
 * socket.
 */
static hook_p __unused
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

/*
 * A send out a hook that failed: no buffer or item is a memory failure;
 * anything else is the hook gone since it was loaded (ENETDOWN,
 * ENOTCONN), which the caller counts as its missing peer (no_peer).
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
	int caplen, len;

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
	/*
	 * Sending through the underlay socket is not built yet: a frame
	 * that would leave is dropped as having no underlay.
	 */
	NGV_CTR(priv, no_underlay, 1);
drop:
	NG_FREE_M(m);
	return (0);
}
