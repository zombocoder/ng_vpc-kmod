/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 zombocoder <zombocoder@gmail.com>
 *
 * ng_vpc - the overlay paths (spec sections 5, 6.1, 6.3 and 6.4):
 *
 *   ovl-<vpc> in  from the VPC's overlay eiface: the router's ARP
 *                 answered back out ovl-<vpc>; IPv4 to a mapped remote
 *                 destination scrubbed, encapsulated (VXLAN, outer
 *                 IPv4/UDP from local:4789, DF) and sent by
 *                 ip_output() while the node has its underlay socket
 *                 (ng_vpc_ul.c).
 *   underlay in   a datagram at the underlay socket, through its UDP
 *                 tunnelling callback: the receive binding, in the
 *                 spec's order, then decapsulated, scrubbed and sent out
 *                 ovl-<vpc> of the VPC the VNI names, never back to the
 *                 underlay.
 *
 * Both follow the port paths' rules (ng_vpc_port.c): each runs inside
 * the net epoch with curvnet set (for ovl-, rcvdata entered the one and
 * set the other; for the callback, udp_input() did), loads the
 * generation once, pulls up only the headers it reads, drops and counts
 * anything it cannot do, and consumes the mbuf.
 *
 * The rest: the overlay hooks' index (ng_vpc_var.h).
 */

#include <netgraph/ng_vpc/ng_vpc_var.h>
#include <netgraph/ng_vpc/ng_vpc_frame.h>

#include <netinet/in_systm.h>
#include <netinet/ip.h>
#include <netinet/ip_var.h>
#include <netinet/udp.h>

/* What the receive path reads: VXLAN, Ethernet and the fixed IPv4. */
#define	NGVPC_RX_HDR_MAX	(NGVPC_VXLAN_HDR_LEN + NGVPC_INNER_HDR_MAX)
/* The most the callback pulls up: outer IPv4 with options, UDP, those. */
#define	NGVPC_RX_PULL_MAX						\
	((0xf << 2) + (int)sizeof(struct udphdr) + NGVPC_RX_HDR_MAX)
/* What the send path reads: an ARP packet, or Ethernet and IPv4. */
#define	NGVPC_TX_HDR_MAX	MAX(NGVPC_ARP_FRAME_LEN, NGVPC_INNER_HDR_MAX)

_Static_assert(NGVPC_RX_PULL_MAX <= MHLEN && NGVPC_TX_HDR_MAX <= MHLEN,
    "the overlay headers fit m_pullup");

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

/*
 * Strip m's packet header of what belonged to where it came from, as it
 * crosses between the host's VNET and a VPC router's: every mbuf tag
 * (PF's included), the checksum state (the receiver verifies in
 * software), the receiving interfaces, the flow id and hash type, the
 * protocol flags (M_SKIP_FIREWALL among them) and the link-level ones
 * (broadcast, multicast, promiscuous, VLAN tag, timestamps); FIB 0.
 * M_PKTHDR and the flags that describe storage stay.  A send tag
 * (never on a received packet; it shares the rcvif slot) is released
 * first.  Both paths use FIB 0, the host's default.
 */
void
ngvpc_mbuf_scrub(struct mbuf *m)
{

	M_ASSERTPKTHDR(m);
	m_tag_delete_chain(m, NULL);
	if ((m->m_pkthdr.csum_flags & CSUM_SND_TAG) != 0)
		m_snd_tag_rele(m->m_pkthdr.snd_tag);
	m->m_pkthdr.csum_flags = 0;
	m->m_pkthdr.csum_data = 0;
	m->m_pkthdr.rcvif = NULL;
	m->m_pkthdr.leaf_rcvif = NULL;
	m->m_pkthdr.flowid = 0;
	M_HASHTYPE_CLEAR(m);
	m_clrprotoflags(m);
	m->m_flags &= ~(M_BCAST | M_MCAST | M_PROMISC | M_VLANTAG | M_TSTMP |
	    M_TSTMP_HPREC | M_TSTMP_LRO);
	M_SETFIB(m, 0);
}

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

/*
 * Send the inner frame m to vtep from local (spec section 6.3): scrub
 * it, put VXLAN with vni and the outer IPv4/UDP headers in front, and
 * hand it to ip_output() in the host's VNET.  DF is set, so a datagram
 * too long for the route is refused (EMSGSIZE), never fragmented.  The
 * route is looked up in FIB 0, which the scrub sets, and the host's
 * firewall sees the datagram with no tag or flag of the router's VNET.
 * Consumes m.
 */
static void
ovl_send(priv_p priv, struct mbuf *m, uint32_t vni, uint32_t local,
    uint32_t vtep)
{
	int error, plen;

	ngvpc_mbuf_scrub(m);
	plen = NGVPC_VXLAN_HDR_LEN + m->m_pkthdr.len;
	if (plen > IP_MAXPACKET - NGVPC_OUTER_HDR_LEN) {
		/* Never: the inner MTU check bounds the frame. */
		NGV_CTR(priv, tx_error, 1);
		m_freem(m);
		return;
	}
	M_PREPEND(m, NGVPC_OUTER_HDR_LEN + NGVPC_VXLAN_HDR_LEN, M_NOWAIT);
	if (m == NULL) {
		NGV_CTR(priv, nomem, 1);
		return;
	}
	ngvpc_vxlan_build(mtod(m, uint8_t *) + NGVPC_OUTER_HDR_LEN, vni);
	CURVNET_SET(priv->node->nd_vnet);
	error = ngvpc_outer_build(mtod(m, uint8_t *), NGVPC_OUTER_HDR_LEN,
	    local, vtep, (uint16_t)plen, (uint8_t)V_ip_defttl);
	KASSERT(error == 0, ("%s: outer header %d", __func__, error));
	error = ip_output(m, NULL, NULL, 0, NULL, NULL);
	CURVNET_RESTORE();
	if (error != 0) {
		if (error == ENOBUFS || error == ENOMEM)
			NGV_CTR(priv, nomem, 1);
		else
			NGV_CTR(priv, tx_error, 1);
		return;
	}
	NGV_CTR(priv, underlay_tx_packets, 1);
	NGV_CTR(priv, underlay_tx_bytes, plen);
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
	 * Only while the node has its socket, and from the generation's
	 * local: in a commit's window the socket may still be the one
	 * bound to the old address, or none yet.
	 */
	if (g->local == 0 || ngvpc_ul_get(priv) == NULL) {
		NGV_CTR(priv, no_underlay, 1);
		goto drop;
	}
	ovl_send(priv, m, vpc->cfg.vni, g->local, vtep);
	return (0);
drop:
	NG_FREE_M(m);
	return (0);
}

/*
 * The underlay socket's tunnelling callback (udp_tun_func_t), from
 * udp_append(): inside the net epoch udp_input() entered, curvnet the
 * socket's, m starting at the outer IPv4 header, off its length, the
 * UDP header after it, then VXLAN; sa the outer source.  Spec section
 * 6.1, steps 3 to 6 in order (steps 1 and 2, the ksocket's EOF marker
 * and sockaddr tag, went with ng_ksocket).  ctx is priv, which outlives
 * every call (ng_vpc_ul.c).
 *
 * Everything is judged by the generation loaded here: its peers, VNIs
 * and bindings, and its local as the host's own address.  A commit
 * that moves local has two windows where socket and generation differ,
 * both harmless for that reason: the new socket, bound before the
 * publish, may receive while the old generation is still active, and
 * the socket being replaced may receive after the new generation is
 * published.  Always consumes m.
 */
bool
ngvpc_ul_input(struct mbuf *m, int off, struct inpcb *inp __unused,
    const struct sockaddr *sa, void *ctx)
{
	priv_p priv = ctx;
	const struct ngvpc_vpc *vpc;
	enum ngvpc_verdict v;
	struct ngvpc_gen *g;
	const uint8_t *f;
	uint32_t outer, src, dst, vni;
	uint16_t totlen;
	size_t voff;
	uint8_t *eh;
	hook_p out;
	int caplen, error, hlen, len;

	NET_EPOCH_ASSERT();
	KASSERT(sa->sa_family == AF_INET,
	    ("%s: address family %d", __func__, sa->sa_family));
	hlen = off + (int)sizeof(struct udphdr);
	KASSERT(off >= (int)sizeof(struct ip) && m->m_pkthdr.len >= hlen,
	    ("%s: off %d, length %d", __func__, off, m->m_pkthdr.len));
	len = m->m_pkthdr.len - hlen;		/* the UDP payload */
	NGV_CTR(priv, underlay_rx_packets, 1);
	NGV_CTR(priv, underlay_rx_bytes, len);

	/*
	 * 3. The outer source is an installed peer; never the host itself
	 * or loopback (setpeers refuses both; checked again here).  The
	 * outer source port plays no part.
	 */
	g = ngvpc_gen_active(priv);
	outer = ((const struct sockaddr_in *)(const void *)sa)->sin_addr.s_addr;
	if (IN_LOOPBACK(ntohl(outer)) ||
	    (g->local != 0 && outer == g->local) ||
	    !ngvpc_peer_ok(g, outer)) {
		NGV_CTR(priv, peer_unknown, 1);
		goto drop;
	}

	/* 4. VXLAN, its VNI naming a VPC. */
	caplen = imin(len, NGVPC_RX_HDR_MAX);
	if ((m = ngvpc_pullup(priv, m, hlen + caplen)) == NULL)
		return (true);
	m_adj(m, hlen);
	f = mtod(m, const uint8_t *);
	if (ngvpc_vxlan_parse(f, caplen, &vni, &voff) != 0) {
		NGV_CTR(priv, not_vxlan, 1);
		goto drop;
	}
	vpc = ngvpc_vpc_by_vni(g, vni);
	if (vpc == NULL) {
		NGV_CTR(priv, unknown_vni, 1);
		goto drop;
	}

	/* 5. Inner Ethernet + sane IPv4, and the binding. */
	v = ngvpc_inner_check_hdr(f + voff, caplen - voff, len - voff, &src,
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
	 * overlay eiface, with nothing of the host's left on it.
	 */
	out = ovl_hook(priv, vpc->cfg.vpc_id);
	if (out == NULL) {
		NGV_VCTR(vpc, no_peer, 1);
		goto drop;
	}
	m_adj(m, (int)voff);
	if ((m = ngvpc_eth_writable(priv, m)) == NULL)
		return (true);
	eh = mtod(m, uint8_t *);
	memcpy(eh, vpc->cfg.ovl_mac, 6);
	memcpy(eh + 6, vpc->cfg.gw_mac, 6);
	ngvpc_mbuf_scrub(m);
	len = m->m_pkthdr.len;
	NG_SEND_DATA_ONLY(error, out, m);
	if (error != 0) {
		if (!send_nomem(priv, error))
			NGV_VCTR(vpc, no_peer, 1);
		return (true);
	}
	NGV_VCTR(vpc, ovl_tx_packets, 1);
	NGV_VCTR(vpc, ovl_tx_bytes, len);
	return (true);
drop:
	m_freem(m);
	return (true);
}
