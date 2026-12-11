/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 zombocoder <zombocoder@gmail.com>
 *
 * ng_vpc - the underlay socket: one kernel UDP socket per node, bound
 * to the active generation's local:NG_VPC_VXLAN_PORT, which receives
 * through the UDP tunnelling callback (udp_set_kernel_tunneling(9), as
 * if_vxlan does) with no socket buffer and no queue.
 *
 * Its life follows local (ng_vpc_gen.c, TX_COMMIT): a commit that
 * changes local prepares the new socket first (created, callbacks
 * registered, bound), so a socket that cannot be bound fails the commit
 * with nothing changed; then publishes the generation, then the socket;
 * then closes the old one (ul_destroy()).  Shutdown closes the socket
 * the same way before priv goes.
 *
 * Closing takes two waits for the net epoch (spec section 4.4, Ruling
 * R3).  The first bounds the packets that loaded the socket from priv
 * (the send side).  It does not stop receives: the pcb stays in the
 * lookup hash until soclose(), so datagrams keep reaching udp_append()
 * after it.  The callbacks are never cleared before the close:
 * udp_append() checks u_tun_func under the pcb's read lock but reads
 * and calls u_tun_func and u_tun_ctx after dropping it, so clearing
 * them could make it call NULL, or the callback with a NULL context.
 * soclose() takes the pcb out of the hash under its write lock
 * (in_pcbfree()); a callback already past the lookup runs inside the
 * epoch with the pcb referenced, so the second wait bounds every call
 * that could still reach priv, or this module's text.
 */

#include <netgraph/ng_vpc/ng_vpc_var.h>

#include <sys/proc.h>
#include <sys/socketvar.h>
#include <sys/ucred.h>

#include <netinet/in_pcb.h>
#include <netinet/in_systm.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <netinet/udp.h>

/*
 * Control: a new socket for addr:4789 in the node's VNET, with the
 * credentials of the thread handling the control message (root's, as
 * ng_ksocket and if_vxlan take them).  The callbacks are registered
 * before the bind, as if_vxlan does, so no datagram ever reaches the
 * socket's buffer.  SO_REUSEADDR and SO_REUSEPORT stay off: the bind
 * fails if anything holds addr:4789, and nothing may bind there after.
 */
int
ngvpc_ul_prepare(priv_p priv, uint32_t addr, struct socket **sop)
{
	struct sockaddr_in sin;
	struct thread *td;
	struct socket *so;
	int error;

	sx_assert(&priv->ctl, SA_XLOCKED);
	*sop = NULL;
	if (addr == 0)
		return (0);
	td = curthread;
	CURVNET_SET(priv->node->nd_vnet);
	error = socreate(AF_INET, &so, SOCK_DGRAM, IPPROTO_UDP,
	    td->td_ucred, td);
	if (error != 0)
		goto out;
	error = udp_set_kernel_tunneling(so, ngvpc_ul_input, ngvpc_ul_icmp,
	    priv);
	if (error == 0) {
		memset(&sin, 0, sizeof(sin));
		sin.sin_len = sizeof(sin);
		sin.sin_family = AF_INET;
		sin.sin_port = htons(NG_VPC_VXLAN_PORT);
		sin.sin_addr.s_addr = addr;
		error = sobind(so, (struct sockaddr *)&sin, td);
	}
	if (error != 0) {
		/* Never bound, so never in the hash: no callback can run. */
		(void)soclose(so);
		goto out;
	}
	*sop = so;
out:
	CURVNET_RESTORE();
	return (error);
}

/*
 * Close a socket priv no longer names (or never named): wait out the
 * packets that loaded it, close it with its callbacks still set, then
 * wait out the callbacks that found its pcb before the close took it
 * out of the hash.  On return nothing can call into priv through it.
 */
static void
ul_destroy(struct socket *so)
{

	NET_EPOCH_WAIT();
	CURVNET_SET(so->so_vnet);
	(void)soclose(so);
	CURVNET_RESTORE();
	NET_EPOCH_WAIT();
}

/*
 * Control: publish so, bound to addr (NULL and 0 for none), as the
 * node's socket.  The socket it replaces is closed by ul_destroy(),
 * which returns once no packet and no callback can still use it.
 */
void
ngvpc_ul_publish(priv_p priv, struct socket *so, uint32_t addr)
{
	struct socket *old;

	KASSERT(!in_epoch(net_epoch_preempt),
	    ("%s: inside the net epoch", __func__));
	KASSERT((so == NULL) == (addr == 0),
	    ("%s: socket %p for address %#x", __func__, so, addr));
	old = priv->ul_so;
	atomic_store_rel_ptr((volatile uintptr_t *)&priv->ul_so,
	    (uintptr_t)so);
	priv->ul_addr = addr;
	if (old != NULL)
		ul_destroy(old);
}

/*
 * Control: close a socket ngvpc_ul_prepare() made that was never
 * published.  It was bound, so its callbacks may be running: the same
 * close as for a published one.
 */
void
ngvpc_ul_abort(struct socket *so)
{

	KASSERT(!in_epoch(net_epoch_preempt),
	    ("%s: inside the net epoch", __func__));
	if (so != NULL)
		ul_destroy(so);
}

/* Control and shutdown: no socket any more. */
void
ngvpc_ul_close(priv_p priv)
{

	ngvpc_ul_publish(priv, NULL, 0);
}

/* Data: the node's socket, or NULL.  Valid until the epoch ends. */
struct socket *
ngvpc_ul_get(priv_p priv)
{

	NET_EPOCH_ASSERT();
	return ((struct socket *)atomic_load_acq_ptr(
	    (volatile uintptr_t *)&priv->ul_so));
}

/*
 * The tunnelling callback, from udp_append(): inside the net epoch,
 * curvnet the socket's, m starting at the outer IPv4 header and off
 * its length, the UDP header after it.  For now it counts the datagram
 * (its UDP payload in bytes) and drops it; the receive path (spec
 * section 6.1) takes its place.  It always consumes m.
 */
bool
ngvpc_ul_input(struct mbuf *m, int off, struct inpcb *inp __unused,
    const struct sockaddr *sa __unused, void *ctx)
{
	priv_p priv = ctx;
	int len;

	NET_EPOCH_ASSERT();
	len = m->m_pkthdr.len - off - (int)sizeof(struct udphdr);
	NGV_CTR(priv, underlay_rx_packets, 1);
	NGV_CTR(priv, underlay_rx_bytes, len > 0 ? len : 0);
	m_freem(m);
	return (true);
}

/*
 * The ICMP error callback, from udp_common_ctlinput(): inside the net
 * epoch, about a datagram from local:4789.  On 15.1 it gets the ICMP
 * message only, not the socket's context, and the pcb that led to it
 * is unlocked and unreferenced by then.  So it looks the pcb up again,
 * as udp_common_ctlinput() did, and reads the context under the pcb's
 * read lock, if the pcb is one of ours.  A pcb the lookup returns
 * locked is not yet freed: soclose() unhashes it under the write lock,
 * and this runs inside the epoch, which ul_destroy() waits out before
 * priv can go.
 */
void
ngvpc_ul_icmp(udp_tun_icmp_param_t p)
{
	const struct icmp *icmp = p.icmp;
	const struct ip *ip = &icmp->icmp_ip;
	const struct udphdr *uh;
	struct inpcb *inp;
	struct udpcb *up;

	NET_EPOCH_ASSERT();
	uh = (const struct udphdr *)(const void *)((const uint8_t *)ip +
	    (ip->ip_hl << 2));
	inp = in_pcblookup(&V_udbinfo, ip->ip_dst, uh->uh_dport, ip->ip_src,
	    uh->uh_sport, INPLOOKUP_WILDCARD | INPLOOKUP_RLOCKPCB, NULL);
	if (inp == NULL)
		return;
	up = intoudpcb(inp);
	if (up->u_tun_func == ngvpc_ul_input)
		NGV_CTR((priv_p)up->u_tun_ctx, icmp_err, 1);
	INP_RUNLOCK(inp);
}
