/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 zombocoder <zombocoder@gmail.com>
 *
 * ng_vpc - statistics: GET_STATS, GET_PORT_STATS, GET_VPC_STATS,
 * RESET_STATS and RESET_STATS_PAGE.
 *
 * Every counter is a counter(9): packets add to their own CPU's slot
 * and never contend; a read sums the slots.  Port and VPC counters live
 * in the object's counter block, shared by every generation's object
 * for the same id, so a commit never resets them (ng_vpc_var.h).
 *
 * Resetting.  counter_u64_zero() zeroes every CPU's slot through
 * smp_rendezvous() on amd64: one IPI round per counter, which would
 * interrupt every CPU's packets and, over a table of ports, scale with
 * it.  A reset here instead records what each counter reads now as its
 * baseline, and every read reports the fetch minus the baseline.  A
 * fetch never goes backwards (each CPU's slot only grows), so a read is
 * never below its baseline, and no increment is lost to a reset.  The
 * baselines are written only under priv->ctl.  The port and VPC ones
 * are read only under ctl.  The node's are read by GET_STATS without a
 * lock: the reset stores each with release after the fetch it records,
 * and GET_STATS loads it with acquire before its own fetch, so a reader
 * that sees a new baseline also sees every slot at least as large as
 * the fetch it was taken from, on any memory model, and never reads
 * below it.  A reset is not atomic across counters: a GET_STATS racing
 * one may see some counters reset and others not yet.
 *
 * Every message does work bounded by its own page (spec section 7):
 * a whole table is reset a page at a time (RESET_STATS_PAGE), never in
 * one message.
 */

#include <netgraph/ng_vpc/ng_vpc_var.h>

/* A counter as it reads after its last reset. */
static __inline uint64_t
ctr_read(counter_u64_t c, uint64_t base)
{

	return (counter_u64_fetch(c) - base);
}

/* GET_STATS: no lock, no sleep; the same view a packet has. */
int
ngvpc_stats_get(priv_p priv, struct ng_mesg *msg, struct ng_mesg **rp)
{
	struct epoch_tracker et;
	struct ng_vpc_stats *st;
	struct ngvpc_gen *g;

	if (msg->header.arglen != 0)
		return (EINVAL);
	NG_MKRESPONSE(*rp, msg, sizeof(*st), M_NOWAIT);
	if (*rp == NULL)
		return (ENOMEM);
	st = (struct ng_vpc_stats *)(void *)(*rp)->data;

	/* One generation, loaded once inside the epoch, as packets do. */
	NET_EPOCH_ENTER(et);
	g = ngvpc_gen_active(priv);
	st->generation = g->number;
	st->nports = ngvpc_gen_count(g, NGVPC_T_PORT);
	st->nvpcs = ngvpc_gen_count(g, NGVPC_T_VPC);
	st->npeers = ngvpc_gen_npeers(g);
	st->nmaps = ngvpc_gen_count(g, NGVPC_T_MAP);
	st->nbinds = ngvpc_gen_count(g, NGVPC_T_BIND);
	NET_EPOCH_EXIT(et);
	st->tx_open = ngvpc_tx_open(priv) ? 1 : 0;

#define	NGV_X_FETCH(n)							\
	st->n = ctr_read(priv->nc[NG_VPC_NC_##n],			\
	    atomic_load_acq_64(&priv->nc_base[NG_VPC_NC_##n]));
	NG_VPC_NODE_COUNTERS(NGV_X_FETCH)
#undef NGV_X_FETCH
	return (0);
}

static void
emit_port_stats(const struct ngvpc_ent *e, void *out, u_int i)
{
	const struct ngvpc_port *p = __containerof(e, const struct ngvpc_port,
	    e);
	struct ng_vpc_port_stats *s = &((struct ng_vpc_port_stats *)out)[i];

	s->ep_id = p->cfg.ep_id;
	s->vpc_id = p->cfg.vpc_id;
#define	NGV_X_FETCH(n)							\
	s->n = ctr_read(p->ctrs->c[NG_VPC_PC_##n],			\
	    p->ctrs->base[NG_VPC_PC_##n]);
	NG_VPC_PORT_COUNTERS(NGV_X_FETCH)
#undef NGV_X_FETCH
}

static void
emit_vpc_stats(const struct ngvpc_ent *e, void *out, u_int i)
{
	const struct ngvpc_vpc *v = __containerof(e, const struct ngvpc_vpc,
	    e);
	struct ng_vpc_vpc_stats *s = &((struct ng_vpc_vpc_stats *)out)[i];

	s->vpc_id = v->cfg.vpc_id;
	s->vni = v->cfg.vni;
#define	NGV_X_FETCH(n)							\
	s->n = ctr_read(v->ctrs->c[NG_VPC_VC_##n],			\
	    v->ctrs->base[NG_VPC_VC_##n]);
	NG_VPC_VPC_COUNTERS(NGV_X_FETCH)
#undef NGV_X_FETCH
}

/*
 * GET_PORT_STATS, GET_VPC_STATS: a page of the active generation's
 * ports or VPCs, in table order.  Under ctl, so the generation stays
 * live while it is read.
 */
int
ngvpc_stats_objects(priv_p priv, struct ng_mesg *msg, struct ng_mesg **rp,
    enum ngvpc_table t)
{
	const struct ng_vpc_page_req *q;
	struct ng_vpc_port_stats_resp *r;
	const struct ngvpc_gen *g;
	uint32_t i __diagused, n, total;
	size_t esz;

	/* Both replies share the header layout. */
	CTASSERT(sizeof(struct ng_vpc_port_stats_resp) ==
	    sizeof(struct ng_vpc_vpc_stats_resp));
	CTASSERT(offsetof(struct ng_vpc_port_stats_resp, entries) ==
	    offsetof(struct ng_vpc_vpc_stats_resp, entries));
	KASSERT(t == NGVPC_T_PORT || t == NGVPC_T_VPC,
	    ("%s: table %d", __func__, t));
	if ((q = NGVPC_ARG(msg, struct ng_vpc_page_req)) == NULL)
		return (EINVAL);
	esz = t == NGVPC_T_PORT ? sizeof(struct ng_vpc_port_stats) :
	    sizeof(struct ng_vpc_vpc_stats);
	g = ngvpc_gen_active_ctl(priv);
	total = ngvpc_gen_count(g, t);
	n = ngvpc_page_len(total, q->start_index, q->max_entries,
	    NGVPC_PAGE_CAP(sizeof(*r), esz));
	NG_MKRESPONSE(*rp, msg, sizeof(*r) + n * esz, M_WAITOK);
	r = (struct ng_vpc_port_stats_resp *)(void *)(*rp)->data;
	r->generation = g->number;
	r->total = total;
	r->returned = n;
	r->next_index = q->start_index < total ? q->start_index + n : total;
	if (n == 0)
		return (0);
	i = ngvpc_gen_page(g, t, q->start_index, n,
	    t == NGVPC_T_PORT ? emit_port_stats : emit_vpc_stats,
	    r->entries);
	KASSERT(i == n, ("%s: paged %u of %u", __func__, i, n));
	return (0);
}

/* Every counter of a block reads 0 from now on. */
static void
ctrs_rebase(struct ngvpc_ctrs *c)
{
	u_int i;

	for (i = 0; i < c->n; i++)
		c->base[i] = counter_u64_fetch(c->c[i]);
}

static void
rebase_port(const struct ngvpc_ent *e, void *out __unused, u_int i __unused)
{

	ctrs_rebase(__containerof(e, const struct ngvpc_port, e)->ctrs);
}

static void
rebase_vpc(const struct ngvpc_ent *e, void *out __unused, u_int i __unused)
{

	ctrs_rebase(__containerof(e, const struct ngvpc_vpc, e)->ctrs);
}

/*
 * RESET_STATS: the node's counters (what = NODE, id = 0), or one port
 * (what = PORTS) or one VPC (what = VPCS) of the active generation by
 * id, ENOENT if it has none.  Anything else is EINVAL, the old
 * whole-table form (id 0 with PORTS or VPCS) included: that is
 * RESET_STATS_PAGE's.  Constant work either way.
 */
int
ngvpc_stats_reset(priv_p priv, struct ng_mesg *msg)
{
	const struct ng_vpc_reset_req *q;
	const struct ngvpc_port *p;
	const struct ngvpc_vpc *v;
	const struct ngvpc_gen *g;
	u_int i;

	if ((q = NGVPC_ARG(msg, struct ng_vpc_reset_req)) == NULL)
		return (EINVAL);
	if (q->id == 0) {
		if (q->what != NG_VPC_RESET_NODE)
			return (EINVAL);
		for (i = 0; i < NG_VPC_NC_COUNT; i++)
			atomic_store_rel_64(&priv->nc_base[i],
			    counter_u64_fetch(priv->nc[i]));
		return (0);
	}
	g = ngvpc_gen_active_ctl(priv);
	switch (q->what) {
	case NG_VPC_RESET_PORTS:
		if ((p = ngvpc_port_lookup(g, q->id)) == NULL)
			return (ENOENT);
		ctrs_rebase(p->ctrs);
		return (0);
	case NG_VPC_RESET_VPCS:
		if ((v = ngvpc_vpc_lookup(g, q->id)) == NULL)
			return (ENOENT);
		ctrs_rebase(v->ctrs);
		return (0);
	default:
		return (EINVAL);
	}
}

/*
 * RESET_STATS_PAGE: reset one page of the active generation's ports or
 * VPCs, the same window GET_PORT_STATS or GET_VPC_STATS would return,
 * so a page costs what a stats page costs: O(depth x 64 + page x
 * counters x CPUs), never the table.  Under ctl, which keeps the
 * generation and its counter blocks live.
 */
int
ngvpc_stats_reset_page(priv_p priv, struct ng_mesg *msg, struct ng_mesg **rp)
{
	const struct ng_vpc_reset_page_req *q;
	struct ng_vpc_reset_page_resp *r;
	const struct ngvpc_gen *g;
	enum ngvpc_table t;
	uint32_t i __diagused, n, total;
	size_t esz;

	if ((q = NGVPC_ARG(msg, struct ng_vpc_reset_page_req)) == NULL ||
	    q->reserved != 0)
		return (EINVAL);
	switch (q->what) {
	case NG_VPC_RESET_PORTS:
		t = NGVPC_T_PORT;
		esz = sizeof(struct ng_vpc_port_stats);
		break;
	case NG_VPC_RESET_VPCS:
		t = NGVPC_T_VPC;
		esz = sizeof(struct ng_vpc_vpc_stats);
		break;
	default:
		return (EINVAL);
	}
	g = ngvpc_gen_active_ctl(priv);
	total = ngvpc_gen_count(g, t);
	/* The stats page's own cap: one reset page per stats page. */
	n = ngvpc_page_len(total, q->start_index, q->max_entries,
	    NGVPC_PAGE_CAP(sizeof(struct ng_vpc_port_stats_resp), esz));
	NG_MKRESPONSE(*rp, msg, sizeof(*r), M_WAITOK);
	r = (struct ng_vpc_reset_page_resp *)(void *)(*rp)->data;
	r->generation = g->number;
	r->total = total;
	r->returned = n;
	r->next_index = q->start_index < total ? q->start_index + n : total;
	if (n == 0)
		return (0);
	i = ngvpc_gen_page(g, t, q->start_index, n,
	    t == NGVPC_T_PORT ? rebase_port : rebase_vpc, NULL);
	KASSERT(i == n, ("%s: reset %u of %u", __func__, i, n));
	return (0);
}
