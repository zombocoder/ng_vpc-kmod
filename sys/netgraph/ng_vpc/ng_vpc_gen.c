/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 zombocoder <zombocoder@gmail.com>
 *
 * ng_vpc - generations, tables and transactions.
 *
 * The data path reads one immutable generation through priv->active,
 * inside the net epoch, with no lock.  Control messages are Netgraph
 * readers (NGM_READONLY), so they run beside packets; they serialise
 * among themselves on priv->ctl (an sx lock: control may sleep) and
 * never write anything a published generation reaches.
 *
 * Tables are persistent hash tries (a HAMT: 64-way nodes indexed by six
 * bits of a 64-bit key hash per level, bitmap-compressed).  A
 * transaction starts from the active generation's roots and copies only
 * the nodes on the path to each change (path copying); the copies carry
 * the transaction's stamp, so later changes in the same transaction
 * edit them in place.  Every published object a transaction replaces
 * goes on its retire list.  Hence:
 *
 *  - a TX_* message costs O(batch x depth), never O(table);
 *  - TX_COMMIT is a few O(1) checks and one atomic_store_rel_ptr, and
 *    hands the retire list to the old generation, which NET_EPOCH_CALL
 *    frees once no packet can still hold it;
 *  - TX_ABORT (and TX_BEGIN FORCE) detach the transaction in O(1); a
 *    task frees what it made, from its own list of made objects, and
 *    never reads anything shared with a published generation.
 *
 */

#include <netgraph/ng_vpc/ng_vpc_var.h>

#include <sys/mutex.h>
#include <sys/queue.h>
#include <sys/refcount.h>
#include <sys/sysctl.h>
#include <sys/taskqueue.h>

#include <netinet/in.h>

#define	NGVPC_HBITS	6
#define	NGVPC_HFAN	(1 << NGVPC_HBITS)
/* Levels 0..10 index the 64-bit hash; level 11 holds exact collisions. */
#define	NGVPC_HLEVELS	((64 + NGVPC_HBITS - 1) / NGVPC_HBITS)

/* inner_mtu: IPv4's minimum to its total-length field's maximum. */
#define	NGVPC_MTU_MIN	68
#define	NGVPC_MTU_MAX	65535

enum {
	NGVPC_O_NODE = 1,
	NGVPC_O_PORT,
	NGVPC_O_VPC,
	NGVPC_O_VNI,
	NGVPC_O_MAP,
	NGVPC_O_BIND,
	NGVPC_O_PEERS,
};

union ngvpc_slot {
	struct ngvpc_node	*node;
	struct ngvpc_ent	*ent;
};

/*
 * A trie node.  Below NGVPC_HLEVELS, bitmap says which of the 64
 * children exist (slot[] holds them in bit order) and leafmap which of
 * those are entries rather than nodes.  At NGVPC_HLEVELS the node is a
 * plain list of entries whose hashes are equal.  count is the number of
 * entries below, for paging.
 */
struct ngvpc_node {
	struct ngvpc_obj	o;
	uint64_t		bitmap;
	uint64_t		leafmap;
	uint32_t		count;
	uint32_t		n;
	uint32_t		cap;
	union ngvpc_slot	slot[];
};

struct ngvpc_tx {
	uint64_t		id;		/* also the stamp it makes */
	struct ngvpc_gen	*gen;		/* staged; number = target */
	struct ngvpc_obj	*retire;	/* published, replaced */
	struct ngvpc_obj	*owned;		/* made, still staged */
	STAILQ_ENTRY(ngvpc_tx)	reap;
};

/* ---- Keys and hashing ---------------------------------------------- */

/* The murmur3 finaliser: a bijection on 64 bits. */
static __inline uint64_t
ngvpc_mix(uint64_t k)
{

	k ^= k >> 33;
	k *= 0xff51afd7ed558ccdULL;
	k ^= k >> 33;
	k *= 0xc4ceb9fe1a85ec53ULL;
	k ^= k >> 33;
	return (k);
}

static __inline uint64_t
ngvpc_hash(uint64_t k0, uint64_t k1)
{

	return (ngvpc_mix(k0 ^ ngvpc_mix(k1 + 0x9e3779b97f4a7c15ULL)));
}

static __inline uint64_t
ngvpc_bit(uint64_t h, u_int level)
{

	return ((uint64_t)1 << ((h >> (level * NGVPC_HBITS)) &
	    (NGVPC_HFAN - 1)));
}

#define	NGVPC_KEY_EQ(e, a, b)	((e)->k0 == (a) && (e)->k1 == (b))

static __inline uint64_t
map_k0(uint32_t vpc, uint32_t dst)
{

	return (((uint64_t)vpc << 32) | dst);
}

static __inline uint64_t
bind_k0(uint32_t outer, uint32_t inner)
{

	return (((uint64_t)outer << 32) | inner);
}

/* ---- Lookups (any context; the generation must be held) ------------ */

static const struct ngvpc_ent *
trie_find(const struct ngvpc_node *nd, uint64_t h, uint64_t k0, uint64_t k1)
{
	const struct ngvpc_ent *e;
	uint64_t bit;
	u_int i, level;

	for (level = 0; nd != NULL; level++) {
		if (level == NGVPC_HLEVELS) {
			for (i = 0; i < nd->n; i++) {
				e = nd->slot[i].ent;
				if (NGVPC_KEY_EQ(e, k0, k1))
					return (e);
			}
			return (NULL);
		}
		bit = ngvpc_bit(h, level);
		if ((nd->bitmap & bit) == 0)
			return (NULL);
		i = bitcount64(nd->bitmap & (bit - 1));
		if ((nd->leafmap & bit) != 0) {
			e = nd->slot[i].ent;
			return (NGVPC_KEY_EQ(e, k0, k1) ? e : NULL);
		}
		nd = nd->slot[i].node;
	}
	return (NULL);
}

static __inline const struct ngvpc_ent *
tbl_find(const struct ngvpc_gen *g, enum ngvpc_table t, uint64_t k0,
    uint64_t k1)
{

	return (trie_find(g->root[t], ngvpc_hash(k0, k1), k0, k1));
}

const struct ngvpc_port *
ngvpc_port_lookup(const struct ngvpc_gen *g, uint32_t ep)
{
	const struct ngvpc_ent *e;

	e = tbl_find(g, NGVPC_T_PORT, ep, 0);
	return (e == NULL ? NULL :
	    __containerof(e, const struct ngvpc_port, e));
}

const struct ngvpc_vpc *
ngvpc_vpc_lookup(const struct ngvpc_gen *g, uint32_t vpc)
{
	const struct ngvpc_ent *e;

	e = tbl_find(g, NGVPC_T_VPC, vpc, 0);
	return (e == NULL ? NULL :
	    __containerof(e, const struct ngvpc_vpc, e));
}

const struct ngvpc_vpc *
ngvpc_vpc_by_vni(const struct ngvpc_gen *g, uint32_t vni)
{
	const struct ngvpc_ent *e;

	e = tbl_find(g, NGVPC_T_VNI, vni, 0);
	return (e == NULL ? NULL :
	    __containerof(e, const struct ngvpc_vni, e)->vpc);
}

bool
ngvpc_peer_ok(const struct ngvpc_gen *g, uint32_t outer_src)
{
	const struct ngvpc_peers *ps = g->peers;
	uint32_t lo, hi, mid;

	if (ps == NULL)
		return (false);
	for (lo = 0, hi = ps->n; lo < hi;) {
		mid = lo + (hi - lo) / 2;
		if (ps->addr[mid] == outer_src)
			return (true);
		if (ps->addr[mid] < outer_src)
			lo = mid + 1;
		else
			hi = mid;
	}
	return (false);
}

bool
ngvpc_bind_ok(const struct ngvpc_gen *g, uint32_t outer_src, uint32_t vni,
    uint32_t inner_src)
{

	return (tbl_find(g, NGVPC_T_BIND, bind_k0(outer_src, inner_src),
	    vni) != NULL);
}

int
ngvpc_map_lookup(const struct ngvpc_gen *g, uint32_t vpc, uint32_t dst,
    uint32_t *vtep)
{
	const struct ngvpc_ent *e;

	e = tbl_find(g, NGVPC_T_MAP, map_k0(vpc, dst), 0);
	if (e == NULL)
		return (ENOENT);
	*vtep = __containerof(e, const struct ngvpc_map, e)->vtep;
	return (0);
}

uint32_t
ngvpc_gen_count(const struct ngvpc_gen *g, enum ngvpc_table t)
{

	return (g->root[t] == NULL ? 0 : g->root[t]->count);
}

uint32_t
ngvpc_gen_npeers(const struct ngvpc_gen *g)
{

	return (g->peers == NULL ? 0 : g->peers->n);
}

/* ---- Objects -------------------------------------------------------- */

/* The counters, then their reset baselines (ng_vpc_var.h). */
static struct ngvpc_ctrs *
ctrs_alloc(u_int n)
{
	struct ngvpc_ctrs *c;

	c = malloc(sizeof(*c) + n * (sizeof(c->c[0]) + sizeof(c->base[0])),
	    M_NG_VPC, M_WAITOK | M_ZERO);
	c->n = n;
	c->base = (uint64_t *)(void *)&c->c[n];
	COUNTER_ARRAY_ALLOC(c->c, n, M_WAITOK);
	refcount_init(&c->refs, 1);
	return (c);
}

static struct ngvpc_ctrs *
ctrs_ref(struct ngvpc_ctrs *c)
{

	refcount_acquire(&c->refs);
	return (c);
}

/* Also from reclamation (epoch callback): never sleeps. */
static void
ctrs_rele(struct ngvpc_ctrs *c)
{

	if (refcount_release(&c->refs)) {
		COUNTER_ARRAY_FREE(c->c, c->n);
		free(c, M_NG_VPC);
	}
}

static void *
obj_alloc(struct ngvpc_tx *tx, size_t size, uint8_t type)
{
	struct ngvpc_obj *o;

	o = malloc(size, M_NG_VPC, M_WAITOK | M_ZERO);
	o->stamp = tx->id;
	o->type = type;
	/* On tx's list of made objects, so an abort need walk only that. */
	o->gc_next = tx->owned;
	if (o->gc_next != NULL)
		o->gc_next->own_prev = &o->gc_next;
	o->own_prev = &tx->owned;
	tx->owned = o;
	return (o);
}

/* One object, not what it points to (but its counter reference). */
static void
obj_free(struct ngvpc_obj *o)
{

	switch (o->type) {
	case NGVPC_O_PORT:
		ctrs_rele(((struct ngvpc_port *)o)->ctrs);
		break;
	case NGVPC_O_VPC:
		ctrs_rele(((struct ngvpc_vpc *)o)->ctrs);
		break;
	}
	free(o, M_NG_VPC);
}

/*
 * An object leaves the staged generation.  The transaction's own is
 * freed now (nothing published reaches it); a published one waits on
 * the retire list for the generation it belongs to.
 */
static void
tx_dispose(struct ngvpc_tx *tx, struct ngvpc_obj *o)
{

	if (o->stamp == tx->id) {
		*o->own_prev = o->gc_next;
		if (o->gc_next != NULL)
			o->gc_next->own_prev = o->own_prev;
		obj_free(o);
		return;
	}
	o->gc_next = tx->retire;
	tx->retire = o;
}

static void
ent_init(struct ngvpc_ent *e, uint64_t k0, uint64_t k1)
{

	e->k0 = k0;
	e->k1 = k1;
	e->hash = ngvpc_hash(k0, k1);
}

/* ---- Trie updates (control only, under ctl) ------------------------- */

static struct ngvpc_node *
node_alloc(struct ngvpc_tx *tx, u_int cap)
{
	struct ngvpc_node *nd;

	nd = obj_alloc(tx, sizeof(*nd) + cap * sizeof(nd->slot[0]),
	    NGVPC_O_NODE);
	nd->cap = cap;
	return (nd);
}

/*
 * *np, writable by tx, with room for extra more slots: the node itself
 * if tx made it and it has room, else a copy that replaces it in *np
 * (the caller has made the parent writable already).
 */
static struct ngvpc_node *
node_own(struct ngvpc_tx *tx, struct ngvpc_node **np, u_int extra)
{
	struct ngvpc_node *o = *np, *c;
	u_int cap;

	if (o->o.stamp == tx->id && o->n + extra <= o->cap)
		return (o);
	cap = o->n + extra;
	if (o->o.stamp == tx->id)	/* growing its own: double */
		cap = MAX(cap, 2 * o->cap);
	if (o->n < NGVPC_HFAN && cap > NGVPC_HFAN)
		cap = MAX(NGVPC_HFAN, o->n + extra);
	c = node_alloc(tx, cap);
	c->bitmap = o->bitmap;
	c->leafmap = o->leafmap;
	c->count = o->count;
	c->n = o->n;
	memcpy(c->slot, o->slot, o->n * sizeof(o->slot[0]));
	tx_dispose(tx, &o->o);
	*np = c;
	return (c);
}

static void
node_drop(struct ngvpc_tx *tx, struct ngvpc_node **np)
{
	struct ngvpc_node *o = *np;

	*np = NULL;
	tx_dispose(tx, &o->o);
}

static void
slot_remove(struct ngvpc_node *nd, u_int i, uint64_t bit)
{

	memmove(&nd->slot[i], &nd->slot[i + 1],
	    (nd->n - i - 1) * sizeof(nd->slot[0]));
	nd->n--;
	nd->bitmap &= ~bit;
	nd->leafmap &= ~bit;
}

/*
 * Put e in the trie at *np, which is at level.  Returns the entry with
 * e's key that e replaced, or NULL if e's key is new.
 */
static struct ngvpc_ent *
trie_insert(struct ngvpc_tx *tx, struct ngvpc_node **np, u_int level,
    struct ngvpc_ent *e)
{
	struct ngvpc_node *nd = *np, *child;
	struct ngvpc_ent *old;
	uint64_t bit;
	u_int i;

	if (nd == NULL) {
		nd = node_alloc(tx, 1);
		nd->slot[0].ent = e;
		nd->n = nd->count = 1;
		if (level < NGVPC_HLEVELS)
			nd->bitmap = nd->leafmap = ngvpc_bit(e->hash, level);
		*np = nd;
		return (NULL);
	}
	if (level == NGVPC_HLEVELS) {
		for (i = 0; i < nd->n; i++) {
			old = nd->slot[i].ent;
			if (NGVPC_KEY_EQ(old, e->k0, e->k1)) {
				nd = node_own(tx, np, 0);
				nd->slot[i].ent = e;
				return (old);
			}
		}
		nd = node_own(tx, np, 1);
		nd->slot[nd->n++].ent = e;
		nd->count++;
		return (NULL);
	}
	bit = ngvpc_bit(e->hash, level);
	i = bitcount64(nd->bitmap & (bit - 1));
	if ((nd->bitmap & bit) == 0) {
		nd = node_own(tx, np, 1);
		memmove(&nd->slot[i + 1], &nd->slot[i],
		    (nd->n - i) * sizeof(nd->slot[0]));
		nd->slot[i].ent = e;
		nd->bitmap |= bit;
		nd->leafmap |= bit;
		nd->n++;
		nd->count++;
		return (NULL);
	}
	if ((nd->leafmap & bit) != 0) {
		old = nd->slot[i].ent;
		nd = node_own(tx, np, 0);
		if (NGVPC_KEY_EQ(old, e->k0, e->k1)) {
			nd->slot[i].ent = e;
			return (old);
		}
		/* Two keys in one slot: both move a level down. */
		child = NULL;
		(void)trie_insert(tx, &child, level + 1, old);
		(void)trie_insert(tx, &child, level + 1, e);
		nd->slot[i].node = child;
		nd->leafmap &= ~bit;
		nd->count++;
		return (NULL);
	}
	nd = node_own(tx, np, 0);
	old = trie_insert(tx, &nd->slot[i].node, level + 1, e);
	if (old == NULL)
		nd->count++;
	return (old);
}

/*
 * Remove the entry with key (k0, k1), which must be in the trie at *np
 * (level), and return it.  A node left with one entry hands it to its
 * parent, and an empty one goes, so the trie stays as shallow as its
 * keys need.
 */
static struct ngvpc_ent *
trie_delete(struct ngvpc_tx *tx, struct ngvpc_node **np, u_int level,
    uint64_t h, uint64_t k0, uint64_t k1)
{
	struct ngvpc_node *nd = *np, *child;
	struct ngvpc_ent *old;
	uint64_t bit;
	u_int i;

	if (level == NGVPC_HLEVELS) {
		for (i = 0; i < nd->n; i++)
			if (NGVPC_KEY_EQ(nd->slot[i].ent, k0, k1))
				break;
		KASSERT(i < nd->n, ("%s: key not in collision node",
		    __func__));
		nd = node_own(tx, np, 0);
		old = nd->slot[i].ent;
		nd->slot[i] = nd->slot[--nd->n];
		nd->count--;
		if (nd->n == 0)
			node_drop(tx, np);
		return (old);
	}
	bit = ngvpc_bit(h, level);
	KASSERT((nd->bitmap & bit) != 0, ("%s: key not in node", __func__));
	i = bitcount64(nd->bitmap & (bit - 1));
	nd = node_own(tx, np, 0);
	nd->count--;
	if ((nd->leafmap & bit) != 0) {
		old = nd->slot[i].ent;
		KASSERT(NGVPC_KEY_EQ(old, k0, k1), ("%s: other key",
		    __func__));
		slot_remove(nd, i, bit);
	} else {
		old = trie_delete(tx, &nd->slot[i].node, level + 1, h, k0,
		    k1);
		child = nd->slot[i].node;
		if (child == NULL)
			slot_remove(nd, i, bit);
		else if (child->n == 1 && (level + 1 == NGVPC_HLEVELS ||
		    child->leafmap == child->bitmap)) {
			/* One entry left below: it moves up here. */
			nd->slot[i].ent = child->slot[0].ent;
			nd->leafmap |= bit;
			node_drop(tx, &child);
		}
	}
	if (nd->n == 0)
		node_drop(tx, np);
	return (old);
}

/*
 * Insert into the staged table t of tx, replacing the same key.
 * Returns true if the key is new.
 */
static bool
tbl_put(struct ngvpc_tx *tx, enum ngvpc_table t, struct ngvpc_ent *e)
{
	struct ngvpc_ent *old;

	old = trie_insert(tx, &tx->gen->root[t], 0, e);
	if (old == NULL)
		return (true);
	tx_dispose(tx, &old->o);
	return (false);
}

/* Remove (k0, k1) from the staged table t, if it is there. */
static bool
tbl_del(struct ngvpc_tx *tx, enum ngvpc_table t, uint64_t k0, uint64_t k1)
{
	struct ngvpc_ent *old;
	uint64_t h;

	h = ngvpc_hash(k0, k1);
	if (trie_find(tx->gen->root[t], h, k0, k1) == NULL)
		return (false);
	old = trie_delete(tx, &tx->gen->root[t], 0, h, k0, k1);
	tx_dispose(tx, &old->o);
	return (true);
}

/* ---- Walks ---------------------------------------------------------- */

#define	NODE_FOREACH(nd, level, i, isleaf, b)				\
	for ((i) = 0, (b) = (nd)->bitmap;				\
	    (i) < (nd)->n && ((isleaf) = (level) == NGVPC_HLEVELS ||	\
	    ((nd)->leafmap & ((b) & -(b))) != 0, 1);			\
	    (i)++, (b) &= (b) - 1)

/* Everything reachable: for a generation nothing else shares. */
static void
trie_free_all(struct ngvpc_node *nd, u_int level)
{
	uint64_t b;
	u_int i;
	bool leaf;

	if (nd == NULL)
		return;
	NODE_FOREACH(nd, level, i, leaf, b) {
		if (leaf)
			obj_free(&nd->slot[i].ent->o);
		else
			trie_free_all(nd->slot[i].node, level + 1);
	}
	obj_free(&nd->o);
}

/*
 * Entries in trie order, from the *skip-th on, at most max of them, to
 * emit(e, out, index in the page).  Subtrees wholly before the start
 * are skipped by their count, so a page costs O(depth x 64 + max).
 */
static u_int
trie_page(const struct ngvpc_node *nd, u_int level, uint32_t *skip,
    u_int max, ngvpc_emit_t *emit, void *out, u_int done)
{
	uint64_t b;
	u_int i, start = done;
	bool leaf;

	if (nd == NULL)
		return (0);
	if (*skip >= nd->count) {
		*skip -= nd->count;
		return (0);
	}
	NODE_FOREACH(nd, level, i, leaf, b) {
		if (done == max)
			break;
		if (!leaf)
			done += trie_page(nd->slot[i].node, level + 1, skip,
			    max, emit, out, done);
		else if (*skip > 0)
			(*skip)--;
		else
			emit(nd->slot[i].ent, out, done++);
	}
	return (done - start);
}

uint32_t
ngvpc_gen_page(const struct ngvpc_gen *g, enum ngvpc_table t,
    uint32_t start, uint32_t n, ngvpc_emit_t *emit, void *out)
{
	uint32_t skip = start;

	return (trie_page(g->root[t], 0, &skip, n, emit, out, 0));
}

/* ---- Generations ---------------------------------------------------- */

/*
 * Reclaim a generation no packet can hold any more (an epoch callback):
 * the objects only it had, or, at shutdown, everything.  It touches
 * nothing but the generation: epoch callbacks may outlive the node.
 */
static void
gen_reclaim(epoch_context_t ctx)
{
	struct ngvpc_gen *g;
	struct ngvpc_obj *o, *next;
	int t;

	g = __containerof(ctx, struct ngvpc_gen, ectx);
	for (o = g->garbage; o != NULL; o = next) {
		next = o->gc_next;
		obj_free(o);
	}
	if (g->whole) {
		for (t = 0; t < NGVPC_T_COUNT; t++)
			trie_free_all(g->root[t], 0);
		if (g->peers != NULL)
			obj_free(&g->peers->o);
	}
	free(g, M_NG_VPC);
}

struct ngvpc_gen *
ngvpc_gen_active_ctl(priv_p priv)
{

	sx_assert(&priv->ctl, SA_XLOCKED);
	return (priv->active);
}

/*
 * Debug kernels (INVARIANTS) measure how long each control message
 * holds ctl, per node: debug.ng_vpc.n<node id>.ctl_hold_last_ns (the
 * last message) and ctl_hold_max_ns.  This is what bounds a pending
 * Netgraph writer, and so packets (spec section 7); tests assert on it
 * instead of on round trips, which carry other CPUs' noise.
 */
#ifdef INVARIANTS
SYSCTL_NODE(_debug, OID_AUTO, ng_vpc, CTLFLAG_RD | CTLFLAG_MPSAFE, 0,
    "ng_vpc debugging");

static void
ctl_hold_sysctl(priv_p priv)
{
	struct sysctl_oid *oid;
	char name[16];

	sysctl_ctx_init(&priv->dbg_sysctl);
	snprintf(name, sizeof(name), "n%x", NG_NODE_ID(priv->node));
	oid = SYSCTL_ADD_NODE(&priv->dbg_sysctl,
	    SYSCTL_STATIC_CHILDREN(_debug_ng_vpc), OID_AUTO, name,
	    CTLFLAG_RD | CTLFLAG_MPSAFE, 0, "one node");
	if (oid == NULL)
		return;
	SYSCTL_ADD_U64(&priv->dbg_sysctl, SYSCTL_CHILDREN(oid), OID_AUTO,
	    "ctl_hold_last_ns", CTLFLAG_RD, &priv->dbg_hold_last_ns, 0,
	    "ctl hold of the last control message, ns");
	SYSCTL_ADD_U64(&priv->dbg_sysctl, SYSCTL_CHILDREN(oid), OID_AUTO,
	    "ctl_hold_max_ns", CTLFLAG_RD, &priv->dbg_hold_max_ns, 0,
	    "longest ctl hold of a control message, ns");
}

static void
ctl_hold_note(priv_p priv, sbintime_t t0)
{
	uint64_t ns;

	ns = sbttons(sbinuptime() - t0);
	atomic_store_64(&priv->dbg_hold_last_ns, ns);
	if (ns > priv->dbg_hold_max_ns)
		atomic_store_64(&priv->dbg_hold_max_ns, ns);
}
#else
#define	ctl_hold_sysctl(priv)	do { } while (0)
#endif

void
ngvpc_gen_init(priv_p priv)
{

	sx_init(&priv->ctl, "ng_vpc ctl");
	priv->active = malloc(sizeof(*priv->active), M_NG_VPC,
	    M_WAITOK | M_ZERO);
	ctl_hold_sysctl(priv);
}

/*
 * Aborted transactions are freed by a task, so an abort costs O(1)
 * whatever was staged.  The task frees only tx's list of made objects:
 * every one of them is reachable from nothing but tx's staged
 * generation, which is gone.  It never reads an object it did not make
 * (a later commit may retire and free those at any time), and never
 * touches the node.  Not an epoch callback: nothing here was ever
 * visible to a packet, and long callbacks delay every other one.
 */
static void	ngvpc_reap(void *arg, int pending);

/* Initialised statically: usable once the type is registered. */
static struct mtx ngvpc_reap_mtx;
MTX_SYSINIT(ngvpc_reap, &ngvpc_reap_mtx, "ng_vpc reap", MTX_DEF);
static STAILQ_HEAD(, ngvpc_tx) ngvpc_reap_q =
    STAILQ_HEAD_INITIALIZER(ngvpc_reap_q);
static struct task ngvpc_reap_task = TASK_INITIALIZER(0, ngvpc_reap, NULL);

static void
ngvpc_reap(void *arg __unused, int pending __unused)
{
	struct ngvpc_obj *o, *next;
	struct ngvpc_tx *tx;

	for (;;) {
		mtx_lock(&ngvpc_reap_mtx);
		tx = STAILQ_FIRST(&ngvpc_reap_q);
		if (tx != NULL)
			STAILQ_REMOVE_HEAD(&ngvpc_reap_q, reap);
		mtx_unlock(&ngvpc_reap_mtx);
		if (tx == NULL)
			break;
		for (o = tx->owned; o != NULL; o = next) {
			next = o->gc_next;
			obj_free(o);
		}
		free(tx->gen, M_NG_VPC);
		free(tx, M_NG_VPC);
	}
}

/* Wait until everything queued so far is freed.  Sleeps. */
static void
ngvpc_reap_drain(void)
{

	taskqueue_drain(taskqueue_thread, &ngvpc_reap_task);
}

/* Module unload: no node is left, so nothing can queue any more. */
void
ngvpc_reap_fini(void)
{

	ngvpc_reap_drain();
	KASSERT(STAILQ_EMPTY(&ngvpc_reap_q), ("%s: reap queue", __func__));
}

/* Hand a detached transaction to the task; O(1). */
static void
tx_reap(struct ngvpc_tx *tx)
{

	mtx_lock(&ngvpc_reap_mtx);
	STAILQ_INSERT_TAIL(&ngvpc_reap_q, tx, reap);
	mtx_unlock(&ngvpc_reap_mtx);
	taskqueue_enqueue(taskqueue_thread, &ngvpc_reap_task);
}

/*
 * Shutdown: Netgraph runs it as a writer, so no packet and no control
 * message is in the node, and outside the net epoch (a message-class
 * item, ng_base.c:3443-3453), so the reap drain below may sleep.  The last generation still goes through the
 * epoch, like every other.
 */
void
ngvpc_gen_fini(priv_p priv)
{
	struct ngvpc_gen *g;
	struct ngvpc_tx *tx;

	sx_xlock(&priv->ctl);
	if ((tx = priv->tx) != NULL) {
		atomic_store_ptr(&priv->tx, NULL);
		tx_reap(tx);
	}
	g = priv->active;
	priv->active = NULL;
	g->whole = true;
	NET_EPOCH_CALL(gen_reclaim, &g->ectx);
	sx_xunlock(&priv->ctl);
	sx_destroy(&priv->ctl);
#ifdef INVARIANTS
	sysctl_ctx_free(&priv->dbg_sysctl);
#endif
	/* The node's last transaction is freed before the node is gone. */
	ngvpc_reap_drain();
}

bool
ngvpc_tx_open(priv_p priv)
{

	return (atomic_load_ptr(&priv->tx) != NULL);
}

/* ---- Validation ----------------------------------------------------- */

static bool
id_ok(uint32_t id)
{

	return (id >= NG_VPC_ID_MIN && id <= NG_VPC_ID_MAX);
}

static bool
vni_ok(uint32_t vni)
{

	return (vni >= 1 && vni <= NG_VPC_VNI_MAX);
}

/* A unicast MAC: not zero, group bit clear. */
static bool
mac_ok(const uint8_t m[6])
{
	static const uint8_t zero[6];

	return ((m[0] & 0x01) == 0 && memcmp(m, zero, 6) != 0);
}

/* A unicast IPv4 (network order): not 0.0.0.0, 127/8, or 224/3 up. */
static bool
ip_ok(uint32_t a)
{
	uint32_t h = ntohl(a);

	return (h != 0 && (h >> 24) != 127 && h < 0xe0000000U);
}

static bool
limit_over(uint32_t max, uint32_t have, uint32_t more)
{

	return (max != 0 && (uint64_t)have + more > max);
}

/*
 * A batch request: a 16-byte header (tx_id, count, reserved) and
 * exactly count entries of esz.  Returns the count, or 0 if malformed.
 */
static uint32_t
batch_count(const struct ng_mesg *msg, size_t esz, bool allow_empty)
{
	const struct ng_vpc_tx_maps *h;
	uint32_t n;

	if (msg->header.arglen < sizeof(*h))
		return (0);
	h = (const struct ng_vpc_tx_maps *)(const void *)msg->data;
	n = h->nmaps;
	if (h->reserved != 0 || (n == 0 && !allow_empty))
		return (0);
	if (n > (msg->header.arglen - sizeof(*h)) / esz ||
	    msg->header.arglen != sizeof(*h) + (size_t)n * esz)
		return (0);
	return (n == 0 ? UINT32_MAX : n);
}

struct ngvpc_key {
	uint64_t	k0;
	uint64_t	k1;
};

static int
key_cmp(const void *a, const void *b)
{
	const struct ngvpc_key *x = a, *y = b;

	if (x->k0 != y->k0)
		return (x->k0 < y->k0 ? -1 : 1);
	if (x->k1 != y->k1)
		return (x->k1 < y->k1 ? -1 : 1);
	return (0);
}

/* How many distinct keys of k[0..n) table t of g lacks.  Sorts k. */
static uint32_t
keys_new(const struct ngvpc_gen *g, enum ngvpc_table t, struct ngvpc_key *k,
    uint32_t n)
{
	uint32_t i, m;

	qsort(k, n, sizeof(k[0]), key_cmp);
	for (i = m = 0; i < n; i++) {
		if (i > 0 && key_cmp(&k[i - 1], &k[i]) == 0)
			continue;
		if (tbl_find(g, t, k[i].k0, k[i].k1) == NULL)
			m++;
	}
	return (m);
}

static int
limits_check(const struct ngvpc_gen *g)
{
	const struct ng_vpc_limits *l = &g->limits;

	if (limit_over(l->max_ports, ngvpc_gen_count(g, NGVPC_T_PORT), 0) ||
	    limit_over(l->max_vpcs, ngvpc_gen_count(g, NGVPC_T_VPC), 0) ||
	    limit_over(l->max_peers, ngvpc_gen_npeers(g), 0) ||
	    limit_over(l->max_maps, ngvpc_gen_count(g, NGVPC_T_MAP), 0) ||
	    limit_over(l->max_binds, ngvpc_gen_count(g, NGVPC_T_BIND), 0))
		return (ENOSPC);
	return (0);
}

/* ---- Transaction messages ------------------------------------------- */

/*
 * The staged VPC id, writable by tx: copied once per transaction (the
 * copy keeps the counters and dependent counts), with the VNI index
 * entry pointed at the copy.
 */
static void
vni_point(struct ngvpc_tx *tx, struct ngvpc_vpc *v)
{
	const struct ngvpc_ent *e;
	struct ngvpc_vni *vi;

	e = tbl_find(tx->gen, NGVPC_T_VNI, v->cfg.vni, 0);
	if (e != NULL && e->o.stamp == tx->id) {
		__containerof(__DECONST(struct ngvpc_ent *, e),
		    struct ngvpc_vni, e)->vpc = v;
		return;
	}
	vi = obj_alloc(tx, sizeof(*vi), NGVPC_O_VNI);
	ent_init(&vi->e, v->cfg.vni, 0);
	vi->vpc = v;
	(void)tbl_put(tx, NGVPC_T_VNI, &vi->e);
}

static struct ngvpc_vpc *
vpc_own(struct ngvpc_tx *tx, uint32_t id)
{
	const struct ngvpc_vpc *v;
	struct ngvpc_vpc *nv;

	v = ngvpc_vpc_lookup(tx->gen, id);
	if (v == NULL || v->e.o.stamp == tx->id)
		return (__DECONST(struct ngvpc_vpc *, v));
	nv = obj_alloc(tx, sizeof(*nv), NGVPC_O_VPC);
	ent_init(&nv->e, id, 0);
	nv->cfg = v->cfg;
	nv->ctrs = ctrs_ref(v->ctrs);
	nv->nports = v->nports;
	nv->nmaps = v->nmaps;
	nv->nbinds = v->nbinds;
	vni_point(tx, nv);
	(void)tbl_put(tx, NGVPC_T_VPC, &nv->e);	/* retires v */
	return (nv);
}

enum ngvpc_dep {
	NGVPC_DEP_PORTS,
	NGVPC_DEP_MAPS,
	NGVPC_DEP_BINDS,
};

/* A dependent of VPC id came (delta 1) or went (-1). */
static void
vpc_dep(struct ngvpc_tx *tx, uint32_t id, enum ngvpc_dep d, int delta)
{
	struct ngvpc_vpc *v;
	uint32_t *cnt;

	v = vpc_own(tx, id);
	/* Every dependent's VPC exists: TX_DELVPC refuses otherwise. */
	KASSERT(v != NULL, ("%s: no VPC %u", __func__, id));
	if (v == NULL)
		return;
	cnt = d == NGVPC_DEP_PORTS ? &v->nports :
	    d == NGVPC_DEP_MAPS ? &v->nmaps : &v->nbinds;
	KASSERT(delta > 0 || *cnt > 0, ("%s: VPC %u count under 0",
	    __func__, id));
	*cnt += delta;
}

/* The VPC id of a binding's VNI, in the staged generation. */
static uint32_t
vni_vpc(struct ngvpc_tx *tx, uint32_t vni)
{
	const struct ngvpc_vpc *v;

	v = ngvpc_vpc_by_vni(tx->gen, vni);
	KASSERT(v != NULL, ("%s: no VPC for VNI %u", __func__, vni));
	return (v != NULL ? v->cfg.vpc_id : 0);
}

static struct ngvpc_tx *
tx_get(priv_p priv, uint64_t id)
{
	struct ngvpc_tx *tx = priv->tx;

	return (tx != NULL && tx->id == id ? tx : NULL);
}

static int
tx_begin(priv_p priv, struct ng_mesg *msg, struct ng_mesg **rp)
{
	const struct ng_vpc_tx_begin_req *q;
	struct ng_vpc_tx_begin_resp *r;
	struct ngvpc_gen *a, *g;
	struct ngvpc_tx *tx;

	if ((q = NGVPC_ARG(msg, struct ng_vpc_tx_begin_req)) == NULL ||
	    (q->flags & ~NG_VPC_TXF_MASK) != 0 || q->reserved != 0)
		return (EINVAL);
	a = ngvpc_gen_active_ctl(priv);
	if (q->generation != 0 && q->generation <= a->number)
		return (ESTALE);
	/*
	 * UINT64_MAX is never a generation: after it there is none, and
	 * the next begin would wrap to 0.  Refuse the request, or the
	 * derived number, up front so one value cannot block every later
	 * commit.
	 */
	if (q->generation == UINT64_MAX ||
	    (q->generation == 0 && a->number >= UINT64_MAX - 1))
		return (EOVERFLOW);
	if (priv->tx != NULL) {
		if ((q->flags & NG_VPC_TXF_FORCE) == 0)
			return (EBUSY);
		/* Its owner is gone (or lost): drop it, O(1). */
		tx = priv->tx;
		atomic_store_ptr(&priv->tx, NULL);
		tx_reap(tx);
		NGV_CTR(priv, tx_forced, 1);
	}
	NG_MKRESPONSE(*rp, msg, sizeof(*r), M_WAITOK);
	tx = malloc(sizeof(*tx), M_NG_VPC, M_WAITOK | M_ZERO);
	tx->id = ++priv->tx_seq;
	g = malloc(sizeof(*g), M_NG_VPC, M_WAITOK | M_ZERO);
	memcpy(g->root, a->root, sizeof(g->root));
	g->peers = a->peers;
	g->local = a->local;
	g->limits = a->limits;
	g->number = q->generation != 0 ? q->generation : a->number + 1;
	tx->gen = g;
	atomic_store_ptr(&priv->tx, tx);

	r = (struct ng_vpc_tx_begin_resp *)(void *)(*rp)->data;
	r->tx_id = tx->id;
	r->generation = g->number;
	r->active_generation = a->number;
	return (0);
}

static int
tx_commit(priv_p priv, struct ng_mesg *msg, struct ng_mesg **rp)
{
	const struct ng_vpc_tx_commit_req *q;
	struct ng_vpc_tx_commit_resp *r;
	struct ngvpc_gen *a, *g;
	struct ngvpc_tx *tx;
	struct socket *so;
	bool ul;
	int error;

	if ((q = NGVPC_ARG(msg, struct ng_vpc_tx_commit_req)) == NULL ||
	    (q->flags & ~NG_VPC_TXF_MASK) != 0 || q->reserved != 0)
		return (EINVAL);
	if ((tx = tx_get(priv, q->tx_id)) == NULL)
		return (ENOENT);
	a = ngvpc_gen_active_ctl(priv);
	g = tx->gen;
	/*
	 * A failed commit leaves the transaction open and as it was: the
	 * caller may fix it, force it, or abort it.
	 */
	if ((q->flags & NG_VPC_TXF_FORCE) == 0 &&
	    q->base_generation != a->number) {
		NGV_CTR(priv, commits_stale, 1);
		return (ESTALE);
	}
	if ((error = limits_check(g)) != 0) {
		NGV_CTR(priv, commits_failed, 1);
		return (error);
	}
	/*
	 * The underlay socket follows local (ng_vpc_ul.c).  A new local's
	 * socket is bound before anything is published, so an address
	 * that cannot be bound (EADDRNOTAVAIL, EADDRINUSE) fails the
	 * commit with nothing changed.  An unchanged local leaves the
	 * socket alone.
	 */
	KASSERT(priv->ul_addr == a->local, ("%s: socket on %#x, local %#x",
	    __func__, priv->ul_addr, a->local));
	ul = g->local != priv->ul_addr;
	so = NULL;
	if (ul && (error = ngvpc_ul_prepare(priv, g->local, &so)) != 0) {
		NGV_CTR(priv, commits_failed, 1);
		return (error);
	}
	KASSERT(g->number > a->number, ("%s: generation %ju after %ju",
	    __func__, (uintmax_t)g->number, (uintmax_t)a->number));
	NG_MKRESPONSE(*rp, msg, sizeof(*r), M_WAITOK);

	/* Publish: from here a new packet sees only g. */
	atomic_store_rel_ptr((volatile uintptr_t *)&priv->active,
	    (uintptr_t)g);
	/*
	 * Then g's socket, and the old one closes once no packet or
	 * callback can use it (ng_vpc_ul.c).  A packet that sees g may
	 * still load the old socket in between, or none: the new one is
	 * already bound to g's local, so the address g names is held
	 * throughout, and a packet that finds no socket drops
	 * (no_underlay).
	 */
	if (ul)
		ngvpc_ul_publish(priv, so, g->local);
	/* What g replaced dies with a, once no packet can hold a. */
	a->garbage = tx->retire;
	NET_EPOCH_CALL(gen_reclaim, &a->ectx);
	atomic_store_ptr(&priv->tx, NULL);
	free(tx, M_NG_VPC);
	NGV_CTR(priv, commits, 1);

	r = (struct ng_vpc_tx_commit_resp *)(void *)(*rp)->data;
	r->generation = g->number;
	r->nports = ngvpc_gen_count(g, NGVPC_T_PORT);
	r->nvpcs = ngvpc_gen_count(g, NGVPC_T_VPC);
	r->npeers = ngvpc_gen_npeers(g);
	r->nmaps = ngvpc_gen_count(g, NGVPC_T_MAP);
	r->nbinds = ngvpc_gen_count(g, NGVPC_T_BIND);
	return (0);
}

static int
tx_abort(priv_p priv, struct ng_mesg *msg)
{
	const struct ng_vpc_tx_abort *q;
	struct ngvpc_tx *tx;

	if ((q = NGVPC_ARG(msg, struct ng_vpc_tx_abort)) == NULL)
		return (EINVAL);
	if ((tx = tx_get(priv, q->tx_id)) == NULL)
		return (ENOENT);
	atomic_store_ptr(&priv->tx, NULL);
	tx_reap(tx);
	NGV_CTR(priv, tx_aborts, 1);
	return (0);
}

static int
tx_setport(priv_p priv, struct ng_mesg *msg)
{
	const struct ng_vpc_tx_setport *q;
	const struct ng_vpc_port *p;
	const struct ngvpc_port *old;
	struct ngvpc_port *np;
	struct ngvpc_tx *tx;
	struct ngvpc_gen *g;
	uint32_t old_vpc;

	if ((q = NGVPC_ARG(msg, struct ng_vpc_tx_setport)) == NULL)
		return (EINVAL);
	if ((tx = tx_get(priv, q->tx_id)) == NULL)
		return (ENOENT);
	p = &q->port;
	if (!id_ok(p->ep_id) || !id_ok(p->vpc_id) || !mac_ok(p->mac) ||
	    !mac_ok(p->eif_mac) || !ip_ok(p->ipv4) ||
	    (p->flags & ~NG_VPC_PORTF_MASK) != 0 || p->reserved != 0)
		return (EINVAL);
	g = tx->gen;
	if (ngvpc_vpc_lookup(g, p->vpc_id) == NULL)
		return (ENOENT);
	old = ngvpc_port_lookup(g, p->ep_id);
	if (old == NULL && limit_over(g->limits.max_ports,
	    ngvpc_gen_count(g, NGVPC_T_PORT), 1))
		return (ENOSPC);

	np = obj_alloc(tx, sizeof(*np), NGVPC_O_PORT);
	ent_init(&np->e, p->ep_id, 0);
	np->cfg = *p;
	/* The counters are the port's: a new object for it keeps them. */
	np->ctrs = old != NULL ? ctrs_ref(old->ctrs) :
	    ctrs_alloc(NG_VPC_PC_COUNT);
	old_vpc = old != NULL ? old->cfg.vpc_id : 0;
	(void)tbl_put(tx, NGVPC_T_PORT, &np->e);	/* old may go */
	if (old_vpc != p->vpc_id) {
		if (old_vpc != 0)
			vpc_dep(tx, old_vpc, NGVPC_DEP_PORTS, -1);
		vpc_dep(tx, p->vpc_id, NGVPC_DEP_PORTS, 1);
	}
	return (0);
}

static int
tx_setvpc(priv_p priv, struct ng_mesg *msg)
{
	const struct ng_vpc_tx_setvpc *q;
	const struct ng_vpc_vpc *v;
	const struct ngvpc_vpc *old, *other;
	struct ngvpc_vpc *nv;
	struct ngvpc_tx *tx;
	struct ngvpc_gen *g;

	if ((q = NGVPC_ARG(msg, struct ng_vpc_tx_setvpc)) == NULL)
		return (EINVAL);
	if ((tx = tx_get(priv, q->tx_id)) == NULL)
		return (ENOENT);
	v = &q->vpc;
	if (!id_ok(v->vpc_id) || !vni_ok(v->vni) || !mac_ok(v->gw_mac) ||
	    !mac_ok(v->ovl_mac) || (v->inner_mtu != 0 &&
	    (v->inner_mtu < NGVPC_MTU_MIN || v->inner_mtu > NGVPC_MTU_MAX)) ||
	    v->flags != 0 || v->reserved != 0)
		return (EINVAL);
	g = tx->gen;
	other = ngvpc_vpc_by_vni(g, v->vni);
	if (other != NULL && other->cfg.vpc_id != v->vpc_id)
		return (EEXIST);
	old = ngvpc_vpc_lookup(g, v->vpc_id);
	/* Bindings name the VNI: the VPC keeps it while it has any. */
	if (old != NULL && old->cfg.vni != v->vni && old->nbinds != 0)
		return (EBUSY);
	if (old == NULL && limit_over(g->limits.max_vpcs,
	    ngvpc_gen_count(g, NGVPC_T_VPC), 1))
		return (ENOSPC);

	nv = obj_alloc(tx, sizeof(*nv), NGVPC_O_VPC);
	ent_init(&nv->e, v->vpc_id, 0);
	nv->cfg = *v;
	if (old != NULL) {
		nv->ctrs = ctrs_ref(old->ctrs);
		nv->nports = old->nports;
		nv->nmaps = old->nmaps;
		nv->nbinds = old->nbinds;
		/* The VNI index names the VPC object of this generation. */
		if (old->cfg.vni != v->vni)
			(void)tbl_del(tx, NGVPC_T_VNI, old->cfg.vni, 0);
	} else
		nv->ctrs = ctrs_alloc(NG_VPC_VC_COUNT);
	vni_point(tx, nv);
	(void)tbl_put(tx, NGVPC_T_VPC, &nv->e);	/* old may go here */
	return (0);
}

/* TX_DELPORT, TX_DELVPC */
static int
tx_delobj(priv_p priv, struct ng_mesg *msg, enum ngvpc_table t)
{
	const struct ng_vpc_tx_id_req *q;
	const struct ngvpc_port *p;
	const struct ngvpc_vpc *v;
	struct ngvpc_tx *tx;
	uint32_t vpc;

	if ((q = NGVPC_ARG(msg, struct ng_vpc_tx_id_req)) == NULL)
		return (EINVAL);
	if ((tx = tx_get(priv, q->tx_id)) == NULL)
		return (ENOENT);
	if (!id_ok(q->id) || q->reserved != 0)
		return (EINVAL);
	if (t == NGVPC_T_VPC) {
		/*
		 * Never with dependents: a VPC made again with this id or
		 * VNI would inherit them (another tenant's, perhaps).
		 * Deleting them first, in the same transaction, is fine.
		 */
		if ((v = ngvpc_vpc_lookup(tx->gen, q->id)) == NULL)
			return (ENOENT);
		if (v->nports != 0 || v->nmaps != 0 || v->nbinds != 0)
			return (EBUSY);
		(void)tbl_del(tx, NGVPC_T_VNI, v->cfg.vni, 0);
		(void)tbl_del(tx, NGVPC_T_VPC, q->id, 0);
		return (0);
	}
	if ((p = ngvpc_port_lookup(tx->gen, q->id)) == NULL)
		return (ENOENT);
	vpc = p->cfg.vpc_id;
	(void)tbl_del(tx, NGVPC_T_PORT, q->id, 0);
	vpc_dep(tx, vpc, NGVPC_DEP_PORTS, -1);
	return (0);
}

static int
peer_cmp(const void *a, const void *b)
{
	uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;

	return ((x > y) - (x < y));
}

static int
tx_setpeers(priv_p priv, struct ng_mesg *msg)
{
	const struct ng_vpc_tx_setpeers *q;
	struct ngvpc_peers *ps = NULL;
	struct ngvpc_tx *tx;
	struct ngvpc_gen *g;
	uint32_t i, n;

	if ((n = batch_count(msg, sizeof(struct ng_vpc_peer), true)) == 0)
		return (EINVAL);
	if (n == UINT32_MAX)
		n = 0;
	q = (const struct ng_vpc_tx_setpeers *)(const void *)msg->data;
	if ((tx = tx_get(priv, q->tx_id)) == NULL)
		return (ENOENT);
	g = tx->gen;
	/* Never the host itself, loopback or anything not unicast. */
	for (i = 0; i < n; i++)
		if (!ip_ok(q->peers[i].addr) || q->peers[i].reserved != 0 ||
		    (g->local != 0 && q->peers[i].addr == g->local))
			return (EINVAL);
	if (limit_over(g->limits.max_peers, 0, n))
		return (ENOSPC);
	if (n != 0) {
		ps = obj_alloc(tx, sizeof(*ps) + n * sizeof(ps->addr[0]),
		    NGVPC_O_PEERS);
		ps->n = n;
		for (i = 0; i < n; i++)
			ps->addr[i] = q->peers[i].addr;
		qsort(ps->addr, n, sizeof(ps->addr[0]), peer_cmp);
		for (i = 1; i < n; i++) {
			if (ps->addr[i] == ps->addr[i - 1]) {
				tx_dispose(tx, &ps->o);
				return (EINVAL);
			}
		}
	}
	if (g->peers != NULL)
		tx_dispose(tx, &g->peers->o);
	g->peers = ps;
	return (0);
}

static int
tx_setlocal(priv_p priv, struct ng_mesg *msg)
{
	const struct ng_vpc_tx_setlocal *q;
	struct ngvpc_tx *tx;
	struct ngvpc_gen *g;

	if ((q = NGVPC_ARG(msg, struct ng_vpc_tx_setlocal)) == NULL)
		return (EINVAL);
	if ((tx = tx_get(priv, q->tx_id)) == NULL)
		return (ENOENT);
	g = tx->gen;
	if (q->reserved != 0 || (q->local != 0 && (!ip_ok(q->local) ||
	    ngvpc_peer_ok(g, q->local))))
		return (EINVAL);
	g->local = q->local;
	return (0);
}

static int
tx_setlimits(priv_p priv, struct ng_mesg *msg)
{
	const struct ng_vpc_tx_setlimits *q;
	struct ngvpc_tx *tx;

	if ((q = NGVPC_ARG(msg, struct ng_vpc_tx_setlimits)) == NULL)
		return (EINVAL);
	if ((tx = tx_get(priv, q->tx_id)) == NULL)
		return (ENOENT);
	if (q->limits.reserved != 0)
		return (EINVAL);
	/* A limit under the current count fails the commit (ENOSPC). */
	tx->gen->limits = q->limits;
	return (0);
}

/*
 * TX_ADDMAP, TX_DELMAP, TX_ADDBIND, TX_DELBIND.  A batch applies whole
 * or not at all: every check runs before the first change.
 */
static int
tx_batch(priv_p priv, struct ng_mesg *msg, enum ngvpc_table t, bool add)
{
	const struct ng_vpc_tx_maps *qm;
	const struct ng_vpc_tx_binds *qb;
	const struct ng_vpc_map *m;
	const struct ng_vpc_bind *b;
	struct ngvpc_key *keys;
	struct ngvpc_map *nm;
	struct ngvpc_bind *nb;
	struct ngvpc_tx *tx;
	struct ngvpc_gen *g;
	uint32_t i, n, have, max;
	uint64_t k0, k1;

	CTASSERT(sizeof(struct ng_vpc_map) == sizeof(struct ng_vpc_bind));
	if ((n = batch_count(msg, sizeof(struct ng_vpc_map), false)) == 0)
		return (EINVAL);
	qm = (const struct ng_vpc_tx_maps *)(const void *)msg->data;
	qb = (const struct ng_vpc_tx_binds *)(const void *)msg->data;
	if ((tx = tx_get(priv, qm->tx_id)) == NULL)
		return (ENOENT);
	g = tx->gen;
	for (i = 0; i < n; i++) {
		if (t == NGVPC_T_MAP) {
			m = &qm->maps[i];
			if (m->reserved != 0 || !id_ok(m->vpc_id) ||
			    !ip_ok(m->dst) ||
			    (add ? !ip_ok(m->vtep) : m->vtep != 0))
				return (EINVAL);
		} else {
			b = &qb->binds[i];
			if (b->reserved != 0 || !ip_ok(b->outer_src) ||
			    !vni_ok(b->vni) || !ip_ok(b->inner_src))
				return (EINVAL);
		}
	}
	for (i = 0; i < n; i++) {
		if (t == NGVPC_T_MAP) {
			m = &qm->maps[i];
			k0 = map_k0(m->vpc_id, m->dst);
			k1 = 0;
			if (add && ngvpc_vpc_lookup(g, m->vpc_id) == NULL)
				return (ENOENT);
		} else {
			b = &qb->binds[i];
			k0 = bind_k0(b->outer_src, b->inner_src);
			k1 = b->vni;
			if (add && ngvpc_vpc_by_vni(g, b->vni) == NULL)
				return (ENOENT);
		}
		if (!add && tbl_find(g, t, k0, k1) == NULL)
			return (ENOENT);
	}
	max = t == NGVPC_T_MAP ? g->limits.max_maps : g->limits.max_binds;
	have = ngvpc_gen_count(g, t);
	if (add && limit_over(max, have, n)) {
		keys = malloc(n * sizeof(*keys), M_NG_VPC, M_WAITOK);
		for (i = 0; i < n; i++) {
			if (t == NGVPC_T_MAP) {
				keys[i].k0 = map_k0(qm->maps[i].vpc_id,
				    qm->maps[i].dst);
				keys[i].k1 = 0;
			} else {
				keys[i].k0 = bind_k0(qb->binds[i].outer_src,
				    qb->binds[i].inner_src);
				keys[i].k1 = qb->binds[i].vni;
			}
		}
		i = keys_new(g, t, keys, n);
		free(keys, M_NG_VPC);
		if (limit_over(max, have, i))
			return (ENOSPC);
	}

	for (i = 0; i < n; i++) {
		if (t == NGVPC_T_MAP) {
			m = &qm->maps[i];
			k0 = map_k0(m->vpc_id, m->dst);
			/* A duplicate in the batch is a replace / no-op. */
			if (!add) {
				if (tbl_del(tx, t, k0, 0))
					vpc_dep(tx, m->vpc_id, NGVPC_DEP_MAPS,
					    -1);
				continue;
			}
			nm = obj_alloc(tx, sizeof(*nm), NGVPC_O_MAP);
			ent_init(&nm->e, k0, 0);
			nm->vtep = m->vtep;
			if (tbl_put(tx, t, &nm->e))
				vpc_dep(tx, m->vpc_id, NGVPC_DEP_MAPS, 1);
		} else {
			b = &qb->binds[i];
			k0 = bind_k0(b->outer_src, b->inner_src);
			if (!add) {
				if (tbl_del(tx, t, k0, b->vni))
					vpc_dep(tx, vni_vpc(tx, b->vni),
					    NGVPC_DEP_BINDS, -1);
				continue;
			}
			nb = obj_alloc(tx, sizeof(*nb), NGVPC_O_BIND);
			ent_init(&nb->e, k0, b->vni);
			if (tbl_put(tx, t, &nb->e))
				vpc_dep(tx, vni_vpc(tx, b->vni),
				    NGVPC_DEP_BINDS, 1);
		}
	}
	return (0);
}

/* ---- Reading the active generation ---------------------------------- */

static void
emit_port(const struct ngvpc_ent *e, void *out, u_int i)
{

	((struct ng_vpc_port *)out)[i] =
	    __containerof(e, const struct ngvpc_port, e)->cfg;
}

static void
emit_vpc(const struct ngvpc_ent *e, void *out, u_int i)
{

	((struct ng_vpc_vpc *)out)[i] =
	    __containerof(e, const struct ngvpc_vpc, e)->cfg;
}

static void
emit_map(const struct ngvpc_ent *e, void *out, u_int i)
{
	struct ng_vpc_map *m = &((struct ng_vpc_map *)out)[i];

	m->vpc_id = (uint32_t)(e->k0 >> 32);
	m->dst = (uint32_t)e->k0;
	m->vtep = __containerof(e, const struct ngvpc_map, e)->vtep;
	m->reserved = 0;
}

static void
emit_bind(const struct ngvpc_ent *e, void *out, u_int i)
{
	struct ng_vpc_bind *b = &((struct ng_vpc_bind *)out)[i];

	b->outer_src = (uint32_t)(e->k0 >> 32);
	b->inner_src = (uint32_t)e->k0;
	b->vni = (uint32_t)e->k1;
	b->reserved = 0;
}

static int
get_config(priv_p priv, struct ng_mesg *msg, struct ng_mesg **rp)
{
	static const struct {
		size_t		esz;
		int		table;		/* -1: peers, -2: none */
		ngvpc_emit_t	*emit;
	} kinds[] = {
		[NG_VPC_CFG_NONE] = { 1, -2, NULL },
		[NG_VPC_CFG_PORTS] = { sizeof(struct ng_vpc_port),
		    NGVPC_T_PORT, emit_port },
		[NG_VPC_CFG_VPCS] = { sizeof(struct ng_vpc_vpc),
		    NGVPC_T_VPC, emit_vpc },
		[NG_VPC_CFG_PEERS] = { sizeof(struct ng_vpc_peer), -1, NULL },
		[NG_VPC_CFG_MAPS] = { sizeof(struct ng_vpc_map),
		    NGVPC_T_MAP, emit_map },
		[NG_VPC_CFG_BINDS] = { sizeof(struct ng_vpc_bind),
		    NGVPC_T_BIND, emit_bind },
	};
	const struct ng_vpc_config_req *q;
	struct ng_vpc_config_resp *r;
	struct ng_vpc_peer *pe;
	const struct ngvpc_gen *g;
	uint32_t i, n, total;
	int t;

	if ((q = NGVPC_ARG(msg, struct ng_vpc_config_req)) == NULL ||
	    q->kind >= nitems(kinds) || q->reserved != 0)
		return (EINVAL);
	g = ngvpc_gen_active_ctl(priv);
	t = kinds[q->kind].table;
	total = t >= 0 ? ngvpc_gen_count(g, t) :
	    t == -1 ? ngvpc_gen_npeers(g) : 0;
	n = ngvpc_page_len(total, q->start_index, q->max_entries,
	    NGVPC_PAGE_CAP(sizeof(*r), kinds[q->kind].esz));
	NG_MKRESPONSE(*rp, msg, sizeof(*r) + n * kinds[q->kind].esz,
	    M_WAITOK);
	r = (struct ng_vpc_config_resp *)(void *)(*rp)->data;
	r->generation = g->number;
	r->kind = q->kind;
	r->total = total;
	r->returned = n;
	r->next_index = q->start_index < total ? q->start_index + n : total;
	r->local = g->local;
	r->limits = g->limits;
	if (n == 0)
		return (0);
	if (t == -1) {
		pe = NG_VPC_CONFIG_ENTRIES(r);
		for (i = 0; i < n; i++) {
			pe[i].addr = g->peers->addr[q->start_index + i];
			pe[i].reserved = 0;
		}
		return (0);
	}
	i = ngvpc_gen_page(g, t, q->start_index, n, kinds[q->kind].emit,
	    NG_VPC_CONFIG_ENTRIES(r));
	KASSERT(i == n, ("%s: paged %u of %u", __func__, i, n));
	return (0);
}

/*
 * Every control message but GETVERSION and GET_STATS.  Netgraph runs it
 * as a reader beside packets; ctl orders it against the others, and it
 * may sleep (M_WAITOK).  On 15.1 it never runs inside the net epoch:
 * ngthread() exits the epoch before it applies an NGQF_MESG item
 * (ng_base.c:3443-3453), and ng_socket enters it only for data
 * (ng_socket.c:482).  The assertion makes a kernel that changes this
 * fail here, in INVARIANTS, not sleep inside the epoch in production.
 */
int
ngvpc_ctl_msg(priv_p priv, struct ng_mesg *msg, struct ng_mesg **rp)
{
#ifdef INVARIANTS
	sbintime_t t0;
#endif
	int error;

	KASSERT(!in_epoch(net_epoch_preempt),
	    ("%s: control message inside the net epoch", __func__));
	sx_xlock(&priv->ctl);
#ifdef INVARIANTS
	t0 = sbinuptime();
#endif
	switch (msg->header.cmd) {
	case NGM_VPC_TX_BEGIN:
		error = tx_begin(priv, msg, rp);
		break;
	case NGM_VPC_TX_SETPORT:
		error = tx_setport(priv, msg);
		break;
	case NGM_VPC_TX_DELPORT:
		error = tx_delobj(priv, msg, NGVPC_T_PORT);
		break;
	case NGM_VPC_TX_SETVPC:
		error = tx_setvpc(priv, msg);
		break;
	case NGM_VPC_TX_DELVPC:
		error = tx_delobj(priv, msg, NGVPC_T_VPC);
		break;
	case NGM_VPC_TX_SETPEERS:
		error = tx_setpeers(priv, msg);
		break;
	case NGM_VPC_TX_SETLOCAL:
		error = tx_setlocal(priv, msg);
		break;
	case NGM_VPC_TX_ADDMAP:
		error = tx_batch(priv, msg, NGVPC_T_MAP, true);
		break;
	case NGM_VPC_TX_DELMAP:
		error = tx_batch(priv, msg, NGVPC_T_MAP, false);
		break;
	case NGM_VPC_TX_ADDBIND:
		error = tx_batch(priv, msg, NGVPC_T_BIND, true);
		break;
	case NGM_VPC_TX_DELBIND:
		error = tx_batch(priv, msg, NGVPC_T_BIND, false);
		break;
	case NGM_VPC_TX_SETLIMITS:
		error = tx_setlimits(priv, msg);
		break;
	case NGM_VPC_TX_COMMIT:
		error = tx_commit(priv, msg, rp);
		break;
	case NGM_VPC_TX_ABORT:
		error = tx_abort(priv, msg);
		break;
	case NGM_VPC_GET_CONFIG:
		error = get_config(priv, msg, rp);
		break;
	case NGM_VPC_GET_PORT_STATS:
		error = ngvpc_stats_objects(priv, msg, rp, NGVPC_T_PORT);
		break;
	case NGM_VPC_GET_VPC_STATS:
		error = ngvpc_stats_objects(priv, msg, rp, NGVPC_T_VPC);
		break;
	case NGM_VPC_RESET_STATS:
		error = ngvpc_stats_reset(priv, msg);
		break;
	case NGM_VPC_RESET_STATS_PAGE:
		error = ngvpc_stats_reset_page(priv, msg, rp);
		break;
	default:
		error = EINVAL;
		break;
	}
#ifdef INVARIANTS
	ctl_hold_note(priv, t0);
#endif
	sx_xunlock(&priv->ctl);
	return (error);
}
