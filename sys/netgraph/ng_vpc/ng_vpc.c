/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 zombocoder <zombocoder@gmail.com>
 *
 * ng_vpc - node type: registration, constructor and shutdown, hooks,
 * data and message dispatch.
 *
 * GET_STATS goes to ng_vpc_stats.c, lock-free; every other control
 * message but GETVERSION to ng_vpc_gen.c, under the control lock
 * (the other statistics messages from there to ng_vpc_stats.c).
 * Frames on port-, pol-, fab- and eif- go to ng_vpc_port.c, on ovl-
 * and ksock to ng_vpc_ovl.c.
 */

#include <netgraph/ng_vpc/ng_vpc_var.h>

MALLOC_DEFINE(M_NG_VPC, "ng_vpc", "ng_vpc data");

#ifndef NG_VPC_BUILD_ID
#define	NG_VPC_BUILD_ID	"unknown"
#endif
static const char ng_vpc_build_id[] = "ng_vpc " NG_VPC_VERSION " "
    NG_VPC_BUILD_ID;
_Static_assert(sizeof(ng_vpc_build_id) <= NG_VPC_BUILD_ID_LEN,
    "build id too long for struct ng_vpc_version");

static ng_constructor_t	ng_vpc_constructor;
static ng_rcvmsg_t	ng_vpc_rcvmsg;
static ng_shutdown_t	ng_vpc_shutdown;
static ng_newhook_t	ng_vpc_newhook;
static ng_rcvdata_t	ng_vpc_rcvdata;
static ng_connect_t	ng_vpc_connect;
static ng_disconnect_t	ng_vpc_disconnect;

/*
 * Parse types, in message order.  Arrays read their length from a count
 * earlier in the same top-level structure: 'start' is that structure's
 * first byte in both directions (ng_parse.h).
 *
 * No length clamp in the getLength callbacks, on purpose.  'start' means
 * different things in the two directions they run in: for
 * NGM_BINARY2ASCII it is the data of a real struct ng_mesg, whose
 * header.arglen could bound the count; for NGM_ASCII2BINARY it is an
 * output buffer under construction, and the bytes before it are not a
 * struct ng_mesg at all.  A callback cannot tell which direction it runs
 * in, and a clamp keyed on arglen breaks hand-typed ngctl batches
 * ("txaddmap { tx_id=1 nmaps=3 maps=[...] }") with E2BIG; ng_policy
 * tried it and reverted it.
 *
 * What that leaves: a crafted NGM_BINARY2ASCII whose count exceeds the
 * bytes sent makes ng_unparse() read past the message.  It needs
 * netgraph control-socket privilege on the node, and the constructor
 * refuses any VNET but the host's, so only host root reaches it.  Every
 * in-tree node with a variable-length array has the same property
 * (ng_bridge's getTableLength).  The complete fix is a getLength
 * contract in ng_parse that carries the buffer length.
 */
#define	NGV_FIELD(s, f)							\
	((const void *)(start + offsetof(s, f)))
#define	NGV_U32(s, f)	(*(const uint32_t *)NGV_FIELD(s, f))

static const struct ng_parse_fixedstring_info ng_vpc_build_id_info = {
	NG_VPC_BUILD_ID_LEN
};
static const struct ng_parse_type ng_vpc_build_id_type = {
	&ng_parse_fixedstring_type, &ng_vpc_build_id_info
};
static const struct ng_parse_struct_field ng_vpc_version_fields[]
	= NG_VPC_VERSION_TYPE_INFO(&ng_vpc_build_id_type);
static const struct ng_parse_type ng_vpc_version_type = {
	&ng_parse_struct_type, &ng_vpc_version_fields
};

static const struct ng_parse_struct_field ng_vpc_tx_begin_req_fields[]
	= NG_VPC_TX_BEGIN_REQ_TYPE_INFO;
static const struct ng_parse_type ng_vpc_tx_begin_req_type = {
	&ng_parse_struct_type, &ng_vpc_tx_begin_req_fields
};
static const struct ng_parse_struct_field ng_vpc_tx_begin_resp_fields[]
	= NG_VPC_TX_BEGIN_RESP_TYPE_INFO;
static const struct ng_parse_type ng_vpc_tx_begin_resp_type = {
	&ng_parse_struct_type, &ng_vpc_tx_begin_resp_fields
};

static const struct ng_parse_struct_field ng_vpc_tx_id_req_fields[]
	= NG_VPC_TX_ID_REQ_TYPE_INFO;
static const struct ng_parse_type ng_vpc_tx_id_req_type = {
	&ng_parse_struct_type, &ng_vpc_tx_id_req_fields
};

static const struct ng_parse_struct_field ng_vpc_port_fields[]
	= NG_VPC_PORT_TYPE_INFO;
static const struct ng_parse_type ng_vpc_port_type = {
	&ng_parse_struct_type, &ng_vpc_port_fields
};
static const struct ng_parse_struct_field ng_vpc_tx_setport_fields[]
	= NG_VPC_TX_SETPORT_TYPE_INFO(&ng_vpc_port_type);
static const struct ng_parse_type ng_vpc_tx_setport_type = {
	&ng_parse_struct_type, &ng_vpc_tx_setport_fields
};

static const struct ng_parse_struct_field ng_vpc_vpc_fields[]
	= NG_VPC_VPC_TYPE_INFO;
static const struct ng_parse_type ng_vpc_vpc_type = {
	&ng_parse_struct_type, &ng_vpc_vpc_fields
};
static const struct ng_parse_struct_field ng_vpc_tx_setvpc_fields[]
	= NG_VPC_TX_SETVPC_TYPE_INFO(&ng_vpc_vpc_type);
static const struct ng_parse_type ng_vpc_tx_setvpc_type = {
	&ng_parse_struct_type, &ng_vpc_tx_setvpc_fields
};

static const struct ng_parse_struct_field ng_vpc_peer_fields[]
	= NG_VPC_PEER_TYPE_INFO;
static const struct ng_parse_type ng_vpc_peer_type = {
	&ng_parse_struct_type, &ng_vpc_peer_fields
};
static int
ng_vpc_peers_len(const struct ng_parse_type *type, const u_char *start,
    const u_char *buf)
{

	return (NGV_U32(struct ng_vpc_tx_setpeers, npeers));
}
static const struct ng_parse_array_info ng_vpc_peers_ary_info = {
	&ng_vpc_peer_type, ng_vpc_peers_len
};
static const struct ng_parse_type ng_vpc_peers_ary_type = {
	&ng_parse_array_type, &ng_vpc_peers_ary_info
};
static const struct ng_parse_struct_field ng_vpc_tx_setpeers_fields[]
	= NG_VPC_TX_SETPEERS_TYPE_INFO(&ng_vpc_peers_ary_type);
static const struct ng_parse_type ng_vpc_tx_setpeers_type = {
	&ng_parse_struct_type, &ng_vpc_tx_setpeers_fields
};

static const struct ng_parse_struct_field ng_vpc_tx_setlocal_fields[]
	= NG_VPC_TX_SETLOCAL_TYPE_INFO;
static const struct ng_parse_type ng_vpc_tx_setlocal_type = {
	&ng_parse_struct_type, &ng_vpc_tx_setlocal_fields
};

static const struct ng_parse_struct_field ng_vpc_map_fields[]
	= NG_VPC_MAP_TYPE_INFO;
static const struct ng_parse_type ng_vpc_map_type = {
	&ng_parse_struct_type, &ng_vpc_map_fields
};
static int
ng_vpc_maps_len(const struct ng_parse_type *type, const u_char *start,
    const u_char *buf)
{

	return (NGV_U32(struct ng_vpc_tx_maps, nmaps));
}
static const struct ng_parse_array_info ng_vpc_maps_ary_info = {
	&ng_vpc_map_type, ng_vpc_maps_len
};
static const struct ng_parse_type ng_vpc_maps_ary_type = {
	&ng_parse_array_type, &ng_vpc_maps_ary_info
};
static const struct ng_parse_struct_field ng_vpc_tx_maps_fields[]
	= NG_VPC_TX_MAPS_TYPE_INFO(&ng_vpc_maps_ary_type);
static const struct ng_parse_type ng_vpc_tx_maps_type = {
	&ng_parse_struct_type, &ng_vpc_tx_maps_fields
};

static const struct ng_parse_struct_field ng_vpc_bind_fields[]
	= NG_VPC_BIND_TYPE_INFO;
static const struct ng_parse_type ng_vpc_bind_type = {
	&ng_parse_struct_type, &ng_vpc_bind_fields
};
static int
ng_vpc_binds_len(const struct ng_parse_type *type, const u_char *start,
    const u_char *buf)
{

	return (NGV_U32(struct ng_vpc_tx_binds, nbinds));
}
static const struct ng_parse_array_info ng_vpc_binds_ary_info = {
	&ng_vpc_bind_type, ng_vpc_binds_len
};
static const struct ng_parse_type ng_vpc_binds_ary_type = {
	&ng_parse_array_type, &ng_vpc_binds_ary_info
};
static const struct ng_parse_struct_field ng_vpc_tx_binds_fields[]
	= NG_VPC_TX_BINDS_TYPE_INFO(&ng_vpc_binds_ary_type);
static const struct ng_parse_type ng_vpc_tx_binds_type = {
	&ng_parse_struct_type, &ng_vpc_tx_binds_fields
};

static const struct ng_parse_struct_field ng_vpc_limits_fields[]
	= NG_VPC_LIMITS_TYPE_INFO;
static const struct ng_parse_type ng_vpc_limits_type = {
	&ng_parse_struct_type, &ng_vpc_limits_fields
};
static const struct ng_parse_struct_field ng_vpc_tx_setlimits_fields[]
	= NG_VPC_TX_SETLIMITS_TYPE_INFO(&ng_vpc_limits_type);
static const struct ng_parse_type ng_vpc_tx_setlimits_type = {
	&ng_parse_struct_type, &ng_vpc_tx_setlimits_fields
};

static const struct ng_parse_struct_field ng_vpc_tx_commit_req_fields[]
	= NG_VPC_TX_COMMIT_REQ_TYPE_INFO;
static const struct ng_parse_type ng_vpc_tx_commit_req_type = {
	&ng_parse_struct_type, &ng_vpc_tx_commit_req_fields
};
static const struct ng_parse_struct_field ng_vpc_tx_commit_resp_fields[]
	= NG_VPC_TX_COMMIT_RESP_TYPE_INFO;
static const struct ng_parse_type ng_vpc_tx_commit_resp_type = {
	&ng_parse_struct_type, &ng_vpc_tx_commit_resp_fields
};

static const struct ng_parse_struct_field ng_vpc_tx_abort_fields[]
	= NG_VPC_TX_ABORT_TYPE_INFO;
static const struct ng_parse_type ng_vpc_tx_abort_type = {
	&ng_parse_struct_type, &ng_vpc_tx_abort_fields
};

static const struct ng_parse_struct_field ng_vpc_stats_fields[]
	= NG_VPC_STATS_TYPE_INFO;
static const struct ng_parse_type ng_vpc_stats_type = {
	&ng_parse_struct_type, &ng_vpc_stats_fields
};

static const struct ng_parse_struct_field ng_vpc_page_req_fields[]
	= NG_VPC_PAGE_REQ_TYPE_INFO;
static const struct ng_parse_type ng_vpc_page_req_type = {
	&ng_parse_struct_type, &ng_vpc_page_req_fields
};

static const struct ng_parse_struct_field ng_vpc_port_stats_fields[]
	= NG_VPC_PORT_STATS_TYPE_INFO;
static const struct ng_parse_type ng_vpc_port_stats_type = {
	&ng_parse_struct_type, &ng_vpc_port_stats_fields
};
static int
ng_vpc_port_stats_len(const struct ng_parse_type *type, const u_char *start,
    const u_char *buf)
{

	return (NGV_U32(struct ng_vpc_port_stats_resp, returned));
}
static const struct ng_parse_array_info ng_vpc_port_stats_ary_info = {
	&ng_vpc_port_stats_type, ng_vpc_port_stats_len
};
static const struct ng_parse_type ng_vpc_port_stats_ary_type = {
	&ng_parse_array_type, &ng_vpc_port_stats_ary_info
};
static const struct ng_parse_struct_field ng_vpc_port_stats_resp_fields[]
	= NG_VPC_PORT_STATS_RESP_TYPE_INFO(&ng_vpc_port_stats_ary_type);
static const struct ng_parse_type ng_vpc_port_stats_resp_type = {
	&ng_parse_struct_type, &ng_vpc_port_stats_resp_fields
};

static const struct ng_parse_struct_field ng_vpc_vpc_stats_fields[]
	= NG_VPC_VPC_STATS_TYPE_INFO;
static const struct ng_parse_type ng_vpc_vpc_stats_type = {
	&ng_parse_struct_type, &ng_vpc_vpc_stats_fields
};
static int
ng_vpc_vpc_stats_len(const struct ng_parse_type *type, const u_char *start,
    const u_char *buf)
{

	return (NGV_U32(struct ng_vpc_vpc_stats_resp, returned));
}
static const struct ng_parse_array_info ng_vpc_vpc_stats_ary_info = {
	&ng_vpc_vpc_stats_type, ng_vpc_vpc_stats_len
};
static const struct ng_parse_type ng_vpc_vpc_stats_ary_type = {
	&ng_parse_array_type, &ng_vpc_vpc_stats_ary_info
};
static const struct ng_parse_struct_field ng_vpc_vpc_stats_resp_fields[]
	= NG_VPC_VPC_STATS_RESP_TYPE_INFO(&ng_vpc_vpc_stats_ary_type);
static const struct ng_parse_type ng_vpc_vpc_stats_resp_type = {
	&ng_parse_struct_type, &ng_vpc_vpc_stats_resp_fields
};

static const struct ng_parse_struct_field ng_vpc_config_req_fields[]
	= NG_VPC_CONFIG_REQ_TYPE_INFO;
static const struct ng_parse_type ng_vpc_config_req_type = {
	&ng_parse_struct_type, &ng_vpc_config_req_fields
};

/* GET_CONFIG reply: each kind's array has entries only for that kind. */
static int
ng_vpc_config_len(const u_char *start, uint32_t kind)
{

	if (NGV_U32(struct ng_vpc_config_resp, kind) != kind)
		return (0);
	return (NGV_U32(struct ng_vpc_config_resp, returned));
}
#define	NGV_CONFIG_ARRAY(name, kind, etype)				\
static int								\
ng_vpc_config_##name##_len(const struct ng_parse_type *type,		\
    const u_char *start, const u_char *buf)				\
{									\
									\
	return (ng_vpc_config_len(start, (kind)));			\
}									\
static const struct ng_parse_array_info ng_vpc_config_##name##_info = {\
	(etype), ng_vpc_config_##name##_len				\
};									\
static const struct ng_parse_type ng_vpc_config_##name##_type = {	\
	&ng_parse_array_type, &ng_vpc_config_##name##_info		\
}
NGV_CONFIG_ARRAY(ports, NG_VPC_CFG_PORTS, &ng_vpc_port_type);
NGV_CONFIG_ARRAY(vpcs, NG_VPC_CFG_VPCS, &ng_vpc_vpc_type);
NGV_CONFIG_ARRAY(peers, NG_VPC_CFG_PEERS, &ng_vpc_peer_type);
NGV_CONFIG_ARRAY(maps, NG_VPC_CFG_MAPS, &ng_vpc_map_type);
NGV_CONFIG_ARRAY(binds, NG_VPC_CFG_BINDS, &ng_vpc_bind_type);
static const struct ng_parse_struct_field ng_vpc_config_resp_fields[]
	= NG_VPC_CONFIG_RESP_TYPE_INFO(&ng_vpc_limits_type,
	    &ng_vpc_config_ports_type, &ng_vpc_config_vpcs_type,
	    &ng_vpc_config_peers_type, &ng_vpc_config_maps_type,
	    &ng_vpc_config_binds_type);
static const struct ng_parse_type ng_vpc_config_resp_type = {
	&ng_parse_struct_type, &ng_vpc_config_resp_fields
};

static const struct ng_parse_struct_field ng_vpc_reset_req_fields[]
	= NG_VPC_RESET_REQ_TYPE_INFO;
static const struct ng_parse_type ng_vpc_reset_req_type = {
	&ng_parse_struct_type, &ng_vpc_reset_req_fields
};

static const struct ng_parse_struct_field ng_vpc_reset_page_req_fields[]
	= NG_VPC_RESET_PAGE_REQ_TYPE_INFO;
static const struct ng_parse_type ng_vpc_reset_page_req_type = {
	&ng_parse_struct_type, &ng_vpc_reset_page_req_fields
};

static const struct ng_parse_struct_field ng_vpc_reset_page_resp_fields[]
	= NG_VPC_RESET_PAGE_RESP_TYPE_INFO;
static const struct ng_parse_type ng_vpc_reset_page_resp_type = {
	&ng_parse_struct_type, &ng_vpc_reset_page_resp_fields
};

/*
 * The command table, generated from one list so that every entry is
 * checked at compile time: each message must be NGM_READONLY (Netgraph
 * then runs it as a reader, never excluding packets; spec section 7).
 */
#define	NGV_MESSAGES(X)							\
	X(NGM_VPC_GETVERSION, "getversion",				\
	    NULL, &ng_vpc_version_type)					\
	X(NGM_VPC_TX_BEGIN, "txbegin",					\
	    &ng_vpc_tx_begin_req_type, &ng_vpc_tx_begin_resp_type)	\
	X(NGM_VPC_TX_SETPORT, "txsetport",				\
	    &ng_vpc_tx_setport_type, NULL)				\
	X(NGM_VPC_TX_DELPORT, "txdelport",				\
	    &ng_vpc_tx_id_req_type, NULL)				\
	X(NGM_VPC_TX_SETVPC, "txsetvpc",				\
	    &ng_vpc_tx_setvpc_type, NULL)				\
	X(NGM_VPC_TX_DELVPC, "txdelvpc",				\
	    &ng_vpc_tx_id_req_type, NULL)				\
	X(NGM_VPC_TX_SETPEERS, "txsetpeers",				\
	    &ng_vpc_tx_setpeers_type, NULL)				\
	X(NGM_VPC_TX_SETLOCAL, "txsetlocal",				\
	    &ng_vpc_tx_setlocal_type, NULL)				\
	X(NGM_VPC_TX_ADDMAP, "txaddmap",				\
	    &ng_vpc_tx_maps_type, NULL)					\
	X(NGM_VPC_TX_DELMAP, "txdelmap",				\
	    &ng_vpc_tx_maps_type, NULL)					\
	X(NGM_VPC_TX_ADDBIND, "txaddbind",				\
	    &ng_vpc_tx_binds_type, NULL)				\
	X(NGM_VPC_TX_DELBIND, "txdelbind",				\
	    &ng_vpc_tx_binds_type, NULL)				\
	X(NGM_VPC_TX_SETLIMITS, "txsetlimits",				\
	    &ng_vpc_tx_setlimits_type, NULL)				\
	X(NGM_VPC_TX_COMMIT, "txcommit",				\
	    &ng_vpc_tx_commit_req_type, &ng_vpc_tx_commit_resp_type)	\
	X(NGM_VPC_TX_ABORT, "txabort",					\
	    &ng_vpc_tx_abort_type, NULL)				\
	X(NGM_VPC_GET_STATS, "getstats",				\
	    NULL, &ng_vpc_stats_type)					\
	X(NGM_VPC_GET_PORT_STATS, "getportstats",			\
	    &ng_vpc_page_req_type, &ng_vpc_port_stats_resp_type)	\
	X(NGM_VPC_GET_VPC_STATS, "getvpcstats",				\
	    &ng_vpc_page_req_type, &ng_vpc_vpc_stats_resp_type)		\
	X(NGM_VPC_GET_CONFIG, "getconfig",				\
	    &ng_vpc_config_req_type, &ng_vpc_config_resp_type)		\
	X(NGM_VPC_RESET_STATS, "resetstats",				\
	    &ng_vpc_reset_req_type, NULL)				\
	X(NGM_VPC_RESET_STATS_PAGE, "resetstatspage",			\
	    &ng_vpc_reset_page_req_type, &ng_vpc_reset_page_resp_type)

#define	NGV_X_CMDLIST(id, name, req, resp)				\
	{ NGM_VPC_COOKIE, (id), (name), (req), (resp) },
#define	NGV_X_READONLY(id, name, req, resp)				\
	_Static_assert(((id) & NGM_READONLY) != 0,			\
	    name ": every ng_vpc message must be NGM_READONLY");
NGV_MESSAGES(NGV_X_READONLY)

static const struct ng_cmdlist ng_vpc_cmdlist[] = {
	NGV_MESSAGES(NGV_X_CMDLIST)
	{ 0 }
};

static int
ng_vpc_mod_event(module_t mod, int event, void *data)
{

	switch (event) {
	case MOD_LOAD:
		break;
	case MOD_UNLOAD:
		/*
		 * Netgraph refuses the unload while a node exists, so all
		 * nodes are gone; aborted transactions may still be on the
		 * reap task, and hook privates and generations freed
		 * through the net epoch may still be queued.
		 */
		ngvpc_reap_fini();
		NET_EPOCH_DRAIN_CALLBACKS();
		break;
	default:
		return (EOPNOTSUPP);
	}
	return (0);
}

static struct ng_type ng_vpc_typestruct = {
	.version =	NG_ABI_VERSION,
	.name =		NG_VPC_NODE_TYPE,
	.mod_event =	ng_vpc_mod_event,
	.constructor =	ng_vpc_constructor,
	.rcvmsg =	ng_vpc_rcvmsg,
	.shutdown =	ng_vpc_shutdown,
	.newhook =	ng_vpc_newhook,
	.rcvdata =	ng_vpc_rcvdata,
	.connect =	ng_vpc_connect,
	.disconnect =	ng_vpc_disconnect,
	.cmdlist =	ng_vpc_cmdlist,
};
NETGRAPH_INIT(vpc, &ng_vpc_typestruct);

/*
 * Hook names: "ksock", or a prefix and a decimal id in
 * [NG_VPC_ID_MIN, NG_VPC_ID_MAX] with no sign, space or leading zero.
 * Returns 0 and fills *out, or EINVAL.
 */
int
ng_vpc_parse_hookname(const char *name, struct ng_vpc_hookinfo *out)
{
	static const struct {
		const char	*prefix;
		uint8_t		kind;
	} pfx[] = {
		{ NG_VPC_HOOK_PORT,	NGVPC_HK_PORT },
		{ NG_VPC_HOOK_POL,	NGVPC_HK_POL },
		{ NG_VPC_HOOK_FAB,	NGVPC_HK_FAB },
		{ NG_VPC_HOOK_EIF,	NGVPC_HK_EIF },
		{ NG_VPC_HOOK_OVL,	NGVPC_HK_OVL },
	};
	const char *p;
	uint64_t id;
	size_t i, n;

	if (strcmp(name, NG_VPC_HOOK_KSOCK) == 0) {
		out->kind = NGVPC_HK_KSOCK;
		out->id = 0;
		return (0);
	}
	for (i = 0; i < nitems(pfx); i++) {
		n = strlen(pfx[i].prefix);
		if (strncmp(name, pfx[i].prefix, n) == 0)
			break;
	}
	if (i == nitems(pfx))
		return (EINVAL);
	p = name + n;
	if (*p < '1' || *p > '9')
		return (EINVAL);
	for (id = 0; *p != '\0'; p++) {
		if (*p < '0' || *p > '9')
			return (EINVAL);
		id = id * 10 + (uint64_t)(*p - '0');
		if (id > NG_VPC_ID_MAX)
			return (EINVAL);
	}
	out->kind = pfx[i].kind;
	out->id = (uint32_t)id;
	return (0);
}

/*
 * One node per host, in the host's VNET (prison0; spec section 5).  A node in a
 * VNET jail would put its control socket, and the parse types' trust in
 * array counts, within reach of the jail's root.
 */
static int
ng_vpc_constructor(node_p node)
{
	priv_p priv;

	if (!IS_DEFAULT_VNET(node->nd_vnet))
		return (EPERM);
	priv = malloc(sizeof(*priv), M_NG_VPC, M_WAITOK | M_ZERO);
	priv->node = node;
	COUNTER_ARRAY_ALLOC(priv->nc, NG_VPC_NC_COUNT, M_WAITOK);
	ngvpc_eph_init(priv);
	ngvpc_gen_init(priv);
	NG_NODE_SET_PRIVATE(node, priv);
	return (0);
}

static int
ng_vpc_newhook(node_p node, hook_p hook, const char *name)
{
	priv_p priv = NG_NODE_PRIVATE(node);
	struct ng_vpc_hookpriv *hp;
	struct ng_vpc_hookinfo hi;
	int error;

	error = ng_vpc_parse_hookname(name, &hi);
	if (error != 0)
		return (error);
	/*
	 * Only one hook can be named ksock: Netgraph refuses a duplicate
	 * name (EEXIST) before newhook runs.
	 */
	hp = malloc(sizeof(*hp), M_NG_VPC, M_NOWAIT | M_ZERO);
	if (hp == NULL)
		return (ENOMEM);
	hp->info = hi;
	hp->hook = hook;
	/* Each takes only its own kinds; at most one of them acts. */
	error = ngvpc_eph_attach(priv, hp);
	if (error == 0)
		error = ngvpc_ovl_attach(priv, hp);
	if (error != 0) {
		free(hp, M_NG_VPC);
		return (error);
	}
	NG_HOOK_SET_PRIVATE(hook, hp);
	return (0);
}

/*
 * Both ends exist now; data cannot pass until this returns.  ksock
 * records its peer's node id, which received tags must carry.
 */
static int
ng_vpc_connect(hook_p hook)
{
	struct ng_vpc_hookpriv *hp = NG_HOOK_PRIVATE(hook);

	if (hp != NULL)
		ngvpc_ovl_connect(hp, NG_NODE_ID(NG_PEER_NODE(hook)));
	return (0);
}

static int
ng_vpc_rcvmsg(node_p node, item_p item, hook_p lasthook)
{
	priv_p priv = NG_NODE_PRIVATE(node);
	struct ng_mesg *resp = NULL;
	struct ng_mesg *msg;
	int error = 0;

	NGI_GET_MSG(item, msg);
	if (msg->header.typecookie != NGM_VPC_COOKIE) {
		error = EINVAL;
		goto done;
	}
	switch (msg->header.cmd) {
	case NGM_VPC_GETVERSION: {
		struct ng_vpc_version *v;

		if (msg->header.arglen != 0) {
			error = EINVAL;
			break;
		}
		NG_MKRESPONSE(resp, msg, sizeof(*v), M_NOWAIT);
		if (resp == NULL) {
			error = ENOMEM;
			break;
		}
		v = (struct ng_vpc_version *)resp->data;
		v->abi_version = NG_VPC_ABI_VERSION;
		v->cookie = NGM_VPC_COOKIE;
		strlcpy(v->build_id, ng_vpc_build_id, sizeof(v->build_id));
		break;
	}
	case NGM_VPC_GET_STATS:
		error = ngvpc_stats_get(priv, msg, &resp);
		break;
	default:
		error = ngvpc_ctl_msg(priv, msg, &resp);
		break;
	}
done:
	NG_RESPOND_MSG(error, node, item, resp);
	NG_FREE_MSG(msg);
	(void)lasthook;
	return (error);
}

#ifdef INVARIANTS
/*
 * Test hook, INVARIANTS kernels only: rcvdata busy-waits (DELAY) this
 * many microseconds, at most one second, before it loads the hook
 * private, which widens the window in which hook_gone would count to
 * something a test can aim at (test_hook_gone_window).  The wait runs
 * with the node's reader permission held.  Data items reach rcvdata
 * inside the net epoch their caller entered (ngd_send(), or ngthread(),
 * which exits the epoch only for NGQF_MESG, NGQF_FN and NGQF_FN2 items:
 * ng_base.c:3443-3453 on 15.1), so the wait holds back epoch
 * reclamation and the node's writers for as long; tolerable only
 * because it is debug-only and bounded.  0, the default, is off.
 */
static u_int ngvpc_rcvdata_delay_us;
SYSCTL_UINT(_debug_ng_vpc, OID_AUTO, rcvdata_delay_us, CTLFLAG_RW,
    &ngvpc_rcvdata_delay_us, 0,
    "test only: busy-wait in rcvdata, in the epoch, us (max 1 s)");
#endif

/*
 * The one data entry point.  It enters the net epoch and sets curvnet
 * to the node's VNET for the whole handler (spec section 7): Netgraph
 * runs queued NGQF_FN and NGQF_FN2 items, and control messages, outside
 * the epoch (ngthread(), ng_base.c:3443-3453 on 15.1), and everything
 * from ng_ksocket on ksock comes from such a queued upcall.  The port paths are in
 * ng_vpc_port.c, the overlay paths in ng_vpc_ovl.c.
 */
static int
ng_vpc_rcvdata(hook_p hook, item_p item)
{
	node_p node = NG_HOOK_NODE(hook);
	priv_p priv = NG_NODE_PRIVATE(node);
	struct ng_vpc_hookpriv *hp;
	struct epoch_tracker et;
	struct mbuf *m;

	NGI_GET_M(item, m);
	NG_FREE_ITEM(item);
#ifdef INVARIANTS
	if (__predict_false(ngvpc_rcvdata_delay_us != 0))
		DELAY(MIN(ngvpc_rcvdata_delay_us, 1000000));
#endif
	NET_EPOCH_ENTER(et);
	CURVNET_SET(node->nd_vnet);
	/*
	 * Freed through the net epoch (disconnect): load it inside, once;
	 * the handlers get this hp and never load the hook private again.
	 * NULL would mean our disconnect ran while this frame was inside
	 * the node.  On 15.1 it cannot: a peer that removes the link runs
	 * our disconnect as a writer function queued on this node
	 * (ng_destroy_hook -> ng_rmhook_self -> ng_send_fn), which waits
	 * for this reader, and an item applied after it fails Netgraph's
	 * validity check before rcvdata (test_hook_gone_window).  Counted
	 * and dropped all the same, fail closed, should that change.
	 */
	hp = NG_HOOK_PRIVATE(hook);
	if (__predict_false(hp == NULL)) {
		NGV_CTR(priv, hook_gone, 1);
		goto drop;
	}
	switch (hp->info.kind) {
	case NGVPC_HK_PORT:
		(void)ngvpc_rx_port(priv, hp, hook, m);
		m = NULL;
		break;
	case NGVPC_HK_POL:
		(void)ngvpc_rx_pol(priv, hp, hook, m);
		m = NULL;
		break;
	case NGVPC_HK_FAB:
		(void)ngvpc_rx_fab(priv, hp, hook, m);
		m = NULL;
		break;
	case NGVPC_HK_EIF:
		(void)ngvpc_rx_eif(priv, hp, hook, m);
		m = NULL;
		break;
	case NGVPC_HK_OVL:
		(void)ngvpc_rx_ovl(priv, hp, hook, m);
		m = NULL;
		break;
	case NGVPC_HK_KSOCK:
		(void)ngvpc_rx_ksock(priv, hp, hook, m);
		m = NULL;
		break;
	}
drop:
	CURVNET_RESTORE();
	NET_EPOCH_EXIT(et);
	NG_FREE_M(m);
	return (0);
}

/*
 * After the epoch: no packet holds hp, or the hook it put in its
 * endpoint's set or the overlay index, any more; drop that hook
 * reference (ng_vpc_port.c, ng_vpc_ovl.c).
 */
static void
ng_vpc_hookpriv_free(epoch_context_t ctx)
{
	struct ng_vpc_hookpriv *hp;

	hp = __containerof(ctx, struct ng_vpc_hookpriv, ectx);
	if (hp->held)
		NG_HOOK_UNREF(hp->hook);
	free(hp, M_NG_VPC);
}

/* The node is persistent: it outlives its last hook, until shutdown. */
static int
ng_vpc_disconnect(hook_p hook)
{
	priv_p priv = NG_NODE_PRIVATE(NG_HOOK_NODE(hook));
	struct ng_vpc_hookpriv *hp = NG_HOOK_PRIVATE(hook);

	if (hp != NULL) {
		KASSERT(priv != NULL || !hp->held,
		    ("%s: hook %s outlived its node", __func__,
		    NG_HOOK_NAME(hook)));
		if (priv != NULL) {
			ngvpc_eph_detach(priv, hp);
			ngvpc_ovl_detach(priv, hp);
		}
		NG_HOOK_SET_PRIVATE(hook, NULL);
		NET_EPOCH_CALL(ng_vpc_hookpriv_free, &hp->ectx);
	}
	return (0);
}

static int
ng_vpc_shutdown(node_p node)
{
	priv_p priv = NG_NODE_PRIVATE(node);

	/*
	 * Shutdown is a message-class item: Netgraph runs it outside the
	 * net epoch (ng_base.c:3443-3453), so the reap drain in
	 * ngvpc_gen_fini() may sleep.  Fail loudly if that ever changes.
	 */
	KASSERT(!in_epoch(net_epoch_preempt),
	    ("%s: node shutdown inside the net epoch", __func__));
	NG_NODE_SET_PRIVATE(node, NULL);
	NG_NODE_UNREF(node);
	ngvpc_gen_fini(priv);
	ngvpc_ovl_fini(priv);
	ngvpc_eph_fini(priv);
	COUNTER_ARRAY_FREE(priv->nc, NG_VPC_NC_COUNT);
	free(priv, M_NG_VPC);
	return (0);
}
