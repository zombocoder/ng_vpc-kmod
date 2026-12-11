KMOD=	ng_vpc
SRCS=	ng_vpc.c ng_vpc_frame.c ng_vpc_gen.c ng_vpc_ovl.c ng_vpc_port.c \
	ng_vpc_stats.c ng_vpc_ul.c

# The sources say <netgraph/ng_vpc/ng_vpc.h>, as an in-tree build under
# sys/ would; this directory is sys/netgraph/ng_vpc, so sys/ is two up.
CFLAGS+=	-I${.CURDIR}/../..

# A build may pass the source revision it builds (git describe);
# GETVERSION reports it in build_id.
.if defined(NG_VPC_BUILD_ID) && !empty(NG_VPC_BUILD_ID)
CFLAGS+=	-DNG_VPC_BUILD_ID=\"${NG_VPC_BUILD_ID}\"
.endif

.include <bsd.kmod.mk>
