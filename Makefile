# Developer default: the module, its man page and the test programs.
#
# A packaging build limits this with VPC_SUBDIR rather than SUBDIR: bmake
# passes command-line variables into every sub-make, so overriding SUBDIR
# makes each subdirectory recurse into the same list again. VPC_SUBDIR is
# read only here.
VPC_SUBDIR?=	sys/netgraph/ng_vpc man tests
SUBDIR=	${VPC_SUBDIR}

.include <bsd.subdir.mk>
