# Test programs.  vpc_bench is the control-path bench.
PROGS=	vpc_test vpc_unit vpc_fuzz vpc_inject vpc_stress vpc_bench
SRCS.vpc_test=	vpc_test.c vpc_harness.c
SRCS.vpc_unit=	vpc_unit.c ng_vpc_frame.c
SRCS.vpc_fuzz=	vpc_fuzz.c ng_vpc_frame.c
SRCS.vpc_inject=	vpc_inject.c
SRCS.vpc_stress=	vpc_stress.c vpc_harness.c
SRCS.vpc_bench=	vpc_bench.c
MAN=
LDADD.vpc_test=	-lnetgraph -lpthread
LDADD.vpc_stress=	-lnetgraph -lpthread
LDADD.vpc_bench=	-lnetgraph
# ${.CURDIR}/../sys is the include root for <netgraph/ng_vpc/ng_vpc.h>,
# as for the module build.  The frame code is the module's own source,
# built here as userland.
FRAMEDIR=	${.CURDIR}/../sys/netgraph/ng_vpc
.PATH:	${FRAMEDIR}
CFLAGS+=	-I${.CURDIR} -I${.CURDIR}/../sys
WARNS?=	6

# Sanitizer and libFuzzer builds of the frame tests.  Not in PROGS, so
# the normal build stays plain; each is one compile of its sources with
# their own flags, never sharing objects with the PROGS build.
#   make vpc_unit_san && ./vpc_unit_san
#   make vpc_fuzz_lf && VPC_FUZZ_TARGET=port ./vpc_fuzz_lf -max_total_time=600
SANFLAGS=	-g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined \
		-fno-sanitize-recover=all
FRAME_SRCS=	${FRAMEDIR}/ng_vpc_frame.c

vpc_unit_san: vpc_unit.c ${FRAME_SRCS} ${FRAMEDIR}/ng_vpc_frame.h
	${CC} ${CFLAGS} ${SANFLAGS} -o ${.TARGET} \
	    ${.CURDIR}/vpc_unit.c ${FRAME_SRCS}

vpc_fuzz_lf: vpc_fuzz.c ${FRAME_SRCS} ${FRAMEDIR}/ng_vpc_frame.h
	${CC} ${CFLAGS} ${SANFLAGS:S/address,undefined/fuzzer,address,undefined/} \
	    -DVPC_LIBFUZZER -o ${.TARGET} ${.CURDIR}/vpc_fuzz.c ${FRAME_SRCS}

CLEANFILES+=	vpc_unit_san vpc_fuzz_lf

.include <bsd.progs.mk>
