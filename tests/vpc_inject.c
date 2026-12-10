/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 zombocoder <zombocoder@gmail.com>
 *
 * vpc_inject - forge VXLAN datagrams to a local UDP/4789 socket, the way
 * a root process on the host could (spec section 11).
 *
 *   vpc_inject -m mode -s outer_src -d outer_dst -v vni -i inner_src
 *       [-I inner_dst] [-n count] [-l inner_len]
 *
 * Modes:
 *   raw      one whole datagram through a raw socket with IP_HDRINCL
 *            (and IP_BINDANY), the IP header written here
 *   frag     the same datagram as two IPv4 fragments: the first carries
 *            only the 8-byte UDP header, the second the rest (VXLAN and
 *            the inner frame), so nothing past the port is in fragment 1
 *   tail     only the second fragment: never reassembled
 *   bindany  a UDP socket bound to outer_src with IP_BINDANY
 *
 * The inner frame is Ethernet + IPv4/UDP inner_src -> inner_dst, inner_len
 * bytes in all (>= 42).  UDP checksums are 0 (none), legal for IPv4.
 * Exits 0 when every datagram was handed to the stack, 1 otherwise.
 */

#include <sys/types.h>
#include <sys/endian.h>
#include <sys/socket.h>

#include <netinet/in.h>
#include <netinet/in_systm.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <arpa/inet.h>

#include <err.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define	VXLAN_PORT	4789
#define	SRC_PORT	47000
#define	VXLAN_HLEN	8
#define	INNER_MAX	1400
#define	FRAG1_L4	8		/* fragment 1: the UDP header alone */

static void
usage(void)
{

	fprintf(stderr, "usage: vpc_inject -m raw|frag|tail|bindany "
	    "-s src -d dst -v vni -i inner_src [-I inner_dst] [-n count] "
	    "[-l inner_len]\n");
	exit(2);
}

/* A whole decimal or 0x number in [lo, hi], else usage. */
static unsigned long
num(const char *s, unsigned long lo, unsigned long hi)
{
	unsigned long v;
	char *end;

	errno = 0;
	v = strtoul(s, &end, 0);
	if (errno != 0 || end == s || *end != '\0' || v < lo || v > hi)
		errx(2, "bad number %s (want %lu..%lu)", s, lo, hi);
	return (v);
}

static in_addr_t
addr(const char *s)
{
	struct in_addr in;

	if (inet_pton(AF_INET, s, &in) != 1)
		errx(2, "bad address %s", s);
	return (in.s_addr);
}

/* The UDP payload: VXLAN (I flag, vni), then the inner frame. */
static size_t
payload(uint8_t *b, uint32_t vni, in_addr_t isrc, in_addr_t idst,
    size_t ilen)
{
	static const uint8_t dmac[6] = { 0x02, 0x00, 0x99, 0x99, 0x99, 0x99 };
	static const uint8_t smac[6] = { 0x02, 0x00, 0x14, 0x02, 0x00, 0x05 };
	struct ip *ip;
	uint8_t *e;
	size_t i;

	memset(b, 0, VXLAN_HLEN + ilen);
	b[0] = 0x08;
	be32enc(b + 4, vni << 8);
	e = b + VXLAN_HLEN;
	memcpy(e, dmac, 6);
	memcpy(e + 6, smac, 6);
	be16enc(e + 12, 0x0800);
	ip = (struct ip *)(void *)(e + 14);
	ip->ip_v = 4;
	ip->ip_hl = sizeof(*ip) >> 2;
	ip->ip_len = htons((uint16_t)(ilen - 14));
	ip->ip_ttl = 64;
	ip->ip_p = IPPROTO_UDP;
	ip->ip_src.s_addr = isrc;
	ip->ip_dst.s_addr = idst;
	be16enc(e + 34, 40000);
	be16enc(e + 36, 53);
	be16enc(e + 38, (uint16_t)(ilen - 34));
	for (i = 42; i < ilen; i++)
		e[i] = (uint8_t)i;
	return (VXLAN_HLEN + ilen);
}

/*
 * An IPv4 packet src -> dst, protocol UDP, id, fragment offset off (in
 * bytes, a multiple of 8) with more-fragments mf, carrying data.  Byte
 * order as raw(4) wants it on FreeBSD 11 and later: all network.  The
 * header checksum is the stack's.
 */
static size_t
ip_pkt(uint8_t *b, in_addr_t src, in_addr_t dst, uint16_t id, size_t off,
    int mf, const uint8_t *data, size_t len)
{
	struct ip *ip = (struct ip *)(void *)b;

	memset(ip, 0, sizeof(*ip));
	ip->ip_v = 4;
	ip->ip_hl = sizeof(*ip) >> 2;
	ip->ip_len = htons((uint16_t)(sizeof(*ip) + len));
	ip->ip_id = htons(id);
	ip->ip_off = htons((uint16_t)((off >> 3) | (mf ? IP_MF : 0)));
	ip->ip_ttl = 64;
	ip->ip_p = IPPROTO_UDP;
	ip->ip_src.s_addr = src;
	ip->ip_dst.s_addr = dst;
	memcpy(b + sizeof(*ip), data, len);
	return (sizeof(*ip) + len);
}

static int
raw_open(void)
{
	int fd, on = 1;

	if ((fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW)) < 0)
		err(1, "socket(SOCK_RAW)");
	if (setsockopt(fd, IPPROTO_IP, IP_HDRINCL, &on, sizeof(on)) < 0)
		err(1, "IP_HDRINCL");
	if (setsockopt(fd, IPPROTO_IP, IP_BINDANY, &on, sizeof(on)) < 0)
		err(1, "IP_BINDANY");
	return (fd);
}

static int
raw_send(int fd, const uint8_t *p, size_t len, in_addr_t dst)
{
	struct sockaddr_in sin;

	memset(&sin, 0, sizeof(sin));
	sin.sin_len = sizeof(sin);
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = dst;
	if (sendto(fd, p, len, 0, (struct sockaddr *)&sin, sizeof(sin)) !=
	    (ssize_t)len) {
		warn("sendto");
		return (-1);
	}
	return (0);
}

int
main(int argc, char **argv)
{
	static uint8_t udp[sizeof(struct udphdr) + VXLAN_HLEN + INNER_MAX];
	static uint8_t pkt[sizeof(struct ip) + sizeof(udp)];
	struct sockaddr_in sin;
	const char *mode = NULL;
	in_addr_t src = 0, dst = 0, isrc = 0, idst;
	uint32_t vni = 0;
	size_t ilen = 100, plen, ulen, n;
	unsigned long count = 1, i;
	uint16_t id, id0;
	int ch, fd, on = 1, rc = 0, have_vni = 0;

	idst = addr("10.20.1.11");
	while ((ch = getopt(argc, argv, "m:s:d:v:i:I:n:l:")) != -1) {
		switch (ch) {
		case 'm':
			mode = optarg;
			break;
		case 's':
			src = addr(optarg);
			break;
		case 'd':
			dst = addr(optarg);
			break;
		case 'v':
			vni = (uint32_t)num(optarg, 0, 0xffffff);
			have_vni = 1;
			break;
		case 'i':
			isrc = addr(optarg);
			break;
		case 'I':
			idst = addr(optarg);
			break;
		case 'n':
			count = num(optarg, 1, 65535);
			break;
		case 'l':
			ilen = (size_t)num(optarg, 42, INNER_MAX);
			break;
		default:
			usage();
		}
	}
	if (mode == NULL || src == 0 || dst == 0 || isrc == 0 || !have_vni)
		usage();
	if (strcmp(mode, "raw") != 0 && strcmp(mode, "frag") != 0 &&
	    strcmp(mode, "tail") != 0 && strcmp(mode, "bindany") != 0)
		usage();
	/*
	 * IP ids unique to this run: a trailing fragment an earlier run
	 * left in the reassembly queue must not complete one of ours.
	 * They run id0 + 1 .. id0 + count, never 0 and never wrapping.
	 */
	id0 = (uint16_t)arc4random_uniform((uint32_t)(65536 - count));

	plen = payload(udp + sizeof(struct udphdr), vni, isrc, idst, ilen);
	ulen = sizeof(struct udphdr) + plen;
	be16enc(udp, SRC_PORT);
	be16enc(udp + 2, VXLAN_PORT);
	be16enc(udp + 4, (uint16_t)ulen);
	be16enc(udp + 6, 0);

	if (strcmp(mode, "bindany") == 0) {
		if ((fd = socket(AF_INET, SOCK_DGRAM, 0)) < 0)
			err(1, "socket(SOCK_DGRAM)");
		if (setsockopt(fd, IPPROTO_IP, IP_BINDANY, &on,
		    sizeof(on)) < 0)
			err(1, "IP_BINDANY");
		memset(&sin, 0, sizeof(sin));
		sin.sin_len = sizeof(sin);
		sin.sin_family = AF_INET;
		sin.sin_port = htons(SRC_PORT);
		sin.sin_addr.s_addr = src;
		if (bind(fd, (struct sockaddr *)&sin, sizeof(sin)) < 0)
			err(1, "bind");
		sin.sin_port = htons(VXLAN_PORT);
		sin.sin_addr.s_addr = dst;
		for (i = 0; i < count; i++)
			if (sendto(fd, udp + sizeof(struct udphdr), plen, 0,
			    (struct sockaddr *)&sin, sizeof(sin)) !=
			    (ssize_t)plen) {
				warn("sendto");
				rc = 1;
			}
		close(fd);
		return (rc);
	}

	fd = raw_open();
	for (i = 0; i < count; i++) {
		id = (uint16_t)(id0 + 1 + i);
		if (strcmp(mode, "raw") == 0) {
			n = ip_pkt(pkt, src, dst, id, 0, 0, udp, ulen);
			rc |= raw_send(fd, pkt, n, dst) != 0;
		} else if (strcmp(mode, "frag") == 0 ||
		    strcmp(mode, "tail") == 0) {
			if (strcmp(mode, "frag") == 0) {
				n = ip_pkt(pkt, src, dst, id, 0, 1, udp,
				    FRAG1_L4);
				rc |= raw_send(fd, pkt, n, dst) != 0;
			}
			n = ip_pkt(pkt, src, dst, id, FRAG1_L4, 0,
			    udp + FRAG1_L4, ulen - FRAG1_L4);
			rc |= raw_send(fd, pkt, n, dst) != 0;
		}
	}
	close(fd);
	return (rc);
}
