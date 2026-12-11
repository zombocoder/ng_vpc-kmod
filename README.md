# ng_vpc

A FreeBSD [Netgraph](https://man.freebsd.org/netgraph/4) node type for an
L3-only VPC overlay. **Status: v0.2.0.**

It is the small kernel piece of vnetfabric's approach C: FreeBSD routing
runs in a VNET per VPC, and `ng_vpc` provides the parts the stock stack
does not.

- **VXLAN demux by VNI.** Traffic arriving over the WireGuard host mesh
  (`wg0`) is delivered into the right VPC's VNET.
- **Encap by mapping.** A controller-supplied table maps an inner
  destination IP to the host (VTEP) that runs it.
- **ARP responder.** The host answers ARP for guests, so there is no BUM
  traffic.
- **Atomic generations.** The mapping table is swapped in as one
  snapshot, in the same style as
  [ng_policy](https://github.com/zombocoder/ng_policy-kmod).
- **Counters** for operations.

## Status

v0.2.0 is built and tested on FreeBSD 15.1-RELEASE-p8. The node owns its
VXLAN UDP socket: it receives through the kernel's UDP tunnelling
callback and sends with `ip_output`, both in the caller's context, so
`ng_ksocket` is no longer used or needed. The kernel tests run in a
disposable bhyve VM with a debug kernel (INVARIANTS, WITNESS), the frame
code is fuzzed in userland, and lifecycle, injection and 30-minute stress
runs are done in the same kind of VM. The module is never loaded on a
physical host by the test suite. See [CHANGELOG.md](CHANGELOG.md) for the
changes from v0.1.0.

Outer datagrams are sent with Don't Fragment set, so the underlay MTU
must be at least the inner MTU plus 50 bytes (1440 for the default inner
MTU of 1390). A mis-sized underlay shows as `tx_error` at once.

### Known limitations

- **Where the work runs.** Receive runs in the underlay's delivery
  context (per WireGuard peer when the underlay is `wg`); send runs on
  the overlay eiface's drainer (per VPC). The overlay's `ng_eiface` node
  can queue either direction to a Netgraph queue thread when send and
  receive meet in it. Packet rates for this version are not yet
  measured.
- **lo0 forge.** A forge of the full binding tuple over `lo0` is
  delivered, because the module sees only the outer source address. It
  must be closed outside the module, by a host PF rule that blocks the
  mesh addresses on `lo0`, and is only as safe as that rule.
- **Parse over-read.** The parse-type count over-read on
  `NGM_BINARY2ASCII` is not fixed. It is reachable by host root only (the
  node can be created only in the host's own VNET) and needs an upstream
  `ng_parse` change.

The port is in `port/`.

## Layout

The layout mirrors ng_policy-kmod:

| Path | Contents |
|---|---|
| `sys/netgraph/ng_vpc/` | the module |
| `man/` | `ng_vpc.4` |
| `tests/` | kernel tests, fuzz, stress |
| `port/` | FreeBSD port |

## Requirements

FreeBSD 15.1 or later, amd64. Kernel sources in `/usr/src` that match the
installed world.

## License

BSD-2-Clause, see [LICENSE](LICENSE).
