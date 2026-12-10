# ng_vpc

A FreeBSD [Netgraph](https://man.freebsd.org/netgraph/4) node type for an
L3-only VPC overlay. **Status: v0.1.0.**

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

v0.1.0 is built and tested on FreeBSD 15.1-RELEASE-p8. The kernel tests
run in a disposable bhyve VM with a debug kernel (INVARIANTS, WITNESS),
the frame code is fuzzed in userland, and lifecycle, injection and
30-minute stress runs are done in the same kind of VM. The module is never
loaded on a physical host by the test suite. Its performance was compared
against an if_bridge + epair + if_vxlan baseline before release.

### Known limitations

- **Send ceiling.** Overlay transmit goes through `ng_ksocket`, one
  `ng_queue` thread, about 149k pps of 64 B datagrams per host, shared
  with receive. The baseline has the same single-thread ceiling. A send
  path without the queue is planned. Socket send errors (an unreachable
  VTEP) are not visible, because `ng_ksocket` hides them.
- **Receive measurement.** On one of the two test hosts, the receive
  measurements at 512 B and 1408 B were too noisy to be conclusive; the
  others pass. A re-measure on a quieter host is planned.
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
