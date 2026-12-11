# Changelog

All notable changes to this project are documented in this file. The
format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.2.0] - 2026-12-11

### Changed

- The node owns its VXLAN UDP socket, bound to the generation's `local`
  address and port 4789, and no longer uses `ng_ksocket`. Receive runs
  inline through the UDP tunnelling callback; send runs inline through
  `ip_output`. The socket follows `local`: a commit that changes it binds
  the new socket first and fails, changing nothing, if it cannot.
- `txcommit` can now fail with `EADDRNOTAVAIL` or `EADDRINUSE` when the
  underlay socket for a changed `local` cannot be bound. The failure is
  counted in `commits_failed` and nothing changes.
- ABI version 2. Control clients of 0.1.0 are not compatible.
- Outer datagrams are sent with Don't Fragment set. An outer datagram
  that does not fit the underlay MTU fails and is counted as `tx_error`
  instead of being fragmented. The underlay MTU must be at least the
  inner MTU plus 50 bytes.

### Removed

- The `ksock` hook and the dependency on `ng_ksocket`.
- The node counters `ksock_rx_packets`, `ksock_rx_bytes`,
  `ksock_tx_packets`, `ksock_tx_bytes`, `zero_len_eof`, `no_tag`,
  `bad_tag` and `no_ksock`.

### Added

- Node counters `underlay_rx_packets`, `underlay_rx_bytes`,
  `underlay_tx_packets`, `underlay_tx_bytes`, `no_underlay`, `tx_error`
  and `icmp_err`. A send error now reaches the node.
- A scrub of the packet header on both paths: mbuf tags, checksum flags,
  receiving interface, protocol flags, flow hash and FIB are reset before
  a frame crosses between the host and a router VNET.

## [0.1.0] - 2026-12-10

### Added

- First release: port guard, ARP responder and VXLAN overlay over one
  `ng_ksocket` UDP socket, configuration in atomic generations, counters
  per node, port and VPC, man page and FreeBSD port.
