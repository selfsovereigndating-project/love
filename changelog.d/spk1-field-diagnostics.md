### Added

- Spike P0.SPK.1: each run now records address classes, the DCUtR outcome, the direct path and a setup check that flags a relay sharing a network with a peer. A new `natprobe` measures each network's UDP and TCP mapping timeouts, and `field.sh` runs the whole real-network procedure for volunteers. An iroh variant without port mapping allows a like-for-like comparison.

### Changed

- Spike P0.SPK.1: the first real-network pair is marked suspect. Its relays ran behind the listener's own router, so rust-libp2p's DCUtR saw only LAN addresses for the listener. It is to be rerun with a separate relay host.
