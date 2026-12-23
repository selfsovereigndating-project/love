### Added

- Spike P0.SPK.1: each run now records address classes, the DCUtR outcome, the direct path and a setup check that flags a relay sharing a network with a peer. A new `natprobe` measures each network's UDP and TCP mapping timeouts, and `field.sh` runs the whole real-network procedure for volunteers. An iroh variant without port mapping allows a like-for-like comparison.

### Changed

- Spike P0.SPK.1: the first real-network pair is marked suspect. Its relays ran behind the listener's own router, so rust-libp2p's DCUtR saw only LAN addresses for the listener. It is to be rerun with a separate relay host.
- Spike P0.SPK.1: first valid real-network pair (mobile hotspot to home, relay on its own public host, 10 rounds). iroh went direct 10 of 10 as shipped but only 2 of 10 without port mapping, and rust-libp2p 0 of 10, so port mapping at the home end, not hole punching, drove the direct rate there.
- Spike P0.SPK.1: two more valid pairs with a second mobile carrier. Mobile to mobile, no stack went direct (0 of 30, all through the relay). Home to mobile, iroh went direct 10 of 10 with port mapping and 0 of 10 without, and rust-libp2p 0 of 10.
- Spike P0.SPK.1: the three pairs in the reverse direction. From home to mobile carrier 1, iroh went direct 10 of 10 even without port mapping (2 of 10 the other way), and rust-libp2p went direct in none of 56 runs over all six pairs. New settings `SPK1_NO_FILE` and `SPK1_WAIT_FOR_LISTENER`.
