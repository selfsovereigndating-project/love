### Added

- Bootstrap and the address book (P1.NET.5, LP-21 §6, LP-21-R47 to R56): bootstrap entries carry a server's node ID, endpoint key and QUIC and WebTransport addresses; invites travel as `LOVE:I/` plus base32 text, in a QR code's alphanumeric mode or a link's fragment; DNS TXT seeds hold `LOVE:B/` entries; the genesis names its seeds and an Ed25519 rendezvous key whose signed anchor list lives on the Mainline DHT. A node keeps a persistent address book of at most 256 servers with diversity limits, starts from it, falls back to an invite, the genesis list, the LAN, DNS seeds and the rendezvous list in that order, and always pings two genesis anchors. Vectors in `spec/vectors/LP-21/bootstrap.json`.

### Changed

- The genesis `bootstrap-entry` now carries the endpoint key and socket addresses instead of multiaddrs, and the genesis gains `seeds` and `rendezvous` (LP-33); the mainnet placeholder genesis and its network ID were regenerated.
