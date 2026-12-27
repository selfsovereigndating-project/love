### Added

- A node runtime (P1.NET.5, #398, `love_net::runtime`). It joins from the stored address book and the genesis list, invite, DNS seeds and rendezvous list. It publishes the endpoint record when due and, in server mode, the record's Mainline copy, and refreshes stale buckets. A server looks the rendezvous list up again and puts the newest valid one at most once an hour, and stops once none is valid. A node is resolved through the DHT, then on Mainline under an endpoint key the runtime already holds. Servers that answered go into the book after every lookup. The book and the last `seq` signed are stored through a `Storage` the caller gives, the `seq` before any record leaves (LP-21-R35, R36, R43, R44, R51, R52, R55).
- An IPv6 Mainline client sends only from a temporary address (RFC 8981), in the /64 it routes through, never from an EUI-64 one, and binds a new client when that address changes. A host whose addresses cannot be listed with their flags runs the IPv4 client only (LP-21-R56, #380).

### Fixed

- A node resumes above the last `seq` it stored, so a restart with a clock that runs behind no longer publishes a record the DHT refuses as older (#384).
