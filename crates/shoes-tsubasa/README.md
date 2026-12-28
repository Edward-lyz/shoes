# Tsubasa v2 streams

This crate implements the [310.34 wire format](https://github.com/AFK-in-RL/tsubasa/blob/v1.310.34/PROTOCOL.md) in Rust. Shoes owns the source. Meow vendors the same crate so each repository builds independently. The transport links into each application and uses its existing routing and relay machinery.

Supported carriers include UDP over IPv4 and IPv6, and Linux FakeTCP over IPv4. Each authenticated session multiplexes reliable TCP streams and optional per-destination UDP datagrams. TCP and UDP destinations may be IPv4, IPv6 or names. The egress host needs its own route to the destination family. The supported profile uses one path, the v2 post-quantum exchange, and the STREAM service. TUN routing, the QUIC-look handshake, relays, NAT migration and multipath are outside this profile.

## Build and provision

From the Shoes root, run `cargo build --locked --release --features tsubasa --bin shoes`. From the Meow root, run `cargo build --locked --release -p meow-app --features tsubasa --bin meow`. The feature is opt-in. Direct Tsubasa nodes require a Tsubasa-capable client.

Use a unique high-entropy password. On a small gateway, compute the same key on another machine and supply the resulting 64 hex digits as `psk`. This avoids allocating the standard 64 MiB Argon2id workspace on the router. Protect both the derived key and the password, and supply exactly one per node.

```sh
umask 077
cargo run --locked --release -p shoes-tsubasa --example tsubasa-psk < password.txt > private.psk
```

## Minimal loopback pair

Replace the sample password on both sides. For a public listener configure your site's egress restrictions before binding. The samples deliberately bind only to loopback.

### Shoes

```yaml
- address: "127.0.0.1:19567"
  protocol:
    type: tsubasa
    password: "replace-with-random-secret"
    carrier: udp
    prefix: tls
    mtu: 1432
    udp: true
    max-rate: 800000000
    adaptive-rate: true
    probe-interval: 600
    udp-copies: 4
    udp-copy-max: 512
    fec: true
    packet-fec: true
    fec-min: 6
```

### Meow

```yaml
mixed-port: 1080
allow-lan: false
proxies:
  - name: Tsubasa
    type: tsubasa
    server: 127.0.0.1
    port: 19567
    password: "replace-with-random-secret"
    carrier: udp
    prefix: tls
    mtu: 1432
    udp: true
    max-rate: 45000000
    adaptive-rate: true
    probe-interval: 600
    handshake-paths: 2
    udp-copies: 4
    udp-copy-max: 512
    packet-fec: true
    fec-min: 6
rules:
  - MATCH,Tsubasa
```

## FakeTCP and gateway operation

Use `carrier: faketcp` on both sides, with an IPv4 server address and an unused TCP port. The carrier uses Linux raw sockets and needs `CAP_NET_RAW`. The default rule manager invokes `iptables` with `CAP_NET_ADMIN` to suppress kernel RSTs for the reserved port. Client rules are additionally scoped to the exact peer and source address. Each socket removes its own rule on normal close. A service supervisor should also clean up after a hard kill. A server with a fixed port may use `external-rst-rule: true` when the supervisor owns that rule for the entire service lifetime. This lets Shoes run without firewall administration privileges.

On an affected PPPoE router, set `receive-interface: pppoe-wan` **only on the Meow node**, using the real WAN device name. The optional Linux packet socket is bound to that interface after installing an exact IPv4/TCP four-tuple filter. It verifies IP and TCP checksums before processing authenticated traffic. It uses the system route for sending. The default raw-IP receive path needs no interface name. A chained dialer or forced per-node route is unsupported for FakeTCP.

## Limits and feedback

| Setting | Default | Meaning |
|---|---:|---|
| `carrier` | udp | udp or faketcp |
| `prefix` | tls | v2 TLS-style prefix, random prefix or plain framing. This selects framing, independent of payload authentication. |
| `mtu` | 1432 | Datagram budget in bytes. FakeTCP accounts for 12 extra header bytes. The default leaves room on a 1480-byte PPPoE link. |
| `conn-window` | 8388608 | Receive credit in bytes, with one quarter per stream. Credit is allocated as traffic arrives. |
| `send-buffer` | 262144 | Per-stream queued application bytes before backpressure. |
| `max-streams` | 128 | Concurrent streams per session. |
| `max-sessions` | 32 | Authenticated sessions per listening socket. |
| `max-rate` | 100000000 | Per-session transmit budget in bits/s for data, parity and retries. Pure feedback, handshake and IP headers add overhead. |
| `adaptive-rate` | false | Adjust the budget from delivery reports. Meow can replace persistently lossy sessions for new requests. |
| `probe-interval` | 0 | Optional idle checks, in seconds. Both peers must opt in. Use 60–86400 with adaptive pacing or 0 for passive feedback only. |
| `handshake-paths` | 1 | Client only. Set to 2 for two simultaneous authenticated handshakes on independent source ports. |
| `udp-copies` | 1 | Total transmissions per eligible datagram, from 1 to 4. Configure each sender independently. |
| `udp-copy-max` | 512 | Application payload threshold in bytes, from 1 to 1024. Larger UDP messages travel once. |
| `keep-alive` | 15 | Idle keepalive interval in seconds. |
| `fec` / `fec-min` | true / 2 | Adaptive stream repair and the requested minimum number of half-packet symbols. A 12-packet stripe needs two symbols per missing packet. Short stripes cap redundancy. |
| `udp` | true | Allow datagram streams when the peer agrees. The default FakeTCP profile carries 1304 application bytes per datagram. |
| `packet-fec` | true | Offer Tsubasa R1 on a stream connection with FEC and selective receipts. Set this to false on both endpoints for the original sender and wire format. Older endpoints should omit this key. |
| `selective-ack` | true | Offer precise receipts to compatible peers. Disable to force stock TALLY feedback. |

The sender starts at up to 60 Mbit/s and preserves an 18 Mbit/s floor, always respecting a lower configured ceiling. These are per-session rates. In the example the download ceiling leaves room for a faster path while the upload ceiling matches a 45 Mbit/s gateway shaper. Three poor windows of at least 256 packet numbers can trigger session replacement. The 20-second holdoff avoids repeated handshakes during a single noisy interval. A replacement does not replay application bytes or close existing streams.

## Tsubasa R1

This checkout includes the [R1.1 recovery scheduler](https://github.com/Edward-lyz/tsubasa-r1/blob/7517776dee3a163dad8f852b1ea24c3af2e070d1/docs/protocol.md#experimental-r11-scheduling).
It uses the same R1 handshake and frame types. Under sustained burst loss a
backlogged stream can interleave ready groups within the pacing budget.
Older R1 receivers can send more feedback when original packets arrive out
of order. See the [paired measurements and mixed-version results](https://github.com/Edward-lyz/tsubasa-r1/blob/7517776dee3a163dad8f852b1ea24c3af2e070d1/docs/r11-results.md).

Keep the existing `type: tsubasa` configuration. Both endpoints use the original authentication, key exchange, flow control and carrier. A client with FEC and selective receipts enabled can send optional field `0xf4` containing the eight bytes `shoes-r1` in the authenticated v2 handshake. A compatible server echoes it only if both sides support selective receipts. The first confirmed session logs `packet_fec` and `wide`. There is no extra round trip.

| Sender and receiver | Repair format |
|---|---|
| R1 and R1 | One whole source packet per symbol. Each repair frame uses type `0xe2`. |
| New server and previous Shoes/Meow client with selective receipts | The server can group more immediately available sources. The wire still uses v2 frame 7 and two half-packet symbols per source. |
| New client and old server, or a peer without selective receipts | Original v2 repair and grouping. |

The R1 repair frame keeps the v2 field order of first packet number, span, source count, seed and sized repair bytes. Source numbers are contiguous, span is the source count minus one, and each member index equals its distance from the first packet. Each symbol protects the original packet including its length and headers. The receiver rejects the wrong frame type for the session and checks reconstructed packet numbers against missing slots before delivery. SACK can still request individual missing packets when coding is insufficient.

The sender takes up to 24 already available data packets, bounded by the 32-bit retransmission mask. Short transfers flush immediately. Grouping protects against bursts without a fill timer. The sender seeds its initial loss estimate from path history or a 9% baseline observed on the test route. It reuses link feedback to adjust redundancy and charges repairs, retries and duplicate datagrams to the same pacing budget. Applications can still see a stall if losses exceed the repair capacity. For background see [FEC latency and block size](https://www.rfc-editor.org/rfc/rfc8680.html#section-1) and [FEC and congestion control](https://www.rfc-editor.org/rfc/rfc9265.html).

Legacy AnyTLS, HTTP CONNECT and SOCKS5 clients can connect to those standard listeners on a nearby Meow gateway. HY2 clients can connect to a nearby Shoes QUIC listener with a SOCKS client chain to the gateway. Route the long leg through the Tsubasa outbound. Keep local listeners on loopback or restrict them to trusted clients with access control. A client dialing the remote HY2 or AnyTLS endpoint directly continues to use that transport for the entire hop.

The [Meow gateway](examples/r1-meow.yaml) and [optional local Shoes HY2 listener](examples/r1-hy2.yaml) use loopback for ingress. Put a valid certificate and key at the specified paths, use separate passwords and replace the documentation address with the actual server. Select the existing Tsubasa node type. The old applications never need to understand `0xe2`.

Loss recovery keeps the same RTT-based reordering allowance as v2. If a selective replay is itself missing, only evidence that a later packet has settled can shorten the next timeout. The sender can spend up to two slots in the existing delayed-copy queues on a retry, with the original 50 ms expiry budget. At 23% estimated loss the sender can spend more of the paced bandwidth on parity for groups of at least six sources. The ceiling remains within each decoder's symbol limit. This trades bandwidth for shorter stalls during severe loss.

With adaptive FakeTCP and two candidates, a handshake that stalls for 1,250 ms can replace one socket while the other continues. If no socket was replaced and the selected candidate has at least 30% gaps, one further attempt can run within the remaining four-second selection budget, for at most 1,100 ms. There are at most two live candidates and three total attempts. Only the winning socket carries user data. The server also repeats the short response to a fresh, authenticated selective handshake on FakeTCP when the feature is enabled.

The repair interval log is emitted on activity at most once per five seconds per session. `recovered` counts locally reconstructed source packets. `repairs_queued` and `retries_queued` are sender queue counts. The counters have different directions and do not directly measure residual application loss.

If multiple retransmissions fail on a path with at least 16% estimated loss, the oldest unresolved group can send two more packets' worth of fresh repair symbols. The packet numbers are new so that even a quiet tail can yield a fresh receipt. This is bounded by the selective receipt window. Later groups do not all send extra repairs at once.

## Directional estimation and history

On the R1 sender and the compatible wide v2 sender, short responses may update the delay baseline without changing the saved bandwidth. Unreplayed acknowledgments supply the raw RTT. Once there is a real baseline, the queue threshold is 20% above it plus 8 ms. A rising raw and smoothed RTT together with a delivery deficit can trigger a provisional reduction after a quarter of an RTT, once per two RTTs at most. This needs at least 48 packet numbers, 64 KiB of delivery and pacing pressure. It cannot persist an estimate.

Only a newly connected sender can accelerate away from a lossy route's cached rate. Two busy windows are required. The last loss estimate must have been at least 23%, current loss below 15% and down by at least ten percentage points, with at least 75% of the offer delivered and no queue growth. A shift of at least 25 ms and one sixth of the previous RTT is required. At most one trial doubles a low initial rate, bounded by 60 Mbps and the configured ceiling. The old and new paths can share an IP address behind NAT. This check handles that case without treating an untested increase as proven capacity.

Every sender estimates its own direction. Receiver clock deltas measure arrival rate independently of ACK compression. A qualified traffic window spans at least an estimated RTT (clamped to 120–500 ms), needs repeated pacing pressure, 48 packets, 32 KiB delivered and at least half a budget of data sent. Samples crossing idle periods are skipped. A growing RTT with weak delivery backs off toward measured throughput. Two successive declines in useful throughput can undo an unproductive increase even when gross delivery is rising.

The live sender can react to congestion immediately. Reusing a traffic estimate on a future connection requires at least two consecutive qualified windows. When delivery falls below 65% of the offered rate without queue growth and loss stays below 15%, three consecutive underfilled windows are required. This keeps the tail of a short response from overwriting a good idle estimate. A clean path can grow by 25% per qualified window. An idle check with recent history offers up to 15% above the current budget, bounded by the configured ceiling.

On a path with persistent random loss the sender can recover from the floor. Two samples must agree within four percentage points of loss, RTT must remain steady and at least 80% of the offered rate must arrive. The idle check can take half the tested increase when delivery covers 95% of the previous budget. The slower live growth step is 5% and requires useful payload to account for at least half the delivered rate. Queue growth, a sharp loss increase or a useful throughput regression can stop that step.

The authenticated handshake offers field `0xf2` with value `shoes-rate/1`. Only a mutual agreement permits idle probes and the optional cumulative payload counter (field `0xf3`, eight bytes). This counter excludes parity and duplicate data. Old peers retain ordinary v2 feedback.

When recent busy traffic has not refreshed the estimate, the sender can run an idle check on the selected path. The download and upload checks are staggered. Each sends at most 128 encrypted 1200-byte records (type 60, 150 KiB total before carrier overhead). The peer returns at most two short receipts (type 61) with the count and elapsed times. No request triggers a bulk reply. Probes yield immediately to data. Stale or insufficient results cannot change the estimate. A clean short sample is evidence up to the offered rate, not a measurement of the ISP's physical maximum.

Set `TSUBASA_RATE_DIR` in the process environment to an absolute, private, writable directory to persist `rates-v1.json`. Keep state directories separate between processes. For a dynamic systemd user, set `StateDirectory=shoes-tsubasa`, `StateDirectoryMode=0700` and `Environment=TSUBASA_RATE_DIR=/var/lib/shoes-tsubasa`. On OpenWrt, choose persistent storage outside `/tmp`. Without this setting, learned rates stay in memory.

The cache keys include direction, peer IP, service port, carrier, prefix, MTU and receive interface. A short hash substitutes for the address and no credentials are written. The 32-entry cache expires after six hours. Reconnects use the supported rate clamped to the current session limits. Probe and traffic samples include delivered rate, loss, RTT and the next safe startup budget. Only real traffic measures payload goodput. Writes are coalesced and atomically renamed on a blocking worker. Default write spacing is ten minutes, reduced for shorter configured probe periods, with a one-minute minimum. A process can restore the last flushed sample while newer estimates remain in memory. Corrupt or unavailable storage leaves pacing operational.

## Path selection and small UDP messages

Dual startup opens both sockets before waiting for answers. The client scores the authenticated response fragments using elapsed time plus 35 ms per percentage point of observed sequence gaps. Gaps include reordering. The first complete path waits up to 0, 140 or 650 ms for a better answer at 0–12%, 13–29% or at least 30% gaps. Only the selected path confirms the application phase and receives user bytes. The other socket is dropped and the provisional server session times out after 8 seconds. Reserve handshake capacity for concurrent dials. UDP hosts that supply preconfigured sockets should use `connect_udp_with` so each path gets identical socket protection.

Eligible UDP packets share one stream packet number across copies. Each emission gets a new authenticated outer counter. The receiver discards duplicate numbers before application delivery. Additional sends are spaced by 4, 10 and 20 ms from the first transmission to spread burst loss. Each queue holds at most 64 entries. The normal rate budget and the original 50 ms expiry also cover duplicates. Four copies can approach four times the wire traffic for a workload of small packets.

## Native selective receipts

Handshake field `0xf1` with value `shoes-sack/1` is an implementation-specific, versioned offer. A supporting responder echoes the field inside the authenticated reply. Without mutual agreement both peers use standard TALLY reports. The extension leaves key derivation, AEAD, packet counters and replay checks unchanged.

The negotiated unnumbered STREAM report `0xe1` contains unsigned varints for largest admitted packet number, distance from largest plus one to the first gap, and distance to the settled frontier. It is followed by little-endian 64-bit receipt words starting at the word containing the first gap. Bit zero denotes the lowest packet number of each word. A contiguous prefix needs no words. At most 64 words cover the flight, with room reserved for alignment and the last stripe. Only authenticated or successfully reconstructed members are acknowledged. Selective retry resends missing inner packets under fresh outer counters.

## Verification

From Shoes, run `cargo test --locked -p shoes-tsubasa --lib` and `cargo test --locked -p shoes --features tsubasa --lib`. Meow tests use `cargo test --locked -p meow-proxy -p meow-config --features tsubasa --lib tsubasa`. To refresh the Meow copy, sync this directory, keep the Meow-specific `[lints]` workspace inheritance stanza, and check the two source directories with `diff -qr` before updating the Meow lockfile.
