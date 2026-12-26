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
    max-rate: 36000000
    adaptive-rate: true
    fec: true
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
    max-rate: 36000000
    adaptive-rate: true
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
| `keep-alive` | 15 | Idle keepalive interval in seconds. |
| `fec` / `fec-min` | true / 2 | Adaptive stream repair and the requested minimum number of half-packet symbols. A 12-packet stripe needs two symbols per missing packet. Short stripes cap redundancy. |
| `udp` | true | Allow datagram streams when the peer agrees. The default FakeTCP profile carries 1304 application bytes per datagram. |
| `selective-ack` | true | Offer precise receipts to compatible peers. Disable to force stock TALLY feedback. |

The optional controller starts at up to 24 Mbit/s and preserves up to 18 Mbit/s as a floor, always respecting a lower configured ceiling. The home link tests showed that dropping to 6 Mbit/s on a high-loss path extended stalls. Rate changes require a busy sender and a full feedback sample. Three poor windows of at least 256 packet numbers can trigger session replacement. The 20-second holdoff avoids repeated handshakes during a single noisy interval. A replacement does not replay application bytes or close existing streams.

## Native selective receipts

Handshake field `0xf1` with value `shoes-sack/1` is an implementation-specific, versioned offer. A supporting responder echoes the field inside the authenticated reply. Without mutual agreement both peers use standard TALLY reports. The extension leaves key derivation, AEAD, packet counters and replay checks unchanged.

The negotiated unnumbered STREAM report `0xe1` contains unsigned varints for largest admitted packet number, distance from largest plus one to the first gap, and distance to the settled frontier. It is followed by little-endian 64-bit receipt words starting at the word containing the first gap. Bit zero denotes the lowest packet number of each word. A contiguous prefix needs no words. At most 64 words cover the flight, with room reserved for alignment and the last stripe. Only authenticated or successfully reconstructed members are acknowledged. Selective retry resends missing inner packets under fresh outer counters.

## Verification

From Shoes, run `cargo test --locked -p shoes-tsubasa --lib` and `cargo test --locked -p shoes --features tsubasa --lib`. Meow tests use `cargo test --locked -p meow-proxy -p meow-config --features tsubasa --lib tsubasa`. To refresh the Meow copy, sync this directory, keep the Meow-specific `[lints]` workspace inheritance stanza, and check the two source directories with `diff -qr` before updating the Meow lockfile.
