# dausos-server

<img src="https://raw.githubusercontent.com/surfshark/dausos/main/.github/logo.svg" alt="Dausos logo" width="160">

Linux server for the Dausos control plane. It accepts `/connect`, `/rekey`, `/disconnect` and `/check` over HTTPS, authorizes the client, and hands the session to the tunnel, which binds a `sunN` TUN interface and leases UDP ports to each session.

The server runs on Linux only. It creates TUN interfaces through `/dev/net/tun` and binds UDP sockets to an interface, so it needs `CAP_NET_ADMIN`. How that capability is granted, and under which user the process runs, is the deployment's choice; the server does not drop privileges itself. The runner is built with cgo; AEGIS-256X2 comes from a C library.

The tunnel itself lives in the `dausos-core` module and the key exchange, certificate handling, and AEAD code in `dausos-crypto`. This repository is the control plane on top of them.

## Quick start

Requires Go 1.27.4 or newer.

The runner under [runner/](runner) starts the server from two JSON files: server options and a user list.

```bash
go build -o dausos-server ./runner
./dausos-server -options options.json -auth auth.json
```

Both flags are required. Start from the example files and replace the placeholder values:

```bash
cp runner/examples/options.json.dist options.json
cp runner/examples/auth.json.dist auth.json
```

The process runs until the listener fails; errors are printed to stderr and the exit code is 1.

The runner wires up `Options`, a `PortManager`, an `AddressManager`, `auth.FileAuthorization`, `DefaultControl`, and an `HTTPSTransport`. `FileAuthorization` is a plain username/password map meant for testing. For anything else, use the library and supply your own `Authorization` (see [Library](#library)).

## Configuration

### Options file

| Field | Meaning |
| --- | --- |
| `listen` | HTTPS listen address, for example `:10000`. Required. |
| `port_from`, `port_to` | Inclusive UDP port range leased to sessions, 1 to 65535. Required. |
| `bind_address` | IP address the session UDP sockets listen on. Required. `0.0.0.0` or `::` listens on both IPv4 and IPv6; a specific address listens on that address only. |
| `interface_name` | Interface the session UDP sockets bind to (`SO_BINDTODEVICE`). Empty binds to any. It must exist: the server does not start without it, and a session whose sockets cannot be bound to it is not started. |
| `internal_subnet` | IPv4 CIDR used for tunnel addresses. Required. Needs room for two addresses per port in the UDP range, plus two; the server does not start with a smaller one. A larger subnet means a longer time before an address is reused. |
| `shared_aead_label` | Label mixed into the session secret. Required. Must match the client exactly; with a different label the client's key confirmation fails and it refuses the session. |
| `server_exit_ip` | Exit IP returned to the client on connect. Leave empty to use the address the client connected to. See [Exit IP](#exit-ip). |
| `peer_expiration_time_in_seconds` | Session lifetime. Also sent to the client as the rekey interval. Must be 60 to 3600. |
| `peer_grace_time_in_seconds` | Extra time after expiry before an unrenewed session is removed. Also sent to the client. Must be 60 to 1800. |
| `cleanup_ticker_time_in_seconds` | How often expired sessions are swept. Must be at least 1. |
| `session_limit` | Concurrent sessions per username. Must be at least 1. |
| `max_multistream` | Upper bound on UDP streams a client may request. Must be 1 to 16. |
| `max_encrypt_transport_count`, `max_decrypt_transport_count` | Upper bounds on the encrypt and decrypt worker counts a client may request. Each must be at least 1. The decrypt bound is validated but has no effect: the data path runs one decrypt worker per leased port. |
| `max_tun_reader_count`, `max_udp_reader_count` | Upper bounds on the TUN and UDP reader counts a client may request. Each must be at least 1. |
| `min_protocol_version` | Oldest protocol version a client may connect with. Must be between `0` and `1`, the newest version the server speaks. A client that sends an older one is rejected with `400`; a newer one is answered with `1`. |
| `private_key_file` | ML-DSA-87 private key that authenticates the TLS handshake. PEM, PKCS#8 `PRIVATE KEY`. |
| `leaf_cert_file` | ML-DSA-87 leaf certificate for that key. PEM `CERTIFICATE`. |
| `intermediate_cert_file` | ML-DSA-87 intermediate certificate that signed the leaf. PEM `CERTIFICATE`. |
| `read_header_timeout` | HTTP read-header timeout, in seconds. Must be between 1 and 60. The smallest of the three timeouts also bounds the TLS handshake. |
| `read_timeout` | HTTP timeout for reading a whole request, headers and body, in seconds. Must be between 1 and 60. |
| `write_timeout` | HTTP timeout for writing a response, in seconds. Must be between 1 and 60. |
| `requests_per_minute` | Requests to `/connect`, `/rekey`, `/disconnect` one source may make per minute, sustained. Must be at least 1. See [Request limits](#request-limits). |
| `request_burst` | Requests to `/connect`, `/rekey`, `/disconnect` one source may make back to back before `requests_per_minute` applies. Must be at least 1. |
| `handshakes_per_minute` | TLS handshakes one source may make per minute, sustained. Must be at least 1. See [Request limits](#request-limits). |
| `handshake_burst` | TLS handshakes one source may make back to back before `handshakes_per_minute` applies. Must be at least 1. |
| `alpn` | Optional. ALPN protocols offered after `http/1.1`, which is always offered. A client that selects one of them gets the same HTTP/1.1 API. Each must be 1 to 255 bytes, listed once, and not `http/1.1`, `h2` or `h2c`. |

All three `*_file` paths are required. To make the key and the chain with OpenSSL, see [ML-DSA-87 certificates with OpenSSL](docs/certificates.md). The runner reads them at startup and passes the contents to the library. Startup fails if a file is missing, the private key is not ML-DSA-87, or the leaf or the intermediate does not hold an ML-DSA-87 key signed with ML-DSA-87. A key that does not match the leaf is not detected at startup; clients then fail the TLS handshake. Each file holds one PEM block; of a bundle only the first block is read.

A field the server does not know is an error, in this file and in the auth file: the server does not start.

### Auth file

A map of username to password:

```json
{
  "users": {
    "alice": "secret"
  }
}
```

The file is read once at startup. A connect or rekey is accepted only when the username exists and the password matches exactly.

## How it works

### Transport

One HTTPS listener on `listen`, TLS 1.3 only, with `SecP384r1MLKEM1024` as the only key-exchange group; a client without it cannot connect. HTTP/1.1 only, one request per connection: connections are not kept alive, so every request is its own handshake. There is no plaintext fallback. ALPN is optional: a client that offers none is served, and so is one that selects `http/1.1` or a protocol in `alpn`; a client that offers only other protocols is refused with the TLS alert `no_application_protocol`.

### Request limits

The server limits requests to `/connect`, `/rekey` and `/disconnect` per source, where a source is one IPv4 address or one IPv6 /64: `request_burst` back to back, then `requests_per_minute`, counted together across the three. Every request counts, accepted or not. One over the limit is answered `429` before the authorization backend is asked. `/check` is not limited.

TLS handshakes are limited separately, by `handshake_burst` then `handshakes_per_minute`, with a count of their own: a source over that limit is refused with a TLS alert before the key exchange and the signature. The request limit guards the authorization backend from one source; the handshake limit guards the post-quantum handshake's CPU from one source. Connections are not kept alive, so each request is its own handshake and both limits see it.

Neither limit caps how many connections a source opens, nor how many are open in total; the server installs no firewall rules of its own. Do that around it, per source and in total, on the `listen` port, with [nftables](docs/firewall-nftables.md#control-port) or [iptables](docs/firewall-iptables.md#control-port). Limiting attempts per username is left to the authorization backend.

Endpoints. `/connect`, `/rekey`, and `/disconnect` accept `POST` only; another method is answered with `405`. Every request body is capped at 16 KiB; a larger body is answered with `400`:

| Path | Purpose |
| --- | --- |
| `/connect` | Authorize the client, create a session, return ports and tunnel addresses. |
| `/rekey` | Rotate the session keys and extend the session. Requires the session id, the username and password, and the session's current control key. The username and control key are checked against the session, then the credentials against the authorization backend. |
| `/disconnect` | Tear the session down. Requires the session id, the username and the session's current control key; no password. |
| `/check` | Returns `200`. Useful as a health check. |

Error responses carry an empty body: `400` for a bad body or protocol version, `401` for bad credentials or a wrong control key (and, on `/disconnect`, for an unknown session id too), `404` for an unknown session id on `/rekey`, `429` when the user is at `session_limit`, the source is over its [request limit](#request-limits), or a rekey comes less than a second after the session's last successful one, `500` for anything else, including an error from the authorization backend. Successful JSON responses carry `Content-Type: application/json`.

### Server authentication

The server authenticates the TLS handshake with an ML-DSA-87 key. Its TLS certificate chain is the ML-DSA-87 leaf and intermediate, and nothing else; there is no separate classical certificate. The server refuses to start unless both certificates hold an ML-DSA-87 key and are signed with ML-DSA-87. The client validates the leaf against the hostname it connected to and a root certificate it trusts, before it sends anything. Two consequences:

- The leaf must carry the server's hostname (as a SAN) and chain to the root the client is configured with.
- A TLS-terminating proxy in front of the server must present this server's ML-DSA-87 key and chain; a proxy with any other chain cannot be connected to.

### Session key exchange

Each session's keys come from a hybrid X25519 + ML-KEM-1024 exchange: the client sends its public keys in the connect or rekey request, the server encapsulates and replies with its X25519 public key and the ML-KEM ciphertext, and both sides compute a 32-byte secret as `SHAKE256` over the length-prefixed fields `"dausos/v1/exchange"`, `shared_aead_label`, the X25519 secret, the ML-KEM secret, both X25519 public keys, the ML-KEM public key and the ciphertext. The two direction keys are `HKDF-SHA256` of that secret with info `dausos/v1/<algorithm>/client-to-server` and `.../server-to-client`. From the same secret come a confirmation tag, returned in the response so the client can check that both sides hold the same secret, and a control key, which the client presents on `/rekey` and `/disconnect`; both change with every rekey. The label must be identical on client and server: a mismatch is not an error on the server, but the client's check of the confirmation tag fails and it refuses the session. An empty label is rejected at startup.

The client picks the AEAD for its session: AEGIS-256x2 (default), ChaCha20-Poly1305, or AES-256-GCM. The tunnel MTU returned to the client is 1500 minus the IPv4, UDP, and AEAD overhead; a positive `link_mtu` from the client lowers it, but not below 576. `link_mtu` is treated as a tunnel MTU, not a link MTU.

### Sessions, ports, and addresses

A connect reserves one UDP port per requested stream (at least one, at most `max_multistream`) from the free ports in `port_from` to `port_to`. Session UDP sockets listen on `bind_address` and are bound to `interface_name`. The server learns the client's UDP address per port from every datagram that authenticates and passes the replay window, so a client that changes address is followed on each port after its next packet there; until a port has received a packet, nothing can be sent on it.

Each session gets a `/31` inside `internal_subnet`. The client receives the first address, and the server's `sunN` TUN interface is configured with the second. `N` and the `/31` come from a counter that starts at a random place in the subnet, walks through it and wraps around, so the address of a closed session is not given to another client until the rest of the subnet has been used. The ports in the response are in no particular order; that order is the port index both ends use.

### Data path

Each session is carried by a userspace Go data path: a multi-queue TUN device and one UDP socket per leased port, with encryption done in this process. After authentication, a packet is written to the TUN only if it is IPv4 with a full header and its source address is the client's tunnel address; everything else, including inner IPv6, is dropped. An authenticated datagram with no payload is a client keepalive: it updates the client's address for that port and delivers nothing. The server sends no keepalives of its own.

### Session lifetime

A session lasts `peer_expiration_time_in_seconds`; a rekey extends it by the same amount. A rekey that comes less than a second after the session's last successful one is answered `429` and changes nothing. A background sweep runs every `cleanup_ticker_time_in_seconds` and removes any session that has been expired for longer than `peer_grace_time_in_seconds`. `session_limit` caps concurrent sessions per username.

### Exit IP

The connect response includes `exit_ip`, the address the client should treat as this server. By default it is the local address of the accepted TCP connection, so a host with several addresses reports each connection as the address it arrived on. Client-side NAT does not affect it.

Set `server_exit_ip` when the accepted socket's local address is not the address clients should be told, for example when the public address is translated before the connection reaches this process. The configured value is then returned on every connect.

This value is only what the client is told. Session UDP still listens on `bind_address`.

## Library

The module can be used directly instead of through the runner. A program supplies:

- `Options` ([options.go](options.go)). The certificate and key fields hold file contents, not paths.
- A `PortManager` ([port.go](port.go)) with the UDP range to lease. Call `Construct` before use.
- An `AddressManager` ([address.go](address.go)) with the subnet for tunnel addresses. Call `Construct` before use.
- An `Authorization` implementation ([auth/generic.go](auth/generic.go)). `Authorize` accepts or rejects a client on connect and rekey. With `DefaultControl` the request carries the username, the password, and in `ClientAddr` the address the client connected from; the other fields are left empty. `SessionStarted`, `SessionStopped`, and `SessionHeartbeat` are called as sessions change, for accounting or metrics.
- A `Control` implementation ([control.go](control.go)). `DefaultControl` is included and is enough for most uses.
- One or more `Transport`s ([transport.go](transport.go)). `HTTPSTransport` is included.

Wire them together with `NewSessionManager`, `NewDefaultControl`, and `NewListener`, then call `Listener.Start`. [runner/main.go](runner/main.go) is a complete example.

Log messages are emitted through `core/log`. Install a hook with `log.SetLogHook` to receive them; the runner prints them to stdout.

## Before clients can connect

- The key and the two certificate files exist, the ML-DSA-87 key, leaf, and intermediate form a valid chain, and the leaf carries the hostname clients connect to ([docs/certificates.md](docs/certificates.md)).
- `listen` is a free TCP address and `port_from` to `port_to` is a free UDP range large enough for the sessions you expect.
- `internal_subnet` has room for the port range.
- `shared_aead_label` matches the client.
- `server_exit_ip` is empty unless this process sees a private address for incoming connections.
- IP forwarding, NAT, and the firewall for `internal_subnet` are set up outside the server; it installs no routes or firewall rules beyond the `/31` on each `sunN`. See [Forwarding, NAT, and isolation](#forwarding-nat-and-isolation).

## Forwarding, NAT, and isolation

The server checks the inner source address of every packet a client sends, never its destination. Without a firewall around it:

- **Clients reach each other and the host.** A client can reach another client's tunnel address, any service the host binds to a wildcard address, the host's private networks, and a cloud metadata service at `169.254.169.254`.
- **Clients can shadow the Dausos ports.** When client traffic is NATed from the address the server listens on, NAT keeps a client's source port if it is free. A client that sends from port `10000` to a victim's address plants a conntrack entry, and the victim's next connection to `listen` is delivered into the attacker's tunnel instead of to the server. The session ports work the same way. The attacker sees only ciphertext, but the victim cannot connect.

Set up the host in two steps:

1. [Forwarding and NAT](docs/forwarding.md): clients reach the internet, and NAT never hands out a Dausos port.
2. Isolation, with [nftables](docs/firewall-nftables.md) (the default on current Debian, Ubuntu, RHEL, and Fedora) or [iptables](docs/firewall-iptables.md): clients reach nothing else.

| Rule | Does |
|---|---|
| IP forwarding on | Lets client traffic through the host at all. |
| `unreachable` route for `internal_subnet` | Packets for tunnel addresses no session holds are dropped instead of leaving through the default route. |
| From a tunnel to the host: replies only | Clients reach nothing on the host. To serve DNS to clients, also allow port 53 from `sun*`. |
| Into a tunnel: replies only | Nothing enters a tunnel except replies to what its client opened. |
| Out of a tunnel: to `eth0` only | No client to client, no other host interface. |
| Blocked destinations | Clients reach no private, shared, loopback, link-local, multicast, or reserved address. Remove a range only if clients are meant to reach it. |
| No Dausos source ports | Clients never send from `listen` or a session port. |
| At most 4096 connections per client | One client cannot fill the conntrack table. |
| NAT source ports 20000 to 60999 | NAT never picks a Dausos port, so nothing can be shadowed. |

The docs use one public interface `eth0` and the values in the example options file: `internal_subnet` `10.46.192.0/18`, `listen` `:10000`, ports `10001` to `10010`.

## Specification

Implements the [Dausos Protocol Specification v1.0](https://github.com/surfshark/dausos/blob/v1.1.0/SPECIFICATION.md).

## License

Dausos is licensed under the Apache License 2.0 (see LICENSE). That licence includes a patent licence for this code (section 3).
Implementing the protocol without this code is a different matter: see
[PATENTS.md](https://github.com/surfshark/dausos/blob/main/PATENTS.md) in the dausos repository.

## Trademarks

"Dausos" and the Dausos logo are trademarks of Surfshark Holding B.V. See [TRADEMARKS.md](https://github.com/surfshark/dausos/blob/main/TRADEMARKS.md).
If you build on this code, please say so: "based on Dausos by Surfshark".

## Security

Please report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Every commit is signed off under the DCO (`git commit -s`).

## Governance

Dausos is maintained by Netflow UAB (Surfshark), part of the Surfshark group.
See [GOVERNANCE.md](https://github.com/surfshark/dausos/blob/main/GOVERNANCE.md).
