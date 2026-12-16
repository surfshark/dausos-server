# Forwarding and NAT

The server gives each session its own `sunN` interface and stops there. Clients reach the internet only once the host forwards their traffic from `sun*` to its public interface and NATs it to a public address. This file sets that up.

Forwarding alone lets clients reach each other and the host. Add the isolation rules too, with [nftables](firewall-nftables.md) or [iptables](firewall-iptables.md); see [Forwarding, NAT, and isolation](../README.md#forwarding-nat-and-isolation) for why.

The commands use these values; replace them with your own:

| Value | Here |
|---|---|
| Public interface | `eth0` |
| `internal_subnet` | `10.46.192.0/18` |
| `listen` through `port_to` | `10000` to `10010` |
| NAT source ports | `20000` to `60999`: clear of the Dausos ports and every other port the host listens on, such as SSH |

## 1. Turn on forwarding

```
sysctl -w net.ipv4.ip_forward=1
echo 'net.ipv4.ip_forward = 1' > /etc/sysctl.d/90-dausos.conf
```

## 2. Drop packets for unused tunnel addresses

```
ip route replace unreachable 10.46.192.0/18
```

Each session's `/31` on its `sunN` is more specific and wins; packets for an address no session holds are dropped instead of leaving through the default route. The route does not survive a reboot: add it to the network configuration, or to the unit that starts the server:

```
ExecStartPre=/usr/sbin/ip route replace unreachable 10.46.192.0/18
```

## 3. NAT clients to the public address

TCP and UDP get a source-port range of their own, so NAT never gives a client the server's `listen` or session port. Without it, a client can shadow those ports and cut other clients off.

### nftables

`dausos-nat.nft`:

```
table inet dausos-nat {
  chain postrouting {
    type nat hook postrouting priority srcnat;
    ip saddr 10.46.192.0/18 oifname "eth0" meta l4proto tcp masquerade to :20000-60999
    ip saddr 10.46.192.0/18 oifname "eth0" meta l4proto udp masquerade to :20000-60999
    ip saddr 10.46.192.0/18 oifname "eth0" masquerade
  }
}
```

```
nft -c -f dausos-nat.nft
nft -f dausos-nat.nft
```

To keep it across reboots, include the file from `/etc/nftables.conf` and enable the `nftables` service.

### iptables

```
iptables -t nat -A POSTROUTING -s 10.46.192.0/18 -o eth0 -p tcp -j MASQUERADE --to-ports 20000-60999
iptables -t nat -A POSTROUTING -s 10.46.192.0/18 -o eth0 -p udp -j MASQUERADE --to-ports 20000-60999
iptables -t nat -A POSTROUTING -s 10.46.192.0/18 -o eth0 -j MASQUERADE
```

To keep them across reboots, save them with `iptables-save > /etc/iptables/rules.v4` and install `iptables-persistent` (Debian, Ubuntu) or enable the `iptables` service (RHEL, Fedora).

### With a second public address

NAT clients from the second address and keep `listen` and `bind_address` on the first. The NAT and the Dausos sockets then share no address, so no port can be shadowed. Replace `masquerade` with `snat`:

```
ip saddr 10.46.192.0/18 oifname "eth0" meta l4proto tcp snat ip to <second address>:20000-60999
ip saddr 10.46.192.0/18 oifname "eth0" meta l4proto udp snat ip to <second address>:20000-60999
ip saddr 10.46.192.0/18 oifname "eth0" snat ip to <second address>
```

or with iptables, `-j SNAT --to-source <second address>:20000-60999` for TCP and UDP and `-j SNAT --to-source <second address>` for the rest.

## 4. Let firewalld or ufw forward

Both drop forwarded traffic by default, and a drop in their rules wins over anything above. Skip this step if neither runs.

firewalld, with `eth0` and the `sunN` interfaces in the default zone:

```
firewall-cmd --permanent --zone=public --add-forward
firewall-cmd --reload
```

ufw: add to `/etc/ufw/before.rules`, before the `COMMIT` line of the `*filter` section, then `ufw reload`:

```
-A ufw-before-forward -o sun+ -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A ufw-before-forward -i sun+ -o eth0 -j ACCEPT
```

## 5. Check

```
sysctl net.ipv4.ip_forward
ip route show type unreachable
nft list table inet dausos-nat    # or: iptables -t nat -S POSTROUTING
tcpdump -ni eth0 net 10.46.192.0/18
```

`ip_forward` is `1`, the unreachable route is listed, and the NAT rules are loaded. `tcpdump` shows nothing while clients are connected: no tunnel address leaves the host untranslated. A connected client that looks up its public address sees the server's address, or the second address.
