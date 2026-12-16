# Isolation with nftables

The isolation rules from [Forwarding, NAT, and isolation](../README.md#forwarding-nat-and-isolation) as one nftables table. Set up [forwarding and NAT](forwarding.md) first. Replace `eth0` and `10000-10010` (`listen` through `port_to`) with your own values.

`dausos.nft`:

```
table inet dausos {
  set blocked {
    type ipv4_addr; flags interval;
    elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16,
                 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 }
  }

  set perclient {
    type ipv4_addr; flags dynamic; size 65536;
  }

  chain input {
    type filter hook input priority filter;

    iifname "sun*" ct state established,related accept
    iifname "sun*" drop
  }

  chain forward {
    type filter hook forward priority filter;
    oifname "sun*" ct state established,related accept
    oifname "sun*" drop
    iifname "sun*" oifname != "eth0" drop
    iifname "sun*" ip daddr @blocked drop
    iifname "sun*" meta l4proto { tcp, udp } th sport 10000-10010 drop
    iifname "sun*" ct state new add @perclient { ip saddr ct count over 4096 } drop
  }
}
```

```
nft -c -f dausos.nft
nft -f dausos.nft
```

To keep it across reboots, include the file from `/etc/nftables.conf` and enable the `nftables` service.

To serve DNS to clients, add `iifname "sun*" meta l4proto { tcp, udp } th dport 53 accept` to `input` before the drop.

## Control port

The server caps requests and handshakes per source itself, but installs nothing to limit connections. These rules cap new connections to `listen` (`10000` here), in total and per source, so one host cannot hold every connection and the handshake flood from a silent connection never reaches the server. Add the chain to the `dausos` table:

```
chain control {
  type filter hook input priority filter - 10; policy accept;
  tcp dport 10000 ct count over 1024 drop
  tcp dport 10000 ct state new meter ctlconn { ip saddr ct count over 32 } drop
  tcp dport 10000 ct state new meter ctlrate { ip saddr limit rate over 60/minute burst 60 packets } drop
  tcp dport 10000 ct state new meter ctlconn6 { ip6 saddr & ffff:ffff:ffff:ffff:: ct count over 32 } drop
  tcp dport 10000 ct state new meter ctlrate6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 60/minute burst 60 packets } drop
}
```

The first line caps all open control connections. The next two cap concurrent connections and the new-connection rate per source IPv4 address. The last two do the same for IPv6, keyed on the /64 the server groups a source by.
