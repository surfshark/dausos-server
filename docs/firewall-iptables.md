# Isolation with iptables

The isolation rules from [Forwarding, NAT, and isolation](../README.md#forwarding-nat-and-isolation) as iptables commands. Set up [forwarding and NAT](forwarding.md) first. Replace `eth0` and `10000:10010` (`listen` through `port_to`) with your own values.

```
iptables -N DAUSOS-IN
iptables -A DAUSOS-IN -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A DAUSOS-IN -j DROP
iptables -I INPUT -i sun+ -j DAUSOS-IN

iptables -N DAUSOS-FWD
iptables -A DAUSOS-FWD -o sun+ -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A DAUSOS-FWD -o sun+ -j DROP
iptables -A DAUSOS-FWD -i sun+ ! -o eth0 -j DROP
iptables -A DAUSOS-FWD -i sun+ -d 0.0.0.0/8,10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,172.16.0.0/12,192.168.0.0/16,224.0.0.0/4,240.0.0.0/4 -j DROP
iptables -A DAUSOS-FWD -i sun+ -p tcp --sport 10000:10010 -j DROP
iptables -A DAUSOS-FWD -i sun+ -p udp --sport 10000:10010 -j DROP
iptables -A DAUSOS-FWD -i sun+ -m conntrack --ctstate NEW -m connlimit --connlimit-above 4096 --connlimit-mask 32 -j DROP
iptables -A DAUSOS-FWD -i sun+ -o eth0 -j ACCEPT
iptables -I FORWARD -j DAUSOS-FWD
```

The last `DAUSOS-FWD` rule accepts what passed the others, so the rules also work where the `FORWARD` policy is `DROP`, as Docker sets it.

To keep the rules across reboots, save them with `iptables-save > /etc/iptables/rules.v4` and install `iptables-persistent` (Debian, Ubuntu) or enable the `iptables` service (RHEL, Fedora).

To serve DNS to clients, add `iptables -I DAUSOS-IN -p udp --dport 53 -j ACCEPT` and the same with `-p tcp`.

## Control port

The server caps requests and handshakes per source itself, but installs nothing to limit connections. These rules cap new connections to `listen` (`10000` here), in total and per source, so one host cannot hold every connection and the handshake flood from a silent connection never reaches the server.

```
iptables -N DAUSOS-CTL
iptables -A DAUSOS-CTL -p tcp --dport 10000 --syn -m connlimit --connlimit-above 32 --connlimit-mask 32 -j DROP
iptables -A DAUSOS-CTL -p tcp --dport 10000 --syn -m hashlimit --hashlimit-name dausos_ctl --hashlimit-mode srcip --hashlimit-above 60/minute --hashlimit-burst 60 -j DROP
iptables -A DAUSOS-CTL -p tcp --dport 10000 --syn -m connlimit --connlimit-above 1024 --connlimit-mask 0 -j DROP
iptables -I INPUT -j DAUSOS-CTL
```

The first two rules cap concurrent connections and the new-connection rate per source IPv4 address; the third caps all open control connections. A connection that passes all three is left for the rest of `INPUT` to accept. For IPv6, add the same rules with `ip6tables`, where `--connlimit-mask 64` matches the /64 the server groups a source by.
