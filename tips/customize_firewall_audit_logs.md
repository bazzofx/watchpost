Here is what we have done 
Enable allow UFW logs, but restricted to not internal IPs subset

Reducing noise of allow UFW events on linux
Creating exception by local IPS

We can solve this using the iprange/set approach, but the simplest solution for your test is to use an ipset containing private networks
What this does:
- Logs new outbound connection attempts.
- Excludes RFC1918 private networks.
- Excludes loopback and link-local addresses.
- Excludes multicast and broadcast destinations.
- Captures TCP and UDP connection attempts.
- Does not block or change the connection.


<what was changed>
#1
sudo apt install ipset auditd -y

sudo ipset create watchpost_internal hash:net -exist

sudo ipset add watchpost_internal 10.0.0.0/8 -exist
sudo ipset add watchpost_internal 172.16.0.0/12 -exist
sudo ipset add watchpost_internal 192.168.0.0/16 -exist
sudo ipset add watchpost_internal 127.0.0.0/8 -exist
sudo ipset add watchpost_internal 169.254.0.0/16 -exist
sudo ipset add watchpost_internal 100.64.0.0/10 -exist
sudo ipset add watchpost_internal 224.0.0.0/4 -exist


#2
sudo iptables -I OUTPUT 1 \
  -m conntrack --ctstate NEW \
  -m addrtype --dst-type UNICAST \
  -m set ! --match-set watchpost_internal dst \
  -j LOG --log-prefix "ALLOW WATCHPOST_EGRESS: " --log-level 6

<\what was changed>


## Check the chain
sudo iptables -L OUTPUT -n -v --line-numbers

## Follow the logs manually using
sudo journalctl -k -f | grep 'ALLOW WATCHPOST_EGRESS'
