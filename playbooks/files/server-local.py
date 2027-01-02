# Used by agent-install.yml: prints the Server= entries (argv[1]) that local users can reach
# (loopback or an address of this host in argv[2]) as a JSON list.
import ipaddress, json, socket, sys
server = sys.argv[1]
local = set()
for a in [x for x in sys.argv[2].split(',') if x] + ['127.0.0.1', '::1']:
    try:
        local.add(ipaddress.ip_address(a.split('%')[0]))
    except ValueError:
        pass
def is_local(ip):
    if getattr(ip, 'ipv4_mapped', None):
        ip = ip.ipv4_mapped
    return ip.is_loopback or ip in local
hits = []
for e in [x.strip() for x in server.split(',') if x.strip()]:
    t = e.strip('[]').split('%')[0]
    try:
        if '/' in t:
            net = ipaddress.ip_network(t, strict=False)
            hit = any(ip in net for ip in local if ip.version == net.version) or net.overlaps(ipaddress.ip_network('127.0.0.0/8' if net.version == 4 else '::1/128'))
        else:
            hit = is_local(ipaddress.ip_address(t))
    except ValueError:
        hit = t.lower() == 'localhost'
        if not hit:
            try:
                hit = any(is_local(ipaddress.ip_address(r[4][0].split('%')[0])) for r in socket.getaddrinfo(t, None))
            except (OSError, ValueError):
                hit = False
    if hit:
        hits.append(e)
print(json.dumps(hits))
