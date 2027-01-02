# Used by agent-install.yml on hosts without /etc/zabbix/zabbix_agent2.conf (SUSE 16).
# argv: the package config, the drop-in folder, the sysconfig file, the name of the PatchSight drop-in.
# Prints the settings in force (Include= expanded, the last value wins) as key=value lines, and "#later=<file>"
# for a drop-in that is read after ours and sets one of the keys that PatchSight writes.
import glob, os, re, sys
vendor, confdir, sysconfig, dropin = sys.argv[1:5]
includes, last = [], {}


def read(path, depth):
    if depth > 4:
        sys.exit('too many nested Include= lines at ' + path)
    with open(path, encoding='utf-8', errors='replace') as f:
        for line in f:
            key, sep, value = line.strip().partition('=')
            key, value = key.strip(), value.strip()
            if not sep or key.startswith('#'):
                continue
            if key == 'Include' and value:
                if not value.startswith('/'):
                    sys.exit('relative Include=' + value + ' in ' + path + ' is not supported')
                includes.append(value)
                pattern = os.path.join(value, '*') if os.path.isdir(value) else value
                for name in sorted(glob.glob(pattern)):
                    if os.path.isfile(name):
                        read(name, depth + 1)
            elif key in ('Server', 'ServerActive', 'Hostname'):
                last[key] = value


if os.path.isfile(sysconfig):
    with open(sysconfig, encoding='utf-8', errors='replace') as f:
        used = [m.group(1).translate(str.maketrans('', '', '"' + "'")) for m in map(re.compile(r'\s*CONFFILE=(.*?)\s*$').match, f) if m]
    if used and used[-1] not in ('', vendor):
        sys.exit(sysconfig + ' sets CONFFILE=' + used[-1] + '. Set pw_agent_conf to that file')
read(vendor, 0)
for key in includes:
    print('Include=' + key)
for key, value in last.items():
    print(key + '=' + value)
for name in sorted(glob.glob(os.path.join(confdir, '*.conf'))):
    if os.path.basename(name) > dropin and os.path.isfile(name):
        with open(name, encoding='utf-8', errors='replace') as f:
            if any(re.match(r'\s*(Server|ServerActive|Hostname|Timeout)\s*=', line) for line in f):
                print('#later=' + name)
