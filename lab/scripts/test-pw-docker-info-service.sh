#!/bin/bash
# Self-test of the info-service path of pw-docker-containers.sh and pw-docker-image-pkgs.sh:
#   bash lab/scripts/test-pw-docker-info-service.sh
# Builds cmd/pw-docker-info, starts it against a fake Docker daemon (python3, unix socket), and runs both scripts with
# PW_DOCKER_INFO_SOCK. Needs go, python3 and curl. Proves the output of the scripts, that no secret of the fake
# daemon reaches the output, and that a dead daemon makes both scripts fail without a header.
# "A && B || C" builds the failure text on purpose
# shellcheck disable=SC2015
set -uo pipefail
here=$(dirname -- "$(readlink -f -- "$0")")
root=$here/../..
d=$(mktemp -d)
pids=()
trap 'kill "${pids[@]}" 2>/dev/null; rm -rf -- "$d"' EXIT
fail=0
ok() { echo "PASS  $1"; }
bad() { echo "FAIL  $1"; fail=1; }

(cd "$root" && CGO_ENABLED=0 go build -o "$d/pw-docker-info" ./cmd/pw-docker-info) || { echo "build failed"; exit 1; }

cat >"$d/fake.py" <<'EOT'
import http.server, socketserver, sys, io, tarfile, json, os
cid = "ab" * 32
iid = "sha256:" + "11" * 32
def tar(entries):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as t:
        for name, data in entries:
            i = tarfile.TarInfo(name); i.size = len(data); t.addfile(i, io.BytesIO(data))
    return b.getvalue()
files = {
  "/etc/os-release": tar([("os-release", b'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n')]),
  "/var/lib/dpkg/status": tar([("status", b"Package: libc6\nStatus: install ok installed\nArchitecture: amd64\nSource: glibc\nVersion: 2.36-9\n\n")]),
}
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        p = self.path.split("?")[0]
        if p == "/containers/json":
            body = json.dumps([{"Id": cid, "Names": ["/web"], "Image": iid, "ImageID": iid, "State": "running",
                                "Env": ["TOKEN=SECRET123"], "Labels": {"com.docker.compose.project": "shop", "k": "SECRET123"}}]).encode()
        elif p == "/containers/" + cid + "/json":
            body = json.dumps({"Config": {"Image": "local/web:1", "Env": ["T=SECRET123"]}}).encode()
        elif p.startswith("/images/"):
            body = json.dumps({"RepoDigests": [], "Config": {"Env": ["T=SECRET123"]}}).encode()
        elif p.endswith("/archive"):
            q = self.path.split("path=")[1].replace("%2F", "/")
            if q not in files:
                self.send_response(404); self.end_headers(); self.wfile.write(b"SECRET123"); return
            body = files[q]
        else:
            self.send_response(500); self.end_headers(); return
        self.send_response(200); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
class S(socketserver.UnixStreamServer):
    def get_request(self):
        r = super().get_request(); return r[0], ("local", 0)
S(sys.argv[1], H).serve_forever()
EOT
python3 -I "$d/fake.py" "$d/docker.sock" & pids+=($!)
"$d/pw-docker-info" -docker "$d/docker.sock" -listen "$d/info.sock" 2>"$d/info.err" & pids+=($!)
for _ in $(seq 50); do [ -S "$d/docker.sock" ] && [ -S "$d/info.sock" ] && break; sleep 0.1; done
export PW_DOCKER_INFO_SOCK=$d/info.sock

out=$(bash "$here/../agent/pw-docker-containers.sh" 2>"$d/err")
want=$(printf '#pw-v1 docker\nweb\tlocal/web:1\t\tshop\trunning\t\t\tsha256:%s' "$(printf '11%.0s' $(seq 32))")
[ "$out" = "$want" ] && ok "containers via the info service" || { bad "containers: $out"; }
[ ! -s "$d/err" ] && ok "no warning on the secure path" || bad "unexpected stderr: $(cat "$d/err")"

out=$(bash "$here/../agent/pw-docker-image-pkgs.sh" 2>"$d/err")
case "$out" in
  *"#pw-v1 docker-image-pkgs"*"@image"*"ok"*"deb"*"Debian GNU/Linux 12 (bookworm)"*"libc6"*"glibc"*"@end") ok "image packages via the info service" ;;
  *) bad "image pkgs: $out" ;;
esac
case "$out" in *SECRET123*) bad "secret in the script output" ;; *) ok "no secret in the output" ;; esac

kill "${pids[0]}"; wait "${pids[0]}" 2>/dev/null; rm -f "$d/docker.sock"
if bash "$here/../agent/pw-docker-containers.sh" >"$d/out" 2>/dev/null; then bad "dead daemon: containers script succeeded"
elif grep -q '#pw-v1' "$d/out"; then bad "dead daemon: header printed"; else ok "dead daemon: containers script fails without header"; fi
if bash "$here/../agent/pw-docker-image-pkgs.sh" >"$d/out" 2>/dev/null; then bad "dead daemon: image script succeeded"
elif grep -q '#pw-v1' "$d/out"; then bad "dead daemon: header printed"; else ok "dead daemon: image script fails without header"; fi

# legacy path: warning on stderr
unset PW_DOCKER_INFO_SOCK
mkdir -p "$d/bin"
printf '#!/bin/bash\nexit 0\n' >"$d/bin/docker"; chmod +x "$d/bin/docker"
PATH="$d/bin:$PATH" PW_DOCKER_INFO_SOCK="$d/none" PW_DOCKER_HOST=tcp://127.0.0.1:1 bash "$here/../agent/pw-docker-containers.sh" >/dev/null 2>"$d/err"
grep -q 'insecure' "$d/err" && ok "legacy PW_DOCKER_HOST warns" || bad "no warning on the legacy path"
exit "$fail"
