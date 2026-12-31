#!/usr/bin/env bash
# Sends logs to a TLS server on this machine, and checks what arrives and what stays here.
# Run as root on a THROWAWAY server with the stack installed; it creates and deletes three sites.
#   tests/e2e/log-forward.sh
set -u
a=log-a.test b=log-b.test host=logs.e2e.test
dir=$(mktemp -d)
fail=0 total=0
result() { total=$((total + 1)); [[ $1 == 0 ]] || { echo "FAIL $2"; fail=$((fail + 1)); }; }
arrives() { local i; for i in $(seq 30); do grep -aqE "$2" "$dir/received" && { result 0; return; }; sleep 1; done; result 1 "$1: nothing like $2 arrived"; }
stays() { grep -aqE "$2" "$dir/received"; [[ $? == 1 ]]; result $? "$1: $2 was sent"; }
visit() { curl -s -o /dev/null --max-time 30 -A e2e-agent -H "Host: $1" "http://127.0.0.1$2" "${@:3}"; }

cd "$dir" || exit 1
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=e2e-ca -keyout ca.key -out ca.pem 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj /CN=$host -keyout key.pem -out req.pem 2>/dev/null
printf 'subjectAltName=DNS:%s' $host >san
openssl x509 -req -in req.pem -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile san -out cert.pem 2>/dev/null
cat >server.py <<'P'
import socketserver, ssl
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("cert.pem", "key.pem")
class Log(socketserver.BaseRequestHandler):
    def handle(self):
        with context.wrap_socket(self.request, server_side=True) as tls, open("received", "ab", buffering=0) as out:
            while data := tls.recv(65536):
                out.write(data)
class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True
Server(("127.0.0.1", 6514), Log).serve_forever()
P
: >received
python3 server.py 2>server.log &
server=$!
trap 'kill $server' EXIT
grep -q $host /etc/hosts || echo "127.0.0.1 $host" >>/etc/hosts

awxops site create $a --html >/dev/null; awxops site create $b --html >/dev/null
awxops secure --log-forward=$host:6514 --log-ca="$dir/ca.pem"; result $? "turn on"
awxops log show --lines=1 >/dev/null
awxops wp $a -- config set KEY hunter2 >/dev/null 2>&1
visit $a /only-local
arrives "command log" 'awxops-command.*awxops log show'
arrives "command log without values" 'config set KEY \*\*\*'
sleep 6
stays "access logs are off" only-local

awxops secure --log-access=$a >/dev/null; result $? "one site"
sleep 1
visit $a '/chosen?key=s3cret' -e 'https://ref.test/page?token=s3cret'
visit $b '/not-chosen'
arrives "chosen site" "site=$a .*\"GET /chosen\?\*\*\* HTTP/1.1\" 404 .*\"https://ref.test/page\?\*\*\*\" \"e2e-agent\""
stays "other site" not-chosen
stays "query strings" s3cret

awxops secure --log-access=all --log-queries >/dev/null; result $? "every site"
awxops site create log-c.test --html >/dev/null; sleep 1
visit log-c.test '/new-site?q=complete'
arrives "site created later, with its query" 'site=log-c.test .*GET /new-site\?q=complete '

awxops secure --log-access=$a,$b >/dev/null
awxops site delete $a --no-prompt >/dev/null
grep -A9 'security.log_forward' /etc/awxops/config.toml | grep -q "\"$b\""; result $? "the other site stays on the list"
! grep -A9 'security.log_forward' /etc/awxops/config.toml | grep -q $a; result $? "a deleted site is forgotten"
awxops secure --log-access=off >/dev/null; sleep 1
visit $b /off-again; sleep 6
stays "turned off again" off-again
awxops secure --log-forward=off >/dev/null; result $? "turn off"
test ! -e /etc/rsyslog.d/90-awxops-forward.conf; result $? "configuration is gone"
awxops secure --log-access=all >/dev/null 2>&1; [[ $? == 2 ]]; result $? "access logs need a log server"

for s in $b log-c.test; do awxops site delete $s --no-prompt >/dev/null; done
echo "$((total - fail)) of $total checks passed"
[[ $fail == 0 ]] || { cat server.log; tail -c 2000 received; exit 1; }
