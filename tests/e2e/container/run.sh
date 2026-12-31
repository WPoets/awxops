#!/usr/bin/env bash
# Boots a throwaway server in a container, installs the stack on it and runs E2E tests there.
# Needs Docker on Linux. The container is privileged, so use a machine you can throw away as well.
#   tests/e2e/container/run.sh <image> <awxops binary> <test script>...
#   tests/e2e/container/run.sh debian:13 target/release/awxops stack.sh site-hardening.sh
set -euo pipefail
image=${1:?usage: $0 <image> <awxops binary> <test script>...}
binary=$(realpath "${2:?}")
shift 2
here=$(cd "$(dirname "$0")" && pwd)
name=awxops-e2e-${image//[:.]/-}
summary=${GITHUB_STEP_SUMMARY:-/dev/null}

docker build -q --build-arg "BASE=$image" -t "$name" "$here"
docker rm -f "$name" >/dev/null 2>&1 || true
# /var/lib/docker is an overlay; Nginx's cache, MariaDB and a site's files need a real filesystem
docker run -d --name "$name" --hostname "$name" --privileged --cgroupns=private \
    --tmpfs /run --tmpfs /run/lock -v /var/www -v /var/lib/mysql -v /var/lib/awxops "$name" >/dev/null
srv() { docker exec -e LC_ALL=C.UTF-8 "$name" "$@"; }

for _ in $(seq 60); do
    state=$(srv systemctl is-system-running 2>/dev/null || true)
    [[ $state == running || $state == degraded ]] && break
    sleep 1
done
echo "$image booted: $state"
docker cp "$binary" "$name:/usr/local/bin/awxops"
docker cp "$here/.." "$name:/root/e2e"
srv chmod 755 /usr/local/bin/awxops

# awxops sizes everything by the RAM of the server, so make it one with 1 GB
srv bash /root/e2e/container/small-server.sh
if ! srv awxops stack install --yes; then
    srv journalctl -n 100 --no-pager
    exit 1
fi

failed=0
for test in "$@"; do
    echo "::group::$test"
    # shellcheck disable=SC2086 # a script and its arguments
    # With `pipefail`, the test decides and not `tee`
    if srv bash -c "cd /root/e2e && ./$test" | tee /tmp/e2e-output; then result=passed; else result=FAILED; failed=1; fi
    echo "::endgroup::"
    echo "$image $test: $result" | tee -a "$summary"
    grep "^SKIP" /tmp/e2e-output >>"$summary" || true
done
if [[ $failed == 1 ]]; then
    srv systemctl --failed --no-pager || true
    srv journalctl -p warning -n 60 --no-pager || true
fi
exit $failed
