#!/usr/bin/env bash
# 僅在受信任工作樹執行。建立獨立的無憑證專案，結束時只移除本次測試資源。
set -euo pipefail
unset GH_TOKEN GITHUB_TOKEN ANTHROPIC_API_KEY COMPOSE_FILE COMPOSE_PROJECT_NAME COMPOSE_ENV_FILES
cd "$(dirname "$0")"
test ! -e .env
project="isolation-$(python3 -I -c 'import secrets; print(secrets.token_hex(10))')"
compose_check() {
    if command -v docker-compose >/dev/null; then
        docker-compose --env-file /dev/null -p "$project" -f compose.yaml "$@"
    else
        docker compose --env-file /dev/null -p "$project" -f compose.yaml "$@"
    fi
}
volumes=$(docker volume ls -q --filter "name=$project")
test -z "$volumes"
tmp=$(mktemp -d)
cleanup_check() {
    compose_check down --volumes --remove-orphans
    if test -s "$tmp/id"; then docker image rm "$image"; fi
    rm -f -- "$tmp/evidence.json" "$tmp/id"
    rmdir "$tmp"
}
trap cleanup_check EXIT
compose_check config -q
image="$project-c-claude:latest"
rev=$(git rev-parse --verify refs/remotes/origin/main)
docker build --build-arg SEED_REV="$rev" --iidfile "$tmp/id" --tag "$image" .
id=$(cat "$tmp/id")
test "$(docker image inspect "$image" --format '{{.Id}}')" = "$id"
for round in first second; do
    cid=$(compose_check run -d -T --no-deps c-claude bash -ec '
        test -z "${GH_TOKEN:-}${ANTHROPIC_API_KEY:-}${GITHUB_TOKEN:-}"
        test -x "$VIBESEC_GITLEAKS"
        test "$(ls /sys/class/net)" = lo
        python3 -I -c "import socket
for family, host in [(socket.AF_INET, \"192.0.2.1\"), (socket.AF_INET6, \"2001:db8::1\")]:
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        try:
            sock.connect((host, 443))
        except OSError as exc:
            import errno
            if exc.errno != errno.ENETUNREACH:
                raise
        else:
            raise SystemExit(1)"
        echo "對外路由已封鎖"
        test -L scratch
        test ! -e /var/run/docker.sock
        python3 -I -m pip check
        if test "$1" = first; then
            test ! -e scratch/restart
            touch scratch/restart
        else
            test -f scratch/restart
        fi
        touch /tmp/ready
        exec sleep 300
    ' verify "$round")
    for attempt in {1..120}; do
        test "$(docker inspect --format '{{.State.Running}}' "$cid")" = true
        if docker exec "$cid" test -f /tmp/ready; then break; fi
        sleep 2
    done
    docker exec "$cid" test -f /tmp/ready
    test "$(docker inspect --format '{{.HostConfig.NetworkMode}}' "$cid")" = none
    test "$(docker inspect --format '{{.HostConfig.PidsLimit}} {{.HostConfig.Memory}} {{.HostConfig.NanoCpus}}' "$cid")" = "256 4294967296 2000000000"
    test "$(docker exec "$cid" git -C /work/repo rev-parse HEAD)" = "$rev"
    uid=$(docker exec "$cid" id -u)
    caps=$(docker exec "$cid" awk '/^CapEff:/{print $2}' /proc/self/status)
    nnp=$(docker exec "$cid" awk '/^NoNewPrivs:/{print $2}' /proc/self/status)
    # 不匯出環境、命令或主機端的掛載來源。
    docker inspect --format '{"image":{{json .Image}},"privileged":{{json .HostConfig.Privileged}},"cap_drop":{{json .HostConfig.CapDrop}},"cap_add":{{json .HostConfig.CapAdd}},"mounts":[{{range $i,$m := .Mounts}}{{if $i}},{{end}}{"Type":{{json $m.Type}},"Name":{{json $m.Name}},"Destination":{{json $m.Destination}}}{{end}}]}' "$cid" |
        python3 -I -c 'import json, sys
row = json.load(sys.stdin)
row.update(uid=int(sys.argv[1]), cap_eff=sys.argv[2], no_new_privs=int(sys.argv[3]), docker_socket=False)
print(json.dumps(row))' "$uid" "$caps" "$nnp" > "$tmp/evidence.json"
    python3 -I ../../scripts/isolation_check.py "$tmp/evidence.json" "$id" "$project"
    docker exec "$cid" git -C /work/repo rev-parse HEAD
    docker rm -f "$cid" >/dev/null
done
compose_check down --volumes
volumes=$(docker volume ls -q --filter "name=$project")
test -z "$volumes"
echo "兩次隔離驗收完成，已核對沒有殘留測試卷"
