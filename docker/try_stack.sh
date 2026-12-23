#!/usr/bin/env bash
# Brings the whole stack up from this checkout, on top of the last release's, and checks
# that it works and that its services are as apart as docs/architecture.md says. images.yml
# runs it before anything is published, as the tests have no Docker. It has a project name,
# port and network of its own and reads no .env, so it leaves a stack that runs on the same
# machine alone; what it made is gone at the end.
set -euo pipefail
cd "$(dirname "$0")/.."

export POSTGRES_PASSWORD SCENTRY_ADMIN_PASSWORD
POSTGRES_PASSWORD=$(openssl rand -hex 24)
SCENTRY_ADMIN_PASSWORD=$(openssl rand -hex 24)
export SCENTRY_PORT=18080 SCENTRY_EGRESS_SUBNET=172.30.254.0/28 SCENTRY_EGRESS_IP=172.30.254.2

old=$(mktemp)
compose() { docker compose -p scentry-try --project-directory . --env-file /dev/null "$@"; }
new() { compose -f compose.yaml -f compose.build.yaml "$@"; }
portal() { curl -fsS -m 20 -u "admin:$SCENTRY_ADMIN_PASSWORD" "$@"; }
sql() { new exec -T db psql -U scentry -d scentry -Atc "$1"; }
fail() { echo "PROBLEM: $1"; exit 1; }
# Not `up --wait`: some versions of Compose refuse it for a service without a healthcheck.
answers() {
  for _ in $(seq 100); do
    if curl -fsS -m 5 -o /dev/null "http://127.0.0.1:$SCENTRY_PORT/healthz" 2>/dev/null; then
      return
    fi
    sleep 3
  done
  fail "the portal doesn't answer"
}
finish() {
  code=$?
  if [ "$code" != 0 ]; then new ps -a || true; new logs --no-color --tail 60 || true; fi
  new down -v --remove-orphans --timeout 5 || true
  rm -f "$old"
  exit "$code"
}
trap finish EXIT

release=$(git describe --tags --abbrev=0 --match 'v*' HEAD^)
echo "== $release, with a repository in it"
git show "$release:compose.yaml" > "$old"
SCENTRY_VERSION=${release#v} compose -f "$old" up -d
answers
portal -o /dev/null -d profile=owned -d source=https://github.com/octocat/Hello-World.git \
  "http://127.0.0.1:$SCENTRY_PORT/targets"

echo "== This version, on the same database"
new build --quiet
new up -d --remove-orphans
answers
page=$(portal "http://127.0.0.1:$SCENTRY_PORT/code" "http://127.0.0.1:$SCENTRY_PORT/repos")
grep -q "Hello-World" <<<"$page" || fail "the repository added before the upgrade is gone"

echo "== Each service has its own account"
for _ in $(seq 30); do
  accounts=$(sql "SELECT DISTINCT usename FROM pg_stat_activity
                  WHERE datname = 'scentry' AND pid <> pg_backend_pid() ORDER BY 1")
  if grep -q scentry_web <<<"$accounts" && grep -q scentry_runner <<<"$accounts"; then break; fi
  sleep 2
done
echo "$accounts"
grep -q scentry_web <<<"$accounts" || fail "the portal isn't connected as scentry_web"
grep -q scentry_runner <<<"$accounts" || fail "the runner isn't connected as scentry_runner"
if grep -qx scentry <<<"$accounts"; then fail "a service uses the owner's account"; fi
for service in web runner hass-sync notify ai; do
  settings=$(new exec -T "$service" printenv)
  if grep -q "$POSTGRES_PASSWORD" <<<"$settings"; then
    fail "$service has the owner's password"
  fi
done

echo "== The runner is kept apart"
said=$(new exec -T runner python -c '
import psycopg
url = open("/account/database_url").read().strip().replace("+psycopg", "")
psycopg.connect(url, connect_timeout=10)' 2>&1) && fail "a scanner could open a connection"
grep -q "too many connections" <<<"$said" || fail "unexpected: $said"
web=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' \
  "$(new ps -q web)")
for address in web $web; do
  if new exec -T runner python -c '
import socket, sys
socket.create_connection((sys.argv[1], 8080), 3)' "$address" 2>/dev/null; then
    fail "the runner reaches the portal at $address"
  fi
done

echo "== It scans"
portal -o /dev/null -X POST "http://127.0.0.1:$SCENTRY_PORT/targets/1/scan"
for _ in $(seq 100); do
  waiting=$(sql "SELECT count(*) FROM scans WHERE status IN ('queued', 'running')")
  if [ "$waiting" = 0 ]; then break; fi
  sleep 3
done
last=$(sql "SELECT status || ' ' || coalesce(error, scanner_runs::text) FROM scans
            ORDER BY id DESC LIMIT 1")
echo "$last"
[[ $last == done* ]] || fail "the scan didn't finish"
page=$(portal "http://127.0.0.1:$SCENTRY_PORT/system")
grep -q "0 scans running, 0 waiting" <<<"$page" || fail "the portal doesn't see the runner"

echo "== Nothing stopped"
stopped=$(comm -23 <(new config --services | sort) <(new ps --services --status running | sort))
[ -z "$stopped" ] || fail "not running: $stopped"
again=$(new ps -q | xargs docker inspect -f '{{.Name}} {{.RestartCount}}' | grep -v ' 0$' || true)
[ -z "$again" ] || fail "started again: $again"
echo "The stack works."
