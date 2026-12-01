#!/usr/bin/env bash
# The spaces spike, run in Docker on a laptop. See spike/README.md.
#
#   spike/run.sh build                 build featherreader:spike from this checkout
#   spike/run.sh setup <did>           make spike/work/ with fresh secrets for <did>
#   spike/run.sh round <a|b|c|d|cleanup>
#                                      start the app, wait for sign-in, run the
#                                      probes, wait for sign-out, stop the app
#   spike/run.sh results               list each round's results.md
#   spike/run.sh teardown              stop the app and delete spike/work/
#
# Bash 3.2 compatible (the macOS default): no associative arrays, no ${x,,}.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
WORK="$HERE/work"
DATA="$WORK/data"
BASE_ENV="$WORK/base.env"
DONE="$WORK/rounds.done"
IMAGE="${SPIKE_IMAGE:-featherreader:spike}"
NAME="${SPIKE_CONTAINER:-fr-spike}"
PORT="${SPIKE_PORT:-8080}"
URL="http://127.0.0.1:${PORT}"

die() { echo "spike: $*" >&2; exit 1; }
say() { echo "spike: $*"; }

need() { command -v "$1" >/dev/null 2>&1 || die "$1 is not installed"; }

pause() {
    # $1: the prompt. Reads from the terminal even when stdin is redirected.
    printf '\n%s\n  Press Enter to continue (Ctrl-C to stop) ' "$1"
    read -r _ </dev/tty
}

the_did() {
    [ -f "$BASE_ENV" ] || die "no $BASE_ENV: run 'spike/run.sh setup <did>' first"
    sed -n 's/^FEATHERREADER_ALLOWED_DIDS=//p' "$BASE_ENV"
}

stop_app() {
    if docker container inspect "$NAME" >/dev/null 2>&1; then
        docker rm -f "$NAME" >/dev/null
    fi
}

cmd_build() {
    need docker
    say "building $IMAGE from $(git -C "$REPO" rev-parse --short HEAD) (a release build: several minutes)"
    docker build -t "$IMAGE" "$REPO"
}

cmd_setup() {
    need openssl
    local did="${1:-}"
    case "$did" in
        did:plc:* | did:web:*) ;;
        *) die "usage: spike/run.sh setup <did>   (did:plc:… or did:web:…; not a handle)" ;;
    esac
    if [ -f "$BASE_ENV" ]; then
        [ "$(the_did)" = "$did" ] || die "$WORK is set up for $(the_did); run teardown first"
        say "$BASE_ENV already exists for $did; keeping its secrets"
        return
    fi
    mkdir -p "$DATA" "$WORK/logs"
    (
        umask 077
        cat >"$BASE_ENV" <<EOF
FEATHERREADER_BIND=0.0.0.0:8080
FEATHERREADER_ALLOWED_DIDS=$did
FEATHERREADER_DISABLE_SCHEDULER=1
FEATHERREADER_COOKIE_SECRET=$(openssl rand -hex 32)
FEATHERREADER_OAUTH_ENCRYPTION_KEY=$(openssl rand -hex 32)
EOF
    )
    : >"$DONE"
    say "wrote $BASE_ENV (secrets generated; never commit it)"
}

cmd_round() {
    need docker
    need curl
    local round="${1:-}" scope_file extra="" label
    case "$round" in
        a | b | c) scope_file="$HERE/rounds/$round.env" ;;
        d) scope_file="$HERE/rounds/b.env" ;;
        cleanup) scope_file="$HERE/rounds/b.env"; extra="--cleanup" ;;
        *) die "usage: spike/run.sh round <a|b|c|d|cleanup>" ;;
    esac
    local did
    did="$(the_did)"
    docker image inspect "$IMAGE" >/dev/null 2>&1 || die "no image $IMAGE: run 'spike/run.sh build' first"
    if [ "$round" = c ] && ! grep -qx b "$DONE" 2>/dev/null; then
        say "warning: round c expects the space round b creates; run round b first"
    fi

    stop_app
    say "round $round: starting $IMAGE as $NAME on $URL"
    docker run -d --name "$NAME" \
        --user "$(id -u):$(id -g)" \
        -p "127.0.0.1:${PORT}:8080" \
        --env-file "$BASE_ENV" \
        --env-file "$scope_file" \
        -e "FEATHERREADER_PUBLIC_URL=$URL" \
        -v "$DATA:/data" \
        --entrypoint /app/featherreader \
        "$IMAGE" >/dev/null

    local i=0
    until curl -fsS "$URL/health" >/dev/null 2>&1; do
        i=$((i + 1))
        if [ "$i" -ge 30 ]; then
            docker logs "$NAME" >&2 || true
            stop_app
            die "the app did not become healthy in 30 s (logs above)"
        fi
        sleep 1
    done

    local consent="approve everything asked"
    [ "$round" = d ] && consent="UNTICK the spaces permission, approve the rest"
    pause "Open $URL in a browser and sign in as the test account.
  Consent screen: $consent."

    label="$round-$(date -u +%Y%m%dT%H%M%SZ)"
    say "running the probes"
    set +e
    # shellcheck disable=SC2086 # $extra is empty or one word
    docker exec "$NAME" /app/featherreader --spaces-spike "$did" \
        --out "/data/spaces-spike/$label" $extra
    local status=$?
    set -e
    docker logs "$NAME" >"$WORK/logs/$label.log" 2>&1 || true

    pause "Sign out in the browser now (it revokes this round's session)."
    stop_app
    if [ "$status" -ne 0 ]; then
        [ "$status" -eq 2 ] && say "exit 2 means the probes could not start; 'no OAuth session' means the sign-in did not complete"
        die "the spike exited $status; app log: $WORK/logs/$label.log. Run the round again."
    fi
    echo "$round" >>"$DONE"
    say "round $round done: $DATA/spaces-spike/$label/results.md"
}

cmd_results() {
    local f found=0
    for f in "$DATA"/spaces-spike/*/results.md; do
        [ -f "$f" ] || continue
        found=1
        echo "$f"
    done
    [ "$found" -eq 1 ] || say "no results yet"
}

cmd_teardown() {
    need docker
    stop_app
    if [ -d "$WORK" ]; then
        pause "This deletes $WORK: the secrets, the session store and every capture.
  Copy the results out first if you still need them."
        rm -rf "$WORK"
    fi
    say "done. The session tokens were DPoP-bound to keys that are now deleted."
    say "You can also delete the throwaway account."
}

case "${1:-}" in
    build) cmd_build ;;
    setup) shift; cmd_setup "$@" ;;
    round) shift; cmd_round "$@" ;;
    results) cmd_results ;;
    teardown) cmd_teardown ;;
    *) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 64 ;;
esac
