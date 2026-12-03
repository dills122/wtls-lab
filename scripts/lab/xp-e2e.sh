#!/bin/sh
# Run from macOS with Docker Desktop and, for the visible lane, UTM.
set -eu
umask 077

tools_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
qemu_image=${XP_QEMU_IMAGE:-wtls-xp-capture:local}
rust_image=${XP_RUST_IMAGE:-rust:1.91-trixie}
utmctl=${XP_UTMCTL:-/Applications/UTM.app/Contents/MacOS/utmctl}

usage() {
    cat >&2 <<'USAGE'
Usage:
  sh scripts/lab/xp-e2e.sh qemu-start RUN_DIR BASE_QCOW2 INSTALLER_DIR
  sh scripts/lab/xp-e2e.sh qemu-gateway RUN_DIR blackberry|winwap LINUX_BINARY
  sh scripts/lab/xp-e2e.sh qemu-monitor RUN_DIR status|screen|key|type|click [ARGS...]
  sh scripts/lab/xp-e2e.sh qemu-stop RUN_DIR
  sh scripts/lab/xp-e2e.sh utm-start UUID
  sh scripts/lab/xp-e2e.sh utm-stop UUID
USAGE
    exit 2
}

absolute_file() {
    directory=$(CDPATH='' cd -- "$(dirname -- "$1")" && pwd -P) || return 1
    printf '%s/%s\n' "$directory" "$(basename -- "$1")"
}

qemu_name() {
    name=$(cat "$1/container-name")
    case "$name" in
        ''|*[!a-zA-Z0-9._-]*) usage ;;
        wtls-xp-*) ;;
        *) usage ;;
    esac
    isolation=$(docker inspect --format '{{.HostConfig.NetworkMode}} {{index .Config.Labels "org.wtls-lab.xp"}}' "$name") || return 1
    if [ "$isolation" != "none e2e" ]; then
        printf 'QEMU lab container must be owned and isolated\n' >&2
        return 1
    fi
    printf '%s\n' "$name"
}

command=${1:-}
[ "$#" -gt 0 ] || usage
shift

case "$command" in
    qemu-start)
        [ "$#" -eq 3 ] || usage
        base=$(absolute_file "$2")
        installers=$(CDPATH='' cd -- "$3" && pwd -P)
        [ -f "$base" ] || usage
        mkdir -- "$1"
        run=$(CDPATH='' cd -- "$1" && pwd -P)
        name="wtls-xp-$(uuidgen | tr '[:upper:]' '[:lower:]')"
        printf '%s\n' "$name" > "$run/container-name"
        docker run --detach --pull=never --name "$name" --network none \
            --label org.wtls-lab.xp=e2e \
            --mount "type=bind,source=$base,target=/guest/guest.qcow2,readonly" \
            --mount "type=bind,source=$run,target=/scratch" \
            --mount "type=bind,source=$installers,target=/installer,readonly" \
            --mount "type=bind,source=$tools_dir,target=/lab,readonly" \
            --entrypoint /bin/sh "$qemu_image" /lab/xp-qemu-boot.sh
        ;;
    qemu-gateway)
        [ "$#" -eq 3 ] || usage
        name=$(qemu_name "$1")
        binary=$(absolute_file "$3")
        [ -x "$binary" ] || usage
        case "$2" in
            blackberry) set -- ;;
            winwap) set -- --legacy-winwap --probe-session-cache ;;
            *) usage ;;
        esac
        exec docker run --rm --pull=never --interactive --name "$name-gateway" \
            --label org.wtls-lab.xp=e2e-gateway \
            --network "container:$name" \
            --mount "type=bind,source=$binary,target=/gateway,readonly" \
            --entrypoint /gateway "$rust_image" "$@"
        ;;
    qemu-monitor)
        [ "$#" -ge 2 ] || usage
        name=$(qemu_name "$1")
        shift
        exec docker exec "$name" python3 /lab/xp-qmp.py "$@"
        ;;
    qemu-stop)
        [ "$#" -eq 1 ] || usage
        name=$(qemu_name "$1")
        gateway=$(docker ps --filter "name=^/${name}-gateway$" \
            --filter label=org.wtls-lab.xp=e2e-gateway --format '{{.Names}}')
        if [ -n "$gateway" ]; then
            docker stop --time 3 "$gateway" >/dev/null
        fi
        if [ "$(docker inspect --format '{{.State.Running}}' "$name")" = true ]; then
            docker exec "$name" python3 /lab/xp-qmp.py shutdown
            attempt=0
            while [ "$(docker inspect --format '{{.State.Running}}' "$name")" = true ]; do
                attempt=$((attempt + 1))
                if [ "$attempt" -ge 30 ]; then
                    printf 'Guest still running after shutdown request. Inspect the guest before stopping it.\n' >&2
                    exit 1
                fi
                    sleep 1
                done
        fi
        ;;
    utm-start)
        [ "$#" -eq 1 ] || usage
        [ "$("$utmctl" status "$1")" = stopped ] || { printf 'UTM guest must be stopped\n' >&2; exit 1; }
        exec "$utmctl" start "$1" --disposable
        ;;
    utm-stop)
        [ "$#" -eq 1 ] || usage
        exec "$utmctl" stop "$1" --request
        ;;
    *) usage ;;
esac
