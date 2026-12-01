#!/usr/bin/env bash
# Builds the rule fixtures and the benign programs, and records the facts
# unstrip reads from each in facts/<build>.json.gz. The tests read only the
# recorded facts, so they need neither Go nor the binaries.
#
# Needs go and garble on PATH, and unstrip built (cargo build --release).
# Run from anywhere: ./rules/tests/build.sh [build...]
# With build names, records only those.

set -euo pipefail

cd "$(dirname "$0")"

GO=${GO:-go}
GARBLE=${GARBLE:-garble}
UNSTRIP=${UNSTRIP:-../../target/release/unstrip}
# The release the facts were recorded with; garble v0.18 needs Go 1.27.
export GOTOOLCHAIN=${GOTOOLCHAIN:-go1.27.1}
# A fixed seed, so a garbled build hashes the same names every time.
SEED=cnVsZXNmaXg=

# build name, source directory, GOOS, GOARCH, compiler (go or garble).
BUILDS="
stdlib-linux-amd64            fixtures/stdlib       linux   amd64 go
stdlib-linux-amd64-garble     fixtures/stdlib       linux   amd64 garble
datapaths-linux-amd64         fixtures/datapaths    linux   amd64 go
datapaths-linux-amd64-garble  fixtures/datapaths    linux   amd64 garble
websocket-linux-amd64         fixtures/websocket    linux   amd64 go
grpc-linux-amd64              fixtures/grpc         linux   amd64 go
aws-linux-amd64               fixtures/aws          linux   amd64 go
gcp-linux-amd64               fixtures/gcp          linux   amd64 go
azure-linux-amd64             fixtures/azure        linux   amd64 go
k8s-linux-amd64               fixtures/k8s          linux   amd64 go
sqlite-linux-amd64            fixtures/sqlite       linux   amd64 go
dbclients-linux-amd64         fixtures/dbclients    linux   amd64 go
dbclients-linux-amd64-garble  fixtures/dbclients    linux   amd64 garble
containers-linux-amd64        fixtures/containers   linux   amd64 go
yamltui-linux-amd64           fixtures/yamltui      linux   amd64 go
ssh-linux-amd64               fixtures/ssh          linux   amd64 go
ssh-linux-amd64-garble        fixtures/ssh          linux   amd64 garble
rawsock-linux-amd64           fixtures/rawsock      linux   amd64 go
rawsock-linux-amd64-garble    fixtures/rawsock      linux   amd64 garble
gopsutil-linux-amd64          fixtures/gopsutil     linux   amd64 go
machineid-linux-amd64         fixtures/machineid    linux   amd64 go
wazero-linux-amd64            fixtures/wazero       linux   amd64 go
quic-linux-amd64              fixtures/quic         linux   amd64 go
ton-linux-amd64               fixtures/ton          linux   amd64 go
socks-linux-amd64             fixtures/socks        linux   amd64 go
pty-linux-amd64               fixtures/pty          linux   amd64 go
utls-linux-amd64              fixtures/utls         linux   amd64 go
screenshot-windows-amd64      fixtures/screenshot   windows amd64 go
wmi-windows-amd64             fixtures/wmi          windows amd64 go
wmi-windows-amd64-garble      fixtures/wmi          windows amd64 garble
taskmaster-windows-amd64      fixtures/taskmaster   windows amd64 go
clipboard-windows-amd64       fixtures/clipboard    windows amd64 go
clr-windows-amd64             fixtures/clr          windows amd64 go
bananaphone-windows-amd64     fixtures/bananaphone  windows amd64 go
winapi-windows-amd64          fixtures/winapi       windows amd64 go
benign-hello-linux-amd64      benign/hello          linux   amd64 go
benign-hello-windows-amd64    benign/hello          windows amd64 go
benign-hello-darwin-arm64     benign/hello          darwin  arm64 go
benign-httpget-linux-amd64    benign/httpget        linux   amd64 go
benign-httpget-windows-amd64  benign/httpget        windows amd64 go
benign-httpserve-linux-amd64  benign/httpserve      linux   amd64 go
benign-httpserve-linux-amd64-garble benign/httpserve linux  amd64 garble
benign-cobracli-linux-amd64   benign/cobracli       linux   amd64 go
benign-cobracli-windows-amd64 benign/cobracli       windows amd64 go
benign-configtool-linux-amd64 benign/configtool     linux   amd64 go
"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p facts

echo "$("$GO" version), $("$GARBLE" version 2>/dev/null | head -1)"
while read -r name dir goos goarch compiler; do
    [ -z "$name" ] && continue
    if [ $# -gt 0 ] && ! printf '%s\n' "$@" | grep -qx "$name"; then
        continue
    fi
    bin="$work/$name"
    echo "building $name"
    case "$compiler" in
        go) (cd "$dir" && CGO_ENABLED=0 GOOS=$goos GOARCH=$goarch \
                "$GO" build -trimpath -buildvcs=false -ldflags='-s -w' -o "$bin" .) ;;
        garble) (cd "$dir" && CGO_ENABLED=0 GOOS=$goos GOARCH=$goarch \
                "$GARBLE" -seed="$SEED" build -buildvcs=false -ldflags='-s -w' -o "$bin" .) ;;
    esac
    "$UNSTRIP" --facts "$bin" | gzip -9n > "facts/$name.json.gz"
done <<< "$BUILDS"

# The gofmt of the Go release on PATH, as the Go project ships it.
if [ $# -eq 0 ] || printf '%s\n' "$@" | grep -qx benign-gofmt; then
    gofmt=$("$GO" env GOROOT)/bin/gofmt
    [ -f "$gofmt.exe" ] && gofmt="$gofmt.exe"
    echo "recording benign-gofmt from $gofmt"
    "$UNSTRIP" --facts "$gofmt" | gzip -9n > facts/benign-gofmt.json.gz
fi
