#!/usr/bin/env bash
# dausos-server: Builds dist/dausos-server-<version>-linux-<arch>
# from ./runner with cgo. Linux only.
# Usage: scripts/build.sh [version]   (the release passes the tag)
set -euo pipefail

version="${1:-dev}"
goos="$(go env GOHOSTOS)"
goarch="${TARGET_GOARCH:-$(go env GOHOSTARCH)}"

if [ "$goos" != linux ]; then
  echo "the server builds on Linux only; this runner is $goos" >&2
  exit 1
fi

if [ -n "${TARGET_GOOS:-}" ] && [ "$TARGET_GOOS" != linux ]; then
  echo "target OS is $TARGET_GOOS; the server builds on Linux only" >&2
  exit 1
fi

if [ "$goarch" != "$(go env GOHOSTARCH)" ]; then
  echo "target CPU is $goarch, but this runner is $(go env GOHOSTARCH): cgo needs a native runner" >&2
  exit 1
fi

mkdir -p dist
out="dist/dausos-server-${version}-linux-${goarch}"
CGO_ENABLED=1 GOOS=linux GOARCH="$goarch" go build -trimpath -ldflags "-s -w" -o "$out" ./runner
echo "built $out"
