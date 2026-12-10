#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
rm -rf dist
mkdir dist
export CGO_ENABLED=0 GOARM64=v8.0 GORISCV64=rva20u64
unset GOAMD64 GOARM

build() {
  local name="git-credential-r2ware-$GOOS-$1"
  if [[ $GOOS == windows ]]; then name+=.exe; fi
  go build -trimpath -ldflags='-s -w' -o "dist/$name" .
}
for os in linux windows darwin; do
  export GOOS=$os
  for v in v1 v2 v3; do
    cpu=amd64
    if [[ $v != v1 ]]; then cpu+=-$v; fi
    GOARCH=amd64 GOAMD64=$v build "$cpu"
  done
  GOARCH=arm64 build arm64
done
export GOOS=linux
for v in 5 6 7; do GOARCH=arm GOARM=$v build "armv$v"; done
GOARCH=riscv64 build riscv64
(cd dist && shasum -a 256 git-credential-r2ware-* > checksums.txt)
GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" go run ./scripts/verify-release dist
