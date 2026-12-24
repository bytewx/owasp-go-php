#!/bin/bash
# Сборка готовых файлов для Mac и Linux.
cd "$(dirname "$0")" && mkdir -p bin
for t in darwin/arm64/mac-arm64 darwin/amd64/mac-intel linux/amd64/linux; do
  IFS=/ read -r os arch name <<<"$t"
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w" -o "bin/codeguard-$name" .
done
