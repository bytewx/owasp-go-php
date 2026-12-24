#!/bin/bash
# Запуск комплекса. На Mac с установленным Go программа собирается из исходников,
# иначе используется готовый файл из папки bin.
cd "$(dirname "$0")" || exit 1
if command -v go >/dev/null && go version | grep -qE 'go1\.(2[5-9]|[3-9][0-9])'; then
  echo "Собираю программу из исходников..."
  go build -o codeguard . || exit 1
else
  case "$(uname -s)-$(uname -m)" in
    Darwin-arm64) f=codeguard-mac-arm64 ;;
    Darwin-x86_64) f=codeguard-mac-intel ;;
    Linux-x86_64) f=codeguard-linux ;;
    *) echo "Для этой системы установите Go 1.25+ и запустите start.sh ещё раз"; exit 1 ;;
  esac
  cp "bin/$f" codeguard && chmod +x codeguard
fi
exec ./codeguard "${@:-serve}"
