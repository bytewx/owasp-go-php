#!/bin/bash
# Показывает блокировку слияния в настоящем репозитории Git, без GitLab.
cd "$(dirname "$0")" || exit 1
ROOT="$PWD"
[ -x ./codeguard ] || { echo "Сначала запустите: bash start.sh"; exit 1; }
rm -rf demo-repo && mkdir demo-repo && cd demo-repo || exit 1
git init -q -b main
git config user.name "Демонстрация"; git config user.email "demo@localhost"
cp "$ROOT"/internal/demo/testdata/shop-go-fixed/main.go .
git add . && git commit -qm "Безопасная версия магазина"
printf '#!/bin/sh\nexec "%s/codeguard" scan --data "%s/data" .\n' "$ROOT" "$ROOT" > .git/hooks/pre-merge-commit
chmod +x .git/hooks/pre-merge-commit

echo; echo "=== 1. Разработчик добавил поиск с SQL-инъекцией. Пробуем слить ветку ==="
git checkout -qb feature
cat > search.go <<'G'
package main

import "net/http"

func search(w http.ResponseWriter, r *http.Request) {
	db.Query("SELECT id FROM goods WHERE title = '" + r.FormValue("q") + "'")
}
G
git add . && git commit -qm "Поиск товаров"
git checkout -q main
if git merge --no-ff -m "Слияние feature" feature; then echo ">>> СЛИЯНИЕ ВЫПОЛНЕНО"; else echo ">>> СЛИЯНИЕ ЗАБЛОКИРОВАНО"; git merge --abort; fi

echo; echo "=== 2. Разработчик исправил запрос. Пробуем ещё раз ==="
git checkout -q feature
cat > search.go <<'G'
package main

import "net/http"

func search(w http.ResponseWriter, r *http.Request) {
	db.Query("SELECT id FROM goods WHERE title = ?", r.FormValue("q"))
}
G
git commit -qam "Параметризованный запрос"
git checkout -q main
if git merge --no-ff -m "Слияние feature" feature ; then echo ">>> СЛИЯНИЕ ВЫПОЛНЕНО"; else echo ">>> СЛИЯНИЕ ЗАБЛОКИРОВАНО"; fi
