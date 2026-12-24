#!/bin/bash
# Создаёт открытый репозиторий на GitHub, включает обязательную проверку
# и открывает два запроса на слияние: уязвимый и исправленный.
# Использование: bash publish.sh [имя-репозитория]
set -euo pipefail
cd "$(dirname "$0")"
NAME="${1:-owasp-go-php}"
stop() { echo; echo "ОСТАНОВЛЕНО: $1"; exit 1; }

command -v git >/dev/null || stop "не найден git. Выполните: xcode-select --install"
command -v gh >/dev/null || stop "не найдена программа gh. Выполните: brew install gh"
gh auth status >/dev/null 2>&1 || stop "вы не вошли в GitHub. Выполните: gh auth login -s workflow"
[[ "$NAME" =~ ^[A-Za-z0-9._-]+$ ]] || stop "в имени репозитория можно только латинские буквы, цифры, точку, дефис и подчёркивание"
OWNER="$(gh api user --jq .login)"
REPO="$OWNER/$NAME"
[ -d .git ] && stop "папка уже опубликована. Чтобы начать заново, удалите в ней папку .git и выберите другое имя"
if gh repo view "$REPO" >/dev/null 2>&1; then stop "репозиторий $REPO уже есть. Укажите другое имя: bash publish.sh другое-имя"; fi

echo "Будет создан ОТКРЫТЫЙ репозиторий https://github.com/$REPO"
echo "Его код, включая комплекс из tools/codeguard, увидят все."
read -r -p "Продолжить? Введите да: " ANSWER
case "$ANSWER" in да|Да|ДА|yes|y) ;; *) stop "ничего не создано" ;; esac

git init -q -b main
# почта в коммитах скрыта, если вы не настроили git сами
git config user.name >/dev/null || git config user.name "$OWNER"
git config user.email >/dev/null || git config user.email "$(gh api user --jq '"\(.id)+\(.login)@users.noreply.github.com"')"
git config credential.helper ""
git config --add credential.helper '!gh auth git-credential'
git add . && git commit -qm "Магазин и комплекс проверки кода"

echo "1/4 Создаю репозиторий"
gh repo create "$REPO" --public --source . --remote origin >/dev/null
git push -q -u origin main || stop "код не отправлен. Если выше сказано про workflow, выполните: gh auth refresh -s workflow, затем git push -u origin main"

echo "2/4 Включаю обязательную проверку перед слиянием"
gh api -X PUT "repos/$REPO/branches/main/protection" --input - >/dev/null <<'J'
{"required_status_checks":{"strict":false,"contexts":["codeguard"]},"enforce_admins":true,"required_pull_request_reviews":null,"restrictions":null}
J

branch() { # ветка, файл, сообщение, описание
  git checkout -q -b "$1" main
  cp "$2" shop/go/search.go
  git add shop/go/search.go && git commit -qm "$3"
  git push -q -u origin "$1"
  gh pr create --repo "$REPO" --base main --head "$1" --title "$3" --body "$4"
  git checkout -q main
}
echo "3/4 Открываю запрос с уязвимостью"
branch poisk-uyazvimyi .demo/search_bad.go.txt "Поиск товаров (уязвимый)" "SQL-инъекция и XSS. Проверка должна заблокировать слияние."
echo "4/4 Открываю исправленный запрос"
branch poisk-ispravlennyi .demo/search_good.go.txt "Поиск товаров (исправленный)" "Параметры в SQL и экранирование вывода. Проверка должна пройти."

echo
echo "Готово. Через 1–2 минуты посмотрите результат: https://github.com/$REPO/pulls"
