#!/bin/sh
# Usage : github-release.sh TAG FICHIER
# Envoie main et le tag sur GitHub, puis crée la release avec le fichier.
# Variables : GH_TOKEN, GH_REPOSITORY.
set -eu
TAG="$1"
FILE="$2"
NAME="$(basename "$FILE")"
API="${GH_API:-https://api.github.com}/repos/$GH_REPOSITORY"
REMOTE="${GH_REMOTE:-https://github.com/$GH_REPOSITORY.git}"
[ -n "${GH_TOKEN:-}" ] || { echo "Secret GH_TOKEN requis." >&2; exit 1; }

# Le jeton passe par des fichiers privés, pas par la ligne de commande
umask 077
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
printf 'header = "Authorization: Bearer %s"\n' "$GH_TOKEN" > "$TMP/curl"
printf '#!/bin/sh\ncase "$1" in Username*) echo x-access-token ;; *) echo "$GH_TOKEN" ;; esac\n' > "$TMP/askpass"
chmod 700 "$TMP/askpass"
export GH_TOKEN GIT_ASKPASS="$TMP/askpass" GIT_TERMINAL_PROMPT=0

api() { curl -sS --fail-with-body -K "$TMP/curl" -H 'Accept: application/vnd.github+json' "$@"; }

# Sans --force : GitHub refuse si son main contient des commits absents d'ici.
# main d'abord, pour ne pas laisser un tag seul en cas de refus.
git -c credential.helper= push "$REMOTE" "$TAG^{commit}:refs/heads/main"
git -c credential.helper= push "$REMOTE" "refs/tags/$TAG"

STATUS="$(curl -sS -K "$TMP/curl" -o "$TMP/release" -w '%{http_code}' "$API/releases/tags/$TAG")"
case "$STATUS" in
  200) echo "La release $TAG existe déjà : le fichier est remplacé." ;;
  404)
    git for-each-ref "refs/tags/$TAG" --format='%(objecttype)' | grep -q '^tag$' &&
      git tag -l --format='%(contents:subject)%0a%0a%(contents:body)' "$TAG" > "$TMP/notes" || : > "$TMP/notes"
    jq -n --arg tag "$TAG" --rawfile notes "$TMP/notes" \
      '{tag_name: $tag, name: $tag, body: $notes, generate_release_notes: true}' |
      api --data-binary @- "$API/releases" > "$TMP/release"
    ;;
  *) echo "GitHub a répondu $STATUS :" >&2; cat "$TMP/release" >&2; exit 1 ;;
esac

OLD="$(jq -r --arg name "$NAME" '.assets[]? | select(.name == $name) | .id' "$TMP/release")"
[ -z "$OLD" ] || api -X DELETE "$API/releases/assets/$OLD"
UPLOAD="$(jq -r '.upload_url | sub("\\{.*"; "")' "$TMP/release")"
api -H 'Content-Type: application/octet-stream' --data-binary "@$FILE" "$UPLOAD?name=$NAME" | jq -r '.browser_download_url'
