#!/usr/bin/env bash
# Run security-check.sh (HTML mode) and send the result with the Resend API
. /etc/security-report.env || exit 1
HOST=$(hostname)

# stderr is not mixed into the HTML; cron writes it to the log
OUT=$(/usr/local/sbin/security-check.sh --quiet --html); RC=$?
SUMMARY=$(echo "$OUT" | grep '^<!-- Summary:' | sed 's/^<!-- Summary: //; s/ -->$//')
[ $RC -eq 0 ] && TAG="OK" || TAG="ACTION NEEDED"

SUBJECT="[$HOST] security check - $TAG - $SUMMARY"
# Plain-text fallback for clients that do not show HTML
TEXT=$(printf 'Host: %s\nDate: %s\n%s\nThis report is in HTML. Open it in an HTML-capable mail client.\n' "$HOST" "$(date -u '+%Y-%m-%d %H:%M UTC')" "$SUMMARY")

PAYLOAD=$(jq -n --arg from "$MAIL_FROM" --arg to "$MAIL_TO" \
                --arg subject "$SUBJECT" --arg html "$OUT" --arg text "$TEXT" \
                '{from:$from, to:[$to], subject:$subject, html:$html, text:$text}')

RESP=$(mktemp)
HTTP=$(curl -sS -o "$RESP" -w '%{http_code}' "${RESEND_API_URL:-https://api.resend.com/emails}" \
        -K <(printf 'header = "Authorization: Bearer %s"\n' "$RESEND_API_KEY") \
        -H 'Content-Type: application/json' \
        -d "$PAYLOAD")

if [[ "$HTTP" == 2* ]]; then
  echo "$(date -u +%FT%TZ) mail sent (HTTP $HTTP)"
else
  echo "$(date -u +%FT%TZ) mail FAILED (HTTP $HTTP): $(cat "$RESP")" >&2
  rm -f "$RESP"; exit 1
fi
rm -f "$RESP"



