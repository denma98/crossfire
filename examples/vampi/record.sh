#!/usr/bin/env bash
# Records one browsing session per user against a LOCAL VAmPI instance
# (https://github.com/erev0s/VAmPI), through `crossfire record`.
#
#   docker run -d --name crossfire-vampi -p 127.0.0.1:5000:5000 -e vulnerable=1 erev0s/vampi
#   curl http://127.0.0.1:5000/createdb
#   bash examples/vampi/record.sh            # writes examples/vampi/{alice,bob}.har
#   crossfire scan --config examples/vampi/crossfire.json
set -euo pipefail
VAMPI=${VAMPI:-http://127.0.0.1:5000}
CF=${CF:-./bin/crossfire}
[[ -x "$CF" ]] || CF=./bin/crossfire.exe
DIR=$(cd "$(dirname "$0")" && pwd)
PORT=8091

json() { sed -n "s/.*\"$1\": *\"\([^\"]*\)\".*/\1/p"; }

for user in alice bob; do
  name="cf_$user"
  pass="Cf-${user}-Passw0rd!"
  # Setup happens directly (not recorded): register, log in, create a book.
  curl -s -o /dev/null -X POST "$VAMPI/users/v1/register" -H 'Content-Type: application/json' \
    -d "{\"username\":\"$name\",\"password\":\"$pass\",\"email\":\"$name@example.com\"}"
  token=$(curl -s -X POST "$VAMPI/users/v1/login" -H 'Content-Type: application/json' \
    -d "{\"username\":\"$name\",\"password\":\"$pass\"}" | json auth_token)
  [[ -n "$token" ]] || { echo "login failed for $name" >&2; exit 1; }
  curl -s -o /dev/null -X POST "$VAMPI/books/v1" -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
    -d "{\"book_title\":\"cf-book-$user\",\"secret\":\"cf-secret-of-$user\"}"

  # The session itself is recorded through the proxy.
  "$CF" record --target "$VAMPI" --listen "127.0.0.1:$PORT" --out "$DIR/$user.har" 2>/dev/null &
  pid=$!
  sleep 1
  P="http://127.0.0.1:$PORT"
  auth=(-H "Authorization: Bearer $token")
  curl -s -o /dev/null "${auth[@]}" "$P/me"
  curl -s -o /dev/null "${auth[@]}" "$P/users/v1/$name"
  curl -s -o /dev/null "${auth[@]}" "$P/books/v1"
  curl -s -o /dev/null "${auth[@]}" "$P/books/v1/cf-book-$user"
  curl -s -o /dev/null "${auth[@]}" -X PUT "$P/users/v1/$name/email" -H 'Content-Type: application/json' \
    -d "{\"email\":\"$name@example.com\"}"
  sleep 1
  kill $pid 2>/dev/null || true
  wait $pid 2>/dev/null || true
  echo "recorded $DIR/$user.har"
done
