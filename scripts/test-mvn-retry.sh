#!/bin/bash
# Test di mvn-retry.sh con un mvn finto: ritenta solo i fallimenti di download (429), non gli errori veri.
# Uso: scripts/test-mvn-retry.sh
set -u

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fails=0

# mvn finto: fallisce con il messaggio $FAKE_MESSAGE per le prime $FAKE_FAILURES chiamate, poi riesce
cat > "$work/mvn" <<'M'
#!/bin/bash
n=$(cat "$FAKE_COUNT" 2>/dev/null || echo 0); n=$((n+1)); echo "$n" > "$FAKE_COUNT"
if [ "$n" -le "$FAKE_FAILURES" ]; then echo "$FAKE_MESSAGE"; exit 1; fi
echo "BUILD SUCCESS"; exit 0
M
chmod +x "$work/mvn"

# $1 nome, $2 messaggio di errore, $3 fallimenti, $4 exit atteso, $5 chiamate attese
check() {
  echo 0 > "$work/count"
  PATH="$work:$PATH" FAKE_COUNT="$work/count" FAKE_MESSAGE="$2" FAKE_FAILURES="$3" \
    MVN_RETRY_MAX=3 MVN_RETRY_WAIT=0 "$here/mvn-retry.sh" -B verify > "$work/out" 2>&1
  rc=$?; calls=$(cat "$work/count")
  if [ "$rc" -eq "$4" ] && [ "$calls" -eq "$5" ]; then echo "OK   $1"; else echo "FAIL $1: exit $rc (atteso $4), chiamate $calls (attese $5)"; fails=$((fails+1)); fi
}

check "given_429_twice_when_run_then_retried_until_success" "Could not transfer artifact x: status code: 429, reason phrase: Too Many Requests" 2 0 3
check "given_429_always_when_run_then_gives_up_after_max_attempts" "Could not transfer artifact x: status code: 429, reason phrase: Too Many Requests" 99 1 3
check "given_test_failure_when_run_then_not_retried" "[ERROR] Tests run: 3, Failures: 1" 1 1 1
check "given_success_when_run_then_single_call" "-" 0 0 1

# MVN_CMD sceglie il comando al posto di mvn (es. ./mvnw): il PATH non contiene alcun mvn
echo 0 > "$work/count"
mkdir "$work/bin" && cp "$work/mvn" "$work/bin/custom-mvn"
PATH="/usr/bin:/bin" MVN_CMD="$work/bin/custom-mvn" FAKE_COUNT="$work/count" FAKE_MESSAGE="status code: 429" FAKE_FAILURES=1 \
  MVN_RETRY_MAX=3 MVN_RETRY_WAIT=0 "$here/mvn-retry.sh" -B verify > "$work/out" 2>&1
rc=$?; calls=$(cat "$work/count")
if [ "$rc" -eq 0 ] && [ "$calls" -eq 2 ]; then echo "OK   given_mvn_cmd_when_run_then_uses_it_and_retries"; else echo "FAIL given_mvn_cmd_when_run_then_uses_it_and_retries: exit $rc, chiamate $calls"; fails=$((fails+1)); fi

[ "$fails" -eq 0 ]
