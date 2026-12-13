#!/bin/bash
# Lancia mvn con gli argomenti dati e lo ripete solo se il fallimento e' un download rifiutato da Maven Central
# (HTTP 429 / "Could not transfer artifact"). Gli errori veri (compilazione, test) escono subito, senza ripetere la build.
# Ogni tentativo riparte dal repository locale ~/.m2, che contiene gia' quanto scaricato prima: i tentativi convergono.
# Variabili: MVN_CMD (comando, default mvn; es. ./mvnw), MVN_RETRY_MAX (tentativi totali, default 4), MVN_RETRY_WAIT (secondi, moltiplicati per il numero del tentativo).
set -u

mvn_cmd=${MVN_CMD:-mvn}
max=${MVN_RETRY_MAX:-4}
wait_s=${MVN_RETRY_WAIT:-30}
log=$(mktemp)
trap 'rm -f "$log"' EXIT

attempt=1
while true; do
  "$mvn_cmd" "$@" 2>&1 | tee "$log"
  rc=${PIPESTATUS[0]}
  [ "$rc" -eq 0 ] && exit 0
  if ! grep -qE "status code: 429|Too Many Requests|Could not transfer artifact" "$log"; then exit "$rc"; fi
  if [ "$attempt" -ge "$max" ]; then
    echo "mvn-retry: download rifiutato anche al tentativo $attempt di $max, rinuncio" >&2
    exit "$rc"
  fi
  delay=$((wait_s * attempt))
  echo "mvn-retry: download rifiutato (tentativo $attempt di $max), riprovo tra ${delay}s" >&2
  sleep "$delay"
  attempt=$((attempt + 1))
done
