#!/usr/bin/env bash
# Use the artifact, not the environment or the checkout, as the source of
# its revision. Fail closed to unknown when the expected response is absent.
set -u
export LC_ALL=C
response="$(timeout 5s "$1" build-info 2>/dev/null)" || response=''
pattern='^\{"command":"build-info","ok":true,"result":\{"commit":"([[:xdigit:]]{40}|[[:xdigit:]]{64})","dirty":(true|false|null),"source_ref":(null|"([^"\\[:cntrl:]]|\\["\\])*"),"version":"[A-Za-z0-9.+-]+"\},"schema_version":1\}$'
legacy_pattern='^\{"command":"build-info","ok":true,"result":\{"commit":"([[:xdigit:]]{40}|[[:xdigit:]]{64})","dirty":(true|false|null),"version":"[A-Za-z0-9.+-]+"\},"schema_version":1\}$'
if [[ "$response" =~ $pattern ]]; then
  commit="${BASH_REMATCH[1]}"
  dirty="${BASH_REMATCH[2]}"
  ref="${BASH_REMATCH[3]}"
  if [ "$ref" = null ] || [ "$ref" = '""' ]; then ref='"unknown"'; fi
  if [ "${#ref}" -gt 514 ]; then ref='"unknown"'; fi
  printf '%s\n%s\n%s\n' "$commit" "$dirty" "$ref"
elif [[ "$response" =~ $legacy_pattern ]]; then
  printf '%s\n%s\n%s\n' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" '"unknown"'
else
  printf '%s\n%s\n%s\n' unknown null '"unknown"'
fi
