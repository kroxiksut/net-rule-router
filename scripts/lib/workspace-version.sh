#!/usr/bin/env bash
# The product version: `version` in [workspace.package] of Cargo.toml, read
# without cargo so a machine with only the binaries can package them. One
# reader, so the packages and the release guard cannot disagree on it.
# Sourced, never executed.

# Prints the version from the Cargo.toml at $1; prints nothing when absent.
nrr_workspace_version() {
  awk '
    { sub(/\r$/, "") }
    /^[ \t]*\[/ {
      header = $0
      sub(/^[ \t]*/, "", header)
      sub(/[ \t]*(#.*)?$/, "", header)
      in_package = (header == "[workspace.package]")
      next
    }
    in_package && /^[ \t]*version[ \t]*=/ {
      v = $0
      sub(/^[^"]*"/, "", v)
      sub(/".*$/, "", v)
      print v
      exit
    }
  ' "$1"
}

# Prints the version $1 as dpkg and rpm order it: a tilde sorts a pre-release
# before its release. Fails, printing nothing, for a pre-release outside the
# order the Windows installers rank, so a build the package managers would
# misorder stops instead of shipping.
nrr_package_version() {
  local base="${1%%-*}" pre stage number stamp
  if [ "$base" = "$1" ]; then
    printf '%s' "$1"
    return 0
  fi
  pre="${1#*-}"
  if [[ "$pre" =~ ^dev-([0-9]{2})([0-9]{2})([0-9]{2})-([1-9][0-9]*)$ ]]; then
    (( 10#${BASH_REMATCH[1]} >= 1 && 10#${BASH_REMATCH[1]} <= 31 &&
       10#${BASH_REMATCH[2]} >= 1 && 10#${BASH_REMATCH[2]} <= 12 )) || return 1
    stamp="${BASH_REMATCH[3]}${BASH_REMATCH[2]}${BASH_REMATCH[1]}"
    printf '%s~~dev.%s.%s' "$base" "$stamp" "${BASH_REMATCH[4]}"
    return 0
  fi
  stage="${pre%%.*}"
  number="${pre#"$stage"}"
  case "$number" in
    "" | .[0-9] | .[0-9][0-9]) ;;
    *) return 1 ;;
  esac
  case "$stage" in
    # Two tildes: letter by letter `dev` would sort after `alpha`.
    dev) [ -z "$number" ] || return 1; printf '%s~~%s' "$base" "$pre" ;;
    alpha | beta | rc) printf '%s~%s' "$base" "$pre" ;;
    *) return 1 ;;
  esac
}
