#!/usr/bin/env bash
# Run kernel route and nftables tests in a disposable network namespace.
# Requires Linux, cargo, python3, iproute2, nftables, unshare, and root or sudo access.
set -euo pipefail

if [[ ${1:-} == --inside-netns ]]; then
  # Refuse to alter routes unless unshare actually moved us away from the
  # invoking process's namespace. The namespace disappears when this exits.
  parent_netns=${2:?missing parent network namespace}
  test_binary=${3:?missing test binary}
  current_netns=$(readlink /proc/self/ns/net)
  invoking_netns=$(readlink "/proc/$PPID/ns/net")
  if [[ ! $parent_netns =~ ^net:\[[0-9]+\]$ || $current_netns == "$parent_netns" || $invoking_netns != "$parent_netns" ]]; then
    echo "Refusing to configure routes outside a new network namespace." >&2
    exit 1
  fi

  ip link set lo up
  ip link add nrrci-a type dummy
  ip link add nrrci-b type dummy
  ip link set nrrci-a up
  ip link set nrrci-b up
  ip address add 192.0.2.1/32 dev nrrci-a
  ip address add 192.0.2.2/32 dev nrrci-b
  ip route add 198.51.100.1/32 dev nrrci-a src 192.0.2.1
  ip route add table 101 198.51.100.1/32 dev nrrci-b src 192.0.2.2
  ip rule add pref 1000 uidrange 12345-12345 lookup 101

  route_device() {
    ip -j route get 198.51.100.1 uid "$1" | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["dev"])'
  }
  if [[ $(route_device 12345) != nrrci-b || $(route_device 12346) != nrrci-a ]]; then
    echo "The isolated UID routing fixture did not select the expected devices." >&2
    exit 1
  fi

  run_exact() {
    local name=$1 output
    output=$("$test_binary" --ignored --exact "$name") || { printf '%s\n' "$output" >&2; exit 1; }
    printf '%s\n' "$output"
    if ! grep -Fq 'test result: ok. 1 passed; 0 failed;' <<< "$output"; then
      echo "Expected exactly one successful isolated test: $name" >&2
      exit 1
    fi
  }
  run_lookup() {
    local name=$1 device=$2 uid=$3 index
    index=$(ip -j link show dev "$device" | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["ifindex"])')
    NRR_LOOKUP_DESTINATION=198.51.100.1 NRR_LOOKUP_UID="$uid" NRR_LOOKUP_EXPECTED_INDEX="$index" \
      run_exact "route_table::tests::$name"
  }
  run_lookup live_destination_lookup_matches_kernel_route nrrci-a 12346
  run_lookup live_principal_lookup_matches_kernel_route_for_requested_uid nrrci-b 12345
  # The managed hold lasts until this namespace is destroyed.
  run_exact nft_apply::managed_policy_readback::tests::managed_policy_readback_compares_actual_owners_in_the_kernel
  exit 0
fi

if [[ $# -ne 0 ]]; then
  echo "Usage: bash scripts/test-linux-route-lookup.sh" >&2
  exit 2
fi
script_path=$(realpath "${BASH_SOURCE[0]}")
repo_root=$(dirname "$(dirname "$script_path")")
cd "$repo_root"
# Build as the invoking user. Only the test binary runs with privileges.
test_binary=$(cargo test --locked -p nrr-platform-linux --lib --no-run --message-format=json | python3 -c '
import json, sys
paths = []
for line in sys.stdin:
    item = json.loads(line)
    if (item.get("reason") == "compiler-artifact" and item.get("profile", {}).get("test")
            and item.get("target", {}).get("name") == "nrr_platform_linux" and item.get("executable")):
        paths.append(item["executable"])
if len(paths) != 1:
    sys.exit("Expected exactly one nrr-platform-linux library test binary.")
print(paths[0])
')
if [[ ! -x $test_binary ]]; then
  echo "Route lookup test binary is missing or not executable." >&2
  exit 1
fi
parent_netns=$(readlink /proc/self/ns/net)
if [[ $(id -u) -eq 0 ]]; then
  unshare --net -- bash "$script_path" --inside-netns "$parent_netns" "$test_binary"
else
  sudo unshare --net -- bash "$script_path" --inside-netns "$parent_netns" "$test_binary"
fi
