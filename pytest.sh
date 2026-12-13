#!/usr/bin/env bash
# Test runner for arodonata v2.
#
# Run `./pytest.sh --help` for full usage, modes, and discovered lab profiles.

set -uo pipefail
cd "$(dirname "$0")"

INT_ROOT="tests/integration"
BUCKETS=(1 2 3 4 5 6 7)
INT_OPTS=(-v -ra --strict-markers --durations=15 --tb=short -o log_cli=true --log-cli-level=INFO)
BUCKET_PAUSE_SECONDS="${BUCKET_PAUSE_SECONDS:-${ARODONATA_TEST_BUCKET_PAUSE:-90}}"

discover_lab_profiles() {
  local profiles=()
  local f name
  shopt -s nullglob
  for f in .env.lab.*; do
    name="${f#.env.lab.}"
    if [[ -n "$name" && "$name" != "example" && "$name" != *.example ]]; then
      profiles+=("$name")
    fi
  done
  shopt -u nullglob
  if ((${#profiles[@]} == 0)); then
    echo "(none found)"
  else
    local out="" p
    for p in "${profiles[@]}"; do
      if [[ -n "$out" ]]; then
        out+=", ${p}"
      else
        out="${p}"
      fi
    done
    echo "$out"
  fi
}

print_help() {
  local profiles
  profiles="$(discover_lab_profiles)"
  cat <<EOF
Usage:
  ./pytest.sh [--lab <profile>] [mode] [pytest-args...]

Options:
  --lab <profile>, --lab=<profile>
                       Select .env.lab.<profile> (sets ARODONATA_LAB=<profile>)
  -h, --help, help     Show this help message and exit

Modes:
  unit                 fast unit tests (default)
  cov                  unit + spec tests with coverage + 85% pure branch gate
  int-1                integration bucket 1: auth, sessions, read/search, rate limit
  int-2                integration bucket 2: cache build + CPCRUD engine
  int-3                integration bucket 3: publish, revert, throttling (~100s)
  int-4                integration bucket 4: multi-domain + cache mode matrix
  int-5                integration bucket 5: rulebase, large layer, change report
  int-6                integration bucket 6: soak / stability
  int-7                integration bucket 7: MCP server and tools
  int-8                integration bucket 8: read-only inventory, topology, and SSH/CPRID gwexec
  int-inventory        bucket 8 read-only inventory & policy-tolerant smoke
  int-ro               all bucket 8 read-only tests (inventory + topology + gwexec)
  int-smoke-rw         fast read-write smoke (auth + session + CPCRUD + publish/revert + throttle retry)
  int-full             all integration buckets sequentially (b1 -> b7)

Available lab profiles (.env.lab.*): ${profiles}

Examples:
  ./pytest.sh --lab ipv6 int-ro
  ./pytest.sh --lab home int-smoke-rw
  ./pytest.sh --lab home int-1 -k login -vv
  ./pytest.sh -k cache
EOF
}

print_invalid_usage() {
  local message="$1"
  echo "${message}" >&2
  echo "Valid: unit | cov | int-1 .. int-8 | int-full | int-inventory | int-ro | int-smoke-rw" >&2
  echo "" >&2
  print_help >&2
  exit 2
}

run_bucket() {
  local n="$1"
  shift
  local has_path=0
  for arg in "$@"; do
    if [[ "$arg" != -* && ( -e "$arg" || "$arg" == tests/* ) ]]; then
      has_path=1
      break
    fi
  done
  if [[ "$has_path" -eq 1 ]]; then
    uv run pytest "${INT_OPTS[@]}" -m "bucket_${n}" "$@"
  else
    uv run pytest "${INT_OPTS[@]}" "${INT_ROOT}/b${n}" -m "bucket_${n}" "$@"
  fi
}

run_bucket_filtered() {
  local n="$1"
  local marker_expr="$2"
  shift 2
  local has_path=0
  for arg in "$@"; do
    if [[ "$arg" != -* && ( -e "$arg" || "$arg" == tests/* ) ]]; then
      has_path=1
      break
    fi
  done
  if [[ "$has_path" -eq 1 ]]; then
    uv run pytest "${INT_OPTS[@]}" -m "${marker_expr}" "$@"
  else
    uv run pytest "${INT_OPTS[@]}" "${INT_ROOT}/b${n}" -m "${marker_expr}" "$@"
  fi
}

args=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --lab=*)
      lab_profile="${1#--lab=}"
      if [[ -z "$lab_profile" ]]; then
        print_invalid_usage "Missing value for --lab"
      fi
      if [[ ! -f ".env.lab.${lab_profile}" ]]; then
        print_invalid_usage "Unknown lab profile: ${lab_profile}"
      fi
      export ARODONATA_LAB="${lab_profile}"
      shift
      ;;
    --lab)
      if [[ $# -lt 2 ]] || [[ "$2" == -* ]]; then
        print_invalid_usage "Missing value for --lab"
      fi
      lab_profile="$2"
      if [[ ! -f ".env.lab.${lab_profile}" ]]; then
        print_invalid_usage "Unknown lab profile: ${lab_profile}"
      fi
      export ARODONATA_LAB="${lab_profile}"
      shift 2
      ;;
    *)
      args+=("$1")
      shift
      ;;
  esac
done

mode=""
extra_args=()
if ((${#args[@]} > 0)); then
  mode="${args[0]}"
  extra_args=("${args[@]:1}")
else
  mode="unit"
fi

if ((${#extra_args[@]} > 0)); then
  set -- "${extra_args[@]}"
else
  set --
fi

case "$mode" in
  -h|--help|help)
    print_help
    exit 0
    ;;
  unit)
    has_path=0
    for arg in "$@"; do
      if [[ "$arg" != -* && ( -e "$arg" || "$arg" == tests/* ) ]]; then
        has_path=1
        break
      fi
    done
    if [[ "$has_path" -eq 1 ]]; then
      exec uv run pytest -v "$@"
    else
      exec uv run pytest -v tests/unit tests/property "$@"
    fi
    ;;
  cov)
    uv run pytest --cov --cov-report=json "$@" || exit $?
    exec uv run python scripts/check_branch_coverage.py --json coverage.json
    ;;
  int-1|int-2|int-3|int-4|int-5|int-6|int-7|int-8)
    n="${mode#int-}"
    run_bucket "$n" "$@"
    exit $?
    ;;
  int-inventory)
    run_bucket_filtered 8 "bucket_8 and inventory" "$@"
    exit $?
    ;;
  int-ro)
    run_bucket_filtered 8 "bucket_8 and read_only" "$@"
    exit $?
    ;;
  int-smoke-rw)
    uv run pytest "${INT_OPTS[@]}" -m "integration" \
      "${INT_ROOT}/b1/test_auth.py" \
      "${INT_ROOT}/b1/test_session_lifecycle.py" \
      "${INT_ROOT}/b2/test_cpcrud_live.py" \
      "${INT_ROOT}/b3/test_publish_revert.py" \
      "${INT_ROOT}/b3/test_throttling.py::test_throttle_error_code_is_retried_not_fatal" \
      "$@"
    exit $?
    ;;
  int-full)
    failed=()
    for n in "${BUCKETS[@]}"; do
      echo "=================== integration bucket b${n} ==================="
      if ! run_bucket "$n" "$@"; then
        failed+=("b${n}")
      fi
      if [[ "$n" != "${BUCKETS[$((${#BUCKETS[@]} - 1))]}" ]] && [[ "${BUCKET_PAUSE_SECONDS}" -gt 0 ]]; then
        echo "--- pausing ${BUCKET_PAUSE_SECONDS}s between buckets ---"
        sleep "${BUCKET_PAUSE_SECONDS}"
      fi
    done
    echo "=================== int-full summary ==================="
    if ((${#failed[@]})); then
      echo "FAILED buckets: ${failed[*]}"
      exit 1
    fi
    echo "all ${#BUCKETS[@]} buckets passed"
    exit 0
    ;;
  --*)
    print_invalid_usage "Unknown option: $mode"
    ;;
  -*)
    # Bare flags: "./pytest.sh -k foo" -> unit + property with those flags
    exec uv run pytest -v tests/unit tests/property "${args[@]}"
    ;;
  *)
    print_invalid_usage "Unknown mode: $mode"
    ;;
esac
