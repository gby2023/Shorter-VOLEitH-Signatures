#!/usr/bin/env bash
set -euo pipefail

if [[ $# -eq 0 ]]; then
  run_all=1
  param_set="p0"
  proof_set="set1"
elif [[ $# -ge 2 && $# -le 4 ]]; then
  run_all=0
  sec="$1"
  variant="$2"
  param_set="${3:-p0}"
  proof_set="${4:-set1}"
else
  echo "usage: $0 [l1|l3|l5] [s|f]" >&2
  exit 1
fi

case "$param_set" in
  p0|p1) ;;
  *) echo "invalid parameter set: $param_set" >&2; exit 1 ;;
esac

case "$proof_set" in
  set0|set1) ;;
  *) echo "invalid proof set: $proof_set" >&2; exit 1 ;;
esac

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

build_dir="build_bench"
if [[ ! -f "$build_dir/build.ninja" || ! -d "$build_dir/meson-info" ]]; then
  meson setup "$build_dir" --buildtype=release -Db_lto=true -Denable_profile=false
elif [[ "${BENCH_RECONFIGURE:-0}" == "1" ]]; then
  meson setup --reconfigure "$build_dir" --buildtype=release -Db_lto=true -Denable_profile=false
fi

meson compile -C "$build_dir" --jobs 1 \
  test/bench_sdsign_keygen test/bench_sdsign_sign test/bench_sdsign_verify >/dev/null

cpu_set="${BENCH_CPU_SET:-}"
if [[ -n "$cpu_set" && ! "$cpu_set" =~ ^[0-9]+$ ]]; then
  echo "BENCH_CPU_SET must name exactly one logical CPU (for example: 0)" >&2
  exit 1
fi

host_os="$(uname -s)"
if [[ "$host_os" == "Darwin" && -n "$cpu_set" ]]; then
  echo "BENCH_CPU_SET is ignored on macOS; running without CPU pinning" >&2
fi

default_bench_args=(
  --benchmark-samples "${BENCH_SAMPLES:-1000}"
  --benchmark-resamples "${BENCH_RESAMPLES:-200000}"
  --benchmark-confidence-interval "${BENCH_CONFIDENCE:-0.99}"
  --benchmark-no-analysis
)

run_benchmark() {
  case "$host_os" in
    Darwin)
      "$@"
      ;;
    Linux)
      if [[ -n "$cpu_set" ]]; then
        if ! command -v taskset >/dev/null 2>&1; then
          echo "taskset is required when BENCH_CPU_SET is set" >&2
          exit 1
        fi
        taskset -c "$cpu_set" "$@"
      else
        "$@"
      fi
      ;;
    *)
      echo "unsupported benchmark host: $host_os" >&2
      exit 1
      ;;
  esac
}

filter_sec_for() {
  case "$1" in
    l1) echo 128 ;;
    l3) echo 192 ;;
    l5) echo 256 ;;
    *) echo "invalid security level: $1 (use l1|l3|l5)" >&2; exit 1 ;;
  esac
}

run_one() {
  local sec="$1"
  local variant="$2"
  local filter_sec
  filter_sec="$(filter_sec_for "$sec")"

  case "$variant" in
    s|f) ;;
    *) echo "invalid variant: $variant (use s|f)" >&2; exit 1 ;;
  esac

  for op in keygen sign verify; do
    local bench_bin="./$build_dir/test/bench_sdsign_${op}"
    local filter="[bench][rsd][${op}][${filter_sec}][${variant}][${param_set}][${proof_set}]"

    local label="SD ${op} ${sec} ${variant}"
    if [[ "$param_set" != "p0" || "$proof_set" != "set1" ]]; then
      label+=" ${param_set} ${proof_set}"
    fi
    echo "=== ${label} ==="
    if [[ "${BENCH_PREHEAT:-1}" == "1" ]]; then
      run_benchmark "$bench_bin" \
        --benchmark-samples 30 --benchmark-resamples 10000 --benchmark-confidence-interval 0.95 \
        "$filter" >/dev/null 2>&1 || true
    fi

    run_benchmark "$bench_bin" "${default_bench_args[@]}" "$filter"
  done
}

if [[ "$run_all" == "1" ]]; then
  for sec in l1 l3 l5; do
    for variant in s f; do
      run_one "$sec" "$variant"
    done
  done
else
  run_one "$sec" "$variant"
fi
