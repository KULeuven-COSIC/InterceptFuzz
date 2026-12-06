#!/bin/bash
# =============================================================================
# Crash triage of finished campaigns, as for the paper's crash signatures
# (Tables III and IV). For every run below RESULTS_DIR:
#   1. replay its non-minimized queue on the AddressSanitizer build -> asan_crashes/
#      (InterceptFuzz: replayable_queue_before_minimize/, others: replayable_queue/)
#   2. all_crashes/ = replayable_crashes/ + asan_crashes/
#   3. assign every input in all_crashes/ to a signature with the rule files in
#      analysis/crashes/ -> crash_summary.json (read by analysis/crash_tables.py)
#
# One container builds the ASan target once and then handles the runs one by one.
# RESULTS_DIR is a directory below runs/<target>/ on the host, e.g.
#   ./experiments/triage_crashes.sh -t openthread -d runs/openthread/BOTH/86400s -C 0
#   ./experiments/triage_crashes.sh -t ns-3-dev -p WIFI -d runs/ns-3-dev/WIFI/36000s -C 0
# =============================================================================
set -e

ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." &> /dev/null && pwd)

usage() {
    echo "Usage: $0 -t <openthread|ns-3-dev> [-p <WIFI|LTE>] -d <results_dir> [-C <cores>]"
    exit 1
}

TARGET=""; PROTOCOL=""; RESULTS_DIR=""; CORES=""
while getopts ":t:p:d:C:h" opt; do
    case "$opt" in
        t) TARGET="${OPTARG,,}" ;;
        p) PROTOCOL="${OPTARG^^}" ;;
        d) RESULTS_DIR="${OPTARG%/}" ;;
        C) CORES="$OPTARG" ;;
        *) usage ;;
    esac
done
[[ -n "$TARGET" && -n "$RESULTS_DIR" ]] || usage

cd "$ROOT_DIR"
HOST_BASE="runs/$TARGET"
if [[ "$RESULTS_DIR" != "$HOST_BASE"* || ! -d "$RESULTS_DIR" ]]; then
    echo "Error: '$RESULTS_DIR' must be an existing directory below $HOST_BASE/." >&2
    exit 1
fi
CONT_DIR="/workspace/results${RESULTS_DIR#$HOST_BASE}"

case "$TARGET" in
    openthread)
        BUILD="./build_openthread.sh -f asan -r BOTH"
        BIN=/workspace/openthread-asan/build/tests/fuzz/fuzz_test_form_join-fuzzer
        RULES=/workspace/analysis/crashes/ot_rules.json ;;
    ns-3-dev)
        [[ "$PROTOCOL" == "WIFI" || "$PROTOCOL" == "LTE" ]] || { echo "Error: ns-3-dev needs -p WIFI or -p LTE." >&2; exit 1; }
        BUILD="./build_ns-3-dev.sh -f asan -p $PROTOCOL"
        BIN=/workspace/ns-3-dev-asan/build/scratch/fuzz/ns3-dev-target-default
        RULES=/workspace/analysis/crashes/ns-3_${PROTOCOL,,}_rules.json ;;
    *) usage ;;
esac

DOCKER_ARGS=(--rm -i --security-opt seccomp=unconfined --shm-size=1g)
[[ -n "$CORES" ]] && DOCKER_ARGS+=(--cpuset-cpus="$CORES")
mkdir -p .ccache

docker run "${DOCKER_ARGS[@]}" \
    -v "$ROOT_DIR/$HOST_BASE:/workspace/results" \
    -v "$ROOT_DIR/.ccache:/root/.cache/ccache" \
    --entrypoint bash "interceptfuzz-$TARGET" -c "
set -e
cd /workspace
$BUILD
# run folders: run_* (Concat, AFLNet, AFLNet-pp, AFLNet-real) or run_*/<binary>/RUN_* (InterceptFuzz)
find $CONT_DIR -type d \\( -name 'run_*' -o -name 'RUN_*' \\) | sort | while read -r r; do
  if [ -d \"\$r/replayable_queue_before_minimize\" ]; then q=\"\$r/replayable_queue_before_minimize\"
  elif [ -d \"\$r/replayable_queue\" ]; then q=\"\$r/replayable_queue\"
  else continue; fi
  echo \"=== \${r#/workspace/results/}\"
  rm -rf \"\$r/asan_crashes\" \"\$r/all_crashes\"
  bash /workspace/analysis/crashes/asan_triage.sh -t $BIN -s \"\$q\" -o \"\$r/asan_crashes\" | tail -n 2
  mkdir -p \"\$r/all_crashes\"
  for c in replayable_crashes asan_crashes; do
    [ -d \"\$r/\$c\" ] && find \"\$r/\$c\" -type f ! -name 'README*' ! -name 'summary.txt' -exec cp -p {} \"\$r/all_crashes/\" \;
  done
  python3 /workspace/analysis/crashes/dedup_crashes.py -d \"\$r/all_crashes\" -b $BIN -r $RULES \
      -o \"\$r/crash_summary.json\" -u \"\$r/unknown_crashes.log\" --overwrite-unknown 2>&1 | grep -v 'Processing crashes' | tail -n 5
done
"
