# InterceptFuzz

Artifact for the InterceptFuzz paper: the fuzzer, the fuzzers it is compared with, the
patched targets, and everything needed to rerun the evaluation in Docker.

| Fuzzer | Directory | What it does |
|---|---|---|
| **InterceptFuzz** | `fuzzers/interceptfuzz/` | Intercepts packets inside the running protocol stack and mutates them in place. Runs AFL++ over several iterations and carries the reached states over from one iteration to the next. |
| **Concat** | `fuzzers/concat/` | AFL++ on a whole packet sequence. Packets are separated by a `0xDEAD` delimiter. |
| **AFLNet** | `fuzzers/aflnet/` | AFLNet reimplemented on LibAFL (state-aware, with the in-process transport). |
| **AFLNet-pp** | `fuzzers/aflnet-pp/` | AFLNet's algorithm ported onto the same AFL++ version as Concat and InterceptFuzz, with the same harness, input format and seeds as Concat. |
| **AFLNet-real** | `fuzzers/aflnet-real/` | The original AFLNet, with an in-process transport (`-N ipc://`) instead of sockets. |

| Target | Version | Harness | Paper experiment |
|---|---|---|---|
| OpenThread (Nexus simulation) | `01bce95b` | form/join test, all nodes malicious (`BOTH`) | 24 h |
| ns-3 Wi-Fi | ns-3-dev `be3db7b6` | minimal Wi-Fi scenario | 10 h |
| ns-3 LTE | ns-3-dev `be3db7b6` | minimal LTE scenario | 10 h |

## Requirements

- x86-64 Linux with Docker
- Disk space:
  - about 15 GB for the three images (base 7.2 GB, OpenThread +1.8 GB, ns-3 +2.8 GB)
  - about 2 GB for each campaign running at the same time (the target builds inside its container)
  - room for the results
- Two cores per campaign. The paper runs every configuration 10 times, i.e. 80 campaigns of
  24 h on OpenThread and 50 campaigns of 10 h per ns-3 protocol (see below for running them in parallel).

## Getting the code

Clone the repository, or download it as a zip archive and unpack it. Everything is in the
repository; there are no submodules (`third_party/` holds the LibAFL components AFLNet builds on).

A zip archive does not keep the executable bit of the scripts. After unpacking it, run once:

```bash
find . -name '*.sh' -exec chmod +x {} +
```

## Building the images

```bash
./build_docker.sh              # base image + both target images
./build_docker.sh -t openthread
./build_docker.sh -t ns-3-dev
```

The images are:

- `interceptfuzz-base`: Ubuntu 22.04, clang-18, AFL++ `247e8241`, Rust, the AFLNet (LibAFL) binary, AFLNet-pp, AFLNet-real, and the InterceptFuzz library.
- `interceptfuzz-openthread` and `interceptfuzz-ns-3-dev`: the target sources, with one patched tree per fuzzer plus a coverage tree and an AddressSanitizer tree.

The targets themselves are compiled when a campaign starts. Containers are removed after
each campaign, so always pass `-b`. A shared ccache in `.ccache/` makes later builds fast.

## Running a campaign

`run_docker.sh` starts one container. Anything other than `-t`/`-C`/`--coverage` is passed
on to the target's run script (`targets/<target>/run_*_fuzzing.sh`, see `-h`).

```bash
# OpenThread, 24 h
./run_docker.sh -t openthread -C 0-1 -f interceptfuzz -n 5 -D linear -T 86400 -b
./run_docker.sh -t openthread -C 2-3 -f concat -T 86400 -b
./run_docker.sh -t openthread -C 4-5 -f aflnet -T 86400 -b
./run_docker.sh -t openthread -C 6-7 -f aflnet-pp -T 86400 -b
./run_docker.sh -t openthread -C 8-9 -f aflnet-real -T 86400 -b

# ns-3, 10 h
./run_docker.sh -t ns-3-dev -C 0-1 -f interceptfuzz -p WIFI -n 5 -D linear -T 36000 -b
./run_docker.sh -t ns-3-dev -C 2-3 -f concat -p LTE -T 36000 -b
./run_docker.sh -t ns-3-dev -C 4-5 -f aflnet -p WIFI -T 36000 -b
./run_docker.sh -t ns-3-dev -C 6-7 -f aflnet-pp -p LTE -T 36000 -b
./run_docker.sh -t ns-3-dev -C 8-9 -f aflnet-real -p WIFI -T 36000 -b
```

For a quick functional check, use `-T 120`.

InterceptFuzz options:

- `-n`: number of iterations.
- `-D`: how the time budget is split over the iterations (`linear` or `uniform`).

Concat, AFLNet-pp and AFLNet-real start from seeds generated from the initial state
machine in `targets/<target>/init_fsm/`. AFLNet starts from the packets the harness
records in a first, unmodified run. AFLNet-pp and AFLNet-real run with AFLNet's
ProFuzzBench settings (`-E -R -q 3 -s 3`); see their READMEs in `fuzzers/`.

## Reproducing the paper's experiments

`experiments/run_experiments.sh` runs every configuration of a target one after another on
the given cores:

- OpenThread (BOTH), 24 h: InterceptFuzz {5,10} iterations x {linear,uniform}, Concat, AFLNet, AFLNet-pp, AFLNet-real (8 configurations)
- ns-3 (Wi-Fi, LTE), 10 h: InterceptFuzz 5 iterations linear, Concat, AFLNet, AFLNet-pp, AFLNet-real (5 configurations)

`-n` sets the number of repetitions, `-f <fuzzer>` restricts the queue to one fuzzer, and
`-T` changes the campaign length. One instance runs one campaign at a time, so a full
queue takes long: `-n 10` is 80 days for OpenThread and about 21 days per ns-3 protocol.
Start several instances on disjoint core pairs, each with a share of the repetitions:

```bash
# OpenThread: 10 repetitions on 10 core pairs (8 days)
for i in 0 1 2 3 4 5 6 7 8 9; do
    ./experiments/run_experiments.sh -t openthread -C $((2*i))-$((2*i+1)) -n 1 &
    sleep 5   # run folders are named by their start time
done

# ns-3: one queue per protocol, or split them the same way
./experiments/run_experiments.sh -t ns-3-dev -p WIFI -C 20-21 -n 10 &
./experiments/run_experiments.sh -t ns-3-dev -p LTE  -C 22-23 -n 10 &
```

## Results

Each campaign writes to `runs/<target>/<ROLE|PROTOCOL>/<seconds>s/<fuzzer>/[<n>_iter/<strategy>/]run_<timestamp>/`.
For InterceptFuzz, the files are one level deeper, in `run_<timestamp>/<harness binary>/RUN_<timestamp>/`.
A run contains:

- `statistics.json`: final line, function and branch coverage, the number of states, and execution counts (InterceptFuzz: per iteration).
- `replayable_queue/`: all generated inputs in a replayable format, named by discovery time
  (InterceptFuzz: also `replayable_queue_before_minimize/`, the queue before each iteration's minimization).
- `replayable_crashes/`: the crashing inputs, when there are any.
- the fuzzer's own output (`fuzzer_stats`, queue, …; for Concat and AFLNet-pp in `default/`, their coverage log in `logs/`).

Coverage is measured with gcov/gcovr on a separate uninstrumented build (`*-cov`). Each
input is replayed there, so all fuzzers are measured the same way. A campaign measures only
its final coverage; the coverage over time is measured afterwards (next section).

## After the campaigns

These steps turn finished campaigns into the data the analysis reads, as for the paper's
campaigns. Run them from the repository root after all campaigns of a folder have finished.

**1. Coverage over time** (Fig. 3, the coverage-over-time numbers). `recollect_coverage.sh`
replays the queue of every run below a folder on the coverage build, one container per
run, and writes `coverage_over_time.csv` with a sample every 60 s of fuzzing time (`-T 60`).
`-j` also writes the full gcovr report (`coverage.json`), which `analysis/coverage_breakdown.py`
needs (Table IX, OpenThread). For InterceptFuzz, the replay also needs the campaign length
(`-D`) and the time split (`-d`), so it runs per configuration. On ns-3, crashing inputs
are left out of the replay (`-X`).

```bash
# OpenThread
for f in concat aflnet aflnet-pp aflnet-real; do
    ./experiments/recollect_coverage.sh -t openthread -d runs/openthread/BOTH/86400s/$f -c 0-7 -- -r BOTH -b -T 60 -j
done
for n in 5 10; do for d in linear uniform; do
    ./experiments/recollect_coverage.sh -t openthread -d runs/openthread/BOTH/86400s/interceptfuzz/${n}_iter/$d -c 0-7 \
        -- -r BOTH -b -T 60 -D 86400 -d $d -j
done; done

# ns-3 (the same for LTE with -p LTE)
for f in concat aflnet aflnet-pp aflnet-real; do
    ./experiments/recollect_coverage.sh -t ns-3-dev -d runs/ns-3-dev/WIFI/36000s/$f -c 0-7 -- -p WIFI -b -T 60 -X
done
./experiments/recollect_coverage.sh -t ns-3-dev -d runs/ns-3-dev/WIFI/36000s/interceptfuzz/5_iter/linear -c 0-7 \
    -- -p WIFI -b -T 60 -D 36000 -d linear -X
```

**2. Coverage per InterceptFuzz iteration** (an epoch in the paper; coverage column of Tables V,
VII, VIII). A campaign records only the final coverage. This replays the inputs of
iterations 1..k cumulatively and adds the coverage after each iteration to `statistics.json`:

```bash
# OpenThread
docker run --rm -v "$PWD/runs/openthread:/workspace/results" -v "$PWD/.ccache:/root/.cache/ccache" \
    --entrypoint bash interceptfuzz-openthread -c '
    ./build_openthread.sh -f coverage
    for r in /workspace/results/BOTH/86400s/interceptfuzz/*/*/run_*/*/RUN_*; do
        /workspace/fuzzers/interceptfuzz/scripts/collect_iteration_coverage.sh openthread "$r"
        python3 /workspace/common/analyze_fuzz_iteration.py "$r"
    done'

# ns-3 (the same for LTE)
docker run --rm -v "$PWD/runs/ns-3-dev:/workspace/results" -v "$PWD/.ccache:/root/.cache/ccache" \
    --entrypoint bash interceptfuzz-ns-3-dev -c '
    ./build_ns-3-dev.sh -f coverage -p WIFI
    for r in /workspace/results/WIFI/36000s/interceptfuzz/*/*/run_*/*/RUN_*; do
        /workspace/fuzzers/interceptfuzz/scripts/collect_iteration_coverage.sh ns-3-dev "$r"
        python3 /workspace/common/analyze_fuzz_iteration.py "$r"
    done'
```

**3. Crash signatures** (Tables III, IV). `triage_crashes.sh` replays the non-minimized
queue of every run on the AddressSanitizer build, collects the crashing inputs of the
campaign and of that replay in `all_crashes/`, and assigns them to signatures
(`crash_summary.json`, see `analysis/README.md`):

```bash
./experiments/triage_crashes.sh -t openthread -d runs/openthread/BOTH/86400s -C 0-1
./experiments/triage_crashes.sh -t ns-3-dev -p WIFI -d runs/ns-3-dev/WIFI/36000s -C 2-3
./experiments/triage_crashes.sh -t ns-3-dev -p LTE  -d runs/ns-3-dev/LTE/36000s  -C 4-5
```

**4. Tables and figures**: `./analysis/make_paper_results.sh runs my_results` (next section).

## Reproducing the tables and figures

The campaigns of the paper are published as archives (see `results/README.md`).
`analysis/` regenerates every table and Fig. 3 from them, and works the same way on
your own campaigns in `runs/` once the steps of the previous section are done:

```bash
./analysis/make_paper_results.sh results paper_results   # the paper's campaigns
./analysis/make_paper_results.sh runs    my_results      # your campaigns
```

The analysis reads the campaign lengths of the paper (`86400s/` for OpenThread, `36000s/`
for ns-3), so campaigns with another `-T` are not picked up. Targets, fuzzers and InterceptFuzz
settings without campaigns are left out of Tables II–IV and VI; a table or figure that
cannot be made from the campaigns at hand is skipped and listed at the end.

## Repository layout

```
Dockerfile, build_docker.sh, run_docker.sh   base image and container helpers
fuzzers/
  interceptfuzz/   InterceptFuzz library (src/, include/, CMake package InterceptFuzz)
                   and campaign driver (scripts/run_interceptfuzz.sh)
  concat/          Concat driver and seed conversion
  aflnet/          AFLNet on LibAFL (Rust)
  aflnet-pp/       AFLNet's algorithm as a patch against AFL++ (built in the base image)
  aflnet-real/     the original AFLNet with an in-process transport, as a patch (built in the base image)
common/            coverage replay (gcovr), run statistics, coverage re-collection
third_party/
  butterfly/       LibAFL components for stateful fuzzing (butterfly 0.3.1, MIT, ported to LibAFL 0.15.2)
  netfuzzbench-common/   packet-sequence input and mutators for LibAFL
targets/
  openthread/      Dockerfile, build/run scripts, initial FSM, patches per fuzzer
  ns-3-dev/        same for ns-3 (Wi-Fi and LTE)
experiments/       campaign queue, coverage re-collection and crash triage used for the paper
analysis/          tables and figures of the paper, crash triage (crashes/)
results/           the paper's campaigns (downloaded, see results/README.md)
```

Each target has seven patches:

- `interceptfuzz.patch`, `concat.patch`, `aflnet.patch`, `aflnet-pp.patch`, `aflnet-real.patch`: the fuzzing harness and the interception hooks for that fuzzer. `aflnet-pp.patch` and `aflnet-real.patch` share the harness: Concat's `0xDEAD` parser plus the outbox trace AFLNet reads its states from; `aflnet-real.patch` has a plain `main()` instead of the libFuzzer entry point.
- `coverage.patch`: the coverage build.
- `asan.patch`: the AddressSanitizer build used for crash triage (`-f asan`, see `analysis/README.md`).
  For ns-3 it is the same as `coverage.patch`; for OpenThread it additionally lets the
  harness deliver zero-length packets.

## Using InterceptFuzz on another stack

The InterceptFuzz library (`fuzzers/interceptfuzz`, installed in the base image) needs
three additions to a protocol stack. These are exactly what `targets/*/patches/interceptfuzz.patch` adds.

**1. Turn an existing integration test into the fuzz harness.**

```cpp
#include <InterceptFuzz/InterceptFuzz.hpp>

INTERCEPTFUZZ_TEST(FormJoin)
{
    ot::Nexus::TestFormJoin();   // the unmodified test scenario
}
```

**2. Call the fuzzer where packets enter the stack.** Use the first form for a mutable
buffer, and the second for packet objects that cannot be changed in place:

```cpp
#include <InterceptFuzz/InterceptFuzz.hpp>

// OpenThread: radio frame buffer
rxFrame.mLength = InterceptFuzz::intercept(rxFrame.mPsduBuffer, rxFrame.mLength, OT_RADIO_FRAME_MAX_SIZE);

// ns-3: immutable Packet
std::vector<uint8_t> bytes(packet->GetSize());
packet->CopyData(bytes.data(), bytes.size());
std::vector<uint8_t> fuzzed = InterceptFuzz::intercept_copy(bytes.data(), bytes.size(), max_len);
packet = Create<Packet>(fuzzed.data(), fuzzed.size());
```

**3. Link it.**

```cmake
find_package(InterceptFuzz CONFIG REQUIRED)
target_link_libraries(<stack library>  PUBLIC  InterceptFuzz::interceptfuzz)  # code with intercept() calls
target_link_libraries(<harness binary> PRIVATE InterceptFuzz::harness)        # adds -fsanitize=fuzzer
```

Compile the stack with AFL++ (`afl-clang-lto` or `afl-clang-fast`).
`fuzzers/interceptfuzz/scripts/run_interceptfuzz.sh -t <harness binary> -n <iterations> -T <seconds>`
runs a campaign. Set `INTERCEPTFUZZ_VERBOSE=1` to print every intercepted packet before
and after the fuzzer.

## License

See `LICENSE`. `third_party/` keeps the licenses of the respective projects.
