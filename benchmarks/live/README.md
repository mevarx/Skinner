# Skinner live harness benchmarks

The runner executes each attempt in a fresh workspace and verifies the resulting files and Git state independently. The original and held-out suites use [fixtures.json](fixtures.json) and [held-out.json](held-out.json).

From the repository root on Linux, use Go 1.26.11, Python 3, and Git. Set `BENCH_TOOL_DIR` to an absolute scratch path. To validate the fixture setup without inference:

```sh
python3 benchmarks/live/run.py --check-fixtures --work "$BENCH_TOOL_DIR/work"
```

## Paired runs

Build the two Skinner revisions into separate executables. Start the model server on a loopback address, and set `MODEL_ID`, `MODEL_SHA256`, and `RUNTIME_VERSION` to the actual model ID, weights hash, and inference runtime version. Then run:

```sh
python3 benchmarks/live/run.py --suite held-out \
  --skinner "$BASELINE_BIN" --skinner-revision "$BASELINE_REV" \
  --candidate "$CANDIDATE_BIN" --candidate-revision "$CANDIDATE_REV" \
  --model-id "$MODEL_ID" --model-sha256 "$MODEL_SHA256" \
  --runtime-version "$RUNTIME_VERSION" --upstream http://127.0.0.1:19091 \
  --work "$BENCH_TOOL_DIR/work" --output "$BENCH_TOOL_DIR/pairs.jsonl"
```

The JSONL output file must not already exist. For just the baseline, omit `--candidate` and `--candidate-revision` and use `--only-harness skinner`. To compare the baseline and lean prompt profiles with the same executable, use the same binary and revision on both sides and pass `--candidate-prompt-profile lean`.

Pairs keep the task, attempt, and generation limits the same and alternate the order of the two runs. Each JSONL row records the fixture and revision, independent verification, outcome, latency, and available usage. Run `python3 benchmarks/live/run.py --help` for focused edit, budget, delegation, and cross-harness comparison options. The cross-harness suite accepts separately pinned Pi and Oh My Pi builds with `--pi` / `--pi-revision` and `--omp` / `--omp-revision`.

## Slow local models

Use `--timeout-seconds 600` to allow ten minutes per trial. Paired and held-out runs default to a Skinner turn deadline two seconds inside that limit unless you set `--skinner-turn-timeout`. The default wall limit remains 180 seconds. Each row records the limit. Compare runs using the same time, request and token budgets. The pinned regression requires the default wall limit.
