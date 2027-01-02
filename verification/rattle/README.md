# Stage 2: Rattle Bazel Sidecar Verification (`verification/rattle/`)

This directory stages the Bazel sidecar module for full Rattle (`.rt`) compilation and end-to-end AnTT proof verification in `mustafa-phd/mh` without modifying the 7-crate Cargo workspace or adding heavy CI jobs.

## Why Staged?

Per upstream [`anthropics/rattle`](https://github.com/anthropics/rattle), bootstrapping the Rattle compiler from source takes **4–6 hours** on x86-64 Linux (AVX2, 16–32 GiB RAM, Bazelisk).

- **Stage 1 (`verification/antt/`)**: Build only the standalone `antt` proof checker and verify formal protocol models in minutes via `bash verification/antt/setup_antt.sh`.
- **Stage 2 (`verification/rattle/`)**: Import a pre-built x86-64 Linux Rattle bootstrap artifact and compile/verify `.rt` implementations with Bazel.

## Importing a Cached Rattle Bootstrap Artifact

Keep cached artifacts outside the git working tree (default: `~/.cache/mh-rattle`):

```bash
# Option A: extract a pre-built x86-64 Linux bootstrap tarball
bash verification/rattle/setup_rattle.sh --archive /path/to/rattle-x86_64-linux-bootstrap.tar.zst

# Option B: point to an existing local Rattle checkout containing build/rattle
bash verification/rattle/setup_rattle.sh --rattle-dir /path/to/rattle
```

Once configured, run full verified builds from `verification/rattle/`:

```bash
(cd verification/rattle && bazelisk build --override_module=rattle=/path/to/rattle/rattle //...)
```

During interactive proof development on a target `NAME`:

```bash
(cd verification/rattle && bazelisk run --override_module=rattle=/path/to/rattle/rattle //:NAME.dev)
```

## Proof & Contract Rules (Strictly Enforced)

- Every `.rt` function participating in verification must declare complete `requires` and `ensures` contracts.
- `scripts/verify_guardrails.sh` (invoked by `.githooks/pre-commit`) scans all `.antt`, `.rt`,
  `BUILD.bazel`, `MODULE.bazel`, `antt-project.json`, and `verification/` scripts and **fails
  immediately** on any proof shortcut:
  - `unproved`
  - `proved = False`
  - `--unproved`
  - `axiom` / `"axioms"`
- **Promotion Gate**: Stage 1 `.antt` files are formal models only. Never claim Rust or `.rt` code parity until Stage 2 compiles the `.rt` crate and passes full AnTT verification via `bazel build` with exit code `0`.
