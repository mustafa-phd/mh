"""Build times of httpbin_mh and optional comparison ports on Linux, one build at a time, in throwaway copies.

  clean      nothing cached except each toolchain's own library
  edit-main  one changed line in the program's main file, everything else cached
  edit-server (same-source pair only) one changed constant in server.rs / server.rt

Every build is checked: the binary has to change after an edit.
Usage:
  python3 bench/rattle-benchmark/tools/builds.py --rounds 3 --out bench/rattle-benchmark/results/builds.json
"""
import argparse, datetime, hashlib, json, os, re, shutil, subprocess, tempfile, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = ROOT.parent.parent
CRATES = "core os access heap global alloc std".split()
RUSTC = ["rustc", "--edition", "2024", "--crate-name", "httpbin"]


def resolve_rattle_dir(cli_dir=None):
    if cli_dir:
        cand = Path(cli_dir)
        if not (cand / "build/rattle").is_file() and (cand / "rattle/build/rattle").is_file():
            return cand / "rattle"
        return cand
    env_dir = os.environ.get("MH_RATTLE_DIR")
    if env_dir:
        cand = Path(env_dir)
        if not (cand / "build/rattle").is_file() and (cand / "rattle/build/rattle").is_file():
            return cand / "rattle"
        return cand
    cache_base = os.environ.get("XDG_CACHE_HOME") or (
        os.path.join(os.environ["HOME"], ".cache") if os.environ.get("HOME") else ""
    )
    candidates = []
    if cache_base:
        candidates.append(Path(cache_base) / "mh-rattle")
    candidates.extend([REPO_ROOT.parent / "rattle", Path("/opt/rattle")])
    for cand in candidates:
        if (cand / "build/rattle").is_file():
            return cand
        if (cand / "rattle/build/rattle").is_file():
            return cand / "rattle"
    return REPO_ROOT / "verification" / "rattle"


def resolve_rattle_bin(rattle_dir=None, require_exists=False):
    rdir = resolve_rattle_dir(rattle_dir)
    binary = rdir / "build/rattle"
    if not binary.is_file() and (rdir / "rattle/build/rattle").is_file():
        binary = rdir / "rattle/build/rattle"
    if require_exists and not (binary.is_file() and os.access(binary, os.X_OK)):
        raise FileNotFoundError(
            f"pre-built Rattle compiler binary not found or not executable at {binary}; "
            "set --rattle-dir / MH_RATTLE_DIR to a bootstrapped Rattle checkout or run "
            "`bash verification/rattle/setup_rattle.sh`"
        )
    return binary


def native_rustflags(existing="", disable_native=False):
    base = (existing or "").strip()
    if disable_native or "target-cpu=" in base or "target-feature=" in base:
        return base
    return f"{base} -C target-cpu=native".strip()


def rattle(out, main, *options, rattle_dir=None, unproved=False, require_exists=False):
    binary = resolve_rattle_bin(rattle_dir, require_exists=require_exists)
    extra = ["--unproved", *options] if unproved else [*options]
    return [str(binary), "build", *extra, "--crate-name", "httpbin", "--output", str(out),
            "--library-crates", ",".join(CRATES), *[f"{c}=bazel-bin/library/{c}/{c}.rti" for c in CRATES],
            f"httpbin={main},core,std"]


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def timed(cmd, cwd, env=None):
    start = time.perf_counter()
    done = subprocess.run(cmd, cwd=cwd, env={**os.environ, **(env or {})}, capture_output=True, text=True)
    seconds = time.perf_counter() - start
    if done.returncode:
        raise RuntimeError(f"{cmd}: {done.stderr[-2000:]}")
    return round(seconds, 4)


def edit_main(path, n):
    """Puts (or renumbers) one print at the start of main."""
    text = Path(path).read_text()
    text = re.sub(r"\n[^\n]*build-edit-\d+[^\n]*", "", text)
    line = f'println("build-edit-{n}")' if str(path).endswith(".go") else f'eprintln!("build-edit-{n}");'
    text, count = re.subn(r"((?:async )?(?:fn|func) main\(\)[^{]*\{)", lambda m: m[1] + "\n    " + line, text, count=1)
    assert count == 1, path
    Path(path).write_text(text)


def edit_server(path, n):
    text, count = re.subn(r"(KEEP_ALIVE: Duration = Duration::from_secs\()\d+", rf"\g<1>{n + 10}", Path(path).read_text())
    assert count == 1, path
    Path(path).write_text(text)


class Session:
    """`rattle build --incremental`: one build for each line of its input."""
    def __init__(self, out, main, rattle_dir=None, unproved=False):
        rdir = resolve_rattle_dir(rattle_dir)
        self.p = subprocess.Popen(rattle(out, main, "--incremental", rattle_dir=rdir, unproved=unproved), cwd=rdir, text=True, bufsize=1,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

    def answer(self):
        for line in self.p.stdout:
            if line.strip() in ("ok", "failed"):
                assert line.strip() == "ok"
                return
        raise RuntimeError("the session ended")

    def build(self):
        start = time.perf_counter()
        self.p.stdin.write("\n")
        self.answer()
        return round(time.perf_counter() - start, 4)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=5)
    ap.add_argument("--slow-rounds", type=int, default=3, help="for cargo's clean builds")
    ap.add_argument("--variants", nargs="*", default=["httpbin_mh"],
                    help="variants to measure: httpbin_mh, rattle, rust-axum, go")
    ap.add_argument("--work-dir", default=None, help="explicit scratch directory (defaults to an isolated temporary directory)")
    ap.add_argument("--rattle-dir", default=None, help="path to Rattle checkout (defaults to $MH_RATTLE_DIR or verification/rattle)")
    ap.add_argument("--unproved", action="store_true", help="opt in to passing --unproved to rattle build")
    ap.add_argument("--no-native-cpu", action="store_true", help="disable adding -C target-cpu=native to httpbin_mh release builds")
    ap.add_argument("--out", default=str(ROOT / "results" / "builds.json"))
    args = ap.parse_args()
    results = {}
    sizes = {}
    rattle_dir = resolve_rattle_dir(args.rattle_dir)

    def add(tool, mode, kind, seconds):
        results.setdefault(f"{tool}|{mode}|{kind}", []).append(seconds)
        print(tool, mode, kind, seconds, flush=True)

    auto_work = args.work_dir is None
    work = Path(tempfile.mkdtemp(prefix="mh-build-lab-")) if auto_work else Path(args.work_dir)
    work.mkdir(parents=True, exist_ok=True)
    skip = shutil.ignore_patterns("target", "target-perf", "captured", ".git")

    try:
        if "httpbin_mh" in args.variants:
            mh_copy = work / "mh"
            shutil.rmtree(mh_copy, ignore_errors=True)
            shutil.copytree(REPO_ROOT, mh_copy, ignore=skip)
            for n in range(args.slow_rounds):
                for mode, options in (("dev", []), ("release", ["--release"])):
                    target = work / f"target-mh-{mode}"
                    shutil.rmtree(target, ignore_errors=True)
                    cmd = ["cargo", "build", "--offline", "-p", "bench", "--bin", "httpbin_mh", *options]
                    env = {"CARGO_TARGET_DIR": str(target)}
                    if mode == "release":
                        rf = native_rustflags(os.environ.get("RUSTFLAGS", ""), disable_native=args.no_native_cpu)
                        if rf:
                            env["RUSTFLAGS"] = rf
                    add("httpbin_mh", mode, "clean", timed(cmd, mh_copy, env))
                    binary = target / ("release" if options else "debug") / "httpbin_mh"
                    before = digest(binary)
                    edit_main(mh_copy / "bench/src/bin/httpbin_mh.rs", n + (10 if options else 0))
                    add("httpbin_mh", mode, "edit-main", timed(cmd, mh_copy, env))
                    assert digest(binary) != before
                    sizes[f"httpbin_mh-{mode}"] = binary.stat().st_size

        if "rattle" in args.variants and (ROOT / "httpbin-rattle").exists() and (ROOT / "httpbin-rattle-rustc").exists():
            resolve_rattle_bin(rattle_dir, require_exists=True)
            for name in ("httpbin-rattle", "httpbin-rattle-rustc"):
                shutil.rmtree(work / name, ignore_errors=True)
                shutil.copytree(ROOT / name, work / name, ignore=skip)
            rt, rs = work / "httpbin-rattle/src", work / "httpbin-rattle-rustc/src"
            for n in range(args.rounds):
                for mode, options in (("dev", []), ("release", ["-O3"])):
                    add("rattle", mode, "clean", timed(rattle(work / f"rattle-{mode}", rt / "main.rt", *options, rattle_dir=rattle_dir, unproved=args.unproved), rattle_dir))
                for mode, options in (("dev", ["-C", "debuginfo=2"]), ("dev-noinc", ["-C", "debuginfo=2"]), ("dev-bare", []),
                                      ("release", ["-C", "opt-level=3"]),
                                      ("release-lto", ["-C", "opt-level=3", "-C", "codegen-units=1", "-C", "lto=fat"])):
                    inc = work / "inc"
                    if mode == "dev":
                        shutil.rmtree(inc, ignore_errors=True)
                    extra = ["-C", f"incremental={inc}"] if mode == "dev" else []
                    add("rustc-same", mode, "clean", timed([*RUSTC, *options, *extra, "-o", str(work / f"rustc-{mode}"), str(rs / "main.rs")], work))

            session = Session(work / "rattle-inc", rt / "main.rt", rattle_dir=rattle_dir, unproved=args.unproved)
            session.answer()
            for n in range(args.rounds):
                for kind, edit, stem in (("edit-main", edit_main, "main"), ("edit-server", edit_server, "server")):
                    edit(rt / f"{stem}.rt", n)
                    edit(rs / f"{stem}.rs", n)
                    jobs = [
                        ("rattle-session", "dev", work / "rattle-inc", session.build),
                        ("rattle", "dev", work / "rattle-dev", lambda: timed(rattle(work / "rattle-dev", rt / "main.rt", rattle_dir=rattle_dir, unproved=args.unproved), rattle_dir)),
                        ("rattle", "release", work / "rattle-release", lambda: timed(rattle(work / "rattle-release", rt / "main.rt", "-O3", rattle_dir=rattle_dir, unproved=args.unproved), rattle_dir)),
                        ("rustc-same", "dev", work / "rustc-dev", lambda: timed(
                            [*RUSTC, "-C", "debuginfo=2", "-C", f"incremental={work / 'inc'}", "-o", str(work / "rustc-dev"), str(rs / "main.rs")], work)),
                    ]
                    for tool, mode, binary, build in jobs:
                        before = digest(binary)
                        add(tool, mode, kind, build())
                        assert digest(binary) != before, (tool, kind)
            session.p.stdin.close()
            session.p.wait(timeout=20)
            for name in ("rattle-dev", "rattle-release", "rustc-dev", "rustc-release", "rustc-release-lto"):
                sizes[name] = (work / name).stat().st_size

        if "rust-axum" in args.variants and (ROOT / "httpbin-rs-axum").exists():
            axum = work / "httpbin-rs-axum"
            shutil.rmtree(axum, ignore_errors=True)
            shutil.copytree(ROOT / "httpbin-rs-axum", axum, ignore=skip)
            for n in range(args.slow_rounds):
                for mode, options in (("dev", []), ("release", ["--release"])):
                    target = work / f"target-{mode}"
                    shutil.rmtree(target, ignore_errors=True)
                    cmd = ["cargo", "build", "--offline", *options]
                    env = {"CARGO_TARGET_DIR": str(target)}
                    add("rust-axum", mode, "clean", timed(cmd, axum, env))
                    binary = target / ("release" if options else "debug") / "httpbin-rs-axum"
                    before = digest(binary)
                    edit_main(axum / "src/main.rs", n + (10 if options else 0))
                    add("rust-axum", mode, "edit-main", timed(cmd, axum, env))
                    assert digest(binary) != before
            sizes["rust-axum-release"] = (work / "target-release/release/httpbin-rs-axum").stat().st_size

        if "go" in args.variants and (ROOT / "httpbin-go").exists():
            go = work / "httpbin-go"
            shutil.rmtree(go, ignore_errors=True)
            shutil.copytree(ROOT / "httpbin-go", go, ignore=skip)
            for n in range(args.slow_rounds):
                cache = work / "gocache"
                subprocess.run(["go", "clean", "-cache"], env={**os.environ, "GOCACHE": str(cache)}, check=False)
                cmd, env = ["go", "build", "-o", str(work / "go-bin"), "."], {"GOCACHE": str(cache), "GOFLAGS": "-mod=mod"}
                add("go", "default", "clean", timed(cmd, go, env))
                before = digest(work / "go-bin")
                edit_main(go / "main.go", n)
                add("go", "default", "edit-main", timed(cmd, go, env))
                assert digest(work / "go-bin") != before
            sizes["go-bin"] = (work / "go-bin").stat().st_size
    finally:
        if auto_work:
            shutil.rmtree(work, ignore_errors=True)

    rustc_ver = subprocess.run(["rustc", "-V"], capture_output=True, text=True).stdout.strip()
    median = lambda v: sorted(v)[len(v) // 2]
    out = {"date": datetime.datetime.now().isoformat(timespec="seconds"), "cpus": os.cpu_count(), "rustc": rustc_ver,
           "seconds": results, "medians": {k: median(v) for k, v in results.items()}, "binary_bytes": sizes}
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out, indent=2))
    print(json.dumps(out["medians"], indent=1), sizes)


if __name__ == "__main__":
    main()
