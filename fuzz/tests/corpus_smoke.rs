use bench::{
    diff_oracle::ORACLE_MODES,
    stateful_fuzz::{fuzz_h1_bytes, fuzz_h2_bytes, fuzz_h3_bytes, fuzz_quic_bytes, fuzz_ws_bytes, fuzz_wt_bytes},
};
use marbhttp_workspace_fuzz::{
    mutators::{mutate_body, mutate_h2, mutate_h3_wt, mutate_headers, mutate_http1, mutate_stateful_ops, mutate_wire_h2, mutate_wire_wt_h3, MAX_MUTATED_BYTES},
    wire_stateful::{fuzz_h2_wire_stateful, fuzz_wt_h3_wire_stateful},
};
use std::{
    fs,
    path::{Path, PathBuf},
};

type MutatorFn = fn(&mut [u8], usize, usize, u32) -> usize;

fn corpus_files(subdir: &str) -> Vec<PathBuf> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus").join(subdir);
    let mut files: Vec<PathBuf> =
        fs::read_dir(&dir).unwrap_or_else(|e| panic!("failed to read corpus dir {}: {e}", dir.display())).map(|entry| entry.unwrap_or_else(|e| panic!("dir entry error: {e}")).path()).filter(|p| p.is_file()).collect();
    files.sort();
    assert!(!files.is_empty(), "corpus directory {} must not be empty", dir.display());
    files
}

fn run_oracle_modes(subdir: &str, modes: &[usize]) -> usize {
    let files = corpus_files(subdir);
    for path in &files {
        let bytes = fs::read(path).unwrap_or_else(|e| panic!("failed reading {}: {e}", path.display()));
        for &idx in modes {
            if let Err(e) = (ORACLE_MODES[idx].verify)(&bytes) {
                panic!("seed {} failed mode {}: {e}", path.display(), ORACLE_MODES[idx].name);
            }
        }
    }
    files.len()
}

fn run_stateful_corpus(subdir: &str, f: fn(&[u8]) -> Result<(), String>) -> usize {
    let files = corpus_files(subdir);
    for path in &files {
        let bytes = fs::read(path).unwrap_or_else(|e| panic!("failed reading {}: {e}", path.display()));
        if let Err(e) = f(&bytes) {
            panic!("seed {} failed stateful target {subdir}: {e}", path.display());
        }
    }
    files.len()
}

#[test]
fn all_ten_fuzz_all_modes_corpus_seeds_pass() {
    let n_http1 = run_oracle_modes("fuzz_http1", &[0, 1]);
    let n_headers = run_oracle_modes("fuzz_headers", &[2, 5, 6, 7]);
    let n_body = run_oracle_modes("fuzz_body", &[3, 4]);
    let n_h2 = run_oracle_modes("fuzz_h2_stateless", &[8]);
    let n_h3 = run_oracle_modes("fuzz_h3_stateless", &[9]);
    assert!(n_http1 >= 15, "expected rich fuzz_http1 corpus, got {n_http1}");
    assert!(n_headers >= 25, "expected rich fuzz_headers corpus, got {n_headers}");
    assert!(n_body >= 20, "expected rich fuzz_body corpus, got {n_body}");
    assert!(n_h2 >= 12, "expected rich fuzz_h2_stateless corpus, got {n_h2}");
    assert!(n_h3 >= 12, "expected rich fuzz_h3_stateless corpus, got {n_h3}");
}

#[test]
fn all_stateful_and_wire_corpus_seeds_pass() {
    assert!(run_stateful_corpus("fuzz_stateful_h2", fuzz_h2_bytes) >= 4);
    assert!(run_stateful_corpus("fuzz_stateful_h3", fuzz_h3_bytes) >= 4);
    assert!(run_stateful_corpus("fuzz_stateful_quic", fuzz_quic_bytes) >= 4);
    assert!(run_stateful_corpus("fuzz_stateful_wt", fuzz_wt_bytes) >= 4);
    assert!(run_stateful_corpus("fuzz_stateful_ws", fuzz_ws_bytes) >= 5);
    assert!(run_stateful_corpus("fuzz_stateful_h1", fuzz_h1_bytes) >= 5);
    assert!(run_stateful_corpus("fuzz_h2_wire_stateful", fuzz_h2_wire_stateful) >= 5);
    assert!(run_stateful_corpus("fuzz_wt_h3_wire_stateful", fuzz_wt_h3_wire_stateful) >= 4);
}

#[test]
fn custom_mutators_are_deterministic_bounded_and_panic_free() {
    let mutators: &[(&str, MutatorFn)] = &[
        ("http1", mutate_http1),
        ("body", mutate_body),
        ("headers", mutate_headers),
        ("h2", mutate_h2),
        ("h3_wt", mutate_h3_wt),
        ("stateful_ops", mutate_stateful_ops),
        ("wire_h2", mutate_wire_h2),
        ("wire_wt_h3", mutate_wire_wt_h3),
    ];

    for &(name, mutator) in mutators {
        // Zero max_size and shrinking max_size < size must never panic or exceed max_size.
        let mut tiny = [0x41u8; 32];
        assert_eq!(mutator(&mut tiny, 16, 0, 1), 0, "{name} violated max_size=0");
        let shrunk = mutator(&mut tiny, 32, 8, 2);
        assert!(shrunk <= 8, "{name} exceeded shrunk max_size=8: {shrunk}");

        // Determinism check for identical seed and input.
        let mut a = vec![0u8; 512];
        let mut b = vec![0u8; 512];
        a[..12].copy_from_slice(b"GET / HTTP/1");
        b[..12].copy_from_slice(b"GET / HTTP/1");
        let na = mutator(&mut a, 12, 256, 0x1234_5678);
        let nb = mutator(&mut b, 12, 256, 0x1234_5678);
        assert_eq!(na, nb, "{name} non-deterministic length");
        assert_eq!(&a[..na], &b[..nb], "{name} non-deterministic bytes");
        assert!(na <= 256);
    }
}

fn smoke_mutate_oracle(subdir: &str, modes: &[usize], mutator: MutatorFn, rounds: u32) {
    let files = corpus_files(subdir);
    let mut buf = vec![0u8; 1024];
    for r in 0..rounds {
        let seed_path = &files[(r as usize) % files.len()];
        let seed_bytes = fs::read(seed_path).unwrap_or_else(|e| panic!("read {}: {e}", seed_path.display()));
        let init_len = seed_bytes.len().min(buf.len());
        buf[..init_len].copy_from_slice(&seed_bytes[..init_len]);
        let n = mutator(&mut buf, init_len, 512, r.wrapping_mul(0x9E37_79B9).wrapping_add(1));
        assert!(n <= 512);
        for &idx in modes {
            if let Err(e) = (ORACLE_MODES[idx].verify)(&buf[..n]) {
                panic!("mutated {subdir} round {r} failed mode {}: {e}", ORACLE_MODES[idx].name);
            }
        }
    }
}

#[test]
fn mutated_smoke_across_all_oracle_and_wire_stateful_targets() {
    smoke_mutate_oracle("fuzz_http1", &[0, 1], mutate_http1, 40);
    smoke_mutate_oracle("fuzz_body", &[3, 4], mutate_body, 40);
    smoke_mutate_oracle("fuzz_headers", &[2, 5, 6, 7], mutate_headers, 40);
    smoke_mutate_oracle("fuzz_h2_stateless", &[8], mutate_h2, 40);
    smoke_mutate_oracle("fuzz_h3_stateless", &[9], mutate_h3_wt, 40);

    // Explicitly verify SetCookie::decode vs SetCookie::encode security prefix invariants on mutated inputs.
    for bad_cookie in [b"__Host-sid=1; Path=/".as_slice(), b"__Host-sid=1; Secure; Domain=example.com; Path=/", b"__Secure-tok=abc", b"__Http-tok=abc; Secure", b"sid=1; SameSite=None", b"sid=1; Partitioned"] {
        (ORACLE_MODES[2].verify)(bad_cookie).unwrap_or_else(|e| panic!("header_map oracle failed on {:?}: {e}", String::from_utf8_lossy(bad_cookie)));
    }

    let h2_seeds = corpus_files("fuzz_h2_wire_stateful");
    let wt_seeds = corpus_files("fuzz_wt_h3_wire_stateful");
    let mut buf = vec![0u8; 2048];
    for r in 0..64u32 {
        let h2_raw = fs::read(&h2_seeds[(r as usize) % h2_seeds.len()]).expect("read h2 wire seed");
        let len = h2_raw.len().min(buf.len());
        buf[..len].copy_from_slice(&h2_raw[..len]);
        let n = mutate_wire_h2(&mut buf, len, 1024, r.wrapping_mul(2654435761).wrapping_add(7));
        assert!(n <= 1024);
        fuzz_h2_wire_stateful(&buf[..n]).unwrap_or_else(|e| panic!("mutated h2 wire round {r} failed: {e}"));

        let wt_raw = fs::read(&wt_seeds[(r as usize) % wt_seeds.len()]).expect("read wt h3 wire seed");
        let len = wt_raw.len().min(buf.len());
        buf[..len].copy_from_slice(&wt_raw[..len]);
        let n = mutate_wire_wt_h3(&mut buf, len, 1024, r.wrapping_mul(2246822519).wrapping_add(13));
        assert!(n <= 1024);
        fuzz_wt_h3_wire_stateful(&buf[..n]).unwrap_or_else(|e| panic!("mutated wt h3 wire round {r} failed: {e}"));
    }

    // Boundary inputs: empty, tiny (1..3 bytes), and oversized (> 16 KiB) wire buffers.
    let huge = vec![0x5Au8; MAX_MUTATED_BYTES + 4096];
    for edge in [&[][..], &[0x00][..], &[0x02, 0x01][..], &[0x0f, 0x00, 0x00][..], &huge[..]] {
        fuzz_h2_wire_stateful(edge).unwrap_or_else(|e| panic!("h2 wire edge failed: {e}"));
        fuzz_wt_h3_wire_stateful(edge).unwrap_or_else(|e| panic!("wt h3 wire edge failed: {e}"));
    }
}
