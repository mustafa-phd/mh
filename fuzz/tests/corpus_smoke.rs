use bench::{
    diff_oracle::ORACLE_MODES,
    stateful_fuzz::{fuzz_h1_bytes, fuzz_h2_bytes, fuzz_h3_bytes, fuzz_quic_bytes, fuzz_ws_bytes, fuzz_wt_bytes},
};
use marbhttp_workspace_fuzz::{
    mutators::{mutate_body, mutate_h2, mutate_h3_wt, mutate_headers, mutate_http1, mutate_stateful_ops, mutate_wire_h2, mutate_wire_wt_h3, push_quic_varint, push_wt_h3_record, MAX_MUTATED_BYTES},
    wire_stateful::{fuzz_h2_wire_stateful, fuzz_wt_h3_wire_stateful},
};
use std::{
    fs,
    path::{Path, PathBuf},
};

type MutatorFn = fn(&mut [u8], usize, usize, u32) -> usize;
type StatefulTargetFn = fn(&[u8]) -> Result<(), String>;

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

fn run_stateful_corpus(subdir: &str, f: StatefulTargetFn) -> usize {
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
    assert!(run_stateful_corpus("fuzz_stateful_h2", fuzz_h2_bytes) >= 5);
    assert!(run_stateful_corpus("fuzz_stateful_h3", fuzz_h3_bytes) >= 5);
    assert!(run_stateful_corpus("fuzz_stateful_quic", fuzz_quic_bytes) >= 5);
    assert!(run_stateful_corpus("fuzz_stateful_wt", fuzz_wt_bytes) >= 5);
    assert!(run_stateful_corpus("fuzz_stateful_ws", fuzz_ws_bytes) >= 5);
    assert!(run_stateful_corpus("fuzz_stateful_h1", fuzz_h1_bytes) >= 5);
    assert!(run_stateful_corpus("fuzz_h2_wire_stateful", fuzz_h2_wire_stateful) >= 5);
    assert!(run_stateful_corpus("fuzz_wt_h3_wire_stateful", fuzz_wt_h3_wire_stateful) >= 5);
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

fn smoke_mutate_stateful(subdir: &str, f: StatefulTargetFn, mutator: MutatorFn, rounds: u32, max_size: usize, seed_mul: u32, seed_add: u32) {
    let files = corpus_files(subdir);
    let mut buf = vec![0u8; max_size.max(1024)];
    for r in 0..rounds {
        let seed_path = &files[(r as usize) % files.len()];
        let seed_bytes = fs::read(seed_path).unwrap_or_else(|e| panic!("read {}: {e}", seed_path.display()));
        let init_len = seed_bytes.len().min(buf.len());
        buf[..init_len].copy_from_slice(&seed_bytes[..init_len]);
        let n = mutator(&mut buf, init_len, max_size, r.wrapping_mul(seed_mul).wrapping_add(seed_add));
        assert!(n <= max_size, "{subdir} mutator exceeded max_size {max_size}: {n}");
        f(&buf[..n]).unwrap_or_else(|e| panic!("mutated {subdir} round {r} failed: {e}"));
    }
}

#[test]
fn mutated_smoke_across_all_oracle_and_stateful_targets() {
    smoke_mutate_oracle("fuzz_http1", &[0, 1], mutate_http1, 40);
    smoke_mutate_oracle("fuzz_body", &[3, 4], mutate_body, 40);
    smoke_mutate_oracle("fuzz_headers", &[2, 5, 6, 7], mutate_headers, 40);
    smoke_mutate_oracle("fuzz_h2_stateless", &[8], mutate_h2, 40);
    smoke_mutate_oracle("fuzz_h3_stateless", &[9], mutate_h3_wt, 40);

    // Explicitly verify SetCookie::decode vs SetCookie::encode security prefix invariants on mutated inputs.
    for bad_cookie in [b"__Host-sid=1; Path=/".as_slice(), b"__Host-sid=1; Secure; Domain=example.com; Path=/", b"__Secure-tok=abc", b"__Http-tok=abc; Secure", b"sid=1; SameSite=None", b"sid=1; Partitioned"] {
        (ORACLE_MODES[2].verify)(bad_cookie).unwrap_or_else(|e| panic!("header_map oracle failed on {:?}: {e}", String::from_utf8_lossy(bad_cookie)));
    }

    // Mutated smoke across both raw wire-byte stateful targets.
    smoke_mutate_stateful("fuzz_h2_wire_stateful", fuzz_h2_wire_stateful, mutate_wire_h2, 64, 1024, 2_654_435_761, 7);
    smoke_mutate_stateful("fuzz_wt_h3_wire_stateful", fuzz_wt_h3_wire_stateful, mutate_wire_wt_h3, 64, 1024, 2_246_822_519, 13);

    // Mutated smoke across all 6 opcode-driven stateful targets.
    let opcode_stateful_targets: &[(&str, StatefulTargetFn, u32)] = &[
        ("fuzz_stateful_h1", fuzz_h1_bytes, 17),
        ("fuzz_stateful_h2", fuzz_h2_bytes, 23),
        ("fuzz_stateful_h3", fuzz_h3_bytes, 29),
        ("fuzz_stateful_quic", fuzz_quic_bytes, 31),
        ("fuzz_stateful_wt", fuzz_wt_bytes, 37),
        ("fuzz_stateful_ws", fuzz_ws_bytes, 41),
    ];
    for &(subdir, target_fn, salt) in opcode_stateful_targets {
        smoke_mutate_stateful(subdir, target_fn, mutate_stateful_ops, 64, 512, 0x9E37_79B9, salt);
    }

    // Boundary inputs: empty, tiny (1..3 bytes), and oversized (> 16 KiB) buffers across all stateful targets.
    let huge = vec![0x5Au8; MAX_MUTATED_BYTES + 4096];
    for edge in [&[][..], &[0x00][..], &[0x02, 0x01][..], &[0x0f, 0x00, 0x00][..], &huge[..]] {
        fuzz_h2_wire_stateful(edge).unwrap_or_else(|e| panic!("h2 wire edge failed: {e}"));
        fuzz_wt_h3_wire_stateful(edge).unwrap_or_else(|e| panic!("wt h3 wire edge failed: {e}"));
        for &(subdir, target_fn, _) in opcode_stateful_targets {
            target_fn(edge).unwrap_or_else(|e| panic!("{subdir} boundary edge (len={}) failed: {e}", edge.len()));
        }
    }
}

#[test]
fn wt_h3_wire_stateful_enforces_tight_stream_wt_and_qpack_invariants() {
    // Preseed server-role H3+WT control & QPACK streams (mode = 0x02: server + preseed).
    let mut wire = vec![0x02u8];
    // QPACK encoder stream: SetDynamicTableCapacity(256) + InsertWithLiteralName("x-fuzz", "ok").
    push_wt_h3_record(&mut wire, 2, 0, b"\x3f\xc1\x01\x46x-fuzz\x02ok");
    // Open 20 request streams (exceeding H3_MAX_ACTIVE_STREAMS = 16) with valid HEADERS frames.
    let mut hdr_frame = Vec::new();
    let static_get = b"\x00\x00\xd1\xd7\x50\x0bexample.com\xc1";
    push_quic_varint(&mut hdr_frame, 0x01);
    push_quic_varint(&mut hdr_frame, static_get.len() as u64);
    hdr_frame.extend_from_slice(static_get);
    for sid_hint in 0..20u8 {
        push_wt_h3_record(&mut wire, 4, sid_hint & 0x0F, &hdr_frame);
    }
    // Attempt 6 WebTransport Extended CONNECT sessions (exceeding H3_MAX_WT_SESSIONS = 4).
    let mut wt_frame = Vec::new();
    let wt_headers = b"\x00\x00\xd1\xd7\x50\x0afuzz.local\xc1\x27\x02:protocol\x0cwebtransport";
    push_quic_varint(&mut wt_frame, 0x01);
    push_quic_varint(&mut wt_frame, wt_headers.len() as u64);
    wt_frame.extend_from_slice(wt_headers);
    for sid_hint in 0..6u8 {
        push_wt_h3_record(&mut wire, 4, sid_hint, &wt_frame);
    }
    // QPACK decoder stream: InsertCountIncrement(1) + SectionAcknowledgment(0) + invalid regression attempt.
    push_wt_h3_record(&mut wire, 3, 0, b"\x01\x80");
    // Control stream: two GOAWAY frames (decreasing then invalid increasing ID).
    let mut goaway_seq = Vec::new();
    push_quic_varint(&mut goaway_seq, 0x07);
    push_quic_varint(&mut goaway_seq, 1);
    push_quic_varint(&mut goaway_seq, 8);
    push_quic_varint(&mut goaway_seq, 0x07);
    push_quic_varint(&mut goaway_seq, 1);
    push_quic_varint(&mut goaway_seq, 12);
    push_wt_h3_record(&mut wire, 1, 0, &goaway_seq);

    fuzz_wt_h3_wire_stateful(&wire).unwrap_or_else(|e| panic!("wt_h3_wire_stateful tight invariant sequence failed: {e}"));
}
