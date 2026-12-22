use std::hint::black_box;
use std::time::{Duration, Instant};

pub fn median(times: &mut [f64]) -> f64 {
    times.sort_by(|a, b| a.partial_cmp(b).unwrap());
    times[times.len() / 2]
}

pub fn bench_ns_per_iter<F: FnMut() -> usize>(
    warmup: Duration,
    round_dur: Duration,
    rounds: usize,
    batch_size: usize,
    mut f: F,
) -> f64 {
    assert!(
        batch_size >= 1 && rounds >= 1,
        "batch_size and rounds must both be at least 1"
    );

    if !warmup.is_zero() {
        let warm_start = Instant::now();
        while warm_start.elapsed() < warmup {
            black_box(f());
        }
    }

    let mut samples = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let mut iters = 0u64;
        let mut acc = 0usize;
        let start = Instant::now();
        loop {
            for _ in 0..batch_size {
                acc = acc.wrapping_add(black_box(f()));
            }
            iters += batch_size as u64;
            if start.elapsed() >= round_dur {
                break;
            }
        }
        black_box(acc);
        let secs = start.elapsed().as_secs_f64();
        samples.push(secs / iters as f64 * 1e9);
    }

    median(&mut samples)
}
