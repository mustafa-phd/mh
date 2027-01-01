use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
fn sum_proc_kib(path: &str, prefix: &str, first_only: bool) -> u64 {
    let Ok(text) = std::fs::read_to_string(path) else {
        return 0;
    };
    let mut sum = 0u64;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(prefix)
            && let Ok(kib) = rest.split_whitespace().next().unwrap_or("0").parse::<u64>()
        {
            if first_only {
                return kib;
            }
            sum = sum.saturating_add(kib);
        }
    }
    sum
}

#[cfg(target_os = "linux")]
fn proc_path(pid: Option<u32>, leaf: &str) -> String {
    match pid {
        Some(p) => format!("/proc/{p}/{leaf}"),
        None => format!("/proc/self/{leaf}"),
    }
}

pub fn read_proc_rss_kib(pid: Option<u32>) -> u64 {
    #[cfg(target_os = "linux")]
    {
        sum_proc_kib(&proc_path(pid, "status"), "VmRSS:", true)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        0
    }
}

pub fn read_proc_pss_kib(pid: Option<u32>) -> u64 {
    #[cfg(target_os = "linux")]
    {
        let rollup = sum_proc_kib(&proc_path(pid, "smaps_rollup"), "Pss:", true);
        if rollup > 0 {
            return rollup;
        }
        let sum = sum_proc_kib(&proc_path(pid, "smaps"), "Pss:", false);
        if sum > 0 {
            return sum;
        }
        if pid.is_none() {
            read_proc_rss_kib(None)
        } else {
            0
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        0
    }
}

pub fn percentile_us(sorted_ns: &[u64], pct: f64) -> f64 {
    if sorted_ns.is_empty() {
        return 0.0;
    }
    let idx = (((sorted_ns.len() - 1) as f64) * pct.clamp(0.0, 1.0)).round() as usize;
    sorted_ns[idx.min(sorted_ns.len() - 1)] as f64 / 1_000.0
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeakMemSample {
    pub server_rss_kib: u64,
    pub server_pss_kib: u64,
    pub client_rss_kib: u64,
    pub client_pss_kib: u64,
}

impl PeakMemSample {
    fn snapshot(server_pid: Option<u32>) -> Self {
        let client_rss_kib = read_proc_rss_kib(None);
        let client_pss_kib = read_proc_pss_kib(None);
        let (server_rss_kib, server_pss_kib) = match server_pid {
            Some(pid) => (read_proc_rss_kib(Some(pid)), read_proc_pss_kib(Some(pid))),
            None => (client_rss_kib, client_pss_kib),
        };
        Self { server_rss_kib, server_pss_kib, client_rss_kib, client_pss_kib }
    }

    fn max_with(self, other: Self) -> Self {
        Self {
            server_rss_kib: self.server_rss_kib.max(other.server_rss_kib),
            server_pss_kib: self.server_pss_kib.max(other.server_pss_kib),
            client_rss_kib: self.client_rss_kib.max(other.client_rss_kib),
            client_pss_kib: self.client_pss_kib.max(other.client_pss_kib),
        }
    }
}

/// Periodically samples target server and client RSS/PSS *during* active steady-state
/// benchmark load using a `Condvar` timer so peak active memory is captured without
/// post-load idle decay or shutdown sleep stalls.
pub struct PeakProcMemSampler {
    pid: Option<u32>,
    state: Arc<(Mutex<(bool, PeakMemSample)>, Condvar)>,
    handle: Option<thread::JoinHandle<()>>,
}

impl PeakProcMemSampler {
    pub fn start(pid: Option<u32>) -> Self {
        let init = PeakMemSample::snapshot(pid);
        let state = Arc::new((Mutex::new((false, init)), Condvar::new()));
        let bg = Arc::clone(&state);
        let handle = thread::spawn(move || {
            let (lock, cvar) = &*bg;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            while !guard.0 {
                drop(guard);
                let snap = PeakMemSample::snapshot(pid);
                guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                guard.1 = guard.1.max_with(snap);
                if guard.0 {
                    break;
                }
                let (next, _) = cvar.wait_timeout(guard, Duration::from_millis(2)).unwrap_or_else(|e| e.into_inner());
                guard = next;
            }
        });
        Self { pid, state, handle: Some(handle) }
    }

    pub fn finish_all(mut self) -> PeakMemSample {
        {
            let (lock, cvar) = &*self.state;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            guard.0 = true;
            cvar.notify_all();
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        let end = PeakMemSample::snapshot(self.pid);
        let (lock, _) = &*self.state;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.1.max_with(end)
    }
}

impl Drop for PeakProcMemSampler {
    fn drop(&mut self) {
        {
            let (lock, cvar) = &*self.state;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            guard.0 = true;
            cvar.notify_all();
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

pub fn scheduled_instant(worker_start: Instant, worker_idx: usize, iter_idx: usize, concurrency: usize, target_rps: usize) -> Instant {
    if target_rps == 0 {
        return Instant::now();
    }
    let worker_rps = ((target_rps as f64) / (concurrency.max(1) as f64)).max(1e-6);
    let interval = Duration::from_secs_f64(1.0 / worker_rps);
    let stagger = interval.mul_f64((worker_idx as f64) / (concurrency.max(1) as f64));
    worker_start + stagger + interval.saturating_mul(iter_idx as u32)
}
