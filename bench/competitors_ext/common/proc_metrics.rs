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
