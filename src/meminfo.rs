//! System memory figures from /proc/meminfo, shared by the memory guards.
//!
//! Reading /proc/meminfo costs tens of microseconds, so the guards can afford
//! it on every call. On a system without it every figure is absent and the
//! guards stay silent.

use std::fs::read_to_string;

pub const GIB: u64 = 1024 * 1024 * 1024;

pub struct MemInfo {
    pub total: u64,
    pub available: u64,
    /// tmpfs and shared memory: RAM-backed /tmp lands here.
    pub shmem: u64,
}

impl MemInfo {
    pub fn read() -> Option<MemInfo> {
        MemInfo::parse(&read_to_string("/proc/meminfo").ok()?)
    }

    pub fn parse(raw: &str) -> Option<MemInfo> {
        let mut total = None;
        let mut available = None;
        let mut shmem = None;
        for line in raw.lines() {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let slot = match key {
                "MemTotal" => &mut total,
                "MemAvailable" => &mut available,
                "Shmem" => &mut shmem,
                _ => continue,
            };
            let kib: u64 = value.trim().trim_end_matches("kB").trim().parse().ok()?;
            *slot = Some(kib * 1024);
        }
        let total = total.filter(|t| *t > 0)?;
        Some(MemInfo {
            total,
            available: available?,
            shmem: shmem.unwrap_or(0),
        })
    }

    /// Share of memory in use, the way `free` counts it: everything not available.
    pub fn used_percent(&self) -> f64 {
        (self.total.saturating_sub(self.available)) as f64 * 100.0 / self.total as f64
    }
}

pub fn gib(bytes: u64) -> String {
    format!("{:.1} GiB", bytes as f64 / GIB as f64)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "MemTotal:       64287744 kB\nMemFree:         4572104 kB\n\
                          MemAvailable:    7329000 kB\nBuffers:            1024 kB\n\
                          Shmem:          19746556 kB\n";

    #[test]
    fn parses_the_three_figures() {
        let info = MemInfo::parse(SAMPLE).unwrap();
        assert_eq!(info.total, 64287744 * 1024);
        assert_eq!(info.available, 7329000 * 1024);
        assert_eq!(info.shmem, 19746556 * 1024);
        assert!((info.used_percent() - 88.6).abs() < 0.1);
    }

    #[test]
    fn needs_total_and_available() {
        assert!(MemInfo::parse("MemTotal: 100 kB\n").is_none());
        assert!(MemInfo::parse("MemAvailable: 100 kB\n").is_none());
        assert!(MemInfo::parse("").is_none());
    }
}
