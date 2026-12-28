//! Live throughput from the TUN adapter's own byte counters.
//!
//! The counters come from Windows IP Helper (`MIB_IF_ROW2`), read by the
//! non-admin UI once a second while connected. This deliberately avoids a
//! sing-box Clash API listener: no extra local port, no secret to manage,
//! and the numbers are exactly what crossed the tunnel interface
//! (`InOctets` = download delivered to apps, `OutOctets` = upload sent by
//! apps into the tunnel).

/// Interface alias sing-box gives the TUN adapter.
pub const TUN_INTERFACE_NAME: &str = "Badban";

/// Picks the TUN adapter's `(download_bytes, upload_bytes)` counters.
///
/// Rows are `(alias, in_octets, out_octets)`. An exact alias wins; otherwise a
/// `Badban`-prefixed alias is accepted (Windows appends a suffix when a
/// stale adapter with the same name still exists).
#[must_use]
pub fn pick_tun_counters<'a>(
    rows: impl IntoIterator<Item = (&'a str, u64, u64)>,
) -> Option<(u64, u64)> {
    let mut prefixed = None;
    for (alias, in_octets, out_octets) in rows {
        if alias == TUN_INTERFACE_NAME {
            return Some((in_octets, out_octets));
        }
        if prefixed.is_none() && alias.starts_with(TUN_INTERFACE_NAME) {
            prefixed = Some((in_octets, out_octets));
        }
    }
    prefixed
}

/// Turns cumulative counters into per-second rates, re-baselining whenever
/// the counters reset (adapter recreated on reconnect) instead of showing
/// a bogus spike.
#[derive(Clone, Debug, Default)]
pub struct RateTracker {
    previous: Option<(u64, u64)>,
}

impl RateTracker {
    /// Feeds one counter sample taken `elapsed_secs` after the previous
    /// one; returns `(download_bytes_per_sec, upload_bytes_per_sec)`.
    pub fn sample(&mut self, counters: (u64, u64), elapsed_secs: f64) -> (f64, f64) {
        let rates = match self.previous {
            Some((prev_down, prev_up)) if elapsed_secs > 0.0 => (
                rate(counters.0, prev_down, elapsed_secs),
                rate(counters.1, prev_up, elapsed_secs),
            ),
            _ => (0.0, 0.0),
        };
        self.previous = Some(counters);
        rates
    }

    /// Forgets the baseline (call on disconnect).
    pub const fn reset(&mut self) {
        self.previous = None;
    }
}

fn rate(current: u64, previous: u64, elapsed_secs: f64) -> f64 {
    // A drop means the adapter was recreated and its counters restarted.
    current
        .checked_sub(previous)
        .map_or(0.0, |delta| delta as f64 / elapsed_secs)
}

/// Formats a byte rate for the status card, e.g. `0 B/s`, `812 KB/s`,
/// `3.4 MB/s`.
#[must_use]
pub fn format_rate(bytes_per_sec: f64) -> String {
    const UNITS: [&str; 4] = ["B/s", "KB/s", "MB/s", "GB/s"];
    let mut value = if bytes_per_sec.is_finite() && bytes_per_sec > 0.0 {
        bytes_per_sec
    } else {
        0.0
    };
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 || value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_alias_wins_over_prefixed() {
        let rows = [
            ("Ethernet", 10, 20),
            ("Badban 2", 30, 40),
            ("Badban", 50, 60),
        ];
        assert_eq!(pick_tun_counters(rows), Some((50, 60)));
    }

    #[test]
    fn prefixed_alias_is_the_fallback() {
        assert_eq!(
            pick_tun_counters([("Wi-Fi", 1, 2), ("Badban 3", 30, 40)]),
            Some((30, 40))
        );
        assert_eq!(pick_tun_counters([("Wi-Fi", 1, 2)]), None);
    }

    #[test]
    fn rates_are_deltas_over_elapsed() {
        let mut tracker = RateTracker::default();
        assert_eq!(tracker.sample((1_000, 500), 1.0), (0.0, 0.0));
        assert_eq!(tracker.sample((3_000, 1_500), 2.0), (1_000.0, 500.0));
    }

    #[test]
    fn counter_reset_rebaselines_without_a_spike() {
        let mut tracker = RateTracker::default();
        tracker.sample((10_000, 10_000), 1.0);
        // Adapter recreated: counters restart near zero.
        assert_eq!(tracker.sample((100, 50), 1.0), (0.0, 0.0));
        assert_eq!(tracker.sample((1_100, 550), 1.0), (1_000.0, 500.0));
        tracker.reset();
        assert_eq!(tracker.sample((5_000, 5_000), 1.0), (0.0, 0.0));
    }

    #[test]
    fn format_rate_scales() {
        assert_eq!(format_rate(0.0), "0 B/s");
        assert_eq!(format_rate(812.0), "812 B/s");
        assert_eq!(format_rate(1024.0), "1.0 KB/s");
        assert_eq!(format_rate(3.4 * 1024.0 * 1024.0), "3.4 MB/s");
        assert_eq!(format_rate(f64::NAN), "0 B/s");
    }
}
