//! Compact process-tree metrics aggregation and follow-mode anomaly detection.
//!
//! Converts raw [`ProcessMetricsSample`] streams into bounded [`MetricsSection`]
//! snapshots (`current`, `min`, `max`, and concise alerts) and filters noisy
//! sample streams in follow mode down to meaningful changes (`"memory rising"`,
//! `"cpu pinned"`, `"handles rising"`, `"threads rising"`, `"sockets rising"`).

use std::collections::VecDeque;
use std::fmt::Write as _;

use crate::model::{
    MetricsAlert, MetricsAlertKind, MetricsSection, ProcessMetricsExtremes, ProcessMetricsSample,
};
use crate::render::format_bytes;

/// Threshold configuration for [`MetricsFollowTracker`] and `--watch` alerts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricsFollowConfig {
    /// Sliding comparison window in milliseconds (default: 10,000 ms).
    pub window_ms: u64,
    /// Minimum cooldown between repeated rising-resource alerts (default: 10,000 ms).
    pub cooldown_ms: u64,
    /// Percentage increase in memory within `window_ms` required to report `"memory rising"`.
    pub memory_rise_pct: u32,
    /// Minimum absolute memory increase in bytes required to report `"memory rising"`.
    pub min_memory_delta_bytes: u64,
    /// CPU threshold in tenths of a percent (`900` = `90.0%`) for `"cpu pinned"`.
    pub cpu_pin_tenths: u32,
    /// CPU recovery threshold in tenths of a percent (`600` = `60.0%`).
    pub cpu_recover_tenths: u32,
    /// Consecutive high-CPU samples required before reporting `"cpu pinned"`.
    pub cpu_pin_min_samples: usize,
    /// Percentage increase in OS handles required to report `"handles rising"`.
    pub handles_rise_pct: u32,
    /// Minimum absolute handle count increase required to report `"handles rising"`.
    pub min_handles_delta: u64,
    /// Percentage increase in OS threads required to report `"threads rising"`.
    pub threads_rise_pct: u32,
    /// Minimum absolute thread count increase required to report `"threads rising"`.
    pub min_threads_delta: u32,
    /// Percentage increase in open sockets required to report `"sockets rising"`.
    pub sockets_rise_pct: u32,
    /// Minimum absolute open socket increase required to report `"sockets rising"`.
    pub min_sockets_delta: u32,
}

impl Default for MetricsFollowConfig {
    fn default() -> Self {
        Self {
            window_ms: 10_000,
            cooldown_ms: 10_000,
            memory_rise_pct: 30,
            min_memory_delta_bytes: 512 * 1024,
            cpu_pin_tenths: 900,
            cpu_recover_tenths: 600,
            cpu_pin_min_samples: 3,
            handles_rise_pct: 50,
            min_handles_delta: 50,
            threads_rise_pct: 50,
            min_threads_delta: 10,
            sockets_rise_pct: 50,
            min_sockets_delta: 10,
        }
    }
}

/// Stateful evaluator for follow-mode metrics streams.
///
/// Retains only a bounded sliding window of recent samples and emits
/// [`MetricsAlert`] items exclusively when meaningful changes occur.
#[derive(Debug, Clone)]
pub struct MetricsFollowTracker {
    config: MetricsFollowConfig,
    samples: VecDeque<ProcessMetricsSample>,
    memory_anchor_ms: u64,
    handles_anchor_ms: u64,
    threads_anchor_ms: u64,
    sockets_anchor_ms: u64,
    last_memory_alert_ms: Option<u64>,
    last_handles_alert_ms: Option<u64>,
    last_threads_alert_ms: Option<u64>,
    last_sockets_alert_ms: Option<u64>,
    cpu_high_streak: usize,
    cpu_high_start_ms: Option<u64>,
    cpu_recover_streak: usize,
    cpu_pinned: bool,
}

impl Default for MetricsFollowTracker {
    fn default() -> Self {
        Self::new(MetricsFollowConfig::default())
    }
}

impl MetricsFollowTracker {
    /// Creates a new tracker with the given threshold configuration.
    #[must_use]
    pub fn new(config: MetricsFollowConfig) -> Self {
        Self {
            config,
            samples: VecDeque::new(),
            memory_anchor_ms: 0,
            handles_anchor_ms: 0,
            threads_anchor_ms: 0,
            sockets_anchor_ms: 0,
            last_memory_alert_ms: None,
            last_handles_alert_ms: None,
            last_threads_alert_ms: None,
            last_sockets_alert_ms: None,
            cpu_high_streak: 0,
            cpu_high_start_ms: None,
            cpu_recover_streak: 0,
            cpu_pinned: false,
        }
    }

    /// Returns the active threshold configuration.
    #[must_use]
    pub fn config(&self) -> &MetricsFollowConfig {
        &self.config
    }

    /// Ingests a new sample and returns any newly triggered meaningful-change alerts.
    pub fn push(&mut self, sample: ProcessMetricsSample) -> Vec<MetricsAlert> {
        let now = sample.timestamp_ms;
        self.samples.push_back(sample);

        // Retain samples within the configured window (plus one sample before
        // the boundary so trend baselines cover the full window), capped at 512.
        let cutoff = now.saturating_sub(self.config.window_ms);
        while self.samples.len() > 2 && self.samples[1].timestamp_ms < cutoff {
            self.samples.pop_front();
        }
        while self.samples.len() > 512 {
            self.samples.pop_front();
        }

        let mut alerts = Vec::new();
        if let Some(alert) = Self::check_counter_rising(
            &self.samples,
            self.config.cooldown_ms,
            &mut self.memory_anchor_ms,
            &mut self.last_memory_alert_ms,
            CounterSpec {
                kind: MetricsAlertKind::MemoryRising,
                rise_pct: self.config.memory_rise_pct,
                min_delta: self.config.min_memory_delta_bytes,
                as_bytes: true,
            },
            |s| Some(s.memory_bytes),
        ) {
            alerts.push(alert);
        }
        if let Some(alert) = self.check_cpu_state() {
            alerts.push(alert);
        }
        if let Some(alert) = Self::check_counter_rising(
            &self.samples,
            self.config.cooldown_ms,
            &mut self.handles_anchor_ms,
            &mut self.last_handles_alert_ms,
            CounterSpec {
                kind: MetricsAlertKind::HandlesRising,
                rise_pct: self.config.handles_rise_pct,
                min_delta: self.config.min_handles_delta,
                as_bytes: false,
            },
            |s| s.handles,
        ) {
            alerts.push(alert);
        }
        if let Some(alert) = Self::check_counter_rising(
            &self.samples,
            self.config.cooldown_ms,
            &mut self.threads_anchor_ms,
            &mut self.last_threads_alert_ms,
            CounterSpec {
                kind: MetricsAlertKind::ThreadsRising,
                rise_pct: self.config.threads_rise_pct,
                min_delta: u64::from(self.config.min_threads_delta),
                as_bytes: false,
            },
            |s| s.threads.map(u64::from),
        ) {
            alerts.push(alert);
        }
        if let Some(alert) = Self::check_counter_rising(
            &self.samples,
            self.config.cooldown_ms,
            &mut self.sockets_anchor_ms,
            &mut self.last_sockets_alert_ms,
            CounterSpec {
                kind: MetricsAlertKind::SocketsRising,
                rise_pct: self.config.sockets_rise_pct,
                min_delta: u64::from(self.config.min_sockets_delta),
                as_bytes: false,
            },
            |s| Some(u64::from(s.open_sockets)),
        ) {
            alerts.push(alert);
        }
        alerts
    }

    fn check_counter_rising<F>(
        samples: &VecDeque<ProcessMetricsSample>,
        cooldown_ms: u64,
        anchor_ms: &mut u64,
        last_alert_ms: &mut Option<u64>,
        spec: CounterSpec,
        extract: F,
    ) -> Option<MetricsAlert>
    where
        F: Fn(&ProcessMetricsSample) -> Option<u64>,
    {
        let now = samples.back()?.timestamp_ms;
        if let Some(last) = *last_alert_ms
            && now.saturating_sub(last) < cooldown_ms
        {
            return None;
        }
        let rise =
            detect_counter_rise(samples, *anchor_ms, spec.rise_pct, spec.min_delta, extract)?;
        *last_alert_ms = Some(now);
        *anchor_ms = now;
        let fmt_val = |v: u64| {
            if spec.as_bytes {
                format_bytes(v)
            } else {
                v.to_string()
            }
        };
        Some(MetricsAlert {
            kind: spec.kind,
            timestamp_ms: now,
            message: format!(
                "{}: {} -> {} (+{}% in {})",
                spec.kind.label(),
                fmt_val(rise.base_val),
                fmt_val(rise.current_val),
                rise.pct_increase,
                format_duration_ms(rise.span_ms),
            ),
        })
    }

    fn check_cpu_state(&mut self) -> Option<MetricsAlert> {
        let current = self.samples.back()?;
        let now = current.timestamp_ms;
        let cpu = current.cpu_pct_tenths?;

        if cpu >= self.config.cpu_pin_tenths {
            self.cpu_recover_streak = 0;
            self.cpu_high_streak += 1;
            if self.cpu_high_streak == 1 {
                self.cpu_high_start_ms = Some(now);
            }
            if !self.cpu_pinned && self.cpu_high_streak >= self.config.cpu_pin_min_samples {
                self.cpu_pinned = true;
                let span_ms = now.saturating_sub(self.cpu_high_start_ms.unwrap_or(now));
                return Some(MetricsAlert {
                    kind: MetricsAlertKind::CpuPinned,
                    timestamp_ms: now,
                    message: format!(
                        "cpu pinned: {:.1}% ({} samples / {})",
                        f64::from(cpu) / 10.0,
                        self.cpu_high_streak,
                        format_duration_ms(span_ms),
                    ),
                });
            }
        } else {
            self.cpu_high_streak = 0;
            self.cpu_high_start_ms = None;
            if self.cpu_pinned && cpu < self.config.cpu_recover_tenths {
                self.cpu_recover_streak += 1;
                if self.cpu_recover_streak >= 2 {
                    self.cpu_pinned = false;
                    self.cpu_recover_streak = 0;
                    return Some(MetricsAlert {
                        kind: MetricsAlertKind::CpuRecovered,
                        timestamp_ms: now,
                        message: format!("cpu recovered: {:.1}%", f64::from(cpu) / 10.0),
                    });
                }
            } else {
                self.cpu_recover_streak = 0;
            }
        }
        None
    }
}

struct CounterSpec {
    kind: MetricsAlertKind,
    rise_pct: u32,
    min_delta: u64,
    as_bytes: bool,
}

struct CounterRise {
    base_val: u64,
    current_val: u64,
    pct_increase: u64,
    span_ms: u64,
}

fn detect_counter_rise<F>(
    samples: &VecDeque<ProcessMetricsSample>,
    anchor_ms: u64,
    rise_pct: u32,
    min_delta: u64,
    extract: F,
) -> Option<CounterRise>
where
    F: Fn(&ProcessMetricsSample) -> Option<u64>,
{
    let anchored: Vec<(u64, u64)> = samples
        .iter()
        .filter(|s| s.timestamp_ms >= anchor_ms)
        .filter_map(|s| extract(s).map(|v| (s.timestamp_ms, v)))
        .collect();

    if anchored.len() < 3 {
        return None;
    }

    let (now_ms, current_val) = *anchored.last()?;
    let prior = &anchored[..anchored.len() - 1];
    // Pick the most recent trough (`<=`) so GC sawtooths (e.g. 10 -> 14 -> 10 -> 14)
    // reset the baseline to the latest dip and do not false-trigger as a leak.
    let mut base_idx = 0usize;
    let mut base_ms = prior[0].0;
    let mut base_val = prior[0].1;
    for (idx, &(ts, val)) in prior.iter().enumerate() {
        if val <= base_val {
            base_idx = idx;
            base_ms = ts;
            base_val = val;
        }
    }

    if base_val == 0 || current_val <= base_val {
        return None;
    }
    let delta = current_val - base_val;
    if delta < min_delta {
        return None;
    }

    let pct_increase = ((u128::from(delta) * 100) / u128::from(base_val)) as u64;
    if pct_increase < u64::from(rise_pct) {
        return None;
    }

    // Confirm a sustained upward trend from the latest trough rather than a transient spike.
    let tail = &anchored[base_idx..];
    if tail.len() < 3 {
        return None;
    }
    let mut strictly_rising = 0usize;
    let mut rising_or_flat = 0usize;
    let mut falling = 0usize;
    let mut window_max = base_val;
    for pair in tail.windows(2) {
        window_max = window_max.max(pair[1].1);
        if pair[1].1 > pair[0].1 {
            strictly_rising += 1;
            rising_or_flat += 1;
        } else if pair[1].1 == pair[0].1 {
            rising_or_flat += 1;
        } else {
            falling += 1;
        }
    }
    if strictly_rising < 2 || rising_or_flat <= falling {
        return None;
    }
    // Current value must remain near the observed high (>= 95% of window peak).
    if u128::from(current_val) * 100 < u128::from(window_max) * 95 {
        return None;
    }

    Some(CounterRise {
        base_val,
        current_val,
        pct_increase,
        span_ms: now_ms.saturating_sub(base_ms),
    })
}

/// Aggregates a sequence of samples (from a single capture or a `--watch`
/// window) into a compact [`MetricsSection`].
#[derive(Debug, Clone)]
pub struct MetricsAggregator {
    first_ts_ms: Option<u64>,
    current: Option<ProcessMetricsSample>,
    min: Option<ProcessMetricsExtremes>,
    max: Option<ProcessMetricsExtremes>,
    sample_count: usize,
    tracker: MetricsFollowTracker,
    alerts: Vec<MetricsAlert>,
}

impl Default for MetricsAggregator {
    fn default() -> Self {
        Self::new(MetricsFollowConfig::default())
    }
}

impl MetricsAggregator {
    /// Creates a new aggregator using the given anomaly detection thresholds.
    #[must_use]
    pub fn new(config: MetricsFollowConfig) -> Self {
        Self {
            first_ts_ms: None,
            current: None,
            min: None,
            max: None,
            sample_count: 0,
            tracker: MetricsFollowTracker::new(config),
            alerts: Vec::new(),
        }
    }

    /// Adds a sample to the aggregation window.
    pub fn push(&mut self, sample: ProcessMetricsSample) {
        if self.first_ts_ms.is_none() {
            self.first_ts_ms = Some(sample.timestamp_ms);
        }
        self.sample_count += 1;

        match &mut self.min {
            None => {
                self.min = Some(ProcessMetricsExtremes {
                    cpu_pct_tenths: sample.cpu_pct_tenths,
                    memory_bytes: sample.memory_bytes,
                    handles: sample.handles,
                    threads: sample.threads,
                    open_sockets: sample.open_sockets,
                });
            }
            Some(min) => {
                min.cpu_pct_tenths = opt_min(min.cpu_pct_tenths, sample.cpu_pct_tenths);
                min.memory_bytes = min.memory_bytes.min(sample.memory_bytes);
                min.handles = opt_min(min.handles, sample.handles);
                min.threads = opt_min(min.threads, sample.threads);
                min.open_sockets = min.open_sockets.min(sample.open_sockets);
            }
        }

        match &mut self.max {
            None => {
                self.max = Some(ProcessMetricsExtremes {
                    cpu_pct_tenths: sample.cpu_pct_tenths,
                    memory_bytes: sample.memory_bytes,
                    handles: sample.handles,
                    threads: sample.threads,
                    open_sockets: sample.open_sockets,
                });
            }
            Some(max) => {
                max.cpu_pct_tenths = opt_max(max.cpu_pct_tenths, sample.cpu_pct_tenths);
                max.memory_bytes = max.memory_bytes.max(sample.memory_bytes);
                max.handles = opt_max(max.handles, sample.handles);
                max.threads = opt_max(max.threads, sample.threads);
                max.open_sockets = max.open_sockets.max(sample.open_sockets);
            }
        }

        let triggered = self.tracker.push(sample.clone());
        self.alerts.extend(triggered);
        self.current = Some(sample);
    }

    /// Finalizes the aggregated [`MetricsSection`].
    ///
    /// When only 1 sample was collected, `min` and `max` are omitted to keep
    /// instant snapshots compact; over a `--watch` window (`sample_count > 1`),
    /// `min` and `max` are included.
    #[must_use]
    pub fn finish(self) -> MetricsSection {
        let window_ms = match (self.first_ts_ms, self.current.as_ref()) {
            (Some(first), Some(last)) => last.timestamp_ms.saturating_sub(first),
            _ => 0,
        };
        let include_range = self.sample_count > 1;
        MetricsSection {
            current: self.current,
            min: if include_range { self.min } else { None },
            max: if include_range { self.max } else { None },
            sample_count: self.sample_count,
            window_ms,
            alerts: self.alerts,
        }
    }
}

fn opt_min<T: Ord>(a: Option<T>, b: Option<T>) -> Option<T> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

fn opt_max<T: Ord>(a: Option<T>, b: Option<T>) -> Option<T> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

/// Formats a duration in milliseconds compactly (e.g. `450ms` or `2.5s`).
#[must_use]
pub fn format_duration_ms(ms: u64) -> String {
    if ms >= 1_000 {
        format!("{:.1}s", ms as f64 / 1_000.0)
    } else {
        format!("{ms}ms")
    }
}

/// Formats a single [`ProcessMetricsSample`] as a compact one-line summary.
#[must_use]
pub fn format_sample_summary(sample: &ProcessMetricsSample) -> String {
    let mut parts = Vec::with_capacity(5);
    if let Some(cpu) = sample.cpu_pct_tenths {
        parts.push(format!("cpu={:.1}%", f64::from(cpu) / 10.0));
    }
    parts.push(format!("mem={}", format_bytes(sample.memory_bytes)));
    if let Some(handles) = sample.handles {
        parts.push(format!("handles={handles}"));
    }
    if let Some(threads) = sample.threads {
        parts.push(format!("threads={threads}"));
    }
    parts.push(format!("sockets={}", sample.open_sockets));
    parts.join(" ")
}

/// Formats a follow-mode [`MetricsAlert`] line prefixed with wall-clock time.
#[must_use]
pub fn format_metrics_alert_line(wall_time: &str, alert: &MetricsAlert) -> String {
    let mut out = String::new();
    if !wall_time.is_empty() {
        out.push_str(wall_time);
        out.push(' ');
    }
    let _ = write!(out, "[metrics] {}", alert.message);
    out
}
