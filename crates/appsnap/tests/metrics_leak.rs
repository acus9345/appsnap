//! Live OS process memory-leak integration test for `appsnap metrics --follow`.
//!
//! Kept in its own integration test crate binary so committed memory growth in
//! this process does not interfere with concurrent tests in `e2e_cli.rs`.

#[cfg(windows)]
use std::process::{Command, Stdio};
#[cfg(windows)]
use std::thread;
#[cfg(windows)]
use std::time::Duration;

#[cfg(windows)]
use tempfile::TempDir;

#[cfg(windows)]
#[test]
fn cli_metrics_follow_reports_memory_rising_for_growing_leak() {
    let tmp = TempDir::new().expect("tempdir");
    let store = tmp.path().join("store");
    let self_pid = std::process::id().to_string();

    // Pre-allocate a clean 8 MiB working-set baseline so +30% growth is clear
    // and well above the minimum delta floor.
    let mut retained: Vec<Vec<u8>> = Vec::new();
    retained.push(allocate_committed_mb(8));

    let child = Command::new(env!("CARGO_BIN_EXE_appsnap"))
        .env("APPSNAP_HOME", &store)
        .args([
            "metrics",
            "--pid",
            &self_pid,
            "--follow",
            "--interval",
            "100",
            "--duration",
            "2400",
            "--window",
            "5000",
            "--mem-pct",
            "30",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn appsnap metrics --follow");

    // Let `appsnap` capture the baseline sample before ramping memory.
    thread::sleep(Duration::from_millis(350));

    // Gradually leak 6 x 4 MiB = +24 MiB committed pages (~3x baseline).
    for _ in 0..6 {
        retained.push(allocate_committed_mb(4));
        thread::sleep(Duration::from_millis(200));
    }

    let output = child.wait_with_output().expect("wait appsnap metrics");
    std::hint::black_box(&retained);
    drop(retained);

    assert!(
        output.status.success(),
        "appsnap metrics --follow failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
    assert!(
        lines.iter().any(|l| l.contains("memory rising")),
        "expected a concise 'memory rising' line in follow output:\n{stdout}"
    );
    assert!(
        lines.len() <= 3,
        "expected baseline + concise alert line(s), not a stream of ~20 samples (got {} lines):\n{stdout}",
        lines.len()
    );
}

#[cfg(windows)]
fn allocate_committed_mb(mb: usize) -> Vec<u8> {
    let bytes = mb * 1024 * 1024;
    let mut buf = vec![0u8; bytes];
    // Touch every 4 KiB page so the OS commits physical working-set pages.
    for idx in (0..bytes).step_by(4096) {
        buf[idx] = ((idx >> 12) as u8).wrapping_add(1);
    }
    buf
}
