//! Appsnap CLI binary (full CLI wiring implemented in S5).

fn main() {
    println!(
        "appsnap {} (schema v{}; crates: {}, {}, {})",
        env!("CARGO_PKG_VERSION"),
        appsnap_core::SCHEMA_VERSION,
        appsnap_cdp::CRATE_NAME,
        appsnap_native::CRATE_NAME,
        appsnap_mcp::CRATE_NAME,
    );
}
