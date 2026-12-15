//! Deterministic agent read/write lane separation, stealth tracker blocking,
//! and origin allowlisting for HostNavik.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecutionLane {
    /// Read-only scraping/research lane: GET/HEAD only, no form POST/PUT/DELETE,
    /// no cookie mutation export, no file upload submission.
    ReadOnly,
    /// Interactive lane: permits state-changing methods if origin is allowed.
    ReadWrite,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanePolicy {
    pub lane: ExecutionLane,
    pub allowed_origins: Option<Vec<String>>,
    pub block_trackers: bool,
    pub obey_robots: bool,
}

impl Default for LanePolicy {
    fn default() -> Self {
        Self {
            lane: ExecutionLane::ReadWrite,
            allowed_origins: None,
            block_trackers: false,
            obey_robots: false,
        }
    }
}

impl LanePolicy {
    pub fn read_only() -> Self {
        Self {
            lane: ExecutionLane::ReadOnly,
            ..Self::default()
        }
    }

    pub fn check_request(&self, method: &str, origin: &str, host: &str) -> Result<(), String> {
        let m = method.trim().to_ascii_uppercase();
        if self.lane == ExecutionLane::ReadOnly && !matches!(m.as_str(), "GET" | "HEAD" | "OPTIONS")
        {
            return Err(format!(
                "policy-lane: method {m} blocked in ReadOnly execution lane"
            ));
        }
        if let Some(allowed) = &self.allowed_origins {
            if !allowed.iter().any(|o| o.eq_ignore_ascii_case(origin)) {
                return Err("policy-lane: destination origin not in allowlist".to_string());
            }
        }
        if self.block_trackers && is_tracker_domain(host) {
            return Err("policy-lane: tracker domain blocked".to_string());
        }
        Ok(())
    }
}

/// Built-in stealth tracker / telemetry domain blocklist (pure Rust, zero external files).
pub fn is_tracker_domain(host: &str) -> bool {
    static TRACKERS: &[&str] = &[
        "google-analytics.com",
        "googletagmanager.com",
        "doubleclick.net",
        "googlesyndication.com",
        "facebook.net",
        "connect.facebook.net",
        "analytics.tiktok.com",
        "hotjar.com",
        "segment.io",
        "segment.com",
        "mixpanel.com",
        "amplitude.com",
        "sentry.io",
        "fullstory.com",
        "clarity.ms",
        "scorecardresearch.com",
        "quantserve.com",
        "adnxs.com",
        "criteo.com",
        "taboola.com",
        "outbrain.com",
        "newrelic.com",
        "nr-data.net",
        "bugsnag.com",
        "datadoghq.com",
        "fingerprintjs.com",
        "fpjs.io",
        "px-cloud.net",
        "datadome.co",
    ];
    let h = host.trim().to_ascii_lowercase();
    let h = h.trim_end_matches('.');
    TRACKERS
        .iter()
        .any(|t| h == *t || h.ends_with(&format!(".{t}")))
}

/// Helper to build a deduplicated tracker set for fast repeated lookups.
pub fn tracker_set() -> HashSet<&'static str> {
    [
        "google-analytics.com",
        "googletagmanager.com",
        "doubleclick.net",
        "googlesyndication.com",
        "facebook.net",
        "hotjar.com",
        "segment.io",
        "mixpanel.com",
        "amplitude.com",
        "clarity.ms",
        "scorecardresearch.com",
        "fingerprintjs.com",
    ]
    .into_iter()
    .collect()
}
