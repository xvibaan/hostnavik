//! Pluggable Rust `BrowserEngine` abstraction for HostNavik.
//!
//! Currently ships with:
//! - `EngineKind::V8Worker` (active): Out-of-process OS-sandboxed V8 worker (`deno_core`) +
//!   `html5ever` DOM + `cssparser` + `taffy` layout + `tiny-skia` rasterizer.
//! - `EngineKind::Servo` (feature-gated `#[cfg(feature = "servo")]`): Embedder contract for
//!   `libservo` (SpiderMonkey + Stylo + WebRender) for heavy web apps (e.g., Telegram Web,
//!   Google Docs, Figma). Fails closed with an explicit error if compiled without `--features servo`
//!   so callers never receive a false-positive result.

use serde::{Deserialize, Serialize};

use crate::protocol::{WorkerOutcome, WorkerRequest};
use crate::supervisor::{SupervisorConfig, WorkerSupervisor};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EngineKind {
    V8Worker,
    Servo,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineCapabilities {
    pub engine: EngineKind,
    pub html5_parser: bool,
    pub css_cascade: bool,
    pub javascript_es2023: bool,
    pub es_modules: bool,
    pub web_workers: bool,
    pub service_worker: bool,
    pub indexed_db: bool,
    pub web_assembly: bool,
    pub full_css_grid_and_paint: bool,
    pub heavy_spa_ready: bool,
}

pub trait BrowserEngine: Send + Sync {
    fn kind(&self) -> EngineKind;
    fn capabilities(&self) -> EngineCapabilities;
    fn execute_page(&self, req: WorkerRequest) -> Result<WorkerOutcome, String>;
}

/// Active out-of-process OS-sandboxed V8 worker engine.
pub struct V8WorkerEngine {
    supervisor: WorkerSupervisor,
}

impl V8WorkerEngine {
    pub fn new(config: SupervisorConfig) -> Self {
        Self {
            supervisor: WorkerSupervisor::new(config),
        }
    }
}

impl BrowserEngine for V8WorkerEngine {
    fn kind(&self) -> EngineKind {
        EngineKind::V8Worker
    }

    fn capabilities(&self) -> EngineCapabilities {
        EngineCapabilities {
            engine: EngineKind::V8Worker,
            html5_parser: true,
            css_cascade: true,
            javascript_es2023: true,
            es_modules: false,
            web_workers: false,
            service_worker: false,
            indexed_db: false,
            web_assembly: false,
            full_css_grid_and_paint: false,
            heavy_spa_ready: false,
        }
    }

    fn execute_page(&self, req: WorkerRequest) -> Result<WorkerOutcome, String> {
        self.supervisor.execute(req)
    }
}

/// Fail-closed Servo embedder adapter.
///
/// To enable real `libservo` embedding, build on a machine with >=32 GB free disk,
/// >=16 GB RAM, and Servo's `libservo` crate wired under `--features servo`.
pub struct ServoEngine;

impl ServoEngine {
    pub fn new() -> Result<Self, String> {
        #[cfg(feature = "servo")]
        {
            Ok(Self)
        }
        #[cfg(not(feature = "servo"))]
        {
            Err(
                "servo-engine: compiled without `--features servo` (libservo not linked; fail-closed)"
                    .into(),
            )
        }
    }
}

impl BrowserEngine for ServoEngine {
    fn kind(&self) -> EngineKind {
        EngineKind::Servo
    }

    fn capabilities(&self) -> EngineCapabilities {
        EngineCapabilities {
            engine: EngineKind::Servo,
            html5_parser: true,
            css_cascade: true,
            javascript_es2023: true,
            es_modules: true,
            web_workers: true,
            service_worker: false,
            indexed_db: false,
            web_assembly: true,
            full_css_grid_and_paint: true,
            heavy_spa_ready: false,
        }
    }

    fn execute_page(&self, _req: WorkerRequest) -> Result<WorkerOutcome, String> {
        Err(
            "servo-engine: libservo runtime not linked in this build (compile with `--features servo`)"
                .into(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn servo_engine_fails_closed_when_not_linked() {
        assert!(ServoEngine::new().is_err());
    }

    #[test]
    fn v8_worker_capabilities_report_honest_limits() {
        let eng = V8WorkerEngine::new(SupervisorConfig::default());
        let caps = eng.capabilities();
        assert_eq!(caps.engine, EngineKind::V8Worker);
        assert!(caps.html5_parser);
        assert!(caps.javascript_es2023);
        assert!(!caps.es_modules);
        assert!(!caps.service_worker);
        assert!(!caps.heavy_spa_ready);
    }
}
