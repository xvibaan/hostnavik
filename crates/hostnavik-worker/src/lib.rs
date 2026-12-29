//! HostNavik out-of-process OS-sandboxed V8 worker & Rust supervisor/broker.

pub mod engine;
pub mod entry;
pub mod protocol;
pub mod sandbox;
pub mod supervisor;
pub mod v8_engine;

pub use engine::{BrowserEngine, EngineCapabilities, EngineKind, ServoEngine, V8WorkerEngine};
pub use entry::run_worker_stdio;
pub use protocol::{
    BrokerToWorker, IframeResult, IframeSeed, SubmittedForm, UploadedFileRecord, WorkerOutcome,
    WorkerRequest, WorkerToBroker,
};
pub use sandbox::SandboxReport;
pub use supervisor::{
    read_process_rss_kb, PersistentWorker, SupervisorConfig, WorkerPool, WorkerSupervisor,
};
