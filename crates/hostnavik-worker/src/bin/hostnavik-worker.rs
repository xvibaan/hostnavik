//! Dedicated OS-sandboxed Rust JS worker binary (`hostnavik-worker`).
//! Delegates directly to `hostnavik_worker::run_worker_stdio()`.

fn main() {
    hostnavik_worker::run_worker_stdio();
}
