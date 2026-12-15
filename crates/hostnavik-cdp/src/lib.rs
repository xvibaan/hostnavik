//! HostNavik WebSocket Chrome DevTools Protocol (CDP) server and MCP stdio/HTTP server.

pub mod cdp;
pub mod mcp;

pub use cdp::{CdpServer, CdpSessionState};
pub use mcp::{handle_mcp_request, run_mcp_http, run_mcp_stdio};
