//! `jprof-daemon` — privileged collector and Unix-socket JSON-RPC server.
//!
//! The daemon owns the BPF skeletons, the active probe configuration and the
//! session database.  `jprof-mcp` is a thin unprivileged translator over the
//! same newline-delimited JSON-RPC protocol.

pub mod c2c;
pub mod overview;
pub mod pipeline;
pub mod psi;
pub mod query;
pub mod server;
pub mod session_data;

pub use server::{
    parse_socket_mode, resolve_group_gid, serve, serve_with_options, validate_configure_params,
    CaptureWindowParams, ConfigureProbesParams, DaemonState, RpcError, RpcRequest, SocketOptions,
    DEFAULT_SOCKET,
};
