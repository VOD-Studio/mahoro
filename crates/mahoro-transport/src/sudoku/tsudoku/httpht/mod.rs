//! `httpht` HTTP/1.1, HTTP/2, and HTTP/3 tunnel carrier for Sudoku v2 (`tsudoku`).

pub mod client;
pub mod server;
pub mod token;

use std::time::Duration;

pub const MAX_PUSH: usize = 256 << 10;
pub const MAX_BUFFER: usize = 1 << 20;
pub const PULL_MIN: Duration = Duration::from_secs(20);
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
pub const BACKLOG: usize = 64;
pub const WINDOW: u32 = 16;

pub use client::{Dialer, H3DialFn, H3DialFuture, HttpDialFn, HttpDialFuture, HttphtClientStream};
pub use server::{FallbackHttpHandler, HttphtServerStream, Server, ServerHandle};
