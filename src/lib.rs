pub mod board;
pub mod board_ui;
pub mod cli;
pub mod crypto;
pub mod db;
pub mod mcp;
pub mod migrate;
pub mod oauth;
pub mod pg;
pub mod relay;
pub mod server;
pub mod types;
pub mod ui;
pub mod webhooks;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
