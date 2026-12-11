//! Shared state and management operations for solidMailer.
pub mod auth;
pub mod backup;
pub mod config;
pub mod core;
pub mod dav;
pub mod db;
pub mod delivery;
pub mod http;
pub mod limits;
pub mod mail;
pub mod management;
pub mod model;
pub mod net;
pub mod protocols;
pub mod server;
pub mod storage;
pub mod tls;
pub mod update;
pub mod xml;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SOURCE_URL: &str = "https://github.com/solidmailer/solidmailer";
