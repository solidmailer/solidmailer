//! Shared state and management operations for solidMailer.
pub mod auth;
pub mod backup;
pub mod config;
pub mod core;
mod credentials;
pub mod dav;
pub mod db;
pub mod delivery;
mod delivery_store;
pub mod directory;
pub mod dns;
#[cfg(feature = "exchange")]
pub mod exchange;
pub mod filters;
pub mod forwarding;
pub mod http;
pub mod integrations;
pub mod jmap;
pub mod limits;
pub mod logging;
pub mod mail;
mod mail_index;
mod mailbox_store;
pub mod management;
pub mod management_access;
pub mod model;
pub mod net;
pub mod protocols;
pub mod recovery;
pub mod server;
pub mod storage;
pub mod tls;
pub mod update;
mod web;
pub mod xml;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SOURCE_URL: &str = "https://github.com/solidmailer/solidmailer";
