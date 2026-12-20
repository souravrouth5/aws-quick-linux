//! Platform-independent core of the AWS Quick Linux recreation.
//!
//! Everything here mirrors observed behaviour of the official Electron
//! main process (`dist/main/*.js` in the v1.2.4760 `app.asar`); see
//! `../../ANALYSIS.md` for the evidence map. No GUI toolkit is used, so
//! this crate builds and is unit-tested on any target (including the
//! aarch64 Termux box used for development).

pub mod auth;
pub mod config;
pub mod deeplink;
pub mod discovery;
pub mod gateway_codec;
pub mod helper;
pub mod invoke;
pub mod ipc;
pub mod localfs;
pub mod sigv4;
pub mod sncs;
pub mod sncs_ws;
pub mod token;
pub mod util;
pub mod ws;

pub use config::Config;
