//! DPI desync engine in safe Rust. The strategies are inspired by zapret and its option names are
//! accepted, the implementation is our own.
#![forbid(unsafe_code)]

pub mod config;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod decoy;
pub mod engine;
pub mod net;
pub mod packet;
pub mod proto;
pub mod proxy;
pub mod strategy;
pub mod stream;
pub mod tls_mod;
