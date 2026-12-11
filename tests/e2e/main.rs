//! End-to-end tests: drive the real `openssl` CLI against the provider module.
//! One test binary, so every helper in `common` is used.

mod cli;
mod common;
mod local_rejections;
