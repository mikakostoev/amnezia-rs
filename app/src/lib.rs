//! AmneziaRust application library.
//!
//! CLI-first layout: all business logic lives in shared modules
//! ([`service`], [`helper`], [`keychain`], [`prefs`], [`install`]) and is
//! exposed through two thin frontends — the `amnezia` CLI ([`cli`]) and the
//! menu bar UI (`src/main.rs`, binary `amnezia-menubar`). Frontends must
//! not reimplement service operations.

pub mod cli;
pub mod helper;
pub mod install;
pub mod keychain;
pub mod prefs;
pub mod service;
