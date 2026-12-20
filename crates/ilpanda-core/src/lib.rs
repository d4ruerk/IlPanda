// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

pub mod audio_ui;
pub mod config;
pub mod crypto;
pub mod discord_rpc;
pub mod downloads;
pub mod i18n;
pub mod importer;
pub mod news;
pub mod permissions;
pub mod privacy;
pub mod profile;
pub mod translator;
pub mod wallpapers;
pub mod workspace;

pub const APP_ID: &str = "io.github.d4ruerk.IlPanda";
pub const AUTHOR: &str = "d4ruerk";
pub const REPO_URL: &str = "https://github.com/d4ruerk/IlPanda";
pub const KOFI_URL: &str = "https://ko-fi.com/d4ruerk";
pub const ENGINE_NAME: &str = "Must";
pub const LICENSE_NAME: &str = "GPL-3.0-or-later";
pub const INTERNAL_SCHEME: &str = "panda";
pub const CRYPTO_AUDIT_DISCLOSURE: &str =
    "Implementazione crittografica propria (ChaCha20-Poly1305 / PBKDF2-HMAC-SHA256) non ancora sottoposta ad audit esterno";

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
