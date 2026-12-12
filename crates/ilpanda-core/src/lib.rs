pub mod config;
pub mod crypto;
pub mod downloads;
pub mod permissions;
pub mod privacy;
pub mod profile;
pub mod workspace;

pub const APP_ID: &str = "io.github.d4ruerk.IlPanda";
pub const AUTHOR: &str = "d4ruerk";
pub const REPO_URL: &str = "https://github.com/d4ruerk/IlPanda";
pub const KOFI_URL: &str = "https://ko-fi.com/d4ruerk";
pub const ENGINE_NAME: &str = "Must";
pub const LICENSE_NAME: &str = "GNU GPL v3.0";
pub const INTERNAL_SCHEME: &str = "panda";

pub fn version() -> &'static str {
    "1.0.0"
}
