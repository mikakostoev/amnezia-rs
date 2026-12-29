//! macOS Keychain storage for full profile `.conf` text.
//!
//! Service: `dev.amneziars.menubar.profiles.v2`
//! Account: profile name (config file stem)
//! Value:   full `.conf` bytes (never logged or included in errors)
//!
//! Do not read, update, or delete the legacy `dev.amneziars.menubar.profiles`
//! service: those items were created by ad-hoc-signed builds and their ACL is
//! pinned to the old cdhash, so accessing them can block on a Keychain prompt
//! (or fail with `errSecInvalidOwnerEdit` on delete). Old items are left
//! orphaned for optional manual cleanup in Keychain Access.

use security_framework::passwords::{
    delete_generic_password, get_generic_password, set_generic_password,
};

pub const KC_SERVICE: &str = "dev.amneziars.menubar.profiles.v2";
const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;

fn kc_err(e: security_framework::base::Error) -> String {
    format!("Keychain error ({}): {}", e.code(), e)
}

pub fn save_profile(account: &str, raw_conf: &[u8]) -> Result<(), String> {
    set_generic_password(KC_SERVICE, account, raw_conf).map_err(kc_err)
}

pub fn load_profile(account: &str) -> Result<Option<Vec<u8>>, String> {
    match get_generic_password(KC_SERVICE, account) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(None),
        Err(e) => Err(kc_err(e)),
    }
}

pub fn delete_profile(account: &str) -> Result<(), String> {
    match delete_generic_password(KC_SERVICE, account) {
        Ok(()) => Ok(()),
        Err(e) if e.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(()),
        Err(e) => Err(kc_err(e)),
    }
}
