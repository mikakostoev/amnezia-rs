//! Native DNS access via SystemConfiguration (H7).
//!
//! Service discovery uses `SCNetworkServiceCopyAll` on a default
//! preferences object (NULL prefsID — verified by live probe: explicit
//! prefsID strings returned zero services). DNS server lists are read
//! and written through the DynamicStore key
//! `State:/Network/Service/<service-uuid>/DNS`, key `ServerAddresses`.
//!
//! Every write is verified by reading the value back; callers fall back
//! to `networksetup` on any error from this module, so a native failure
//! can never leave DNS half-applied without the fallback also trying.
//! Empty server lists are rejected here on purpose: clearing DNS keeps
//! the existing `networksetup -setdnsservers ... Empty` semantics.
//!
//! All CoreFoundation objects are wrapped in an RAII guard (`CfOwned`) so
//! every early error path releases exactly what it acquired.

use std::ffi::{CStr, CString};
use std::io;
use std::net::IpAddr;
use std::os::raw::{c_char, c_void};

type CfType = *const c_void;
type CfString = *const c_void;

const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

#[link(name = "SystemConfiguration", kind = "framework")]
extern "C" {
    fn SCPreferencesCreate(allocator: CfType, name: CfString, prefs_id: CfString) -> CfType;
    fn SCNetworkServiceCopyAll(prefs: CfType) -> CfType;
    fn SCNetworkServiceGetName(service: CfType) -> CfString;
    fn SCNetworkServiceGetServiceID(service: CfType) -> CfString;
    fn SCNetworkServiceGetInterface(service: CfType) -> CfType;
    fn SCNetworkInterfaceGetBSDName(iface: CfType) -> CfString;
    fn SCDynamicStoreCreate(
        allocator: CfType,
        name: CfString,
        callback: *const c_void,
        context: *const c_void,
    ) -> CfType;
    fn SCDynamicStoreCopyValue(store: CfType, key: CfString) -> CfType;
    fn SCDynamicStoreSetValue(store: CfType, key: CfString, value: CfType) -> bool;
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    static kCFTypeArrayCallBacks: c_void;
    static kCFTypeDictionaryKeyCallBacks: c_void;
    static kCFTypeDictionaryValueCallBacks: c_void;
    fn CFStringCreateWithCString(allocator: CfType, cstr: *const c_char, encoding: u32)
        -> CfString;
    fn CFStringGetCStringPtr(s: CfString, encoding: u32) -> *const c_char;
    fn CFStringGetLength(s: CfString) -> isize;
    fn CFStringGetMaximumSizeForEncoding(len: isize, encoding: u32) -> isize;
    fn CFStringGetCString(s: CfString, buf: *mut c_char, buflen: isize, encoding: u32) -> bool;
    fn CFArrayGetCount(a: CfType) -> isize;
    fn CFArrayGetValueAtIndex(a: CfType, idx: isize) -> CfType;
    fn CFArrayCreateMutable(allocator: CfType, capacity: isize, callbacks: *const c_void)
        -> CfType;
    fn CFArrayAppendValue(a: CfType, value: CfType);
    fn CFDictionaryGetValue(d: CfType, key: CfType) -> CfType;
    fn CFDictionaryCreateMutable(
        allocator: CfType,
        capacity: isize,
        key_callbacks: *const c_void,
        value_callbacks: *const c_void,
    ) -> CfType;
    fn CFDictionaryCreateMutableCopy(allocator: CfType, capacity: isize, dict: CfType) -> CfType;
    fn CFDictionarySetValue(dict: CfType, key: CfType, value: CfType);
    fn CFRelease(t: CfType);
}

/// Owned CoreFoundation object released exactly once on drop.
struct CfOwned(CfType);

impl CfOwned {
    fn new(ptr: CfType, what: &'static str) -> io::Result<Self> {
        if ptr.is_null() {
            Err(err_other(what))
        } else {
            Ok(Self(ptr))
        }
    }

    fn from_copy(ptr: CfType) -> Option<Self> {
        if ptr.is_null() {
            None
        } else {
            Some(Self(ptr))
        }
    }

    fn as_ptr(&self) -> CfType {
        self.0
    }
}

impl Drop for CfOwned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: each CfOwned owns one +1 reference acquired by a
            // Create/Copy call.
            unsafe { CFRelease(self.0) };
        }
    }
}

fn err_other(msg: &'static str) -> io::Error {
    io::Error::other(msg)
}

unsafe fn cf_string_create(s: &str) -> io::Result<CfOwned> {
    let cstr = CString::new(s)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "string contains NUL"))?;
    let out = unsafe {
        CFStringCreateWithCString(std::ptr::null(), cstr.as_ptr(), CF_STRING_ENCODING_UTF8)
    };
    CfOwned::new(out, "CFStringCreateWithCString failed")
}

/// Copy a borrowed CFString into an owned Rust String (never frees the
/// borrowed pointer: `CFStringGetCStringPtr` returns internal storage).
unsafe fn cf_string_to_string(s: CfString) -> Option<String> {
    if s.is_null() {
        return None;
    }
    let ptr = unsafe { CFStringGetCStringPtr(s, CF_STRING_ENCODING_UTF8) };
    if !ptr.is_null() {
        return Some(
            unsafe { CStr::from_ptr(ptr) }
                .to_string_lossy()
                .into_owned(),
        );
    }
    let len = unsafe { CFStringGetLength(s) };
    let max = unsafe { CFStringGetMaximumSizeForEncoding(len, CF_STRING_ENCODING_UTF8) } + 1;
    if max <= 0 {
        return None;
    }
    let mut buf = vec![0u8; max as usize];
    let ok = unsafe {
        CFStringGetCString(
            s,
            buf.as_mut_ptr() as *mut c_char,
            max,
            CF_STRING_ENCODING_UTF8,
        )
    };
    if !ok {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    Some(String::from_utf8_lossy(&buf[..end]).into_owned())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceInfo {
    pub name: String,
    pub uuid: String,
    pub bsd_name: Option<String>,
}

/// Snapshot of all network services (name, UUID, BSD device name).
/// Returns an empty vec only when the copy succeeds with zero services;
/// any null result is an error so callers can fall back.
pub fn copy_all_services() -> io::Result<Vec<ServiceInfo>> {
    unsafe {
        let name = cf_string_create("amneziars-helper")?;
        let prefs = CfOwned::new(
            SCPreferencesCreate(std::ptr::null(), name.as_ptr(), std::ptr::null()),
            "SCPreferencesCreate failed",
        )?;
        drop(name);
        let services = CfOwned::new(
            SCNetworkServiceCopyAll(prefs.as_ptr()),
            "SCNetworkServiceCopyAll failed",
        )?;
        drop(prefs);
        let count = CFArrayGetCount(services.as_ptr());
        let mut out = Vec::new();
        for i in 0..count {
            let svc = CFArrayGetValueAtIndex(services.as_ptr(), i);
            if svc.is_null() {
                continue;
            }
            let Some(svc_name) = cf_string_to_string(SCNetworkServiceGetName(svc)) else {
                continue;
            };
            let Some(uuid) = cf_string_to_string(SCNetworkServiceGetServiceID(svc)) else {
                continue;
            };
            let iface = SCNetworkServiceGetInterface(svc);
            let bsd_name = if iface.is_null() {
                None
            } else {
                cf_string_to_string(SCNetworkInterfaceGetBSDName(iface))
            };
            out.push(ServiceInfo {
                name: svc_name,
                uuid,
                bsd_name,
            });
        }
        Ok(out)
    }
}

/// Find the service (name + UUID) backing a BSD device like `en0` in one
/// snapshot, so callers can reuse the UUID for get/set/read-back.
pub fn service_for_device(device: &str) -> io::Result<ServiceInfo> {
    for svc in copy_all_services()? {
        if svc.bsd_name.as_deref() == Some(device) {
            return Ok(svc);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no network service found for device",
    ))
}

pub fn service_name_for_device(device: &str) -> io::Result<String> {
    Ok(service_for_device(device)?.name)
}

pub fn service_uuid_for_name(name: &str) -> io::Result<String> {
    for svc in copy_all_services()? {
        if svc.name == name {
            return Ok(svc.uuid);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no network service found by name",
    ))
}

fn parse_server_address(text: &str) -> io::Result<IpAddr> {
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Ok(ip);
    }
    // Scoped form `fe80::1%en0`: accept the bare address (scope is the
    // service's own device by construction in DynamicStore values).
    if let Some((addr, _scope)) = text.split_once('%') {
        if let Ok(ip) = addr.parse::<IpAddr>() {
            return Ok(ip);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "unexpected DNS server address in DynamicStore",
    ))
}

unsafe fn create_store() -> io::Result<CfOwned> {
    let name = cf_string_create("amneziars-helper")?;
    let store = SCDynamicStoreCreate(
        std::ptr::null(),
        name.as_ptr(),
        std::ptr::null(),
        std::ptr::null(),
    );
    CfOwned::new(store, "SCDynamicStoreCreate failed")
}

fn dns_key(uuid: &str) -> io::Result<CfOwned> {
    // SAFETY: uuid comes from SCNetworkServiceGetServiceID (UUID string).
    unsafe { cf_string_create(&format!("State:/Network/Service/{uuid}/DNS")) }
}

/// Read the DNS server list for a known service UUID. A missing DNS dict or
/// missing `ServerAddresses` key means "no explicit servers" (empty).
pub fn get_dns_servers_native_uuid(uuid: &str) -> io::Result<Vec<IpAddr>> {
    unsafe {
        let store = create_store()?;
        let key = dns_key(uuid)?;
        let dict = match CfOwned::from_copy(SCDynamicStoreCopyValue(store.as_ptr(), key.as_ptr())) {
            Some(dict) => dict,
            None => return Ok(Vec::new()),
        };
        let servers_key = cf_string_create("ServerAddresses")?;
        let arr = CFDictionaryGetValue(dict.as_ptr(), servers_key.as_ptr());
        let mut out = Vec::new();
        if !arr.is_null() {
            for i in 0..CFArrayGetCount(arr) {
                let item = CFArrayGetValueAtIndex(arr, i);
                let text = cf_string_to_string(item).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "non-string DNS server in DynamicStore",
                    )
                })?;
                out.push(parse_server_address(&text)?);
            }
        }
        Ok(out)
    }
}

/// Read the DNS server list for a named service (resolves UUID first).
pub fn get_dns_servers_native(service_name: &str) -> io::Result<Vec<IpAddr>> {
    let uuid = service_uuid_for_name(service_name)?;
    get_dns_servers_native_uuid(&uuid)
}

/// Set the DNS server list for a known service UUID and verify by read-back.
/// Empty lists are rejected: clearing DNS stays with networksetup.
pub fn set_dns_servers_native_uuid(uuid: &str, servers: &[IpAddr]) -> io::Result<()> {
    if servers.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty DNS list must use networksetup fallback",
        ));
    }
    unsafe {
        let store = create_store()?;
        let key = dns_key(uuid)?;
        let current = CfOwned::from_copy(SCDynamicStoreCopyValue(store.as_ptr(), key.as_ptr()));
        let mutable = match &current {
            None => CFDictionaryCreateMutable(
                std::ptr::null(),
                0,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            ),
            Some(current) => CFDictionaryCreateMutableCopy(std::ptr::null(), 0, current.as_ptr()),
        };
        let mutable = CfOwned::new(mutable, "failed to copy DNS dictionary")?;
        let arr = CfOwned::new(
            CFArrayCreateMutable(
                std::ptr::null(),
                servers.len() as isize,
                &kCFTypeArrayCallBacks,
            ),
            "CFArrayCreateMutable failed",
        )?;
        for ip in servers {
            let text = cf_string_create(&ip.to_string())?;
            CFArrayAppendValue(arr.as_ptr(), text.as_ptr());
            drop(text);
        }
        let servers_key = cf_string_create("ServerAddresses")?;
        CFDictionarySetValue(mutable.as_ptr(), servers_key.as_ptr(), arr.as_ptr());
        let ok = SCDynamicStoreSetValue(store.as_ptr(), key.as_ptr(), mutable.as_ptr());
        if !ok {
            return Err(err_other("SCDynamicStoreSetValue failed"));
        }
    }
    // Read-back verification using the same UUID (no service re-enumeration).
    let readback = get_dns_servers_native_uuid(uuid)?;
    if readback != servers {
        return Err(err_other("DNS set verification mismatch"));
    }
    Ok(())
}

/// Set the DNS server list for a named service and verify by read-back.
pub fn set_dns_servers_native(service_name: &str, servers: &[IpAddr]) -> io::Result<()> {
    if servers.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty DNS list must use networksetup fallback",
        ));
    }
    let uuid = service_uuid_for_name(service_name)?;
    set_dns_servers_native_uuid(&uuid, servers)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "live system: reads host network services/DNS via SystemConfiguration"]
    fn live_copy_all_services_and_dns_read() {
        let services = copy_all_services().expect("copy all services");
        for svc in &services {
            let servers = get_dns_servers_native(&svc.name)
                .unwrap_or_else(|e| panic!("DNS read for {:?}: {e}", svc.name));
            let _ = servers;
        }
    }

    #[test]
    fn parse_server_address_accepts_scoped_and_plain() {
        assert_eq!(
            parse_server_address("192.168.0.1").unwrap(),
            "192.168.0.1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            parse_server_address("fe80::1%en0").unwrap(),
            "fe80::1".parse::<IpAddr>().unwrap()
        );
        assert!(parse_server_address("not-an-ip").is_err());
    }
}
