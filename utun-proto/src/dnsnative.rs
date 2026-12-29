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

fn err_other(msg: &'static str) -> io::Error {
    io::Error::other(msg)
}

unsafe fn cf_string_create(s: &str) -> io::Result<CfString> {
    let cstr = CString::new(s)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "string contains NUL"))?;
    let out = unsafe {
        CFStringCreateWithCString(std::ptr::null(), cstr.as_ptr(), CF_STRING_ENCODING_UTF8)
    };
    if out.is_null() {
        return Err(err_other("CFStringCreateWithCString failed"));
    }
    Ok(out)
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
        let prefs = SCPreferencesCreate(std::ptr::null(), name, std::ptr::null());
        CFRelease(name);
        if prefs.is_null() {
            return Err(err_other("SCPreferencesCreate failed"));
        }
        let services = SCNetworkServiceCopyAll(prefs);
        CFRelease(prefs);
        if services.is_null() {
            return Err(err_other("SCNetworkServiceCopyAll failed"));
        }
        let count = CFArrayGetCount(services);
        let mut out = Vec::new();
        for i in 0..count {
            let svc = CFArrayGetValueAtIndex(services, i);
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
        CFRelease(services);
        Ok(out)
    }
}

pub fn service_name_for_device(device: &str) -> io::Result<String> {
    for svc in copy_all_services()? {
        if svc.bsd_name.as_deref() == Some(device) {
            return Ok(svc.name);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no network service found for device",
    ))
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

unsafe fn create_store() -> io::Result<CfType> {
    let name = cf_string_create("amneziars-helper")?;
    let store = SCDynamicStoreCreate(std::ptr::null(), name, std::ptr::null(), std::ptr::null());
    CFRelease(name);
    if store.is_null() {
        return Err(err_other("SCDynamicStoreCreate failed"));
    }
    Ok(store)
}

fn dns_key(uuid: &str) -> io::Result<CfString> {
    // SAFETY: uuid comes from SCNetworkServiceGetServiceID (UUID string).
    unsafe { cf_string_create(&format!("State:/Network/Service/{uuid}/DNS")) }
}

/// Read the DNS server list for a named service. A missing DNS dict or
/// missing `ServerAddresses` key means "no explicit servers" (empty).
pub fn get_dns_servers_native(service_name: &str) -> io::Result<Vec<IpAddr>> {
    let uuid = service_uuid_for_name(service_name)?;
    unsafe {
        let store = create_store()?;
        let key = dns_key(&uuid)?;
        let dict = SCDynamicStoreCopyValue(store, key);
        CFRelease(key);
        if dict.is_null() {
            CFRelease(store);
            return Ok(Vec::new());
        }
        let servers_key = cf_string_create("ServerAddresses")?;
        let arr = CFDictionaryGetValue(dict, servers_key);
        CFRelease(servers_key);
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
        CFRelease(dict);
        CFRelease(store);
        Ok(out)
    }
}

/// Set the DNS server list for a named service and verify by read-back.
/// Empty lists are rejected: clearing DNS stays with networksetup.
pub fn set_dns_servers_native(service_name: &str, servers: &[IpAddr]) -> io::Result<()> {
    if servers.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty DNS list must use networksetup fallback",
        ));
    }
    let uuid = service_uuid_for_name(service_name)?;
    unsafe {
        let store = create_store()?;
        let key = dns_key(&uuid)?;
        let current = SCDynamicStoreCopyValue(store, key);
        let mutable = if current.is_null() {
            CFDictionaryCreateMutable(
                std::ptr::null(),
                0,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            )
        } else {
            CFDictionaryCreateMutableCopy(std::ptr::null(), 0, current)
        };
        if mutable.is_null() {
            if !current.is_null() {
                CFRelease(current);
            }
            CFRelease(key);
            CFRelease(store);
            return Err(err_other("failed to copy DNS dictionary"));
        }
        let arr = CFArrayCreateMutable(
            std::ptr::null(),
            servers.len() as isize,
            &kCFTypeArrayCallBacks,
        );
        if arr.is_null() {
            CFRelease(mutable);
            if !current.is_null() {
                CFRelease(current);
            }
            CFRelease(key);
            CFRelease(store);
            return Err(err_other("CFArrayCreateMutable failed"));
        }
        for ip in servers {
            let text = cf_string_create(&ip.to_string())?;
            CFArrayAppendValue(arr, text);
            CFRelease(text);
        }
        let servers_key = cf_string_create("ServerAddresses")?;
        CFDictionarySetValue(mutable, servers_key, arr);
        CFRelease(servers_key);
        let ok = SCDynamicStoreSetValue(store, key, mutable);
        CFRelease(arr);
        CFRelease(mutable);
        if !current.is_null() {
            CFRelease(current);
        }
        CFRelease(key);
        CFRelease(store);
        if !ok {
            return Err(err_other("SCDynamicStoreSetValue failed"));
        }
    }
    let readback = get_dns_servers_native(service_name)?;
    if readback != servers {
        return Err(err_other("DNS set verification mismatch"));
    }
    Ok(())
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
