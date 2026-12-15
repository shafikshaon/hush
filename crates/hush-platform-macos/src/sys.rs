//! macOS system calls: boot time, processes, interfaces, resolvers, users and
//! socket peers.
#![allow(unsafe_code)]

use std::ffi::CStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hush_core::net::IpNet;

use crate::codesign::AuditToken;

/// `audit_token_t` as C sees it: a struct passed by value.
#[repr(C)]
#[derive(Clone, Copy)]
struct CAuditToken {
    val: [u32; 8],
}

#[link(name = "bsm")]
unsafe extern "C" {
    fn audit_token_to_pid(token: CAuditToken) -> libc::pid_t;
    fn audit_token_to_euid(token: CAuditToken) -> libc::uid_t;
    fn audit_token_to_pidversion(token: CAuditToken) -> libc::c_int;
}

unsafe extern "C" {
    fn proc_pidpath(pid: libc::c_int, buffer: *mut libc::c_void, size: u32) -> libc::c_int;
}

const PROC_PIDPATHINFO_MAXSIZE: usize = 4 * 1024;
const SOL_LOCAL: libc::c_int = 0;
const LOCAL_PEERTOKEN: libc::c_int = 6;
const ADMIN_GID: libc::gid_t = 80;

/// When the Mac booted, in Unix seconds.
pub fn boot_time() -> Option<u64> {
    let mut tv = libc::timeval { tv_sec: 0, tv_usec: 0 };
    let mut size = std::mem::size_of::<libc::timeval>();
    // SAFETY: the name is NUL-terminated; tv and size describe a valid buffer of the right type.
    let rc = unsafe {
        libc::sysctlbyname(c"kern.boottime".as_ptr(), (&mut tv as *mut libc::timeval).cast(), &mut size, std::ptr::null_mut(), 0)
    };
    (rc == 0).then(|| u64::try_from(tv.tv_sec).unwrap_or(0))
}

/// Whether a process with this PID exists.
pub fn process_alive(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if pid <= 0 {
        return false;
    }
    // SAFETY: signal 0 only checks for existence and permission.
    let rc = unsafe { libc::kill(pid, 0) };
    rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// Executable path of a process.
pub fn pid_path(pid: u32) -> Option<String> {
    let mut buf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE];
    // SAFETY: buf is valid for the given size.
    let n = unsafe { proc_pidpath(libc::c_int::try_from(pid).ok()?, buf.as_mut_ptr().cast(), u32::try_from(buf.len()).ok()?) };
    if n <= 0 {
        return None;
    }
    buf.truncate(usize::try_from(n).ok()?);
    String::from_utf8(buf).ok()
}

/// PID, PID version and effective user of an audit token.
pub fn token_info(token: &AuditToken) -> (u32, u32, u32) {
    let t = CAuditToken { val: *token };
    // SAFETY: these functions only read fields of the token passed by value.
    unsafe {
        (
            u32::try_from(audit_token_to_pid(t)).unwrap_or(0),
            u32::try_from(audit_token_to_pidversion(t)).unwrap_or(0),
            audit_token_to_euid(t),
        )
    }
}

/// Audit token of the peer of a connected Unix socket.
pub fn peer_audit_token(fd: std::os::fd::RawFd) -> Option<AuditToken> {
    let mut token: AuditToken = [0; 8];
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<AuditToken>()).ok()?;
    // SAFETY: token and len describe a valid buffer; fd is a socket owned by the caller.
    let rc = unsafe { libc::getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, (&mut token as *mut AuditToken).cast(), &mut len) };
    (rc == 0).then_some(token)
}

/// This process's own audit token (used by tests).
pub fn own_audit_token() -> Option<AuditToken> {
    let (a, b) = std::os::unix::net::UnixStream::pair().ok()?;
    let _ = b;
    peer_audit_token(std::os::fd::AsRawFd::as_raw_fd(&a))
}

/// Whether a user is in the admin group.
pub fn is_admin(uid: u32) -> bool {
    if uid == 0 {
        return true;
    }
    // SAFETY: getpwuid returns a pointer to static storage or null; we copy what we need at once.
    let (name, gid) = unsafe {
        let pw = libc::getpwuid(uid);
        if pw.is_null() {
            return false;
        }
        (CStr::from_ptr((*pw).pw_name).to_owned(), (*pw).pw_gid)
    };
    let mut groups = vec![0 as libc::c_int; 64];
    let mut n = libc::c_int::try_from(groups.len()).unwrap_or(64);
    // SAFETY: name is NUL-terminated; groups has room for n entries. On macOS getgrouplist takes c_int.
    let rc = unsafe { libc::getgrouplist(name.as_ptr(), gid as libc::c_int, groups.as_mut_ptr(), &mut n) };
    if rc < 0 {
        return false;
    }
    groups.truncate(usize::try_from(n).unwrap_or(0));
    groups.contains(&(ADMIN_GID as libc::c_int))
}

/// Networks of the active interfaces (excluding loopback).
pub fn local_networks() -> Vec<IpNet> {
    let mut out = Vec::new();
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: on success ifap points to a list we must free with freeifaddrs.
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 {
        return out;
    }
    let mut cur = ifap;
    while !cur.is_null() {
        // SAFETY: cur is a valid node of the list returned by getifaddrs.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        if ifa.ifa_flags & (libc::IFF_UP as u32) == 0 || ifa.ifa_flags & (libc::IFF_LOOPBACK as u32) != 0 {
            continue;
        }
        if let (Some(addr), Some(mask)) = (sockaddr_ip(ifa.ifa_addr), sockaddr_ip(ifa.ifa_netmask)) {
            let len = match mask {
                IpAddr::V4(m) => u32::from(m).count_ones(),
                IpAddr::V6(m) => u128::from(m).count_ones(),
            };
            if let Ok(net) = IpNet::new(addr, u8::try_from(len).unwrap_or(0))
                && !out.contains(&net)
            {
                out.push(net);
            }
        }
    }
    // SAFETY: ifap came from getifaddrs.
    unsafe { libc::freeifaddrs(ifap) };
    out
}

fn sockaddr_ip(sa: *const libc::sockaddr) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    // SAFETY: sa points to a sockaddr whose family tells us the concrete type.
    unsafe {
        match i32::from((*sa).sa_family) {
            libc::AF_INET => {
                let sin = &*(sa.cast::<libc::sockaddr_in>());
                Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr))))
            }
            libc::AF_INET6 => {
                let sin6 = &*(sa.cast::<libc::sockaddr_in6>());
                Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)))
            }
            _ => None,
        }
    }
}

/// Resolvers from `/etc/resolv.conf`, which macOS keeps in sync with the active configuration.
pub fn dns_servers() -> Vec<IpAddr> {
    let text = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    parse_resolv_conf(&text)
}

/// Parses `nameserver` lines.
pub fn parse_resolv_conf(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .filter_map(|rest| rest.trim().split('%').next().and_then(|a| a.parse().ok()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basics_work_on_this_mac() {
        let boot = boot_time().unwrap();
        assert!(boot > 1_600_000_000);
        assert!(process_alive(std::process::id()));
        assert!(!process_alive(0));
        assert!(pid_path(std::process::id()).unwrap().contains("hush_platform_macos"));
        let token = own_audit_token().unwrap();
        let (pid, _, euid) = token_info(&token);
        assert_eq!(pid, std::process::id());
        // SAFETY: geteuid has no preconditions.
        assert_eq!(euid, unsafe { libc::geteuid() });
        assert!(is_admin(0));
        let _ = local_networks();
    }

    #[test]
    fn parses_resolv_conf() {
        let text = "#\n# macOS Notice\nnameserver 192.168.1.1\nnameserver fe80::1%en0\nsearch lan\nnameserver bogus\n";
        assert_eq!(parse_resolv_conf(text), vec!["192.168.1.1".parse::<IpAddr>().unwrap(), "fe80::1".parse().unwrap()]);
    }
}

/// The tunnel interface (utun, ipsec, ppp) carrying the default route, if a VPN is up.
pub fn default_tunnel() -> Option<String> {
    let out = std::process::Command::new("/sbin/route").args(["-n", "get", "default"]).output().ok()?;
    parse_default_tunnel(&String::from_utf8_lossy(&out.stdout))
}

/// Parses `route -n get default` for a tunnel interface.
pub fn parse_default_tunnel(text: &str) -> Option<String> {
    let iface = text.lines().find_map(|l| l.trim().strip_prefix("interface:"))?.trim();
    ["utun", "ipsec", "ppp", "tun"].iter().any(|p| iface.starts_with(p)).then(|| iface.to_owned())
}

#[cfg(test)]
mod tunnel_tests {
    #[test]
    fn finds_vpn_tunnels() {
        assert_eq!(super::parse_default_tunnel("   route to: default\n  interface: utun4\n").as_deref(), Some("utun4"));
        assert_eq!(super::parse_default_tunnel("  interface: en0\n"), None);
        assert_eq!(super::parse_default_tunnel("route: writing to routing socket: not in table\n"), None);
    }
}
