//! The system extension's logic, called by the Swift shim through a C ABI
//! (`include/hush_extension.h`).
//!
//! Swift only marshals flows and applies verdicts. Everything else is here:
//! identity from audit tokens, the [`DataPlane`], the daemon connection with
//! reconnects, and the timer that settles UDP pauses.
#![allow(unsafe_code)]

use std::collections::HashMap;
use std::ffi::{CStr, c_char};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::net::UnixStream;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hush_core::{Direction, ProcessIdentity, protocol};
use hush_ipc::ext::{DaemonToExt, ExtToDaemon, FlowInfo, FlowProcess, HostnameSource};
use hush_ipc::{ClientKind, DnsRecord, Hello, HelloReply, VERSION};
use hush_platform_macos::dataplane::{DataPlane, Resume, Verdict};

/// Verdict codes shared with Swift.
pub const ALLOW: i32 = 0;
/// See [`ALLOW`].
pub const DENY: i32 = 1;
/// See [`ALLOW`].
pub const PAUSE: i32 = 2;
/// See [`ALLOW`].
pub const PEEK_OUTBOUND: i32 = 3;
/// See [`ALLOW`].
pub const ALLOW_PEEK_DNS: i32 = 4;

/// Resume callback type.
pub type ResumeFn = extern "C" fn(u64, bool);
/// Log callback type.
pub type LogFn = extern "C" fn(i32, *const c_char);

struct Ext {
    dp: Mutex<DataPlane>,
    dns: std::sync::RwLock<Option<std::sync::Arc<hush_dns::DnsEngine>>>,
    split: Mutex<Vec<hush_dns::SplitDomain>>,
    runtime: tokio::runtime::Runtime,
    /// Flows waiting for their first outbound bytes.
    peeking: Mutex<HashMap<u64, FlowInfo>>,
    identities: Mutex<HashMap<(u32, u32), FlowProcess>>,
    to_daemon: mpsc::Sender<ExtToDaemon>,
    resume: ResumeFn,
    log: LogFn,
}

static EXT: OnceLock<Ext> = OnceLock::new();

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn log(level: i32, msg: &str) {
    if let Some(e) = EXT.get()
        && let Ok(c) = std::ffi::CString::new(msg.replace('\0', " "))
    {
        (e.log)(level, c.as_ptr());
    }
}

impl Ext {
    /// Rebuilds the DNS engine from the latest settings.
    fn rebuild_dns(&self) {
        let settings = self.dp.lock().ok().and_then(|dp| dp.dns_settings().cloned());
        let engine = settings.filter(hush_core::DnsSettings::needs_proxy).map(|s| {
            let mut e = hush_dns::DnsEngine::new(s);
            if let Ok(split) = self.split.lock() {
                e.set_split(split.clone());
            }
            std::sync::Arc::new(e)
        });
        if let Ok(mut slot) = self.dns.write() {
            // Keep the existing engine (and its connections and metrics) if nothing changed.
            let same = matches!((&*slot, &engine), (Some(a), Some(b)) if a.settings() == b.settings());
            if !same {
                *slot = engine;
            }
        }
    }

    fn flush(&self, dp: &mut DataPlane) {
        for m in dp.outbox.drain(..) {
            let _ = self.to_daemon.send(m);
        }
    }

    fn resume_all(&self, resumes: Vec<Resume>) {
        for r in resumes {
            (self.resume)(r.flow_id, r.allow);
        }
    }

    fn identity(&self, token: &[u8]) -> Option<FlowProcess> {
        let token = hush_platform_macos::codesign::token_from_bytes(token)?;
        let (pid, pidversion, euid) = hush_platform_macos::sys::token_info(&token);
        if let Ok(cache) = self.identities.lock()
            && let Some(p) = cache.get(&(pid, pidversion))
        {
            return Some(p.clone());
        }
        let code = hush_platform_macos::codesign::Code::for_audit_token(&token);
        let path = code.as_ref().and_then(|c| c.path()).or_else(|| hush_platform_macos::sys::pid_path(pid))?;
        // Bundles report their directory; rules use the main executable.
        let path =
            if path.ends_with(".app") || path.ends_with(".app/") { hush_platform_macos::sys::pid_path(pid).unwrap_or(path) } else { path };
        let identity = ProcessIdentity {
            path: path.into(),
            code_id: code.as_ref().and_then(hush_platform_macos::codesign::Code::code_id),
            uid: euid,
            // Same convention as the reference product: UIDs below 500 are the system, except the guest account.
            is_system: euid < 500 && euid != 201,
        };
        let p = FlowProcess { identity, pid };
        if let Ok(mut cache) = self.identities.lock() {
            if cache.len() > 4096 {
                cache.clear();
            }
            cache.insert((pid, pidversion), p.clone());
        }
        Some(p)
    }
}

/// A writer that forwards each formatted line to the Swift log callback.
struct LogSink;

impl Write for LogSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let text = String::from_utf8_lossy(buf);
        let line = text.trim_end();
        if !line.is_empty() {
            let level = if line.contains("ERROR") { 2 } else { 1 };
            log(level, line);
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn verdict_code(v: Verdict) -> i32 {
    match v {
        Verdict::Allow => ALLOW,
        Verdict::Deny => DENY,
        Verdict::Pause => PAUSE,
        Verdict::PeekOutbound => PEEK_OUTBOUND,
    }
}

/// Runs `f`, turning a panic into the fallback (allow) so nothing unwinds into Swift.
fn guarded<T>(fallback: T, f: impl FnOnce() -> T) -> T {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(v) => v,
        Err(_) => {
            log(2, "internal error; flow allowed");
            fallback
        }
    }
}

/// # Safety
/// `p` must be NULL or a valid NUL-terminated string.
unsafe fn opt_str(p: *const c_char) -> Option<String> {
    if p.is_null() {
        return None;
    }
    // SAFETY: caller guarantees a valid C string.
    Some(unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned())
}

/// # Safety
/// `p` must be NULL or point to `len` readable bytes.
unsafe fn bytes<'a>(p: *const u8, len: usize) -> &'a [u8] {
    if p.is_null() || len == 0 {
        return &[];
    }
    // SAFETY: caller guarantees `len` readable bytes.
    unsafe { std::slice::from_raw_parts(p, len) }
}

fn daemon_link(path: String) {
    std::thread::Builder::new()
        .name("hush-daemon-link".into())
        .spawn(move || {
            let mut backoff = 1u64;
            loop {
                match UnixStream::connect(&path) {
                    Ok(s) => {
                        backoff = 1;
                        if let Err(e) = serve(s) {
                            log(1, &format!("daemon connection ended: {e}"));
                        }
                        if let Some(ext) = EXT.get()
                            && let Ok(mut dp) = ext.dp.lock()
                        {
                            dp.daemon_disconnected(now());
                        }
                    }
                    Err(e) => {
                        if backoff == 1 {
                            log(1, &format!("waiting for the daemon at {path}: {e}"));
                        }
                    }
                }
                std::thread::sleep(Duration::from_secs(backoff));
                backoff = (backoff * 2).min(10);
            }
        })
        .ok();
}

static WRITER: Mutex<Option<UnixStream>> = Mutex::new(None);

fn serve(s: UnixStream) -> Result<(), hush_ipc::IpcError> {
    let Some(ext) = EXT.get() else { return Ok(()) };
    let mut r = s.try_clone()?;
    let mut w = s;
    hush_ipc::codec::write_frame(&mut w, &Hello { kind: ClientKind::Extension, version: VERSION })?;
    match hush_ipc::codec::read_frame::<_, HelloReply>(&mut r)? {
        HelloReply::Accepted(_) => {}
        HelloReply::Refused(why) => return Err(hush_ipc::IpcError::Refused(why)),
    }
    log(1, "connected to the daemon");
    if let Ok(mut slot) = WRITER.lock() {
        *slot = Some(w);
    }
    if let Ok(mut dp) = ext.dp.lock() {
        dp.daemon_connected();
    }
    loop {
        let msg: DaemonToExt = hush_ipc::codec::read_frame(&mut r)?;
        let dns_update = matches!(msg, DaemonToExt::Dns(_));
        let resumes = match ext.dp.lock() {
            Ok(mut dp) => dp.handle(msg),
            Err(_) => Vec::new(),
        };
        if dns_update {
            ext.rebuild_dns();
        }
        ext.resume_all(resumes);
    }
}

fn writer_thread(rx: mpsc::Receiver<ExtToDaemon>) {
    std::thread::Builder::new()
        .name("hush-daemon-writer".into())
        .spawn(move || {
            for msg in rx {
                let Ok(frame) = hush_ipc::codec::encode(&msg) else { continue };
                if let Ok(mut slot) = WRITER.lock() {
                    let ok = slot.as_mut().map(|w| w.write_all(&frame).is_ok()).unwrap_or(false);
                    if !ok {
                        // Dropped while disconnected: the daemon rebuilds state from new flows.
                        *slot = None;
                    }
                }
            }
        })
        .ok();
}

fn ticker() {
    std::thread::Builder::new()
        .name("hush-tick".into())
        .spawn(|| {
            loop {
                std::thread::sleep(Duration::from_secs(1));
                let Some(ext) = EXT.get() else { continue };
                if now().is_multiple_of(10)
                    && let Some(engine) = ext.dns.read().ok().and_then(|d| d.clone())
                {
                    let _ = ext.to_daemon.send(ExtToDaemon::ResolverMetrics(engine.metrics()));
                }
                let resumes = match ext.dp.lock() {
                    Ok(mut dp) => {
                        let r = dp.tick(now());
                        ext.flush(&mut dp);
                        r
                    }
                    Err(_) => Vec::new(),
                };
                ext.resume_all(resumes);
            }
        })
        .ok();
}

/// Starts the daemon connection. Later calls do nothing.
///
/// # Safety
/// `socket_path` must be a valid C string; the callbacks must stay valid for the process lifetime.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hush_ext_start(socket_path: *const c_char, resume: ResumeFn, log_fn: LogFn) {
    guarded((), || {
        // SAFETY: forwarded from the caller's contract.
        let Some(path) = (unsafe { opt_str(socket_path) }) else { return };
        let (tx, rx) = mpsc::channel();
        let Ok(runtime) = tokio::runtime::Builder::new_multi_thread().worker_threads(2).thread_name("hush-dns").enable_all().build() else {
            return;
        };
        let ext = Ext {
            dp: Mutex::new(DataPlane::new(true)),
            dns: std::sync::RwLock::new(None),
            split: Mutex::new(Vec::new()),
            runtime,
            peeking: Mutex::new(HashMap::new()),
            identities: Mutex::new(HashMap::new()),
            to_daemon: tx,
            resume,
            log: log_fn,
        };
        if EXT.set(ext).is_err() {
            return;
        }
        // Route `tracing` output from shared code to the extension's log.
        let _ = tracing_subscriber::fmt().with_ansi(false).without_time().with_target(false).with_writer(|| LogSink).try_init();
        writer_thread(rx);
        daemon_link(path);
        ticker();
    });
}

/// Decides a new flow.
///
/// # Safety
/// `flow` must point to a valid `HushFlow` whose pointers are valid for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hush_ext_new_flow(flow: *const HushFlow) -> i32 {
    guarded(ALLOW, || {
        let Some(ext) = EXT.get() else { return ALLOW };
        if flow.is_null() {
            return ALLOW;
        }
        // SAFETY: caller guarantees a valid struct.
        let f = unsafe { &*flow };
        // SAFETY: pointers inside the struct are valid for this call.
        let (remote_host, local_host, hostname, app_token, proc_token) = unsafe {
            (
                opt_str(f.remote_host),
                opt_str(f.local_host),
                opt_str(f.hostname),
                bytes(f.app_token, f.app_token_len),
                bytes(f.proc_token, f.proc_token_len),
            )
        };
        let Some(remote_ip) = remote_host.and_then(|h| h.parse::<IpAddr>().ok()) else { return ALLOW };
        let Some(app) = ext.identity(app_token).or_else(|| ext.identity(proc_token)) else {
            log(1, "flow without a process identity; allowed");
            return ALLOW;
        };
        let helper =
            if !proc_token.is_empty() && proc_token != app_token { ext.identity(proc_token).filter(|h| h.pid != app.pid) } else { None };
        let hostname = hostname.and_then(|h| hush_core::name::normalize(&h).ok());
        let mut info = FlowInfo {
            flow_id: f.flow_id,
            ts: now(),
            app,
            helper,
            direction: if f.direction == 1 { Direction::Incoming } else { Direction::Outgoing },
            protocol: f.protocol,
            local: local_host.and_then(|h| h.parse::<IpAddr>().ok()).map(|ip| SocketAddr::new(ip, f.local_port)),
            remote: SocketAddr::new(remote_ip, f.remote_port),
            hostname_source: hostname.as_ref().map(|_| HostnameSource::System),
            hostname,
        };
        let Ok(mut dp) = ext.dp.lock() else { return ALLOW };
        let v = dp.new_flow(&mut info, true, now());
        ext.flush(&mut dp);
        drop(dp);
        if v == Verdict::PeekOutbound {
            if let Ok(mut p) = ext.peeking.lock() {
                p.insert(info.flow_id, info);
            }
            return PEEK_OUTBOUND;
        }
        let dns =
            info.remote.port() == 53 && info.direction == Direction::Outgoing && matches!(info.protocol, protocol::UDP | protocol::TCP);
        if v == Verdict::Allow && dns { ALLOW_PEEK_DNS } else { verdict_code(v) }
    })
}

/// Decides a flow after its first outbound bytes.
///
/// # Safety
/// `data` must point to `len` readable bytes (or be NULL).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hush_ext_first_outbound(flow_id: u64, data: *const u8, len: usize) -> i32 {
    guarded(ALLOW, || {
        let Some(ext) = EXT.get() else { return ALLOW };
        let Some(mut info) = ext.peeking.lock().ok().and_then(|mut p| p.remove(&flow_id)) else { return ALLOW };
        // SAFETY: caller guarantees `len` bytes.
        let data = unsafe { bytes(data, len) };
        let Ok(mut dp) = ext.dp.lock() else { return ALLOW };
        let v = dp.first_outbound_data(&mut info, data, now());
        ext.flush(&mut dp);
        verdict_code(v)
    })
}

/// Learns host names from DNS answers.
///
/// # Safety
/// `data` must point to `len` readable bytes (or be NULL).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hush_ext_inbound_dns(_flow_id: u64, data: *const u8, len: usize, tcp: bool) {
    guarded((), || {
        let Some(ext) = EXT.get() else { return };
        // SAFETY: caller guarantees `len` bytes.
        let mut data = unsafe { bytes(data, len) };
        if tcp && data.len() > 2 {
            data = &data[2..]; // length prefix
        }
        let Ok(mut dp) = ext.dp.lock() else { return };
        let t = now();
        if let Some(a) = dp.observe_dns_response(data, t) {
            let _ = ext.to_daemon.send(ExtToDaemon::Dns(DnsRecord {
                ts: t,
                app: None,
                name: a.name,
                qtype: a.qtype,
                rcode: a.rcode,
                answers: a.addresses.iter().map(|x| x.0).collect(),
                resolver: "System".into(),
                millis: 0,
                blocked: None,
            }));
        }
    });
}

/// Cumulative byte counts.
#[unsafe(no_mangle)]
pub extern "C" fn hush_ext_flow_stats(flow_id: u64, bytes_in: u64, bytes_out: u64) {
    guarded((), || {
        if let Some(ext) = EXT.get()
            && let Ok(mut dp) = ext.dp.lock()
        {
            dp.flow_stats(flow_id, bytes_in, bytes_out);
            ext.flush(&mut dp);
        }
    });
}

/// A flow ended.
#[unsafe(no_mangle)]
pub extern "C" fn hush_ext_flow_closed(flow_id: u64, bytes_in: u64, bytes_out: u64) {
    guarded((), || {
        if let Some(ext) = EXT.get() {
            if let Ok(mut p) = ext.peeking.lock() {
                p.remove(&flow_id);
            }
            if let Ok(mut dp) = ext.dp.lock() {
                dp.flow_closed(flow_id, bytes_in, bytes_out);
                ext.flush(&mut dp);
            }
        }
    });
}

/// Reply callback type for DNS answers.
pub type DnsReplyFn = extern "C" fn(*mut std::ffi::c_void, *const u8, usize);

/// Carries the Swift context pointer to another thread. Swift guarantees the
/// pointer stays valid until the reply is delivered.
struct ReplyCtx(*mut std::ffi::c_void);
// SAFETY: the pointer is only passed back to Swift's reply callback, once.
unsafe impl Send for ReplyCtx {}

/// Resolves one DNS query and replies through `reply` exactly once.
///
/// # Safety
/// `query` must point to `len` bytes; strings and tokens must be valid for this call;
/// `ctx` must stay valid until `reply` is called.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hush_ext_dns_query(
    query: *const u8,
    len: usize,
    dest_host: *const c_char,
    dest_port: u16,
    app_token: *const u8,
    app_token_len: usize,
    ctx: *mut std::ffi::c_void,
    reply: DnsReplyFn,
) {
    // SAFETY: caller guarantees the buffers for this call.
    let (q, dest, token) = unsafe { (bytes(query, len).to_vec(), opt_str(dest_host), bytes(app_token, app_token_len).to_vec()) };
    let ctx = ReplyCtx(ctx);
    let answer_with = move |ctx: ReplyCtx, a: &[u8]| reply(ctx.0, a.as_ptr(), a.len());
    let Some(ext) = EXT.get() else {
        answer_with(ctx, &hush_dns::servfail(&q));
        return;
    };
    let original = dest.and_then(|h| h.parse::<IpAddr>().ok()).map(|ip| SocketAddr::new(ip, if dest_port == 0 { 53 } else { dest_port }));
    let identity = guarded(None, || ext.identity(&token));
    let app = identity.as_ref().map(|p| p.identity.path.rsplit('/').next().unwrap_or("").to_owned());
    let engine = ext.dns.read().ok().and_then(|d| d.clone());
    // Rules and blocklists apply to lookups when DNS filtering is on.
    let trusted = match (&engine, &identity) {
        (Some(e), Some(p)) => e.settings().trusted_apps.iter().any(|k| p.identity.has_key(k)),
        _ => false,
    };
    let rule_block = match (&engine, hush_dns::qname(&q)) {
        (Some(e), Some(name)) if e.settings().filtering => {
            let who = identity.map(|p| p.identity).unwrap_or(hush_core::ProcessIdentity {
                path: "".into(),
                code_id: None,
                uid: 0,
                is_system: true,
            });
            ext.dp.lock().ok().and_then(|dp| dp.dns_block(&who, &name, now()))
        }
        _ => None,
    };
    ext.runtime.spawn(async move {
        let result = match &engine {
            Some(e) => e.answer(&q, original, rule_block, trusted).await,
            // Encrypted DNS is off (or not configured yet): pass the query through unchanged.
            None => match original {
                Some(o) => hush_dns::plain_udp(&q, o).await.map(|a| hush_dns::Answered {
                    answer: a,
                    via: "Network".into(),
                    millis: 0,
                    blocked: None,
                }),
                None => Err(hush_dns::DnsError::Exhausted),
            },
        };
        match result {
            Ok(a) => {
                answer_with(ctx, &a.answer);
                let Some(ext) = EXT.get() else { return };
                let t = now();
                let parsed = ext.dp.lock().ok().and_then(|mut dp| dp.observe_dns_response(&a.answer, t));
                if let Some(p) = parsed {
                    let _ = ext.to_daemon.send(ExtToDaemon::Dns(DnsRecord {
                        ts: t,
                        app,
                        name: p.name,
                        qtype: p.qtype,
                        rcode: p.rcode,
                        answers: p.addresses.iter().map(|x| x.0).collect(),
                        resolver: a.via,
                        millis: a.millis,
                        blocked: a.blocked,
                    }));
                }
            }
            Err(e) => {
                log(1, &format!("dns: {e}"));
                answer_with(ctx, &hush_dns::servfail(&q));
            }
        }
    });
}

/// Sets the system's split DNS (VPN and company domains).
///
/// # Safety
/// `spec` must be a valid C string or NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hush_ext_dns_split(spec: *const c_char) {
    // SAFETY: caller guarantees a valid C string.
    let Some(text) = (unsafe { opt_str(spec) }) else { return };
    let split: Vec<hush_dns::SplitDomain> = text
        .lines()
        .filter_map(|l| {
            let (d, a) = l.trim().split_once(' ')?;
            let domain = hush_core::name::normalize(d).ok()?;
            let ip: IpAddr = a.trim().parse().ok()?;
            Some(hush_dns::SplitDomain { domain, server: SocketAddr::new(ip, 53) })
        })
        .collect();
    if let Some(ext) = EXT.get() {
        if let Ok(mut s) = ext.split.lock() {
            *s = split;
        }
        if let Ok(mut slot) = ext.dns.write() {
            *slot = None;
        }
        ext.rebuild_dns();
    }
}

/// Mirror of the C struct in `hush_extension.h`.
#[repr(C)]
pub struct HushFlow {
    /// See header.
    pub flow_id: u64,
    /// See header.
    pub direction: u8,
    /// See header.
    pub protocol: u8,
    /// See header.
    pub remote_host: *const c_char,
    /// See header.
    pub remote_port: u16,
    /// See header.
    pub local_host: *const c_char,
    /// See header.
    pub local_port: u16,
    /// See header.
    pub hostname: *const c_char,
    /// See header.
    pub app_token: *const u8,
    /// See header.
    pub app_token_len: usize,
    /// See header.
    pub proc_token: *const u8,
    /// See header.
    pub proc_token_len: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    extern "C" fn no_resume(_: u64, _: bool) {}
    extern "C" fn no_log(_: i32, _: *const c_char) {}

    #[test]
    fn falls_back_without_a_daemon_and_survives_bad_input() {
        let path = c"/nonexistent/ext.sock";
        // SAFETY: valid C string and callbacks.
        unsafe { hush_ext_start(path.as_ptr(), no_resume, no_log) };
        // SAFETY: null is allowed.
        assert_eq!(unsafe { hush_ext_new_flow(std::ptr::null()) }, ALLOW);
        let token = hush_platform_macos::sys::own_audit_token().unwrap();
        let token_bytes: Vec<u8> = token.iter().flat_map(|w| w.to_ne_bytes()).collect();
        let remote = c"203.0.113.7";
        let flow = HushFlow {
            flow_id: 1,
            direction: 0,
            protocol: 6,
            remote_host: remote.as_ptr(),
            remote_port: 443,
            local_host: std::ptr::null(),
            local_port: 0,
            hostname: c"Example.COM".as_ptr(),
            app_token: token_bytes.as_ptr(),
            app_token_len: token_bytes.len(),
            proc_token: std::ptr::null(),
            proc_token_len: 0,
        };
        // No daemon and no rules yet: fail-open.
        // SAFETY: valid struct.
        assert_eq!(unsafe { hush_ext_new_flow(&flow) }, ALLOW);
        let bad = HushFlow { remote_host: c"not an ip".as_ptr(), ..flow };
        // SAFETY: valid struct.
        assert_eq!(unsafe { hush_ext_new_flow(&bad) }, ALLOW);
        // SAFETY: arbitrary bytes are fine.
        unsafe { hush_ext_inbound_dns(1, [1u8, 2, 3].as_ptr(), 3, false) };
        // SAFETY: unknown flow.
        assert_eq!(unsafe { hush_ext_first_outbound(99, std::ptr::null(), 0) }, ALLOW);
        hush_ext_flow_stats(1, 10, 20);
        hush_ext_flow_closed(1, 10, 20);
    }
}
