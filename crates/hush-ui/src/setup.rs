//! Installing and enabling the macOS components: the system extension, the
//! content filter and DNS proxy configurations, and the launch daemon.
//!
//! Results arrive asynchronously (the system may ask the user first) and are
//! reported as [`SetupEvent`]s on a channel.
#![allow(unsafe_code)]

use std::sync::Mutex;
use std::sync::mpsc::Sender;

use block2::RcBlock;
use dispatch2::DispatchQueue;
use hush_core::product::EXTENSION_ID;
use objc2::rc::Retained;
use objc2::runtime::ProtocolObject;
use objc2::{AllocAnyThread, DefinedClass, define_class, msg_send};
use objc2_foundation::{NSError, NSObject, NSObjectProtocol, NSString};
use objc2_network_extension::{NEDNSProxyManager, NEDNSProxyProviderProtocol, NEFilterManager, NEFilterProviderConfiguration};
use objc2_service_management::{SMAppService, SMAppServiceStatus};
use objc2_system_extensions::{
    OSSystemExtensionManager, OSSystemExtensionProperties, OSSystemExtensionReplacementAction, OSSystemExtensionRequest,
    OSSystemExtensionRequestDelegate, OSSystemExtensionRequestResult,
};

/// Launchd plist inside `Contents/Library/LaunchDaemons`.
pub const DAEMON_PLIST: &str = "xyz.shafik.hush.daemon.plist";

/// Progress of the setup steps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SetupEvent {
    /// The user must allow the extension in System Settings.
    ExtensionNeedsApproval,
    /// The extension is active.
    ExtensionActive,
    /// Active after the next restart.
    ExtensionAfterReboot,
    /// Activation failed.
    ExtensionFailed(String),
    /// The extension was removed.
    ExtensionRemoved,
    /// Content filter configuration saved (enabled or not).
    Filter(bool),
    /// Saving the filter configuration failed (the user may have declined).
    FilterFailed(String),
    /// DNS proxy configuration saved (enabled or not).
    DnsProxy(bool),
    /// Saving the DNS proxy configuration failed.
    DnsProxyFailed(String),
}

/// Launch daemon state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DaemonState {
    /// Not registered.
    NotRegistered,
    /// Registered and allowed to run.
    Enabled,
    /// Registered; the user must allow it in Login Items.
    NeedsApproval,
    /// The plist is missing from the bundle (not running from Hush.app).
    NotFound,
}

fn ns_error(e: *mut NSError) -> Option<String> {
    if e.is_null() {
        return None;
    }
    // SAFETY: a non-null NSError pointer handed to a completion block is valid for the block's duration.
    let e = unsafe { &*e };
    Some(e.localizedDescription().to_string())
}

struct DelegateIvars {
    tx: Mutex<Sender<SetupEvent>>,
    removing: bool,
}

define_class!(
    // SAFETY: NSObject has no subclassing requirements and this class does not implement Drop.
    #[unsafe(super = NSObject)]
    #[ivars = DelegateIvars]
    struct RequestDelegate;

    // SAFETY: NSObjectProtocol has no requirements.
    unsafe impl NSObjectProtocol for RequestDelegate {}

    // SAFETY: method signatures match the protocol declarations in objc2-system-extensions.
    unsafe impl OSSystemExtensionRequestDelegate for RequestDelegate {
        #[unsafe(method(request:actionForReplacingExtension:withExtension:))]
        fn replace(
            &self,
            _request: &OSSystemExtensionRequest,
            _existing: &OSSystemExtensionProperties,
            _ext: &OSSystemExtensionProperties,
        ) -> OSSystemExtensionReplacementAction {
            // Always take the copy inside this app bundle (updates and downgrades alike).
            OSSystemExtensionReplacementAction::Replace
        }

        #[unsafe(method(requestNeedsUserApproval:))]
        fn needs_approval(&self, _request: &OSSystemExtensionRequest) {
            self.send(SetupEvent::ExtensionNeedsApproval);
        }

        #[unsafe(method(request:didFinishWithResult:))]
        fn finished(&self, _request: &OSSystemExtensionRequest, result: OSSystemExtensionRequestResult) {
            let ev = if self.ivars().removing {
                SetupEvent::ExtensionRemoved
            } else if result == OSSystemExtensionRequestResult::WillCompleteAfterReboot {
                SetupEvent::ExtensionAfterReboot
            } else {
                SetupEvent::ExtensionActive
            };
            self.send(ev);
        }

        #[unsafe(method(request:didFailWithError:))]
        fn failed(&self, _request: &OSSystemExtensionRequest, error: &NSError) {
            self.send(SetupEvent::ExtensionFailed(error.localizedDescription().to_string()));
        }
    }
);

impl RequestDelegate {
    fn new(tx: Sender<SetupEvent>, removing: bool) -> Retained<Self> {
        let this = Self::alloc().set_ivars(DelegateIvars { tx: Mutex::new(tx), removing });
        // SAFETY: NSObject's init has this signature.
        unsafe { msg_send![super(this), init] }
    }

    fn send(&self, ev: SetupEvent) {
        if let Ok(tx) = self.ivars().tx.lock() {
            let _ = tx.send(ev);
        }
    }
}

/// Delegates must outlive their requests; the system holds them weakly.
static DELEGATES: Mutex<Vec<usize>> = Mutex::new(Vec::new());

fn submit(request: Retained<OSSystemExtensionRequest>, tx: Sender<SetupEvent>, removing: bool) {
    let delegate = RequestDelegate::new(tx, removing);
    // SAFETY: setting a delegate and submitting are plain message sends on valid objects.
    unsafe {
        request.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
        OSSystemExtensionManager::sharedManager().submitRequest(&request);
    }
    // Keep the delegate alive for the rest of the process (a few bytes per request).
    if let Ok(mut d) = DELEGATES.lock() {
        d.push(Retained::into_raw(delegate) as usize);
    }
}

/// Asks the system to install (or update) the extension from this app bundle.
pub fn activate_extension(tx: Sender<SetupEvent>) {
    // SAFETY: the main queue is a valid dispatch queue for delegate callbacks.
    let request =
        unsafe { OSSystemExtensionRequest::activationRequestForExtension_queue(&NSString::from_str(EXTENSION_ID), DispatchQueue::main()) };
    submit(request, tx, false);
}

/// Asks the system to remove the extension.
pub fn deactivate_extension(tx: Sender<SetupEvent>) {
    // SAFETY: as above.
    let request = unsafe {
        OSSystemExtensionRequest::deactivationRequestForExtension_queue(&NSString::from_str(EXTENSION_ID), DispatchQueue::main())
    };
    submit(request, tx, true);
}

/// Enables or disables the content filter configuration. The first time, macOS
/// asks the user to allow Hush to filter network content.
pub fn set_filter_enabled(enabled: bool, tx: Sender<SetupEvent>) {
    // SAFETY: shared manager access and completion blocks with the documented signature.
    unsafe {
        let manager = NEFilterManager::sharedManager();
        let m = manager.clone();
        let load = RcBlock::new(move |err: *mut NSError| {
            if let Some(e) = ns_error(err) {
                let _ = tx.send(SetupEvent::FilterFailed(e));
                return;
            }
            // Always write a fresh provider configuration: macOS pins the saved
            // configuration to the signing certificate of the extension at save
            // time, and a build signed differently (development vs Developer ID)
            // would otherwise never be started.
            let conf = NEFilterProviderConfiguration::new();
            conf.setFilterSockets(true);
            conf.setFilterPackets(false);
            conf.setFilterDataProviderBundleIdentifier(Some(&NSString::from_str(EXTENSION_ID)));
            m.setProviderConfiguration(Some(&conf));
            m.setLocalizedDescription(Some(&NSString::from_str("Hush")));
            m.setEnabled(enabled);
            let tx2 = tx.clone();
            let save = RcBlock::new(move |err: *mut NSError| {
                let _ = tx2.send(match ns_error(err) {
                    Some(e) => SetupEvent::FilterFailed(e),
                    None => SetupEvent::Filter(enabled),
                });
            });
            m.saveToPreferencesWithCompletionHandler(&save);
        });
        manager.loadFromPreferencesWithCompletionHandler(&load);
    }
}

/// Reads whether the content filter is enabled.
pub fn filter_enabled(tx: Sender<SetupEvent>) {
    // SAFETY: as in `set_filter_enabled`.
    unsafe {
        let manager = NEFilterManager::sharedManager();
        let m = manager.clone();
        let load = RcBlock::new(move |err: *mut NSError| {
            let _ = tx.send(match ns_error(err) {
                Some(e) => SetupEvent::FilterFailed(e),
                None => SetupEvent::Filter(m.providerConfiguration().is_some() && m.isEnabled()),
            });
        });
        manager.loadFromPreferencesWithCompletionHandler(&load);
    }
}

/// Enables or disables the DNS proxy (encrypted DNS).
pub fn set_dns_proxy_enabled(enabled: bool, tx: Sender<SetupEvent>) {
    // SAFETY: as in `set_filter_enabled`.
    unsafe {
        let manager = NEDNSProxyManager::sharedManager();
        let m = manager.clone();
        let load = RcBlock::new(move |err: *mut NSError| {
            if let Some(e) = ns_error(err) {
                let _ = tx.send(SetupEvent::DnsProxyFailed(e));
                return;
            }
            // Fresh every time, for the same reason as the filter configuration.
            let proto = NEDNSProxyProviderProtocol::new();
            proto.setProviderBundleIdentifier(Some(&NSString::from_str(EXTENSION_ID)));
            proto.setServerAddress(Some(&NSString::from_str("Hush")));
            m.setProviderProtocol(Some(&proto));
            m.setLocalizedDescription(Some(&NSString::from_str("Hush encrypted DNS")));
            m.setEnabled(enabled);
            let tx2 = tx.clone();
            let save = RcBlock::new(move |err: *mut NSError| {
                let _ = tx2.send(match ns_error(err) {
                    Some(e) => SetupEvent::DnsProxyFailed(e),
                    None => SetupEvent::DnsProxy(enabled),
                });
            });
            m.saveToPreferencesWithCompletionHandler(&save);
        });
        manager.loadFromPreferencesWithCompletionHandler(&load);
    }
}

/// Reads whether the DNS proxy is enabled.
pub fn dns_proxy_enabled(tx: Sender<SetupEvent>) {
    // SAFETY: as in `set_filter_enabled`.
    unsafe {
        let manager = NEDNSProxyManager::sharedManager();
        let m = manager.clone();
        let load = RcBlock::new(move |err: *mut NSError| {
            let _ = tx.send(match ns_error(err) {
                Some(e) => SetupEvent::DnsProxyFailed(e),
                None => SetupEvent::DnsProxy(m.providerProtocol().is_some() && m.isEnabled()),
            });
        });
        manager.loadFromPreferencesWithCompletionHandler(&load);
    }
}

/// Re-saves the filter and DNS proxy configurations that are switched on, so
/// they match the extension in this app bundle. Called at every launch: an app
/// update signed with another certificate would otherwise leave them pointing
/// at an extension macOS refuses to start.
pub fn refresh_configurations(tx: Sender<SetupEvent>) {
    // SAFETY: as in `set_filter_enabled`.
    unsafe {
        let filter = NEFilterManager::sharedManager();
        let f = filter.clone();
        let tx_f = tx.clone();
        let load = RcBlock::new(move |err: *mut NSError| {
            if err.is_null() && f.providerConfiguration().is_some() && f.isEnabled() {
                set_filter_enabled(true, tx_f.clone());
            }
        });
        filter.loadFromPreferencesWithCompletionHandler(&load);
        let dns = NEDNSProxyManager::sharedManager();
        let d = dns.clone();
        let load = RcBlock::new(move |err: *mut NSError| {
            if err.is_null() && d.providerProtocol().is_some() && d.isEnabled() {
                set_dns_proxy_enabled(true, tx.clone());
            }
        });
        dns.loadFromPreferencesWithCompletionHandler(&load);
    }
}

/// Restarts the background service (asks for an administrator password).
pub fn restart_daemon_with_admin() -> Result<(), String> {
    let label = hush_core::product::DAEMON_LABEL;
    let script = format!(
        "do shell script \"/bin/launchctl kickstart -k system/{label}\" with administrator privileges with prompt \"Hush needs to restart its background service.\""
    );
    let out = std::process::Command::new("/usr/bin/osascript").arg("-e").arg(&script).output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        Err(if err.contains("-128") { "cancelled".into() } else { err })
    }
}

fn daemon_service() -> Retained<SMAppService> {
    // SAFETY: plain constructor.
    unsafe { SMAppService::daemonServiceWithPlistName(&NSString::from_str(DAEMON_PLIST)) }
}

/// Current state of the launch daemon.
pub fn daemon_state() -> DaemonState {
    if legacy_daemon_installed() {
        return DaemonState::Enabled;
    }
    // SAFETY: plain getter.
    match unsafe { daemon_service().status() } {
        SMAppServiceStatus::Enabled => DaemonState::Enabled,
        SMAppServiceStatus::RequiresApproval => DaemonState::NeedsApproval,
        SMAppServiceStatus::NotFound => DaemonState::NotFound,
        _ => DaemonState::NotRegistered,
    }
}

/// Registers the launch daemon. macOS then asks the user to allow it in Login Items.
///
/// If a registration already exists (for example from before the user approved
/// it), it is removed first: Background Task Management sometimes keeps an old
/// record disallowed until the service is registered again.
pub fn register_daemon() -> Result<DaemonState, String> {
    if daemon_state() != DaemonState::NotRegistered {
        let _ = unregister_daemon();
    }
    // SAFETY: plain message send; errors are returned, not thrown.
    unsafe { daemon_service().registerAndReturnError() }.map_err(|e| e.localizedDescription().to_string())?;
    Ok(daemon_state())
}

/// Path of the classic launchd plist used by [`install_daemon_with_admin`].
pub const LEGACY_PLIST: &str = "/Library/LaunchDaemons/xyz.shafik.hush.daemon.plist";

/// The app bundle this process runs from (`…/Hush.app`).
fn bundle_path() -> Option<std::path::PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let bundle = exe.parent()?.parent()?.parent()?.to_path_buf();
    bundle.extension().is_some_and(|e| e == "app").then_some(bundle)
}

/// The classic launchd plist for the daemon at an absolute path.
pub fn legacy_plist(hushd: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{label}</string>
  <key>Program</key><string>{hushd}</string>
  <key>ProgramArguments</key><array><string>{hushd}</string></array>
  <key>AssociatedBundleIdentifiers</key><array><string>xyz.shafik.hush</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ProcessType</key><string>Interactive</string>
  <key>StandardErrorPath</key><string>/var/log/hushd.log</string>
</dict>
</plist>
"#,
        label = hush_core::product::DAEMON_LABEL,
    )
}

/// Installs the daemon as a classic system launch daemon after asking for an
/// administrator password. This is the fallback when macOS keeps the modern
/// registration "disallowed" despite approval.
pub fn install_daemon_with_admin() -> Result<(), String> {
    let bundle = bundle_path().ok_or("run Hush from /Applications to install the service")?;
    let hushd = bundle.join("Contents/MacOS/hushd");
    let hushd = hushd.to_str().ok_or("unexpected characters in the app path")?;
    if hushd.contains('\'') || hushd.contains('"') {
        return Err("unexpected characters in the app path".into());
    }
    // Remove the modern registration so the two do not compete for the label.
    let _ = unregister_daemon();
    let tmp = std::env::temp_dir().join("xyz.shafik.hush.daemon.plist");
    std::fs::write(&tmp, legacy_plist(hushd)).map_err(|e| e.to_string())?;
    let tmp = tmp.to_str().ok_or("bad temporary path")?.to_owned();
    let label = hush_core::product::DAEMON_LABEL;
    let shell = format!(
        "/bin/launchctl bootout system/{label} 2>/dev/null; \
         /usr/bin/install -o root -g wheel -m 644 '{tmp}' '{LEGACY_PLIST}' && \
         /bin/launchctl bootstrap system '{LEGACY_PLIST}'"
    );
    let script = format!(
        "do shell script \"{}\" with administrator privileges with prompt \"Hush needs to install its background service.\"",
        shell.replace('\\', "\\\\").replace('"', "\\\"")
    );
    let out = std::process::Command::new("/usr/bin/osascript").arg("-e").arg(&script).output().map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(&tmp);
    if out.status.success() {
        Ok(())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        Err(if err.contains("-128") { "cancelled".into() } else { err })
    }
}

/// Removes the classic launch daemon (asks for an administrator password).
pub fn uninstall_daemon_with_admin() -> Result<(), String> {
    let label = hush_core::product::DAEMON_LABEL;
    let script = format!(
        "do shell script \"/bin/launchctl bootout system/{label} 2>/dev/null; /bin/rm -f '{LEGACY_PLIST}'\" with administrator privileges"
    );
    let out = std::process::Command::new("/usr/bin/osascript").arg("-e").arg(&script).output().map_err(|e| e.to_string())?;
    if out.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&out.stderr).trim().to_owned()) }
}

/// Whether the classic launch daemon is installed.
pub fn legacy_daemon_installed() -> bool {
    std::path::Path::new(LEGACY_PLIST).exists()
}

/// Unregisters the launch daemon.
pub fn unregister_daemon() -> Result<(), String> {
    // SAFETY: as above.
    unsafe { daemon_service().unregisterAndReturnError() }.map_err(|e| e.localizedDescription().to_string())
}

/// Whether the app opens at login.
pub fn open_at_login() -> bool {
    // SAFETY: plain getters.
    unsafe { SMAppService::mainAppService().status() == SMAppServiceStatus::Enabled }
}

/// Makes the app open (or not) at login.
pub fn set_open_at_login(on: bool) -> Result<(), String> {
    // SAFETY: plain message sends; errors are returned, not thrown.
    let service = unsafe { SMAppService::mainAppService() };
    let result = if on {
        // SAFETY: as above.
        unsafe { service.registerAndReturnError() }
    } else {
        // SAFETY: as above.
        unsafe { service.unregisterAndReturnError() }
    };
    result.map_err(|e| e.localizedDescription().to_string())
}

/// Opens System Settings at Login Items, where the daemon is approved.
pub fn open_login_items() {
    // SAFETY: plain class method.
    unsafe { SMAppService::openSystemSettingsLoginItems() };
}

/// Opens the System Settings pane where extensions are approved.
pub fn open_extension_settings() {
    let _ = std::process::Command::new("open").arg("x-apple.systempreferences:com.apple.LoginItems-Settings.extension").status();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_plist_is_valid_xml_with_absolute_path() {
        let p = legacy_plist("/Applications/Hush.app/Contents/MacOS/hushd");
        assert!(p.contains("<string>/Applications/Hush.app/Contents/MacOS/hushd</string>"));
        assert!(p.contains("xyz.shafik.hush.daemon"));
        let tmp = std::env::temp_dir().join(format!("hush-plist-test-{}.plist", std::process::id()));
        std::fs::write(&tmp, &p).unwrap();
        let ok = std::process::Command::new("/usr/bin/plutil").arg("-lint").arg(&tmp).status().unwrap().success();
        let _ = std::fs::remove_file(&tmp);
        assert!(ok, "plutil rejected the plist");
    }
}
