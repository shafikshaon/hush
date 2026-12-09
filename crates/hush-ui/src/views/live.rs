//! Live connection list.

use dioxus::prelude::*;
use hush_ipc::Verdict;

use super::use_store;

/// Shows recent connections, newest first.
#[component]
pub fn Live() -> Element {
    let s = use_store();
    let rows: Vec<_> = s.data().recent.iter().rev().take(300).cloned().collect();
    rsx! {
        h1 { "Live" }
        table {
            thead { tr { th { "Time (UTC)" } th { "App" } th { "Server" } th { "Port" } th { "Verdict" } th { "In" } th { "Out" } } }
            tbody {
                for c in rows {
                    tr { key: "{c.id}",
                        td { class: "muted", {hush_core::time::format_utc(c.ts)[11..].to_owned()} }
                        td { "{c.app.name}" }
                        td { {c.hostname.clone().unwrap_or_else(|| c.remote_ip.to_string())} }
                        td { "{c.remote_port}" }
                        td { class: match c.verdict { Verdict::Allowed => "v-allowed", Verdict::Denied => "v-denied", Verdict::Pending => "v-pending" },
                            {format!("{:?}", c.verdict)}
                        }
                        td { {bytes(c.bytes_in)} }
                        td { {bytes(c.bytes_out)} }
                    }
                }
            }
        }
    }
}

/// Human-readable byte count.
pub fn bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1000.0 && i < UNITS.len() - 1 {
        v /= 1000.0;
        i += 1;
    }
    if i == 0 { format!("{n} B") } else { format!("{v:.1} {}", UNITS[i]) }
}
