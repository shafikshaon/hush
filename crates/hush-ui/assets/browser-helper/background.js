// Hush page labels: reports (tab site, server host) pairs to the Hush app on
// this Mac through native messaging. Only host names are sent: no paths, no
// queries, no page content, and nothing leaves the Mac.
"use strict";

const HOST = "xyz.shafik.hush";
const tabSite = new Map();
let pending = new Map();
let port = null;

function hostOf(url) {
  try {
    return new URL(url).hostname;
  } catch (_) {
    return null;
  }
}

chrome.webRequest.onBeforeRequest.addListener(
  (d) => {
    if (d.tabId < 0) return;
    const host = hostOf(d.url);
    if (!host) return;
    if (d.type === "main_frame") tabSite.set(d.tabId, host);
    const site = tabSite.get(d.tabId) || (d.initiator ? hostOf(d.initiator) : null);
    if (!site) return;
    pending.set(site + " " + host, { browser: "chrome", site, host, ts: Math.floor(Date.now() / 1000) });
  },
  { urls: ["<all_urls>"] }
);

chrome.tabs.onRemoved.addListener((tabId) => tabSite.delete(tabId));

function connect() {
  try {
    port = chrome.runtime.connectNative(HOST);
    port.onDisconnect.addListener(() => {
      void chrome.runtime.lastError;
      port = null;
    });
  } catch (_) {
    port = null;
  }
}

function flush() {
  if (pending.size === 0) return;
  const visits = Array.from(pending.values()).slice(0, 500);
  pending = new Map();
  if (!port) connect();
  if (port) {
    try {
      port.postMessage({ visits });
    } catch (_) {
      port = null;
    }
  }
}

setInterval(flush, 1500);
