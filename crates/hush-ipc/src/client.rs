//! Async client for the daemon socket, used by the app and the CLI.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use tokio::net::UnixStream;
use tokio::sync::{mpsc, oneshot};

use crate::codec::nonblocking::{read_frame, write_frame};
use crate::{ClientKind, Event, Hello, HelloReply, IpcError, Request, RequestFrame, Response, ServerFrame, VERSION};

type Pending = Arc<Mutex<HashMap<u64, oneshot::Sender<Response>>>>;

/// A connection to `hushd`.
pub struct Client {
    tx: mpsc::UnboundedSender<RequestFrame>,
    pending: Pending,
    next: std::sync::atomic::AtomicU64,
    events: Option<mpsc::Receiver<Event>>,
}

impl Client {
    /// Connects and performs the handshake.
    pub async fn connect(path: &Path, kind: ClientKind) -> Result<Client, IpcError> {
        let s = UnixStream::connect(path).await?;
        let (mut r, mut w) = s.into_split();
        write_frame(&mut w, &Hello { kind, version: VERSION }).await?;
        match read_frame::<_, HelloReply>(&mut r).await? {
            HelloReply::Accepted(_) => {}
            HelloReply::Refused(why) => return Err(IpcError::Refused(why)),
        }
        let pending: Pending = Arc::default();
        let (tx, mut rx) = mpsc::unbounded_channel::<RequestFrame>();
        let (ev_tx, ev_rx) = mpsc::channel::<Event>(8192);
        tokio::spawn(async move {
            while let Some(f) = rx.recv().await {
                if write_frame(&mut w, &f).await.is_err() {
                    break;
                }
            }
        });
        let p = pending.clone();
        tokio::spawn(async move {
            let mut gap = false;
            while let Ok(frame) = read_frame::<_, ServerFrame>(&mut r).await {
                match frame {
                    ServerFrame::Response { id, body } => {
                        let waiter = p.lock().ok().and_then(|mut m| m.remove(&id));
                        if let Some(w) = waiter {
                            let _ = w.send(*body);
                        }
                    }
                    ServerFrame::Event(ev) => {
                        // Never block the reader on a slow consumer: drop and report a gap.
                        if gap && ev_tx.try_send(Event::Gap).is_ok() {
                            gap = false;
                        }
                        if ev_tx.try_send(ev).is_err() {
                            gap = true;
                        }
                    }
                }
            }
            // Connection closed: fail everything still waiting.
            if let Ok(mut m) = p.lock() {
                for (_, w) in m.drain() {
                    let _ = w.send(Response::Error("disconnected from the daemon".into()));
                }
            }
        });
        Ok(Client { tx, pending, next: std::sync::atomic::AtomicU64::new(1), events: Some(ev_rx) })
    }

    /// Sends a request and waits for the answer.
    pub async fn call(&self, req: Request) -> Result<Response, IpcError> {
        let id = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().map_err(|_| IpcError::Decode("client state poisoned".into()))?.insert(id, tx);
        self.tx.send(req.frame(id)?).map_err(|_| IpcError::Io(std::io::ErrorKind::BrokenPipe.into()))?;
        rx.await.map_err(|_| IpcError::Io(std::io::ErrorKind::BrokenPipe.into()))
    }

    /// Takes the event stream (after sending [`Request::Subscribe`]). Can be taken once.
    pub fn take_events(&mut self) -> Option<mpsc::Receiver<Event>> {
        self.events.take()
    }

    /// Whether the connection is still up.
    pub fn is_connected(&self) -> bool {
        !self.tx.is_closed()
    }
}
