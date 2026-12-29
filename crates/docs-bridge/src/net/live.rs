// SPDX-License-Identifier: Apache-2.0
//! `…/live`: one connection per open document, on a thread of its own. It first catches up over HTTP from the last
//! number the device has, then opens the WebSocket from there: the server sends every record after it and each new
//! one as it is written, and relays presence. Records reach the listener in order, each once; presence as it comes.
//!
//! The connection is dropped and opened again with a growing wait (0.5 s doubling to 30 s, with jitter) when the
//! network fails. On a phone the app calls [`DocLive::pause`] when it goes to the background — nothing is kept open
//! for presence — and [`DocLive::resume`] when it comes back, which catches up over HTTP first. A token that ran out
//! (close 4401, or 401) waits for [`DocStream::set_token`] and [`DocLive::resume`]; a person removed (4403), this
//! device removed (4412 or 403 `device_removed`: `deviceRemoved`), a document gone or not found end the connection.

use std::net::TcpStream;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tungstenite::client::IntoClientRequest;
use tungstenite::http::HeaderValue;
use tungstenite::protocol::frame::coding::CloseCode;
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{Message, WebSocket};

use super::http::record;
use super::{DocNetCode, DocNetError, DocStream, DocStreamRecord, PAGE_MOST};

/// The first wait after a failure; it doubles up to [`WAIT_MOST`].
const WAIT_FIRST: Duration = Duration::from_millis(500);
const WAIT_MOST: Duration = Duration::from_secs(30);
/// A ping after this long without traffic, so a dead connection shows.
const PING_EVERY: Duration = Duration::from_secs(25);
/// How often the reader looks up from the socket (to pause, close or send presence).
const TICK: Duration = Duration::from_millis(250);

/// Another device's presence, as relayed: check it with `DocSession::check_presence`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocPresenceIn {
    pub account: String,
    pub author: String,
    pub header: Vec<u8>,
    pub body: Vec<u8>,
    pub signature: Vec<u8>,
}

/// The person's role in the document's volume, as the server says it on the connection: sent after the
/// catch-up and again whenever it changes, up or down. Writing is allowed from `Edit` up; there is no role of
/// commenting alone. A hint for the screen only — a write the server refuses still decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, uniffi::Enum)]
pub enum DocRole {
    View,
    Edit,
    Manage,
    Owner,
}

impl DocRole {
    /// Whether the person may write the document (edits and comments).
    pub fn may_write(self) -> bool {
        self >= DocRole::Edit
    }
}

/// `{"type": "role", "role": …}` of the connection; none for anything else or a role this client does not know.
pub(crate) fn role_of(value: &Value) -> Option<DocRole> {
    if value["type"] != "role" {
        return None;
    }
    Some(match value["role"].as_str()? {
        "view" => DocRole::View,
        "edit" => DocRole::Edit,
        "manage" => DocRole::Manage,
        "owner" => DocRole::Owner,
        _ => return None,
    })
}

/// Whether the role allows writing (`DocRole.mayWrite` for Swift and Kotlin).
#[uniffi::export]
pub fn doc_role_may_write(role: DocRole) -> bool {
    role.may_write()
}

/// Where the connection is.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum DocLiveState {
    /// Catching up and opening the socket.
    Connecting,
    /// Open: records come as they are written.
    Live,
    /// The network failed: the next try in this many milliseconds.
    Waiting { retry_in_ms: u64 },
    /// The token ran out: waits for a new one (`set_token`, then `resume`).
    NeedsToken,
    /// Paused by the app (background).
    Paused,
    /// Ended for good: removed from the volume, the document gone or not found, or closed by the app.
    Closed { code: Option<DocNetCode> },
}

/// What the connection hands the app; called on the connection's thread, in order.
#[uniffi::export(with_foreign)]
pub trait DocLiveListener: Send + Sync {
    /// A record after the last one handed: apply it (edits through the model, the rest through the session).
    fn on_record(&self, record: DocStreamRecord);
    /// Another device's presence.
    fn on_presence(&self, presence: DocPresenceIn);
    fn on_state(&self, state: DocLiveState);
    /// The person's role now: after each connection's catch-up, and at once when the owner changes it —
    /// down to `View` («Вам оставили только просмотр», editing off) or back up (editing on, no reopening). A lost
    /// access is not a role: the connection ends, `Closed { code: forbidden }`.
    fn on_role(&self, role: DocRole);
}

struct Shared {
    /// The presence session of this connection's records (the server counts per session).
    presence_session: u64,
    stream: Arc<DocStream>,
    listener: Arc<dyn DocLiveListener>,
    state: Mutex<Control>,
    changed: Condvar,
}

struct Control {
    /// The last number handed to the listener.
    after: u64,
    paused: bool,
    closed: bool,
    needs_token: bool,
    /// This device's presence to send: only the newest matters.
    presence: Option<Presence>,
    /// When the last one went: at most ten a second.
    presence_sent: Option<Instant>,
    /// The presence counter of this connection's presence session.
    presence_counter: u64,
    /// The selection last sent: the same one again is not sent.
    presence_shown: Option<Vec<u8>>,
    /// The last presence sent: repeated as a heartbeat while nothing changes.
    presence_last: Option<Presence>,
}

/// What this device shows, waiting to be sealed and signed.
#[derive(Clone)]
struct Presence {
    session: Arc<crate::DocSession>,
    signer: Arc<dyn crate::DocSigner>,
    author: crate::DocAuthor,
    selection: Vec<u8>,
}

/// While the person only reads, the last presence goes again this often — well within what a co-author's screen keeps one
/// for (45 s): someone who reads without moving does not vanish from «Сейчас в документе». 4 a minute a
/// document, inside presence's own budget (600 a minute). Never in the background.
const PRESENCE_HEARTBEAT: Duration = Duration::from_secs(15);

/// The least time between two presence records of a connection: four a second at most, so that a few open documents
/// leave the extension's signing budget (1200 a minute for the app) to edits.
const PRESENCE_EVERY: Duration = Duration::from_millis(250);

/// One open document's live connection.
#[derive(uniffi::Object)]
pub struct DocLive {
    shared: Arc<Shared>,
}

impl std::fmt::Debug for DocLive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DocLive").finish_non_exhaustive()
    }
}

#[uniffi::export]
impl DocLive {
    /// Starts the connection from number `after` (what the device applied; 0 for a document never opened here).
    #[uniffi::constructor]
    pub fn start(stream: Arc<DocStream>, after: u64, listener: Arc<dyn DocLiveListener>) -> Arc<Self> {
        let shared = Arc::new(Shared {
            stream,
            listener,
            state: Mutex::new(Control {
                after,
                paused: false,
                closed: false,
                needs_token: false,
                presence: None,
                presence_sent: None,
                presence_counter: 0,
                presence_shown: None,
                presence_last: None,
            }),
            presence_session: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(1, |d| d.as_nanos() as u64 | 1),
            changed: Condvar::new(),
        });
        let worker = shared.clone();
        let _ = std::thread::Builder::new().name("zeyt-doc-live".into()).spawn(move || run(&worker));
        Arc::new(Self { shared })
    }

    /// Shows this device's cursor and selection (the engine's bytes) to the others, when they change: the newest one
    /// replaces any not yet sent; the connection seals it, has it signed through `signer` and sends it, at most four a
    /// second, never in the background. It is skipped — not waited for — when the signer cannot sign or the app's
    /// signing budget is needed for edits.
    pub fn set_presence(&self, session: Arc<crate::DocSession>, signer: Arc<dyn crate::DocSigner>, author: crate::DocAuthor, selection: Vec<u8>) {
        self.control(|c| offer_presence(c, Presence { session, signer, author, selection }));
    }

    /// The app went to the background: the socket closes, nothing stays open, no presence waits.
    pub fn pause(&self) {
        self.control(|c| {
            c.paused = true;
            c.presence = None;
        });
    }

    /// The app came back, or a new token was set: catch up over HTTP, then open the socket again.
    pub fn resume(&self) {
        self.control(|c| {
            c.paused = false;
            c.needs_token = false;
        });
    }

    /// The document was closed: the thread ends. (Not `close`: UniFFI gives every Kotlin object a `close()` of its own,
    /// AutoCloseable's; one name on every platform.)
    pub fn stop(&self) {
        self.control(|c| c.closed = true);
    }

    /// The last number handed to the listener.
    pub fn after(&self) -> u64 {
        self.shared.state.lock().unwrap_or_else(|e| e.into_inner()).after
    }
}

impl DocLive {
    fn control(&self, change: impl FnOnce(&mut Control)) {
        change(&mut self.shared.state.lock().unwrap_or_else(|e| e.into_inner()));
        self.shared.changed.notify_all();
    }
}

impl Drop for DocLive {
    fn drop(&mut self) {
        self.control(|c| c.closed = true);
    }
}

/// Why a connection ended.
enum End {
    /// Closed or paused by the app.
    Asked,
    /// The network or the server failed: try again after a wait.
    Failed,
    /// The token ran out.
    Token,
    /// For good.
    Final(DocNetCode),
}

fn run(shared: &Shared) {
    let mut wait = WAIT_FIRST;
    loop {
        // Paused, or waiting for a token: sleep until the app says otherwise.
        {
            let mut control = shared.state.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if control.closed {
                    drop(control);
                    shared.listener.on_state(DocLiveState::Closed { code: None });
                    return;
                }
                if !control.paused && !control.needs_token {
                    break;
                }
                control = shared.changed.wait(control).unwrap_or_else(|e| e.into_inner());
            }
        }
        shared.listener.on_state(DocLiveState::Connecting);
        let end = match catch_up(shared) {
            Ok(()) => connect(shared, &mut wait),
            Err(end) => end,
        };
        match end {
            End::Asked => {
                if shared.state.lock().unwrap_or_else(|e| e.into_inner()).paused {
                    shared.listener.on_state(DocLiveState::Paused);
                }
            }
            End::Token => {
                shared.state.lock().unwrap_or_else(|e| e.into_inner()).needs_token = true;
                shared.listener.on_state(DocLiveState::NeedsToken);
            }
            End::Final(code) => {
                shared.listener.on_state(DocLiveState::Closed { code: Some(code) });
                return;
            }
            End::Failed => {
                let jittered = jitter(wait);
                shared.listener.on_state(DocLiveState::Waiting { retry_in_ms: jittered.as_millis() as u64 });
                // A wait the app can cut short (pause, close, resume).
                let control = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                let _ = shared.changed.wait_timeout_while(control, jittered, |c| !c.closed && !c.paused);
                wait = (wait * 2).min(WAIT_MOST);
            }
        }
    }
}

/// Every record after the last one handed, over HTTP, page by page.
fn catch_up(shared: &Shared) -> Result<(), End> {
    loop {
        let after = shared.state.lock().unwrap_or_else(|e| e.into_inner()).after;
        let page = shared.stream.records(after, PAGE_MOST).map_err(|e| end_of(&e))?;
        let full = page.records.len() as u32 == PAGE_MOST;
        for record in page.records {
            hand(shared, record);
        }
        if !full {
            return Ok(());
        }
    }
}

/// Hands a record on, once and in order.
fn hand(shared: &Shared, record: DocStreamRecord) {
    {
        let mut control = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        if record.seq <= control.after {
            return;
        }
        control.after = record.seq;
    }
    shared.listener.on_record(record);
}

fn end_of(error: &DocNetError) -> End {
    match error.code() {
        Some(DocNetCode::Auth) => End::Token,
        Some(code @ (DocNetCode::Forbidden | DocNetCode::NotFound | DocNetCode::Gone | DocNetCode::DeviceRemoved)) => End::Final(code),
        _ => End::Failed,
    }
}

/// The server's close code when this device was removed, its session ended or cut (4403 is a lost access only).
const CLOSE_DEVICE_REMOVED: u16 = 4412;

/// The `code` of a refusal's JSON body, if any.
fn refused_code(body: &Option<Vec<u8>>) -> Option<String> {
    let value: Value = serde_json::from_slice(body.as_deref()?).ok()?;
    value["code"].as_str().map(str::to_owned)
}

/// Opens the socket from the last number handed and reads it until it ends.
fn connect(shared: &Shared, wait: &mut Duration) -> End {
    let after = shared.state.lock().unwrap_or_else(|e| e.into_inner()).after;
    let url = shared.stream.url(&format!("/live?after={after}"));
    let url = if let Some(rest) = url.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = url.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        url
    };
    let Ok(mut request) = url.into_client_request() else { return End::Final(DocNetCode::Server) };
    let Ok(bearer) = HeaderValue::from_str(&format!("Bearer {}", shared.stream.token())) else { return End::Token };
    request.headers_mut().insert("authorization", bearer);
    let mut socket = match tungstenite::connect(request) {
        Ok((socket, _)) => socket,
        Err(tungstenite::Error::Http(response)) => {
            return match response.status().as_u16() {
                401 => End::Token,
                // The device removed (`device_removed`) or the person without access.
                403 => End::Final(if refused_code(response.body()) == Some("device_removed".into()) {
                    DocNetCode::DeviceRemoved
                } else {
                    DocNetCode::Forbidden
                }),
                404 => End::Final(DocNetCode::NotFound),
                410 => End::Final(DocNetCode::Gone),
                _ => End::Failed,
            };
        }
        Err(_) => return End::Failed,
    };
    if set_timeout(&socket, TICK).is_err() {
        return End::Failed;
    }
    shared.listener.on_state(DocLiveState::Live);
    *wait = WAIT_FIRST;
    let mut quiet = Instant::now();
    loop {
        let (closed, paused, presence) = {
            let mut control = shared.state.lock().unwrap_or_else(|e| e.into_inner());
            let presence = due_presence(&mut control, Instant::now());
            (control.closed, control.paused, presence)
        };
        if closed || paused {
            let _ = socket.close(None);
            let _ = socket.flush();
            return End::Asked;
        }
        if let Some((presence, counter)) = presence
            && let Some(text) = sealed_presence(&super::sign::BUDGET, shared.presence_session, counter, presence)
        {
            if socket.send(Message::text(text)).is_err() {
                return End::Failed;
            }
            quiet = Instant::now();
        }
        if quiet.elapsed() >= PING_EVERY {
            if socket.send(Message::Ping(Vec::new().into())).is_err() {
                return End::Failed;
            }
            quiet = Instant::now();
        }
        match socket.read() {
            Ok(Message::Text(text)) => {
                quiet = Instant::now();
                let Ok(value) = serde_json::from_str::<Value>(&text) else { continue };
                match value["type"].as_str() {
                    Some("record") => match record(&value["record"]) {
                        Ok(record) => hand(shared, record),
                        // A record this client cannot read: reconnect from before it rather than skip it.
                        Err(_) => return End::Failed,
                    },
                    Some("presence") => {
                        if let Some(presence) = presence_of(&value) {
                            shared.listener.on_presence(presence);
                        }
                    }
                    Some("role") => {
                        if let Some(role) = role_of(&value) {
                            shared.listener.on_role(role);
                        }
                    }
                    // A refused presence (`rate_limited`, `stale_key`, …): the next one is newer anyway.
                    _ => {}
                }
            }
            Ok(Message::Close(frame)) => {
                return match frame.map(|f| f.code) {
                    Some(CloseCode::Library(4401)) => End::Token,
                    Some(CloseCode::Library(4403)) => End::Final(DocNetCode::Forbidden),
                    Some(CloseCode::Library(CLOSE_DEVICE_REMOVED)) => End::Final(DocNetCode::DeviceRemoved),
                    // Too many connections of this session: wait longer before the next try.
                    Some(CloseCode::Library(4429)) => {
                        *wait = WAIT_MOST;
                        End::Failed
                    }
                    _ => End::Failed,
                };
            }
            Ok(_) => quiet = Instant::now(),
            Err(tungstenite::Error::Io(e)) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
            Err(_) => return End::Failed,
        }
    }
}

fn set_timeout(socket: &WebSocket<MaybeTlsStream<TcpStream>>, timeout: Duration) -> std::io::Result<()> {
    match socket.get_ref() {
        MaybeTlsStream::Plain(tcp) => tcp.set_read_timeout(Some(timeout)),
        MaybeTlsStream::Rustls(tls) => tls.get_ref().set_read_timeout(Some(timeout)),
        _ => Ok(()),
    }
}

/// A new presence from the app: it replaces one not yet sent; the one already shown, or any in the background, is not
/// sent.
fn offer_presence(control: &mut Control, presence: Presence) {
    if control.paused || control.presence_shown.as_ref() == Some(&presence.selection) {
        control.presence = None;
        return;
    }
    control.presence = Some(presence);
}

/// The presence to send now, if one waits and the last went at least [`PRESENCE_EVERY`] ago (never while paused): taken
/// with the next counter, its selection remembered as shown.
fn due_presence(control: &mut Control, now: Instant) -> Option<(Presence, u64)> {
    if control.paused {
        return None;
    }
    // Nothing new: the last one again, once the heartbeat is due.
    if control.presence.is_none()
        && control.presence_sent.is_some_and(|at| now.duration_since(at) >= PRESENCE_HEARTBEAT)
        && let Some(last) = control.presence_last.clone()
    {
        control.presence_sent = Some(now);
        control.presence_counter += 1;
        return Some((last, control.presence_counter));
    }
    control.presence.as_ref()?;
    if control.presence_sent.is_some_and(|at| now.duration_since(at) < PRESENCE_EVERY) {
        return None;
    }
    let presence = control.presence.take()?;
    control.presence_sent = Some(now);
    control.presence_counter += 1;
    control.presence_shown = Some(presence.selection.clone());
    control.presence_last = Some(presence.clone());
    Some((presence, control.presence_counter))
}

/// This device's presence sealed and signed, as the socket sends it; none if it cannot be (no epoch yet, the signer
/// could not sign, or the app's signing budget is kept for edits): presence is not worth waiting for.
fn sealed_presence(budget: &super::sign::Budget, session_id: u64, counter: u64, presence: Presence) -> Option<String> {
    use base64::Engine as _;
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    if !budget.presence_allowed() {
        return None;
    }
    let unsigned = presence.session.seal_presence(presence.author, session_id, counter, presence.selection).ok()?;
    let signature = budget.sign_presence(presence.signer.as_ref(), unsigned.to_sign)?;
    Some(json!({ "type": "presence", "header": b64(&unsigned.header), "body": b64(&unsigned.body), "signature": b64(&signature) }).to_string())
}

fn presence_of(value: &Value) -> Option<DocPresenceIn> {
    use base64::Engine as _;
    let bytes = |v: &Value| base64::engine::general_purpose::STANDARD.decode(v.as_str()?).ok();
    Some(DocPresenceIn {
        account: value["account"].as_str()?.to_owned(),
        author: value["author"].as_str()?.to_owned(),
        header: bytes(&value["header"])?,
        body: bytes(&value["body"])?,
        signature: bytes(&value["signature"])?,
    })
}

/// ±25 % around `wait`, so that many devices cut off at once do not all come back at once.
fn jitter(wait: Duration) -> Duration {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    let factor = 0.75 + f64::from(nanos % 1000) / 2000.0;
    wait.mul_f64(factor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::sign::{Budget, PRESENCE_PER_MINUTE, RECORDS_PER_MINUTE, SIGNED_MOST};
    use crate::net::tests::{session_with, signer};

    fn control() -> Control {
        Control {
            after: 0,
            paused: false,
            closed: false,
            needs_token: false,
            presence: None,
            presence_sent: None,
            presence_counter: 0,
            presence_shown: None,
            presence_last: None,
        }
    }

    /// Four a second at most, only when it changes, the newest replacing the unsent one, nothing in the background.
    #[test]
    fn presence_goes_when_it_changes_four_a_second_and_never_in_the_background() {
        let (session, seed, author) = session_with(&[(1, vec![0x51; 32])]);
        let shown = |selection: &[u8]| Presence { session: session.clone(), signer: signer(&seed), author: author.clone(), selection: selection.to_vec() };
        let mut c = control();
        let t0 = Instant::now();
        offer_presence(&mut c, shown(&[1]));
        offer_presence(&mut c, shown(&[2]));
        let (first, counter) = due_presence(&mut c, t0).unwrap();
        assert_eq!((first.selection, counter), (vec![2], 1), "the newest replaced the unsent one");
        // The same selection again is not sent at all.
        offer_presence(&mut c, shown(&[2]));
        assert!(c.presence.is_none());
        // A new one waits out the quarter second.
        offer_presence(&mut c, shown(&[3]));
        assert!(due_presence(&mut c, t0 + Duration::from_millis(249)).is_none());
        let (next, counter) = due_presence(&mut c, t0 + Duration::from_millis(250)).unwrap();
        assert_eq!((next.selection, counter), (vec![3], 2));
        // In the background: dropped, and none is taken.
        offer_presence(&mut c, shown(&[4]));
        c.paused = true;
        assert!(due_presence(&mut c, t0 + Duration::from_secs(5)).is_none());
        offer_presence(&mut c, shown(&[5]));
        assert!(c.presence.is_none());
    }

    /// Someone who reads without moving stays seen: the last presence goes again every 15 s while the document is open
    /// and the app in front — a minute idle is four heartbeats — and never in the background.
    #[test]
    fn presence_beats_while_the_person_only_reads() {
        let (session, seed, author) = session_with(&[(1, vec![0x51; 32])]);
        let mut c = control();
        let t0 = Instant::now();
        offer_presence(&mut c, Presence { session, signer: signer(&seed), author, selection: vec![7] });
        assert_eq!(due_presence(&mut c, t0).unwrap().1, 1);
        assert!(due_presence(&mut c, t0 + Duration::from_secs(14)).is_none(), "not before the heartbeat");
        let mut beats = 0;
        for s in 1..=60 {
            if let Some((again, _)) = due_presence(&mut c, t0 + Duration::from_secs(s)) {
                assert_eq!(again.selection, vec![7], "the same selection");
                beats += 1;
            }
        }
        assert_eq!(beats, 4, "idle for a minute: seen all along");
        c.paused = true;
        assert!(due_presence(&mut c, t0 + Duration::from_secs(120)).is_none(), "never in the background");
    }

    /// The extension's two budgets, mirrored: presence (600 a minute) never takes from the records' (1200). Three open
    /// documents at four presences a second ask for 720 a minute: past 600 presence is skipped quietly — no error, no
    /// signer call — and edits are signed all the same; a full records' minute leaves presence alone.
    #[test]
    fn presence_and_records_have_budgets_of_their_own() {
        let (_, seed, _) = session_with(&[]);
        let budget = Budget::default();
        let presence = || crate::DocToSign::new("zeyt-doc-presence-v1".into(), vec![1], vec![2]);
        let edit = || crate::DocToSign::new("zeyt-doc-update-v1".into(), vec![1], vec![9]);
        struct Never;
        impl crate::DocSigner for Never {
            fn sign(&self, _: Vec<crate::DocToSign>) -> Result<Vec<Vec<u8>>, crate::DocNetError> {
                panic!("nothing may reach the signer past its budget")
            }
        }
        // Three documents, a minute of presence at four a second each.
        let mut sent = 0;
        for _ in 0..3 * 4 * 60 {
            let s = if budget.presence_allowed() { signer(&seed) } else { Arc::new(Never) as Arc<dyn crate::DocSigner> };
            if budget.sign_presence(s.as_ref(), presence()).is_some() {
                sent += 1;
            }
        }
        assert_eq!((sent, budget.presence_used(), budget.records_used()), (PRESENCE_PER_MINUTE, PRESENCE_PER_MINUTE, 0));
        // Presence used up: edits go all the same.
        assert_eq!(budget.sign_records(signer(&seed).as_ref(), vec![edit(); 64]).unwrap().len(), 64);
        // The records' minute: a batch gets what room is left; with none, it waits (Signer) without asking the signer.
        budget.note_records(RECORDS_PER_MINUTE - 64 - 10);
        assert_eq!(budget.sign_records(signer(&seed).as_ref(), vec![edit(); 64]).unwrap().len(), 10);
        let full = budget.sign_records(&Never, vec![edit()]).unwrap_err();
        assert_eq!(full.code(), Some(crate::DocNetCode::Signer));
        // A full records' minute does not touch presence.
        let fresh = Budget::default();
        fresh.note_records(RECORDS_PER_MINUTE);
        assert!(fresh.sign_presence(signer(&seed).as_ref(), presence()).is_some());
        fresh.note_presence(PRESENCE_PER_MINUTE);
        assert!(fresh.sign_presence(&Never, presence()).is_none());
        // Larger than the extension signs: refused before the signer.
        let huge = crate::DocToSign::new("zeyt-doc-update-v1".into(), vec![0; 600], vec![0; SIGNED_MOST]);
        assert!(matches!(fresh.sign_records(&Never, vec![huge]), Err(crate::DocNetError::Invalid { .. })));
    }
}
