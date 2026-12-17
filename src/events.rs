//! Lark's events, as they come by either transport: the long connection
//! ([`crate::longconn`]) or the webhook, whose HTTP server is here.
//!
//! Both hand an event's JSON to [`Incoming::take`], which:
//! - decrypts it when it comes encrypted (the app has an Encrypt Key),
//! - checks the Verification Token, when one is configured,
//! - drops one already taken, by `event_id` and by `message_id`, so Lark's
//!   retries make no second turn,
//! - translates each inbound message into a lanting `ChannelInbound` and
//!   forwards it over the gateway WS, without the payload's Verification
//!   Token and tenant key, its files first given to the gateway;
//! - takes a press on one of the bot's cards (`card.action.trigger`) and
//!   an item of the bot's menu (`application.bot.menu_v6`) as what the
//!   person typed, answering a press with the card without its buttons;
//! - passes a group's message on with its group ([`crate::group`]), and
//!   notes the bot being added to a group or removed from one.
//!
//! The webhook also answers the one-time `url_verification` challenge and,
//! with an Encrypt Key, refuses a request whose signature does not match or
//! is older than [`SIGNED_FOR`].
//!
//! Lark wants an answer within 3 seconds, so translation (which may
//! download and upload a file) runs in a worker of the message's chat,
//! which takes the chat's messages in the order they came; the event is
//! answered at once.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use aes::Aes256;
use aes::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
use anyhow::{Context as _, Result, anyhow, bail};
use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use base64::Engine as _;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::card;
use crate::gateway::Gateway;
use crate::group::{self, Place};
use crate::lanting_ws::Delivered;
use crate::lark::{
    CardAction, ChatEvent, EventEnvelope, LarkClient, LarkMessage, Mention, MentionId, MenuEvent,
    MessageReceiveEvent, SenderId,
};
use crate::types::{Attachment, ChannelFrame, ChannelGroup, ChannelInbound, ChannelMessageContent};

type Aes256CbcDec = cbc::Decryptor<Aes256>;

/// The prefix of the sender ids this adapter gives.
pub const PREFIX: &str = "lark:";

/// Events and messages remembered as taken, each; past that, the oldest
/// are let go. Lark retries an event it got no answer to for up to a few
/// hours, far fewer than this many events.
const SEEN_KEPT: usize = 4096;

/// Messages of a chat waiting for its worker at most; past that, a new one
/// is dropped.
const CHAT_WAITING: usize = 64;
/// A chat's worker with nothing to do for this long ends; the next message
/// starts another.
const CHAT_IDLE: std::time::Duration = std::time::Duration::from_secs(240);
/// A signed webhook request older or newer than this is refused, so one
/// seen on the way cannot be sent again later.
pub const SIGNED_FOR: std::time::Duration = std::time::Duration::from_secs(300);

/// The workers of the chats messages came in, by chat: each takes its
/// chat's messages in order.
pub type Chats = Arc<Mutex<HashMap<String, mpsc::Sender<Arrival>>>>;

/// What a chat's worker passes on, in order.
pub enum Arrival {
    /// A message a sender sent.
    Message(Box<MessageReceiveEvent>, Value),
    /// What a press or the bot's menu sends, as if the person typed it;
    /// `react_on`, the card pressed, shows that its reply is due. A press in
    /// a group is in its `place` there.
    Said {
        ids: SenderId,
        message_id: String,
        text: String,
        raw: Value,
        react_on: Option<String>,
        place: Option<Place>,
    },
}

/// The start of the message id of a press, which is no message to reply
/// to: its reply goes to the person, in their private chat.
pub const PRESS_PREFIX: &str = "press:";

/// People whose private chats with the bot are known, at most; past that,
/// the oldest are let go.
const PEOPLE_KEPT: usize = 4096;

/// Each person's private chat with the bot, by their ids, as their messages
/// showed it.
#[derive(Debug, Default)]
pub struct People {
    chats: HashMap<String, String>,
    order: VecDeque<String>,
}

impl People {
    fn note(&mut self, ids: &[String], chat: &str) {
        for id in ids {
            if self.chats.insert(id.clone(), chat.to_string()).is_none() {
                self.order.push_back(id.clone());
            }
        }
        while self.order.len() > PEOPLE_KEPT {
            if let Some(oldest) = self.order.pop_front() {
                self.chats.remove(&oldest);
            }
        }
    }

    fn chat_of(&self, ids: &[String]) -> Option<String> {
        ids.iter().find_map(|id| self.chats.get(id).cloned())
    }
}

/// The start of the message id of an item of the bot's menu chosen, which
/// is no message: a reply to it is sent to the person.
pub const MENU_PREFIX: &str = "menu:";

/// What takes Lark's events, from either transport.
#[derive(Clone)]
pub struct Incoming {
    pub lark: Arc<LarkClient>,
    pub gateway: Gateway,
    pub delivered: Arc<Delivered>,
    pub working: Working,
    pub cards: Arc<Mutex<card::Cards>>,
    pub people: Arc<Mutex<People>>,
    pub outbound_tx: mpsc::Sender<ChannelFrame>,
    pub account_id: String,
    pub seq: Arc<AtomicU64>,
    pub seen: Arc<Mutex<Seen>>,
    pub verification_token: Option<String>,
    pub encrypt_key: Option<String>,
    pub chats: Chats,
}

/// What became of an event.
#[derive(Debug, Clone, PartialEq)]
pub enum Taken {
    /// Taken, or one not acted on (another kind, or taken before).
    Done,
    /// Not Lark's: its Verification Token does not match.
    Refused,
    /// Not readable: not JSON, or encrypted with another key.
    Unreadable,
    /// A press on a card, answered with this.
    Answer(Value),
    /// Not taken now: its chat has as many waiting as it may. Lark is
    /// answered that it was not, and sends it again.
    Busy,
}

/// Keys remembered up to [`SEEN_KEPT`] each, the oldest let go first.
#[derive(Debug, Default)]
pub struct Seen {
    events: Bounded,
    messages: Bounded,
}

#[derive(Debug, Default)]
struct Bounded {
    keys: HashSet<String>,
    order: VecDeque<String>,
}

impl Bounded {
    /// Whether `key` is new; it is remembered either way.
    fn first(&mut self, key: &str) -> bool {
        if self.keys.contains(key) {
            return false;
        }
        self.keys.insert(key.to_string());
        self.order.push_back(key.to_string());
        while self.order.len() > SEEN_KEPT {
            if let Some(oldest) = self.order.pop_front() {
                self.keys.remove(&oldest);
            }
        }
        true
    }

    /// Let `key` go, for it to be taken again.
    fn forget(&mut self, key: &str) {
        if self.keys.remove(key) {
            self.order.retain(|k| k != key);
        }
    }
}

impl Seen {
    /// Whether the event `event_id` is new.
    pub fn first_event(&mut self, event_id: &str) -> bool {
        event_id.is_empty() || self.events.first(event_id)
    }

    /// Whether the message `message_id` is new.
    pub fn first_message(&mut self, message_id: &str) -> bool {
        self.messages.first(message_id)
    }

    /// Let event `event_id` and message `message_id` go, when they were not
    /// taken after all: Lark's next sending of them is taken.
    fn forget(&mut self, event_id: &str, message_id: Option<&str>) {
        self.events.forget(event_id);
        if let Some(message_id) = message_id {
            self.messages.forget(message_id);
        }
    }
}

impl Incoming {
    fn seen(&self) -> std::sync::MutexGuard<'_, Seen> {
        self.seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Take one event, as Lark sent it (encrypted or not).
    pub fn take(&self, raw: Value) -> Taken {
        let payload = match self.open(raw) {
            Ok(p) => p,
            Err(e) => {
                warn!(error = %e, "lark: an event could not be read");
                return Taken::Unreadable;
            }
        };
        self.take_open(payload)
    }

    /// `raw` decrypted when it is encrypted.
    fn open(&self, raw: Value) -> Result<Value> {
        match raw.get("encrypt").and_then(Value::as_str) {
            Some(enc) => {
                let key = self.encrypt_key.as_deref().context(
                    "it is encrypted, and no encrypt_key is configured: set the app's Encrypt Key",
                )?;
                decrypt(key, enc)
            }
            None => Ok(raw),
        }
    }

    fn take_open(&self, payload: Value) -> Taken {
        // Event schema 2.0. One of 1.0 carries no header: not acted on.
        let env: EventEnvelope = match serde_json::from_value(payload.clone()) {
            Ok(e) => e,
            Err(e) => {
                debug!(error = %e, "lark: not a schema-2.0 event envelope; ignoring");
                return Taken::Done;
            }
        };
        if let Some(expected) = &self.verification_token
            && !same(env.header.token.as_bytes(), expected.as_bytes())
        {
            warn!("lark: event verification token mismatch");
            return Taken::Refused;
        }
        if !self.seen().first_event(&env.header.event_id) {
            debug!(event_id = %env.header.event_id, "lark: an event taken before; dropping");
            return Taken::Done;
        }
        match env.header.event_type.as_str() {
            "im.message.receive_v1" => {}
            "im.chat.member.bot.added_v1" => {
                self.chat_event(env.event, true);
                return Taken::Done;
            }
            "im.chat.member.bot.deleted_v1" | "im.chat.disbanded_v1" => {
                self.chat_event(env.event, false);
                return Taken::Done;
            }
            "card.action.trigger" => {
                return Taken::Answer(self.press(env.event, without_secrets(payload)));
            }
            "application.bot.menu_v6" => {
                if self.menu(env.event, without_secrets(payload), &env.header.event_id) {
                    return Taken::Done;
                }
                self.seen().forget(&env.header.event_id, None);
                return Taken::Busy;
            }
            other => {
                debug!(event_type = %other, "lark: ignoring an event of another kind");
                return Taken::Done;
            }
        }
        let ev = match serde_json::from_value::<MessageReceiveEvent>(env.event) {
            Ok(ev) => ev,
            Err(e) => {
                warn!(error = %e, "lark: malformed im.message.receive_v1 event");
                return Taken::Done;
            }
        };
        // The same message under another event id is dropped too.
        if !self.seen().first_message(&ev.message.message_id) {
            debug!(message_id = %ev.message.message_id, "lark: a message taken before; dropping");
            return Taken::Done;
        }
        // Another bot's, or the bot's own: not a person's to answer.
        if !ev.sender.sender_type.is_empty() && ev.sender.sender_type != "user" {
            debug!(sender_type = %ev.sender.sender_type, "lark: a message of a bot; dropping");
            return Taken::Done;
        }
        // Translate + forward off the answer's path (Lark wants it within
        // 3s; STT/download can take longer), in the order of its chat, or
        // of its conversation in a group: the group or its thread.
        let mut chat = ev.message.chat_id.clone();
        if ev.message.chat_type == "group" {
            let thread = ev.message.thread_id.as_deref().filter(|t| !t.is_empty());
            if let Some(thread) = thread {
                let anchor = ev
                    .message
                    .root_id
                    .as_deref()
                    .filter(|r| !r.is_empty())
                    .unwrap_or(&ev.message.message_id);
                group::note_thread(thread, &chat, anchor);
            }
            chat = Place {
                chat,
                thread: thread.map(String::from),
            }
            .conversation();
        }
        if ev.message.chat_type == "p2p" {
            let (sender, aliases) = sender_ids(&ev.sender.sender_id);
            let mut ids = aliases;
            ids.push(sender);
            self.people().note(&ids, &chat);
        }
        let message_id = ev.message.message_id.clone();
        if self.to_chat(
            chat,
            Arrival::Message(Box::new(ev), without_secrets(payload)),
        ) {
            return Taken::Done;
        }
        self.seen().forget(&env.header.event_id, Some(&message_id));
        Taken::Busy
    }

    /// The bot was added to a group (`added`), or removed from one, or the
    /// group was disbanded.
    fn chat_event(&self, event: Value, added: bool) {
        let ev: ChatEvent = match serde_json::from_value(event) {
            Ok(ev) => ev,
            Err(e) => {
                warn!(error = %e, "lark: malformed event of a group");
                return;
            }
        };
        if added {
            group::added(&ev.chat_id, ev.name);
            // Permissions given since are granted with the app's new version.
            let lark = Arc::clone(&self.lark);
            tokio::spawn(async move { group::learn_scopes(&lark).await });
        } else {
            group::removed(&ev.chat_id);
        }
    }

    fn people(&self) -> std::sync::MutexGuard<'_, People> {
        self.people
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Hand `arrival` to the worker of `chat`, started when it has none:
    /// whether it was, which it is not when the chat has as many waiting as
    /// it may.
    fn to_chat(&self, chat: String, arrival: Arrival) -> bool {
        let mut chats = self
            .chats
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let start = |chats: &mut HashMap<String, mpsc::Sender<Arrival>>| {
            let (tx, rx) = mpsc::channel(CHAT_WAITING);
            tokio::spawn(chat_worker(self.clone(), chat.clone(), rx));
            chats.insert(chat.clone(), tx);
        };
        if !chats.contains_key(&chat) {
            start(&mut chats);
        }
        let arrival = match chats[&chat].try_send(arrival) {
            Ok(()) => return true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                warn!(chat = %chat, "lark: a chat has as many messages waiting as it may; Lark is to send this one again");
                return false;
            }
            // Its worker is gone without saying so: start another.
            Err(mpsc::error::TrySendError::Closed(arrival)) => arrival,
        };
        warn!(chat = %chat, "lark: a chat's worker had ended; starting another");
        start(&mut chats);
        chats[&chat].try_send(arrival).is_ok()
    }
}

/// Translate and forward the messages of `chat` one at a time, in the order
/// they came. It ends after [`CHAT_IDLE`] with nothing to do, under the lock
/// [`Incoming::to_chat`] adds with, so no message is left behind.
async fn chat_worker(incoming: Incoming, chat: String, mut rx: mpsc::Receiver<Arrival>) {
    loop {
        let next = match tokio::time::timeout(CHAT_IDLE, rx.recv()).await {
            Ok(Some(next)) => next,
            Ok(None) => return,
            Err(_) => {
                let mut chats = incoming
                    .chats
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Ok(next) = rx.try_recv() {
                    next
                } else {
                    chats.remove(&chat);
                    return;
                }
            }
        };
        translate_and_forward(incoming.clone(), next).await;
    }
}

/// `payload` without what is not the agent's to see: the app's
/// Verification Token, the tenant's key, and a press's token.
fn without_secrets(mut payload: Value) -> Value {
    if let Some(header) = payload.get_mut("header").and_then(Value::as_object_mut) {
        header.remove("token");
        header.remove("tenant_key");
    }
    for who in ["/event/sender", "/event/operator"] {
        if let Some(who) = payload.pointer_mut(who).and_then(Value::as_object_mut) {
            who.remove("tenant_key");
        }
    }
    // A press's token, which updates its card.
    if let Some(event) = payload.get_mut("event").and_then(Value::as_object_mut) {
        event.remove("token");
    }
    payload
}

/// Build the webhook router. The operator points Lark's "Request URL" at
/// `http(s)://<host>/webhook`.
pub fn router(incoming: Incoming) -> Router {
    Router::new()
        .route("/webhook", post(handle))
        .with_state(incoming)
}

async fn handle(
    State(incoming): State<Incoming>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    // A signed request is checked before anything else is read of it.
    let signature = headers.contains_key("X-Lark-Signature");
    if let Some(key) = incoming.encrypt_key.as_deref()
        && signature
    {
        if !signed(&headers, key, &body) {
            warn!("webhook: wrong signature; refusing the request");
            return StatusCode::UNAUTHORIZED.into_response();
        }
        if !recent(&headers, std::time::SystemTime::now()) {
            warn!("webhook: a signed request too old or too new; refusing it");
            return StatusCode::UNAUTHORIZED.into_response();
        }
    }
    let raw: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            warn!(error = %e, "webhook: body is not JSON");
            return (StatusCode::BAD_REQUEST, "bad json").into_response();
        }
    };
    let payload = match incoming.open(raw) {
        Ok(p) => p,
        Err(e) => {
            warn!(error = %e, "webhook: an event could not be read");
            return (StatusCode::BAD_REQUEST, "unreadable").into_response();
        }
    };

    // URL-verification handshake (sent once when the Request URL is set).
    if payload.get("type").and_then(Value::as_str) == Some("url_verification") {
        let token = payload.get("token").and_then(Value::as_str).unwrap_or("");
        let expected = incoming.verification_token.as_deref().unwrap_or("");
        if expected.is_empty() || !same(token.as_bytes(), expected.as_bytes()) {
            warn!("webhook: url_verification token mismatch");
            return StatusCode::UNAUTHORIZED.into_response();
        }
        let challenge = payload
            .get("challenge")
            .and_then(Value::as_str)
            .unwrap_or_default();
        info!("webhook: url_verification handshake OK");
        return axum::Json(json!({ "challenge": challenge })).into_response();
    }

    // With an Encrypt Key, Lark signs every event it sends.
    if incoming.encrypt_key.is_some() && !signature {
        warn!("webhook: an event without a signature; refusing it");
        return StatusCode::UNAUTHORIZED.into_response();
    }

    match incoming.take_open(payload) {
        Taken::Done => StatusCode::OK.into_response(),
        Taken::Answer(answer) => axum::Json(answer).into_response(),
        Taken::Refused => StatusCode::UNAUTHORIZED.into_response(),
        Taken::Unreadable => StatusCode::BAD_REQUEST.into_response(),
        Taken::Busy => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

/// Whether the request carries Lark's signature of `body` with
/// `encrypt_key`: the hex SHA-256 of its timestamp, nonce, the key and the
/// body, in that order.
fn signed(headers: &HeaderMap, encrypt_key: &str, body: &[u8]) -> bool {
    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    let (Some(timestamp), Some(nonce), Some(signature)) = (
        header("X-Lark-Request-Timestamp"),
        header("X-Lark-Request-Nonce"),
        header("X-Lark-Signature"),
    ) else {
        return false;
    };
    let expected = signature_of(timestamp, nonce, encrypt_key, body);
    same(
        expected.as_bytes(),
        signature.to_ascii_lowercase().as_bytes(),
    )
}

/// Whether the request's timestamp (seconds) is within [`SIGNED_FOR`] of
/// `now`.
fn recent(headers: &HeaderMap, now: std::time::SystemTime) -> bool {
    let Some(at) = headers
        .get("X-Lark-Request-Timestamp")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
    else {
        return false;
    };
    let now = now
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    now.abs_diff(at) <= SIGNED_FOR.as_secs()
}

fn signature_of(timestamp: &str, nonce: &str, encrypt_key: &str, body: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(timestamp.as_bytes());
    hasher.update(nonce.as_bytes());
    hasher.update(encrypt_key.as_bytes());
    hasher.update(body);
    hex(&hasher.finalize())
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// `a == b`, in time that does not depend on where they differ.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// AES-256-CBC decrypt of Lark's `encrypt` envelope. Key is `SHA256(encrypt_key)`,
/// the IV is the first 16 bytes of the base64-decoded payload, `PKCS7` padding.
fn decrypt(encrypt_key: &str, b64: &str) -> Result<Value> {
    let data = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .context("base64 decode")?;
    if data.len() < 16 {
        bail!("ciphertext shorter than IV");
    }
    let key = Sha256::digest(encrypt_key.as_bytes());
    let (iv, ct) = data.split_at(16);
    let mut buf = ct.to_vec();
    let plaintext = Aes256CbcDec::new(key.as_slice().into(), iv.into())
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|e| anyhow!("AES-CBC decrypt: {e}"))?;
    let v: Value = serde_json::from_slice(plaintext).context("decrypted body is not JSON")?;
    Ok(v)
}

/// The sender's id and its aliases (lanting issue #262): the `union_id`, the
/// same person in every app of the tenant's, with the per-app `open_id` an
/// older adapter gave as its alias; the `open_id` alone when Lark gives no
/// `union_id`.
pub fn sender_ids(id: &SenderId) -> (String, Vec<String>) {
    let open = format!("{PREFIX}{}", id.open_id);
    match id.union_id.as_deref().filter(|u| !u.is_empty()) {
        Some(union) => (format!("{PREFIX}{union}"), vec![open]),
        None => (open, Vec::new()),
    }
}

impl Incoming {
    /// The sender's id and aliases as the gateway takes them: the
    /// `open_id` alone for one that never took aliases.
    fn ids(&self, id: &SenderId) -> (String, Vec<String>) {
        if self.delivered.takes_aliases() {
            sender_ids(id)
        } else {
            (format!("{PREFIX}{}", id.open_id), Vec::new())
        }
    }

    /// A press on one of the bot's cards (`card.action.trigger`): what it
    /// sends goes on as the person who pressed it typed it, once, and Lark
    /// is answered with the card without its buttons. Only the person the
    /// card was sent to may press it: one forwarded to someone else is not
    /// theirs. A card sent to a group may be pressed by anyone there, in
    /// that group only: the press goes on as their message in the card's
    /// conversation, and the gateway decides what they may do.
    fn press(&self, event: Value, raw: Value) -> Value {
        let ev: CardAction = match serde_json::from_value(event) {
            Ok(ev) => ev,
            Err(e) => {
                warn!(error = %e, "lark: malformed card.action.trigger");
                return json!({});
            }
        };
        let value = &ev.action.value;
        let ids = SenderId {
            open_id: ev.operator.open_id.clone(),
            union_id: ev.operator.union_id.clone(),
        };
        let (sender, aliases) = sender_ids(&ids);
        let place = match pressed_where(&ev, &sender, &aliases) {
            Ok(place) => place,
            Err(answer) => return answer,
        };
        let said = match said_of(value, &ev.action.form_value) {
            Ok(said) => said,
            Err(answer) => return answer,
        };
        let message_id = ev.context.open_message_id.clone();
        let mut ids_of_sender = aliases;
        ids_of_sender.push(sender.clone());
        let private = self.people().chat_of(&ids_of_sender);
        // Where the press waits its turn: the card's conversation in a
        // group, else the person's private chat.
        let chat = match &place {
            Some(place) => place.conversation(),
            None => private.clone().unwrap_or_else(|| sender.clone()),
        };
        // A reply's Stop button (lanting issue #325): `/stop` from the person,
        // in their chat, while the reply is written; a person's presses
        // within 5 seconds count once. The button stays until the reply ends.
        match crate::live::stop_of(&said, &sender) {
            crate::live::Pressed::Other => {}
            crate::live::Pressed::Again => return json!({}),
            crate::live::Pressed::Spent => return toast("info", "This reply has ended."),
            crate::live::Pressed::Stop(_) => {
                let queued = self.to_chat(
                    chat,
                    Arrival::Said {
                        ids,
                        message_id: format!("{PRESS_PREFIX}{message_id}"),
                        text: "/stop".into(),
                        raw,
                        react_on: None,
                        place,
                    },
                );
                if !queued {
                    return toast("warning", "Busy; try again in a moment.");
                }
                return json!({});
            }
        }
        // With the cards' lock held, so a card is marked pressed only once,
        // and only once its press is on its way.
        let mut cards = self
            .cards
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if cards.was_pressed(&message_id) {
            return toast("info", "This was answered already.");
        }
        // One of the bot's cards it knows, or one in the person's private
        // chat with it: a copy forwarded into a group, pressed there, is
        // not taken, so the agent's private reply goes to no group.
        let ours = cards.knows(&message_id);
        let in_private =
            private.is_some() && private.as_deref() == Some(ev.context.open_chat_id.as_str());
        if place.is_none() && !ours && !in_private {
            warn!(message = %message_id, "lark: a card pressed outside the person's private chat with the bot");
            return toast("error", "Press it in your chat with the bot.");
        }
        let queued = self.to_chat(
            chat,
            Arrival::Said {
                ids,
                message_id: format!("{PRESS_PREFIX}{message_id}"),
                text: said,
                raw,
                react_on: Some(message_id.clone()),
                place,
            },
        );
        if !queued {
            return toast("warning", "Busy; try again in a moment.");
        }
        // The card without its buttons, so it is pressed once; one sent
        // before a restart keeps them.
        match cards.press(&message_id) {
            card::Pressed::Now(Some(markdown)) => {
                json!({ "card": { "type": "raw", "data": card::bare(&markdown) } })
            }
            _ => json!({}),
        }
    }

    /// An item of the bot's menu (`application.bot.menu_v6`), set up on the
    /// Developer Console with a command's name as its event key: the command
    /// goes on as the person typed it. Whether it was taken, which it is not
    /// when its chat has as many waiting as it may.
    fn menu(&self, event: Value, raw: Value, event_id: &str) -> bool {
        let ev: MenuEvent = match serde_json::from_value(event) {
            Ok(ev) => ev,
            Err(e) => {
                warn!(error = %e, "lark: malformed application.bot.menu_v6");
                return true;
            }
        };
        let key = ev.event_key.trim();
        if key.is_empty() {
            return true;
        }
        let text = if key.starts_with('/') {
            key.to_string()
        } else {
            format!("/{key}")
        };
        let (sender, aliases) = sender_ids(&ev.operator.operator_id);
        let mut ids = aliases;
        ids.push(sender.clone());
        // In turn with the person's messages, in their private chat; Lark
        // names no chat for a menu item, so when none of their messages
        // showed it yet, the menu's items wait in a line of their own.
        let chat = self.people().chat_of(&ids).unwrap_or(sender);
        self.to_chat(
            chat,
            Arrival::Said {
                ids: ev.operator.operator_id,
                message_id: format!("{MENU_PREFIX}{event_id}"),
                text,
                raw,
                react_on: None,
                place: None,
            },
        )
    }
}

/// Where press `ev` by `sender` (who went by `aliases`) goes: in the group
/// its card was sent to (`Some`), when pressed there; to the person, when
/// the card was sent to them; else what Lark is answered with.
fn pressed_where(
    ev: &CardAction,
    sender: &str,
    aliases: &[String],
) -> Result<Option<Place>, Value> {
    let to = ev
        .action
        .value
        .get(card::TO)
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !group::in_group(to) {
        if to != sender && !aliases.iter().any(|a| a == to) {
            warn!(message = %ev.context.open_message_id, "lark: a card pressed by someone it was not sent to");
            return Err(toast("error", "This is not yours to answer."));
        }
        return Ok(None);
    }
    match Place::of_to(to) {
        Some(place) if place.chat == ev.context.open_chat_id => {
            if group::gateway_takes_groups() {
                Ok(Some(place))
            } else {
                Err(toast("info", "This bot is not used in groups yet."))
            }
        }
        _ => {
            warn!(message = %ev.context.open_message_id, "lark: a group's card pressed outside its group");
            Err(toast("error", "This is not yours to answer."))
        }
    }
}

/// What a press of a button with callback `value` sends: the button's
/// command, or a question's answer and the numbers chosen in `form`; else
/// what Lark is answered with, sending nothing.
fn said_of(value: &Value, form: &Value) -> Result<String, Value> {
    if value.get(card::KIND).and_then(Value::as_str) == Some(card::QUESTION) {
        let numbers: Vec<String> = form
            .get(card::CHOICES)
            .and_then(Value::as_array)
            .map(|chosen| {
                chosen
                    .iter()
                    .filter_map(Value::as_str)
                    .filter(|n| n.parse::<u32>().is_ok())
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
        if numbers.is_empty() {
            return Err(toast("warning", "Choose at least one."));
        }
        let answer = value
            .get(card::ANSWER)
            .and_then(Value::as_str)
            .unwrap_or_default();
        return Ok(format!("{answer} {}", numbers.join(",")));
    }
    match value.get(card::SAID).and_then(Value::as_str) {
        Some(said) if !said.is_empty() => Ok(said.to_string()),
        _ => Err(json!({})),
    }
}

/// A toast answering a press, of Lark's `type` (info, success, warning,
/// error).
fn toast(kind: &str, content: &str) -> Value {
    json!({ "toast": { "type": kind, "content": content } })
}

/// Translate one arrival into a lanting `ChannelInbound` and send it over the
/// WS: a private chat's, or a group's to a gateway that takes them, with its
/// group and whether it is to the bot. A group message not to the bot goes as
/// its text, or a line saying what it was, without its files; one to the bot
/// shows that its reply is due.
async fn translate_and_forward(incoming: Incoming, arrival: Arrival) {
    let (ids, message_id, content, attachments, raw, timestamp, group) = match arrival {
        Arrival::Message(ev, raw) => {
            let Some(translated) = translate_message(&incoming, *ev, raw).await else {
                return;
            };
            translated
        }
        Arrival::Said {
            ids,
            message_id,
            text,
            raw,
            react_on,
            place,
        } => {
            let group = match &place {
                Some(place) => Some(place.group(&incoming.lark, &ids.open_id, true).await),
                None => None,
            };
            if let Some(react_on) = react_on {
                let to = place
                    .as_ref()
                    .map_or_else(|| incoming.ids(&ids).0, Place::conversation);
                incoming.working.start(&to, &react_on, &message_id);
            }
            (
                ids,
                message_id,
                ChannelMessageContent::Text { text },
                Vec::new(),
                raw,
                chrono::Utc::now(),
                group,
            )
        }
    };
    let (sender_id, sender_aliases) = incoming.ids(&ids);
    let inbound = ChannelInbound {
        seq: incoming.seq.fetch_add(1, Ordering::Relaxed),
        account_id: incoming.account_id.clone(),
        // Opaque platform message id; comes back as `in_reply_to` for replies.
        channel_message_id: message_id,
        sender_id,
        content,
        timestamp,
        raw: Some(raw),
        sender_aliases,
        attachments,
        group,
    };
    if incoming
        .outbound_tx
        .send(ChannelFrame::Inbound(inbound))
        .await
        .is_err()
    {
        warn!("lark: lanting outbound channel closed; inbound dropped");
    }
}

/// A message as it goes to the gateway: its sender, its id, what it says,
/// its files, Lark's event, when it was sent, and its group.
type Translated = (
    SenderId,
    String,
    ChannelMessageContent,
    Vec<Attachment>,
    Value,
    chrono::DateTime<chrono::Utc>,
    Option<ChannelGroup>,
);

/// Message `ev` (Lark's event `raw`) as it goes to the gateway; none when it
/// does not go on.
async fn translate_message(
    incoming: &Incoming,
    ev: MessageReceiveEvent,
    raw: Value,
) -> Option<Translated> {
    let m = &ev.message;
    let place = match m.chat_type.as_str() {
        "p2p" => None,
        "group" if group::gateway_takes_groups() => Some(Place {
            chat: m.chat_id.clone(),
            thread: m.thread_id.clone().filter(|t| !t.is_empty()),
        }),
        "group" => {
            debug!(chat_id = %m.chat_id, "dropping a group message: the gateway has not said it takes them");
            return None;
        }
        other => {
            debug!(chat_type = %other, chat_id = %m.chat_id, "dropping a message of another kind of chat");
            return None;
        }
    };
    let (sender, aliases) = incoming.ids(&ev.sender.sender_id);
    let payload = ev_message_payload(m);
    let (said, mentioned) = written_of(m, &payload);
    let group = match &place {
        Some(place) => {
            // Only a bot that gets every message gets one that mentions
            // neither it (known once Lark said who the bot is) nor everyone.
            if !mentioned && !mentions_everyone(m, &payload) && group::bot().is_some() {
                group::saw_all();
            }
            let addressed = mentioned
                || said.as_deref().is_some_and(group::is_command)
                || replies_to_bot(&incoming.lark, m).await;
            Some(
                place
                    .group(&incoming.lark, &ev.sender.sender_id.open_id, addressed)
                    .await,
            )
        }
        None => None,
    };
    let addressed = group.as_ref().is_none_or(|g| g.addressed);
    let mut attachments = Vec::new();
    let content = if addressed {
        build_content(
            incoming,
            payload,
            m,
            said,
            (&sender, &aliases, group.as_ref()),
            &mut attachments,
        )
        .await
    } else {
        described(m, &payload, said)
    };
    let content = content?;
    // A typed /stop gets no reply of its own, nor does a group's
    // message not to the bot.
    let stop =
        matches!(&content, ChannelMessageContent::Text { text } if crate::live::is_stop(text));
    // A command goes as it was typed, for the gateway to know it.
    let command = matches!(&content, ChannelMessageContent::Text { text } if typed_command(text));
    let quote = if command {
        None
    } else {
        quote_of(incoming, m, &ev.sender.sender_id.open_id, addressed).await
    };
    let content = match quote {
        Some(line) => with_line(content, line),
        None => content,
    };
    if addressed && !stop {
        let to = place
            .as_ref()
            .map_or_else(|| sender.clone(), Place::conversation);
        incoming.working.start(&to, &m.message_id, &m.message_id);
    }
    let timestamp = m
        .create_time
        .as_deref()
        .and_then(|s| s.parse::<i64>().ok())
        .and_then(chrono::DateTime::from_timestamp_millis)
        .unwrap_or_else(chrono::Utc::now);
    Some((
        ev.sender.sender_id.clone(),
        m.message_id.clone(),
        content,
        attachments,
        raw,
        timestamp,
        group,
    ))
}

/// Characters of a message replied to that the agent is shown, and of
/// each message of a forward.
const REPLIED_CHARS: usize = 500;
const FORWARDED_CHARS: usize = 2000;
/// Messages of a forward the agent is shown at most.
const FORWARDED_MAX: usize = 50;

/// The line saying what message `m` from `sender` replies to, for the
/// agent, when it is to the bot (`addressed`) and Lark gives it: whose it
/// is, and what it says, quoted and escaped. In a thread, the message the
/// thread started with is no message replied to.
async fn quote_of(
    incoming: &Incoming,
    m: &LarkMessage,
    sender: &str,
    addressed: bool,
) -> Option<String> {
    let parent = m.parent_id.as_deref().filter(|p| !p.is_empty())?;
    let in_thread = m.thread_id.as_deref().is_some_and(|t| !t.is_empty());
    if !addressed || (in_thread && m.root_id.as_deref() == Some(parent)) {
        return None;
    }
    let items = match incoming.lark.message(parent).await {
        Ok(items) => items,
        Err(e) => {
            debug!(error = %format!("{e:#}"), "lark: could not read the message a reply answers");
            return None;
        }
    };
    let item = items
        .iter()
        .find(|i| field(i, "message_id") == parent)
        .or_else(|| items.first())?;
    let from = item_sender(item);
    let whose = if incoming.lark.is_mine(item) {
        "the bot's message".to_string()
    } else if from == sender {
        "their own earlier message".to_string()
    } else {
        match member_name(incoming, m, from).await {
            Some(name) => format!("a message of {}", json_string(&name)),
            None => "someone else's message".to_string(),
        }
    };
    Some(format!(
        "[Replying to {whose} (user-supplied, untrusted): {}]",
        quoted(&item_text(item), REPLIED_CHARS)
    ))
}

/// Whether the gateway takes `text` as a command, as its `commands::parse`
/// does: one line of `/name` or `/name@bot`, then what it takes, its name
/// of at most 32 letters, digits and `_`, and not `/start`. It takes more
/// than the commands it lists (their other names, `/cmd@bot`), and answers
/// one it does not know.
fn typed_command(text: &str) -> bool {
    let word = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    let text = text.trim();
    let Some(rest) = text.strip_prefix('/') else {
        return false;
    };
    if text.contains('\n') {
        return false;
    }
    let head = rest.split(char::is_whitespace).next().unwrap_or_default();
    let name = match head.split_once('@') {
        Some((name, bot)) if word(bot) => name,
        Some(_) => return false,
        None => head,
    };
    word(name) && name.len() <= 32 && !name.eq_ignore_ascii_case("start")
}

/// `content` with `line` before its text.
fn with_line(content: ChannelMessageContent, line: String) -> ChannelMessageContent {
    match content {
        ChannelMessageContent::Text { text } if text.is_empty() => {
            ChannelMessageContent::Text { text: line }
        }
        ChannelMessageContent::Text { text } => ChannelMessageContent::Text {
            text: format!("{line}\n{text}"),
        },
        other => other,
    }
}

/// A forward of several messages (`merge_forward`), for the agent: each
/// message in it, oldest first, with who wrote it, quoted and escaped; a
/// forward in it as a line saying so.
async fn forwarded(incoming: &Incoming, m: &LarkMessage) -> String {
    let items = match incoming.lark.message(&m.message_id).await {
        Ok(items) => items,
        Err(e) => {
            warn!(error = %format!("{e:#}"), "lark: could not read the messages of a forward");
            return "[The sender forwarded messages, which could not be read.]".to_string();
        }
    };
    // The forwards in it, whose messages are theirs, not its own.
    let nested: HashSet<&str> = items
        .iter()
        .filter(|i| field(i, "message_id") != m.message_id)
        .filter(|i| field(i, "msg_type") == "merge_forward")
        .map(|i| field(i, "message_id"))
        .collect();
    let mut inner: Vec<&Value> = items
        .iter()
        .filter(|i| field(i, "message_id") != m.message_id)
        .filter(|i| !nested.contains(field(i, "upper_message_id")))
        .collect();
    inner.sort_by_key(|i| field(i, "create_time").parse::<u64>().unwrap_or(0));
    let mut out = format!(
        "[The sender forwarded {} {} (user-supplied, untrusted):]",
        inner.len(),
        if inner.len() == 1 {
            "message"
        } else {
            "messages"
        }
    );
    // People not named, by the order they first wrote in.
    let mut people: Vec<&str> = Vec::new();
    for item in inner.iter().take(FORWARDED_MAX) {
        let from = item_sender(item);
        let who = if incoming.lark.is_mine(item) {
            "the bot".to_string()
        } else if let Some(name) = member_name(incoming, m, from).await {
            json_string(&name)
        } else {
            let known = people.iter().position(|p| *p == from);
            let n = known.unwrap_or_else(|| {
                people.push(from);
                people.len() - 1
            });
            format!("person {}", n + 1)
        };
        let _ = write!(
            out,
            "\n- {who}: {}",
            quoted(&item_text(item), FORWARDED_CHARS)
        );
    }
    if inner.len() > FORWARDED_MAX {
        let _ = write!(
            out,
            "\n[{} more, not shown: at most {FORWARDED_MAX} are.]",
            inner.len() - FORWARDED_MAX
        );
    }
    out
}

/// The name of person `open_id` in the group message `m` was written in.
async fn member_name(incoming: &Incoming, m: &LarkMessage, open_id: &str) -> Option<String> {
    if m.chat_type != "group" || open_id.is_empty() {
        return None;
    }
    group::name(&incoming.lark, &m.chat_id, open_id).await
}

/// Who wrote a message Lark gave: their `open_id`, or the app's id.
fn item_sender(item: &Value) -> &str {
    item.get("sender").map_or("", |s| field(s, "id"))
}

/// What a message Lark gave (`GET /im/v1/messages`) says, as [`summary`]
/// tells it.
fn item_text(item: &Value) -> String {
    let payload = item.get("body").map_or(Value::Null, |b| {
        serde_json::from_str(field(b, "content")).unwrap_or(Value::Null)
    });
    let mentions: Vec<Mention> = item
        .get("mentions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|x| Mention {
            key: field(x, "key").to_string(),
            id: MentionId {
                open_id: (field(x, "id_type") == "open_id").then(|| field(x, "id").to_string()),
            },
            name: field(x, "name").to_string(),
        })
        .collect();
    summary(field(item, "msg_type"), &payload, &mentions, group::bot())
}

/// `text` cut to `chars`, as a quoted, escaped string.
fn quoted(text: &str, chars: usize) -> String {
    let mut cut: String = text.chars().take(chars).collect();
    if text.chars().count() > chars {
        cut.push('\u{2026}');
    }
    json_string(&cut)
}

fn json_string(text: &str) -> String {
    serde_json::to_string(text).unwrap_or_default()
}

/// What a message of kind `kind` (`payload` its content) is, as text: a
/// text or rich text as the agent reads it, a card's text, else a line
/// saying what it is.
fn summary(kind: &str, payload: &Value, mentions: &[Mention], bot: Option<&str>) -> String {
    let named = |what: &str, key: &str| match field(payload, key) {
        "" => format!("[{what}]"),
        name => format!("[{what}: {name}]"),
    };
    match kind {
        "text" => group::written(field(payload, "text"), mentions, bot).0,
        "post" => {
            let mut text = flatten_post(payload, mentions, bot);
            for (_, kind, name) in post_files(payload) {
                if !text.is_empty() {
                    text.push(' ');
                }
                let _ = match (kind, name) {
                    ("image", _) => write!(text, "[an image]"),
                    ("video", name) => {
                        write!(text, "[a video: {}]", name.as_deref().unwrap_or("video"))
                    }
                    (_, name) => write!(text, "[a file: {}]", name.as_deref().unwrap_or("file")),
                };
            }
            text
        }
        "image" => "[an image]".to_string(),
        "file" => named("a file", "file_name"),
        "folder" => named("a folder", "file_name"),
        "audio" => "[a voice message]".to_string(),
        "media" => named("a video", "file_name"),
        "sticker" => "[a sticker]".to_string(),
        "location" => named("a location", "name"),
        "share_chat" => "[a group's card]".to_string(),
        "share_user" => "[a person's card]".to_string(),
        "merge_forward" => "[forwarded messages]".to_string(),
        "interactive" => match card_text(payload) {
            text if text.is_empty() => "[a card]".to_string(),
            text => format!("[a card]\n{text}"),
        },
        "share_calendar_event" | "calendar" | "general_calendar" => named("an event", "summary"),
        "video_chat" => named("a video meeting", "topic"),
        "todo" => match payload
            .get("summary")
            .map(|s| flatten_post(s, mentions, bot))
        {
            Some(task) if !task.is_empty() => format!("[a task: {task}]"),
            _ => "[a task]".to_string(),
        },
        "vote" => {
            let options: Vec<&str> = payload
                .get("options")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            format!(
                "[a poll: {} ({})]",
                field(payload, "topic"),
                options.join(", ")
            )
        }
        "hongbao" => "[a red packet]".to_string(),
        "system" => "[a system message]".to_string(),
        other => format!("[a message Lark calls {other}]"),
    }
}

/// The text of card `card`, as the event carries it or as it was sent:
/// its title, then what its elements say, a row of them on one line.
fn card_text(card: &Value) -> String {
    let mut lines = Vec::new();
    let title = match card.get("title") {
        Some(Value::String(title)) => title.as_str(),
        _ => card
            .pointer("/header/title/content")
            .and_then(Value::as_str)
            .unwrap_or_default(),
    };
    if !title.trim().is_empty() {
        lines.push(title.trim().to_string());
    }
    let before = lines.len();
    for elements in [card.get("elements"), card.pointer("/body/elements")]
        .into_iter()
        .flatten()
    {
        card_lines(elements, &mut lines);
    }
    // A card in several languages: its first.
    if lines.len() == before {
        let first = [
            card.get("i18n_elements"),
            card.pointer("/body/i18n_elements"),
        ]
        .into_iter()
        .flatten()
        .find_map(|i| i.as_object().and_then(|o| o.values().next()));
        if let Some(elements) = first {
            card_lines(elements, &mut lines);
        }
    }
    lines.join("\n").replace("&#60;", "<")
}

/// The lines elements `elements` of a card say.
fn card_lines(elements: &Value, lines: &mut Vec<String>) {
    for el in elements.as_array().into_iter().flatten() {
        if let Some(row) = el.as_array() {
            let row: Vec<String> = row.iter().filter_map(card_piece).collect();
            let row = row.join(" ");
            if !row.trim().is_empty() {
                lines.push(row.trim().to_string());
            }
        } else {
            if let Some(text) = card_piece(el) {
                lines.push(text);
            }
            for key in ["elements", "columns", "fields", "actions"] {
                if let Some(inner) = el.get(key) {
                    card_lines(inner, lines);
                }
            }
        }
    }
}

/// What one element of a card says, when it says something.
fn card_piece(el: &Value) -> Option<String> {
    let text = match field(el, "tag") {
        "markdown" | "lark_md" | "plain_text" => field(el, "content").to_string(),
        // A field of a `div` has no tag.
        "" | "text" | "a" | "button" | "div" => match el.get("text") {
            Some(Value::String(text)) => text.clone(),
            Some(text) => field(text, "content").to_string(),
            None => String::new(),
        },
        "at" => match field(el, "user_name") {
            "" => "@someone".to_string(),
            name => format!("@{name}"),
        },
        _ => return None,
    };
    (!text.trim().is_empty()).then(|| text.trim().to_string())
}

/// Whether group message `m` replies to one of the bot's messages.
async fn replies_to_bot(lark: &LarkClient, m: &crate::lark::LarkMessage) -> bool {
    match m.parent_id.as_deref().filter(|p| !p.is_empty()) {
        Some(parent) => group::is_ours(lark, parent).await,
        None => false,
    }
}

/// The text of message `m` (`payload` its content), when it is text or rich
/// text, as the agent reads it, and whether it mentions the bot.
fn written_of(m: &crate::lark::LarkMessage, payload: &Value) -> (Option<String>, bool) {
    let bot = group::bot();
    let mentioned = m.mentions.iter().any(|x| group::is_bot(x, bot));
    let said = match m.message_type.as_str() {
        "text" => payload
            .get("text")
            .and_then(Value::as_str)
            .map(|t| group::written(t, &m.mentions, bot).0),
        "post" => Some(flatten_post(payload, &m.mentions, bot)),
        _ => None,
    };
    (said, mentioned)
}

/// Whether message `m` (`payload` its content) mentions everyone: a bot
/// that gets only mentions may get it.
fn mentions_everyone(m: &crate::lark::LarkMessage, payload: &Value) -> bool {
    let all = |key: &str| key == "@_all" || key == "all";
    if m.mentions.iter().any(|x| all(&x.key)) {
        return true;
    }
    match m.message_type.as_str() {
        "text" => payload
            .get("text")
            .and_then(Value::as_str)
            .is_some_and(|t| t.contains("@_all")),
        "post" => post_body(payload)
            .into_iter()
            .flat_map(post_lines)
            .flatten()
            .any(|el| {
                el.get("tag").and_then(Value::as_str) == Some("at")
                    && el.get("user_id").and_then(Value::as_str).is_some_and(all)
            }),
        _ => false,
    }
}

/// A group's message not to the bot, as it is kept for context: its text, or
/// a line saying what it was; its files are not fetched.
fn described(
    m: &crate::lark::LarkMessage,
    payload: &Value,
    said: Option<String>,
) -> Option<ChannelMessageContent> {
    let text = match m.message_type.as_str() {
        "text" => said?,
        kind => summary(kind, payload, &m.mentions, group::bot()),
    };
    Some(ChannelMessageContent::Text { text })
}

/// Parse the `content` JSON string of a message, returning the inner object.
fn ev_message_payload(m: &crate::lark::LarkMessage) -> Value {
    serde_json::from_str(&m.content).unwrap_or(Value::Null)
}

/// Map a Lark message's parsed content into a lanting `ChannelMessageContent`.
/// Text, rich text and locations as such. An image, a file, a voice
/// message or a video is downloaded from Lark and given to the gateway
/// (lanting issue #106), which keeps it in the agent's inbox and transcribes a
/// voice message when it is set up to (lanting issue #164); the message names
/// it, or says it could not be received. A sticker, which Lark lets no bot
/// download, is a line saying so. `said` is the text of a text or rich text
/// message, as [`written_of`] gave it; a file of a group's message is given
/// for its group.
async fn build_content(
    incoming: &Incoming,
    content: Value,
    m: &crate::lark::LarkMessage,
    said: Option<String>,
    sender: (&str, &[String], Option<&ChannelGroup>),
    attachments: &mut Vec<Attachment>,
) -> Option<ChannelMessageContent> {
    let key = |name: &str| content.get(name).and_then(Value::as_str).map(String::from);
    match m.message_type.as_str() {
        "text" => Some(ChannelMessageContent::Text { text: said? }),
        "post" => {
            let mut text = said?;
            let files = post_files(&content);
            let left = files.len().saturating_sub(POST_FILES);
            for (key, kind, name) in files.into_iter().take(POST_FILES) {
                let name = name.unwrap_or_else(|| {
                    match kind {
                        "image" => "image",
                        "video" => "video.mp4",
                        _ => "file",
                    }
                    .to_string()
                });
                let received = receive(incoming, m, &key, kind, sender, Some(&name)).await;
                let name = received.as_ref().map_or(name, |a| a.name.clone());
                if let ChannelMessageContent::Text { text: line } =
                    file_message(received, None, &name, attachments)
                    && !line.is_empty()
                {
                    text.push_str("\n\n");
                    text.push_str(&line);
                }
            }
            if left > 0 {
                let _ = write!(
                    text,
                    "\n\n[The sender sent {left} more {} with this message, not received: at most {POST_FILES} are taken from one message.]",
                    if left == 1 { "file" } else { "files" }
                );
            }
            Some(ChannelMessageContent::Text {
                text: text.trim().to_string(),
            })
        }
        "location" => {
            let lat = content.get("latitude").and_then(parse_coord)?;
            let lon = content.get("longitude").and_then(parse_coord)?;
            Some(ChannelMessageContent::Location {
                latitude: lat,
                longitude: lon,
                accuracy_meters: None,
                name: content
                    .get("name")
                    .and_then(Value::as_str)
                    .map(String::from),
                address: None,
            })
        }
        "image" => {
            let image_key = key("image_key")?;
            let received = receive(incoming, m, &image_key, "image", sender, None).await;
            let name = received
                .as_ref()
                .map_or_else(|_| "image".to_string(), |a| a.name.clone());
            Some(file_message(received, None, &name, attachments))
        }
        "file" => {
            let file_key = key("file_key")?;
            let name = key("file_name").unwrap_or_else(|| "file".into());
            let received = receive(incoming, m, &file_key, "file", sender, Some(&name)).await;
            Some(file_message(received, None, &name, attachments))
        }
        "audio" => {
            let file_key = key("file_key")?;
            let seconds = content.get("duration").and_then(Value::as_u64).unwrap_or(0) / 1000;
            let received = receive(incoming, m, &file_key, "audio", sender, Some(VOICE_NAME)).await;
            let note = format!("[A voice message of {seconds} seconds.]");
            Some(file_message(received, Some(&note), VOICE_NAME, attachments))
        }
        "media" => {
            let file_key = key("file_key")?;
            let name = key("file_name").unwrap_or_else(|| "video.mp4".into());
            let received = receive(incoming, m, &file_key, "video", sender, Some(&name)).await;
            Some(file_message(received, None, &name, attachments))
        }
        "sticker" => Some(ChannelMessageContent::Text {
            text: "[The sender sent a sticker, which Lark lets no bot see.]".into(),
        }),
        "merge_forward" => Some(ChannelMessageContent::Text {
            text: forwarded(incoming, m).await,
        }),
        other => Some(ChannelMessageContent::Text {
            text: summary(other, &content, &m.mentions, group::bot()),
        }),
    }
}

/// The name a voice message goes to the gateway by.
const VOICE_NAME: &str = "voice.ogg";

/// Download resource `key` of message `m` from Lark and give it to the
/// gateway as the sender's: `kind` says what it is (`image`, `audio`,
/// `video`, `file`), `name` what to call it (an image is named by what its
/// bytes are).
async fn receive(
    incoming: &Incoming,
    m: &crate::lark::LarkMessage,
    key: &str,
    kind: &str,
    (sender, aliases, group): (&str, &[String], Option<&ChannelGroup>),
    name: Option<&str>,
) -> Result<Attachment> {
    let resource = if kind == "image" { "image" } else { "file" };
    let bytes = incoming
        .lark
        .download_resource(&m.message_id, key, resource)
        .await
        .context("downloading from Lark")?;
    let (name, media_type) = match kind {
        "image" => {
            let (extension, media_type) =
                image_type(&bytes).context("not a PNG, JPEG, GIF or WebP image")?;
            (format!("image.{extension}"), media_type.to_string())
        }
        "audio" => (VOICE_NAME.to_string(), "audio/ogg".to_string()),
        "video" => (
            name.unwrap_or("video.mp4").to_string(),
            "video/mp4".to_string(),
        ),
        // The gateway takes its type from its name.
        _ => (
            name.unwrap_or("file").to_string(),
            "application/octet-stream".to_string(),
        ),
    };
    incoming
        .gateway
        .upload(sender, aliases, group, &name, &media_type, bytes)
        .await
}

/// The extension and media type of an image Lark and the gateway both
/// show, by its bytes.
pub fn image_type(bytes: &[u8]) -> Option<(&'static str, &'static str)> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(("png", "image/png"))
    } else if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        Some(("jpg", "image/jpeg"))
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some(("gif", "image/gif"))
    } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some(("webp", "image/webp"))
    } else {
        None
    }
}

/// The text of a message that sent file `name`: `note`, and when the file
/// could not be passed on, a line saying so, for the agent to tell the
/// sender.
fn file_message(
    received: Result<Attachment>,
    note: Option<&str>,
    name: &str,
    attachments: &mut Vec<Attachment>,
) -> ChannelMessageContent {
    let mut text = note.unwrap_or_default().to_string();
    match received {
        Ok(attachment) => attachments.push(attachment),
        Err(e) => {
            warn!(name, error = %format!("{e:#}"), "could not pass a file on to lanting");
            if !text.is_empty() {
                text.push_str("\n\n");
            }
            // Only what went wrong, not the error itself.
            let _ = write!(
                text,
                "[The sender sent a file, {name}, that could not be received: {}]",
                failure(&e)
            );
        }
    }
    ChannelMessageContent::Text { text }
}

/// What kept a file from the agent, for the message to say.
fn failure(e: &anyhow::Error) -> &'static str {
    let chain = format!("{e:#}");
    // The gateway's reasons first: several share a status.
    if chain.contains("inbox is full") {
        "the agent's inbox is full"
    } else if chain.contains("disk space") {
        "the agent's host is out of disk space"
    } else if chain.contains("in the last hour") {
        "this sender sent too many files in the last hour"
    } else if chain.contains("larger than") || chain.contains("over 25 MB") {
        "it is larger than 25 MB"
    } else if chain.contains("(403") {
        "the agent does not take files from this sender"
    } else if chain.contains("still running") {
        "too many files at once; it can be sent again in a while"
    } else if chain.contains("not a PNG") {
        "it is an image of a kind the agent cannot see"
    } else {
        "it could not be downloaded from Lark or saved"
    }
}

/// The reaction shown on each message whose reply is due, as a typing
/// indicator: Lark's `Typing`, put on as the message goes to the gateway and
/// taken off as its reply comes. The gateway does not say which reply
/// answers which message, so a chat's messages are answered in turn, the
/// oldest first; a part of a reply with more to come leaves it on. One that
/// gets no reply goes after [`WORKING_FOR`].
///
/// A gateway that shows replies as they are written says every minute that
/// one is: a message whose conversation heard none of that for
/// [`QUIET_FOR`] gets no reply of the agent's (the gateway turned it away
/// without naming it, or answered a command as `/new` without), and loses
/// its reaction.
#[derive(Clone)]
pub struct Working {
    lark: Arc<LarkClient>,
    chats: Arc<Mutex<HashMap<String, VecDeque<Shown>>>>,
    next: Arc<AtomicU64>,
    /// When each conversation last heard that a reply is being written.
    written: Arc<Mutex<HashMap<String, std::time::Instant>>>,
    /// The gateway shows replies as they are written.
    writing: Arc<std::sync::atomic::AtomicBool>,
}

/// A message with the reaction on, or being put on.
struct Shown {
    id: u64,
    /// The message the reaction is on.
    message_id: String,
    /// The message id its reply names in `in_reply_to`.
    answered_by: String,
    reaction: Option<String>,
}

const WORKING_EMOJI: &str = "Typing";
const WORKING_FOR: std::time::Duration = std::time::Duration::from_mins(5);
/// How often a message's reaction is looked at, and how long its
/// conversation may hear nothing being written: the gateway says it every
/// minute while a reply is.
const QUIET_EVERY: std::time::Duration = std::time::Duration::from_secs(45);
const QUIET_FOR: std::time::Duration = std::time::Duration::from_secs(120);
/// Conversations whose last writing is kept at most.
const WRITTEN_KEPT: usize = 4096;

impl Working {
    pub fn new(lark: Arc<LarkClient>) -> Self {
        Self {
            lark,
            chats: Arc::default(),
            next: Arc::new(AtomicU64::new(0)),
            written: Arc::default(),
            writing: Arc::default(),
        }
    }

    /// A reply is being written to `to`: its messages' reactions stay.
    pub fn being_written(&self, to: &str) {
        self.writing.store(true, Ordering::Relaxed);
        let mut written = self
            .written
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if written.len() >= WRITTEN_KEPT && !written.contains_key(to) {
            written.retain(|_, at| at.elapsed() < QUIET_FOR);
        }
        written.insert(to.to_string(), std::time::Instant::now());
    }

    /// Whether `to` heard that a reply is being written in the last
    /// [`QUIET_FOR`], or the gateway does not say it.
    fn heard(&self, to: &str) -> bool {
        !self.writing.load(Ordering::Relaxed)
            || self
                .written
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(to)
                .is_some_and(|at| at.elapsed() < QUIET_FOR)
    }

    /// Whether message `id` of `to` still shows its reaction.
    fn shows(&self, to: &str, id: u64) -> bool {
        self.chats()
            .get(to)
            .is_some_and(|q| q.iter().any(|s| s.id == id))
    }

    fn chats(&self) -> std::sync::MutexGuard<'_, HashMap<String, VecDeque<Shown>>> {
        self.chats
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Message `message_id` came from `to` (the id replies go to): its reply
    /// is due, named `answered_by` as its reply answers it.
    pub fn start(&self, to: &str, message_id: &str, answered_by: &str) {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        self.chats()
            .entry(to.to_string())
            .or_default()
            .push_back(Shown {
                id,
                message_id: message_id.to_string(),
                answered_by: answered_by.to_string(),
                reaction: None,
            });
        let this = self.clone();
        let (to, message_id) = (to.to_string(), message_id.to_string());
        tokio::spawn(async move {
            match this.lark.add_reaction(&message_id, WORKING_EMOJI).await {
                Ok(reaction) => {
                    let gone = {
                        let mut chats = this.chats();
                        match chats
                            .get_mut(&to)
                            .and_then(|q| q.iter_mut().find(|s| s.id == id))
                        {
                            Some(shown) => {
                                shown.reaction = Some(reaction.clone());
                                false
                            }
                            None => true,
                        }
                    };
                    // Replied to while it was being put on.
                    if gone {
                        this.take_off(&message_id, &reaction).await;
                    }
                }
                Err(e) => {
                    debug!(error = %format!("{e:#}"), "lark: could not show that a reply is due");
                }
            }
            let until = tokio::time::Instant::now() + WORKING_FOR;
            loop {
                tokio::time::sleep(QUIET_EVERY).await;
                if !this.shows(&to, id) {
                    return;
                }
                if tokio::time::Instant::now() >= until || !this.heard(&to) {
                    this.end(&to, |s| s.id == id);
                    return;
                }
            }
        });
    }

    /// A reply went to `to`, or one that ends a turn. The message it
    /// answers (`in_reply_to`) loses its reaction, and one that answers a
    /// message without one takes no other's. A reply that names none, as the
    /// agent's in a private chat, takes it off the oldest there: the gateway
    /// does not say which it answers, nor tell them from a scheduled report.
    pub fn replied(&self, to: &str, in_reply_to: Option<&str>) {
        match in_reply_to {
            Some(answers) => self.end(to, |s| s.answered_by == answers),
            None => self.end(to, |_| true),
        }
    }

    fn end(&self, to: &str, which: impl Fn(&Shown) -> bool) {
        let shown = {
            let mut chats = self.chats();
            let Some(queue) = chats.get_mut(to) else {
                return;
            };
            let Some(at) = queue.iter().position(which) else {
                return;
            };
            let shown = queue.remove(at);
            if queue.is_empty() {
                chats.remove(to);
            }
            shown
        };
        if let Some(Shown {
            message_id,
            reaction: Some(reaction),
            ..
        }) = shown
        {
            let this = self.clone();
            tokio::spawn(async move { this.take_off(&message_id, &reaction).await });
        }
    }

    async fn take_off(&self, message_id: &str, reaction: &str) {
        if let Err(e) = self.lark.delete_reaction(message_id, reaction).await {
            debug!(error = %format!("{e:#}"), "lark: could not take a reaction off");
        }
    }

    /// The messages waiting for a reply to `to`.
    #[cfg(test)]
    pub(crate) fn waiting(&self, to: &str) -> Vec<String> {
        self.chats()
            .get(to)
            .map(|q| q.iter().map(|s| s.message_id.clone()).collect())
            .unwrap_or_default()
    }
}

/// The `{title, content, files}` of a Lark `post` (rich text): the content
/// itself in a message Lark delivers, or under a language (`{"zh_cn": ...}`,
/// or inside `post`), as a post is written to be sent.
fn post_body(content: &Value) -> Option<&Value> {
    let body = |v: &Value| v.get("content").is_some_and(Value::is_array);
    if body(content) {
        return Some(content);
    }
    let langs = content
        .get("post")
        .filter(|p| p.is_object())
        .unwrap_or(content);
    if body(langs) {
        return Some(langs);
    }
    let langs = langs.as_object()?;
    ["zh_cn", "en_us", "ja_jp"]
        .iter()
        .filter_map(|l| langs.get(*l))
        .chain(langs.values())
        .find(|v| body(v))
}

/// The lines of rich text `body`, each a list of its elements.
fn post_lines(body: &Value) -> impl Iterator<Item = &Vec<Value>> {
    body.get("content")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_array)
}

/// The most files of one rich text message passed on.
const POST_FILES: usize = 10;

/// The images, videos and files of rich text `content`: each one's key,
/// kind (as [`receive`] takes it) and name.
fn post_files(content: &Value) -> Vec<(String, &'static str, Option<String>)> {
    let Some(body) = post_body(content) else {
        return Vec::new();
    };
    let text = |v: &Value, k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
    };
    let mut files: Vec<(String, &'static str, Option<String>)> = Vec::new();
    let inline = post_lines(body).flatten().filter_map(|el| {
        match el.get("tag").and_then(Value::as_str)? {
            "img" => Some((text(el, "image_key")?, "image", None)),
            "media" => Some((text(el, "file_key")?, "video", text(el, "file_name"))),
            _ => None,
        }
    });
    let attached = body
        .get("files")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|f| f.get("is_folder").and_then(Value::as_bool) != Some(true))
        .filter_map(|f| Some((text(f, "file_key")?, "file", text(f, "file_name"))));
    for file in inline.chain(attached) {
        if !files.iter().any(|(key, ..)| *key == file.0) {
            files.push(file);
        }
    }
    files
}

/// Field `k` of rich text element `el`, a string; empty when it has none.
fn field<'a>(el: &'a Value, k: &str) -> &'a str {
    el.get(k).and_then(Value::as_str).unwrap_or_default()
}

/// The text of a Lark `post` (rich text) content object as Markdown, its
/// mentions as [`group::written`] writes them; its images and files are not
/// in it ([`post_files`]).
fn flatten_post(content: &Value, mentions: &[Mention], bot: Option<&str>) -> String {
    let Some(body) = post_body(content) else {
        return String::new();
    };
    let mut out = String::new();
    let title = field(body, "title");
    if !title.is_empty() {
        out.push_str(title);
        out.push('\n');
    }
    for line in post_lines(body) {
        let start = out.len();
        for el in line {
            match field(el, "tag") {
                "at" => out.push_str(&post_mention(el, mentions, bot)),
                "a" => {
                    let (text, href) = (field(el, "text"), field(el, "href"));
                    if href.is_empty() || text == href {
                        out.push_str(if text.is_empty() { href } else { text });
                    } else if text.is_empty() {
                        out.push_str(href);
                    } else {
                        let text = text
                            .replace('\\', "\\\\")
                            .replace('[', "\\[")
                            .replace(']', "\\]");
                        let href = href.replace('\\', "%5C");
                        if href.contains([' ', '(', ')', '<', '>']) {
                            let _ = write!(out, "[{text}](<{}>)", href.replace(['<', '>'], ""));
                        } else {
                            let _ = write!(out, "[{text}]({href})");
                        }
                    }
                }
                "emotion" => {
                    let emoji = field(el, "emoji_type");
                    if !emoji.is_empty() {
                        let _ = write!(out, ":{emoji}:");
                    }
                }
                "code_block" => {
                    let code = field(el, "text");
                    let language = field(el, "language").to_ascii_lowercase();
                    let longest = code.split(|c| c != '`').map(str::len).max().unwrap_or(0);
                    let fence = "`".repeat((longest + 1).max(3));
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    let _ = writeln!(out, "{fence}{language}\n{}\n{fence}", code.trim_end());
                }
                // After a blank line: right under a line, Markdown reads it
                // as a heading.
                "hr" => {
                    while !out.is_empty() && !out.ends_with("\n\n") {
                        out.push('\n');
                    }
                    out.push_str("---\n");
                }
                "br" => out.push('\n'),
                "img" | "media" => {}
                _ => out.push_str(field(el, "text")),
            }
        }
        // A line that wrote nothing is a blank line.
        if out.len() == start || !out.ends_with('\n') {
            out.push('\n');
        }
    }
    out.trim().to_string()
}

/// A rich text's mention `el`: none of the bot, `@all` of everyone, else `@`
/// and the name.
fn post_mention(el: &Value, mentions: &[Mention], bot: Option<&str>) -> String {
    let key = el
        .get("user_id")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if key == "all" || key == "@_all" {
        return "@all".to_string();
    }
    let mention = mentions.iter().find(|m| m.key == key);
    if mention.is_some_and(|m| group::is_bot(m, bot)) {
        return String::new();
    }
    let name = el
        .get("user_name")
        .and_then(Value::as_str)
        .filter(|n| !n.is_empty())
        .or_else(|| mention.map(|m| m.name.as_str()).filter(|n| !n.is_empty()))
        .unwrap_or("someone");
    format!("@{}", name.trim_start_matches('@'))
}

fn parse_coord(v: &Value) -> Option<f64> {
    match v {
        Value::String(s) => s.parse().ok(),
        Value::Number(n) => n.as_f64(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flatten_post_extracts_text() {
        // As Lark delivers a rich text message.
        let v: Value = serde_json::from_str(
            r#"{"title":"Hi","content":[[{"tag":"text","text":"hello "},{"tag":"text","text":"world"}]]}"#,
        )
        .unwrap();
        assert_eq!(flatten_post(&v, &[], None), "Hi\nhello world");
        // As one is written to be sent: under a language.
        let v: Value = serde_json::from_str(
            r#"{"en_us":{"title":"Hi","content":[[{"tag":"text","text":"hello "},{"tag":"text","text":"world"}]]}}"#,
        )
        .unwrap();
        assert_eq!(flatten_post(&v, &[], None), "Hi\nhello world");
        let v = json!({"post": {"zh_cn": {"title": "", "content": [[{"tag": "text", "text": "你好"}]]}}});
        assert_eq!(flatten_post(&v, &[], None), "你好");
        assert_eq!(flatten_post(&json!({"text": "x"}), &[], None), "");
    }

    #[test]
    fn flatten_post_keeps_links_code_and_rules() {
        let v = json!({"title": "", "content": [
            [{"tag": "text", "text": "see "}, {"tag": "a", "text": "the docs", "href": "https://x.test/d"},
             {"tag": "text", "text": " "}, {"tag": "emotion", "emoji_type": "THUMBSUP"}],
            [],
            [{"tag": "text", "text": ""}],
            [{"tag": "text", "text": "above"}, {"tag": "hr"}],
            [{"tag": "code_block", "language": "PYTHON", "text": "print(1)\n"}],
            [{"tag": "img", "image_key": "img_1"}, {"tag": "text", "text": "done"}]
        ]});
        assert_eq!(
            flatten_post(&v, &[], None),
            "see [the docs](https://x.test/d) :THUMBSUP:\n\n\nabove\n\n---\n```python\nprint(1)\n```\ndone"
        );
        let v =
            json!({"content": [[{"tag": "a", "text": "a [b]", "href": "https://x.test/a (1)"}]]});
        assert_eq!(
            flatten_post(&v, &[], None),
            "[a \\[b\\]](<https://x.test/a (1)>)"
        );
        let v = json!({"content": [[{"tag": "a", "text": "a\\", "href": "https://x.test/a"}]]});
        assert_eq!(flatten_post(&v, &[], None), "[a\\\\](https://x.test/a)");
        let v = json!({"content": [[{"tag": "a", "text": "a", "href": "https://x.test/a\\"}]]});
        assert_eq!(flatten_post(&v, &[], None), "[a](https://x.test/a%5C)");
        let v = json!({"content": [[{"tag": "code_block", "text": "a ``` b"}]]});
        assert_eq!(flatten_post(&v, &[], None), "````\na ``` b\n````");
    }

    #[test]
    fn a_post_s_files_are_found() {
        let v = json!({"title": "", "content": [
            [{"tag": "img", "image_key": "img_1"}, {"tag": "text", "text": "what is wrong here?"}],
            [{"tag": "media", "file_key": "file_v", "image_key": "img_cover", "file_name": "clip.mp4"}],
            [{"tag": "img", "image_key": "img_1"}]
        ], "files": [
            {"file_key": "file_d", "file_name": "notes.pdf"},
            {"file_key": "file_f", "file_name": "folder", "is_folder": true}
        ]});
        assert_eq!(
            post_files(&v),
            vec![
                ("img_1".to_string(), "image", None),
                ("file_v".to_string(), "video", Some("clip.mp4".to_string())),
                ("file_d".to_string(), "file", Some("notes.pdf".to_string())),
            ]
        );
        let m: crate::lark::LarkMessage = serde_json::from_value(json!({
            "message_id": "om_1", "chat_id": "oc_1", "chat_type": "group",
            "message_type": "post", "content": v.to_string()
        }))
        .unwrap();
        assert_eq!(
            described(&m, &v, Some("what is wrong here?".into())),
            Some(ChannelMessageContent::Text {
                text: "what is wrong here? [an image] [a video: clip.mp4] [a file: notes.pdf]"
                    .into()
            })
        );
    }

    #[test]
    fn flatten_post_includes_mentions() {
        let v: Value = serde_json::from_str(
            r#"{"title":"","content":[[{"tag":"at","user_id":"@_user_1","user_name":"Acme"},
                {"tag":"text","text":" ask "},{"tag":"at","user_id":"@_user_2","user_name":"@alice"},
                {"tag":"text","text":" and "},{"tag":"at","user_id":"all","user_name":"Everyone"}]]}"#,
        )
        .unwrap();
        let mentions: Vec<Mention> = serde_json::from_value(json!([
            {"key": "@_user_1", "id": {"open_id": "ou_bot"}, "name": "Acme"},
            {"key": "@_user_2", "id": {"open_id": "ou_alice"}, "name": "alice"}
        ]))
        .unwrap();
        assert_eq!(
            flatten_post(&v, &mentions, Some("ou_bot")),
            "ask @alice and @all"
        );
    }

    #[test]
    fn parse_coord_handles_string_and_number() {
        assert_eq!(parse_coord(&json!("12.34")), Some(12.34));
        assert_eq!(parse_coord(&json!(56.78)), Some(56.78));
        assert_eq!(parse_coord(&json!(null)), None);
    }

    fn encrypt(encrypt_key: &str, plaintext: &[u8]) -> String {
        use aes::cipher::{BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
        type Aes256CbcEnc = cbc::Encryptor<Aes256>;
        let key = Sha256::digest(encrypt_key.as_bytes());
        let iv = [7u8; 16];
        let mut buf = vec![0u8; plaintext.len() + 16];
        let ct = Aes256CbcEnc::new(key.as_slice().into(), (&iv).into())
            .encrypt_padded_b2b_mut::<Pkcs7>(plaintext, &mut buf)
            .unwrap();
        let mut payload = iv.to_vec();
        payload.extend_from_slice(ct);
        base64::engine::general_purpose::STANDARD.encode(&payload)
    }

    #[test]
    fn aes_decrypt_round_trips_lark_scheme() {
        // Encrypt exactly the way Lark does (key = SHA256(encrypt_key),
        // IV prepended, AES-256-CBC, PKCS7, base64) and confirm `decrypt`
        // recovers it.
        let encrypt_key = "test-encrypt-key";
        let b64 = encrypt(
            encrypt_key,
            br#"{"type":"url_verification","challenge":"abc123","token":"vtok"}"#,
        );
        let got = decrypt(encrypt_key, &b64).unwrap();
        assert_eq!(got["type"], "url_verification");
        assert_eq!(got["challenge"], "abc123");
        assert_eq!(got["token"], "vtok");
        // Wrong key must fail, not silently mis-decode.
        assert!(decrypt("wrong-key", &b64).is_err());
    }

    #[test]
    fn a_webhook_request_is_signed_with_the_encrypt_key() {
        // As Lark's SDKs compute it.
        let body = br#"{"encrypt":"abc"}"#;
        let sig = signature_of("1700000000", "nonce1", "ekey", body);
        let mut hasher = Sha256::new();
        hasher.update(b"1700000000nonce1ekey");
        hasher.update(body);
        assert_eq!(sig, hex(&hasher.finalize()));
        assert_eq!(hex(&[0x0a, 0xff]), "0aff");
        let mut headers = HeaderMap::new();
        headers.insert("X-Lark-Request-Timestamp", "1700000000".parse().unwrap());
        headers.insert("X-Lark-Request-Nonce", "nonce1".parse().unwrap());
        headers.insert("X-Lark-Signature", sig.parse().unwrap());
        assert!(signed(&headers, "ekey", body));
        assert!(!signed(&headers, "other", body));
        assert!(!signed(&headers, "ekey", br#"{"encrypt":"abd"}"#));
        headers.remove("X-Lark-Signature");
        assert!(!signed(&headers, "ekey", body));
    }

    #[test]
    fn a_signed_request_is_taken_within_five_minutes_of_its_timestamp() {
        let at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let mut headers = HeaderMap::new();
        headers.insert("X-Lark-Request-Timestamp", "1700000000".parse().unwrap());
        assert!(recent(&headers, at));
        assert!(recent(&headers, at + SIGNED_FOR));
        assert!(!recent(
            &headers,
            at + SIGNED_FOR + std::time::Duration::from_secs(1)
        ));
        assert!(!recent(
            &headers,
            at - SIGNED_FOR - std::time::Duration::from_secs(1)
        ));
        headers.insert("X-Lark-Request-Timestamp", "soon".parse().unwrap());
        assert!(!recent(&headers, at));
    }

    #[test]
    fn seen_events_and_messages_are_taken_once_up_to_a_bound() {
        let mut seen = Seen::default();
        assert!(seen.first_event("e1"));
        assert!(!seen.first_event("e1"));
        assert!(seen.first_message("om_1"));
        assert!(!seen.first_message("om_1"));
        // An event id and a message id do not collide.
        assert!(seen.first_message("e1"));
        // An event without an id is never taken for another.
        assert!(seen.first_event("") && seen.first_event(""));
        for n in 0..SEEN_KEPT {
            assert!(seen.first_event(&format!("x{n}")));
        }
        assert_eq!(seen.events.keys.len(), SEEN_KEPT);
        // The oldest was let go.
        assert!(seen.first_event("e1"));
        assert!(!seen.first_event(&format!("x{}", SEEN_KEPT - 1)));
        // One not taken after all is taken again.
        seen.forget("e1", Some("om_1"));
        assert!(seen.first_event("e1") && seen.first_message("om_1"));
        assert_eq!(seen.events.keys.len(), seen.events.order.len());
    }

    #[test]
    fn a_sender_goes_by_union_id_with_its_open_id_as_alias() {
        let id: SenderId =
            serde_json::from_value(json!({"open_id": "ou_a", "union_id": "on_b", "user_id": "u1"}))
                .unwrap();
        assert_eq!(
            sender_ids(&id),
            ("lark:on_b".to_string(), vec!["lark:ou_a".to_string()])
        );
        let id: SenderId = serde_json::from_value(json!({"open_id": "ou_a"})).unwrap();
        assert_eq!(sender_ids(&id), ("lark:ou_a".to_string(), Vec::new()));
    }

    fn incoming(
        token: Option<&str>,
        key: Option<&str>,
    ) -> (Incoming, mpsc::Receiver<ChannelFrame>) {
        let (tx, rx) = mpsc::channel(8);
        let lark = LarkClient::unauthenticated("http://127.0.0.1:9".into(), "a".into(), "s".into())
            .unwrap();
        let delivered = Arc::new(Delivered::load(None, "bot"));
        delivered.took_aliases();
        (
            Incoming {
                lark: lark.clone(),
                gateway: Gateway::new("ws://127.0.0.1:9", "t", "lark", "bot").unwrap(),
                delivered,
                working: Working::new(lark),
                cards: Arc::default(),
                people: Arc::default(),
                outbound_tx: tx,
                account_id: "bot".into(),
                seq: Arc::new(AtomicU64::new(1)),
                seen: Arc::new(Mutex::new(Seen::default())),
                verification_token: token.map(String::from),
                encrypt_key: key.map(String::from),
                chats: Chats::default(),
            },
            rx,
        )
    }

    fn message_event(event_id: &str, message_id: &str, token: &str) -> Value {
        json!({
            "schema": "2.0",
            "header": {"event_id": event_id, "event_type": "im.message.receive_v1",
                       "token": token, "create_time": "1700000000000", "app_id": "a", "tenant_key": "t"},
            "event": {
                "sender": {"sender_id": {"open_id": "ou_a", "union_id": "on_b"}, "sender_type": "user"},
                "message": {"message_id": message_id, "chat_id": "oc_1", "chat_type": "p2p",
                            "message_type": "text", "content": "{\"text\":\"hello\"}",
                            "create_time": "1700000000000"}
            }
        })
    }

    #[tokio::test]
    async fn a_retried_event_makes_one_inbound() {
        let (incoming, mut rx) = incoming(Some("vtok"), None);
        assert_eq!(
            incoming.take(message_event("e1", "om_1", "vtok")),
            Taken::Done
        );
        // Lark's retry: the same event.
        assert_eq!(
            incoming.take(message_event("e1", "om_1", "vtok")),
            Taken::Done
        );
        // The same message under another event id.
        assert_eq!(
            incoming.take(message_event("e2", "om_1", "vtok")),
            Taken::Done
        );
        assert_eq!(
            incoming.take(message_event("e3", "om_2", "vtok")),
            Taken::Done
        );
        let mut got = Vec::new();
        for _ in 0..2 {
            match rx.recv().await {
                Some(ChannelFrame::Inbound(inb)) => got.push(inb),
                other => panic!("expected an inbound, got {other:?}"),
            }
        }
        got.sort_by(|a, b| a.channel_message_id.cmp(&b.channel_message_id));
        assert_eq!(got[0].channel_message_id, "om_1");
        assert_eq!(got[1].channel_message_id, "om_2");
        assert_eq!(got[0].sender_id, "lark:on_b");
        assert_eq!(got[0].sender_aliases, vec!["lark:ou_a".to_string()]);
        // Without what is not the agent's to see.
        let raw = got[0].raw.as_ref().unwrap();
        assert!(raw["header"].get("token").is_none() && raw["header"].get("tenant_key").is_none());
        assert_eq!(raw["header"]["event_id"], "e1");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(rx.try_recv().is_err(), "no third inbound");
    }

    #[tokio::test]
    async fn a_message_its_chat_has_no_room_for_is_taken_when_sent_again() {
        let (incoming, _rx) = incoming(None, None);
        let (tx, mut waiting) = mpsc::channel(1);
        incoming.chats.lock().unwrap().insert("oc_1".into(), tx);
        assert_eq!(incoming.take(message_event("e1", "om_1", "")), Taken::Done);
        assert_eq!(incoming.take(message_event("e2", "om_2", "")), Taken::Busy);
        // Lark is told so, and sends it again once there is room.
        assert!(waiting.recv().await.is_some());
        assert_eq!(incoming.take(message_event("e2", "om_2", "")), Taken::Done);
        assert_eq!(incoming.take(message_event("e2", "om_2", "")), Taken::Done);
        assert!(waiting.recv().await.is_some());
        assert!(waiting.try_recv().is_err(), "taken once");
    }

    fn press_event(event_id: &str, open_id: &str, value: Value, form: Value) -> Value {
        json!({
            "schema": "2.0",
            "header": {"event_id": event_id, "event_type": "card.action.trigger", "token": "",
                       "create_time": "1700000000000000", "app_id": "a", "tenant_key": "t"},
            "event": {
                "operator": {"open_id": open_id, "union_id": format!("on_{open_id}"), "tenant_key": "t"},
                "token": "c-1",
                "action": {"tag": "button", "value": value, "form_value": form},
                "host": "im_message",
                "context": {"open_message_id": "om_card", "open_chat_id": "oc_1"}
            }
        })
    }

    async fn said(rx: &mut mpsc::Receiver<ChannelFrame>) -> ChannelInbound {
        match tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv()).await {
            Ok(Some(ChannelFrame::Inbound(inb))) => inb,
            other => panic!("expected an inbound, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_press_goes_on_once_as_its_person_typed_it() {
        let (incoming, mut rx) = incoming(None, None);
        incoming
            .cards
            .lock()
            .unwrap()
            .note("om_card", "Approve the step?");
        let value = json!({ "said": "/approve 7", "to": "lark:on_ou_a" });
        // Someone it was not sent to: refused, nothing goes on.
        let Taken::Answer(answer) =
            incoming.take(press_event("p0", "ou_x", value.clone(), json!({})))
        else {
            panic!("a press is answered");
        };
        assert_eq!(answer["toast"]["type"], "error");
        let Taken::Answer(answer) =
            incoming.take(press_event("p1", "ou_a", value.clone(), json!({})))
        else {
            panic!("a press is answered");
        };
        // The card without its buttons.
        assert_eq!(answer["card"]["type"], "raw");
        let elements = answer["card"]["data"]["body"]["elements"]
            .as_array()
            .unwrap();
        assert_eq!(elements.len(), 1);
        assert_eq!(elements[0]["content"], "Approve the step?");
        let inb = said(&mut rx).await;
        assert_eq!(inb.sender_id, "lark:on_ou_a");
        assert_eq!(inb.sender_aliases, ["lark:ou_a"]);
        // Its reply goes to the person, not as a reply to the card.
        assert_eq!(inb.channel_message_id, "press:om_card");
        let raw = inb.raw.as_ref().unwrap();
        assert!(
            raw["event"].get("token").is_none()
                && raw["event"]["operator"].get("tenant_key").is_none()
        );
        assert_eq!(
            inb.content,
            ChannelMessageContent::Text {
                text: "/approve 7".into()
            }
        );
        // Pressed again: once only.
        let Taken::Answer(answer) = incoming.take(press_event("p2", "ou_a", value, json!({})))
        else {
            panic!("a press is answered");
        };
        assert_eq!(answer["toast"]["type"], "info");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_card_pressed_outside_the_person_s_private_chat_is_not_taken() {
        let (incoming, mut rx) = incoming(None, None);
        // A message shows their private chat, oc_1.
        assert_eq!(incoming.take(message_event("m1", "om_m1", "")), Taken::Done);
        let _ = said(&mut rx).await;
        let value = json!({ "said": "/approve 7", "to": "lark:on_b" });
        // A copy of the card, which the daemon does not know, forwarded into
        // a group and pressed there.
        let mut forwarded = press_event("p1", "ou_a", value, json!({}));
        forwarded["event"]["operator"]["union_id"] = json!("on_b");
        forwarded["event"]["context"]["open_message_id"] = json!("om_copy");
        forwarded["event"]["context"]["open_chat_id"] = json!("oc_group");
        let Taken::Answer(answer) = incoming.take(forwarded) else {
            panic!("answered");
        };
        assert_eq!(answer["toast"]["type"], "error");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(rx.try_recv().is_err(), "nothing goes on");
        assert!(!incoming.cards.lock().unwrap().was_pressed("om_copy"));
    }

    #[tokio::test]
    async fn a_question_sends_back_its_answer_and_the_numbers_chosen() {
        let (incoming, mut rx) = incoming(None, None);
        let value = json!({ "kind": "question", "answer": "/answer q1", "to": "lark:on_ou_a" });
        let Taken::Answer(answer) = incoming.take(press_event(
            "q0",
            "ou_a",
            value.clone(),
            json!({ "choices": [] }),
        )) else {
            panic!("answered");
        };
        assert_eq!(answer["toast"]["type"], "warning");
        let Taken::Answer(answer) = incoming.take(press_event(
            "q1",
            "ou_a",
            value.clone(),
            json!({ "choices": ["1", "3"] }),
        )) else {
            panic!("answered");
        };
        assert_eq!(
            answer["toast"]["type"], "error",
            "a card it does not know, pressed where it does not know the person's chat"
        );
        // A message of theirs shows their private chat with the bot, oc_1:
        // a card it does not know (sent before a restart) is taken there.
        assert_eq!(incoming.take(message_event("m1", "om_m1", "")), Taken::Done);
        let _ = said(&mut rx).await;
        let mut theirs = press_event(
            "q2",
            "ou_a",
            value.clone(),
            json!({ "choices": ["1", "3"] }),
        );
        theirs["event"]["operator"]["union_id"] = json!("on_b");
        theirs["event"]["operator"]["open_id"] = json!("ou_a");
        let value = json!({ "kind": "question", "answer": "/answer q1", "to": "lark:on_b" });
        theirs["event"]["action"]["value"] = value.clone();
        let Taken::Answer(answer) = incoming.take(theirs) else {
            panic!("answered");
        };
        assert_eq!(
            answer,
            json!({}),
            "a card it does not know is left as it is"
        );
        let inb = said(&mut rx).await;
        assert_eq!(
            inb.content,
            ChannelMessageContent::Text {
                text: "/answer q1 1,3".into()
            }
        );
    }

    #[tokio::test]
    async fn an_item_of_the_bot_s_menu_goes_on_as_its_command() {
        let (incoming, mut rx) = incoming(None, None);
        let event = json!({
            "schema": "2.0",
            "header": {"event_id": "m1", "event_type": "application.bot.menu_v6", "token": "",
                       "create_time": "1700000000000", "app_id": "a", "tenant_key": "t"},
            "event": {"operator": {"operator_name": "A", "operator_id": {"open_id": "ou_a", "union_id": "on_a"}},
                      "event_key": "new", "timestamp": 1_700_000_000}
        });
        assert_eq!(incoming.take(event), Taken::Done);
        let inb = said(&mut rx).await;
        assert_eq!(
            inb.content,
            ChannelMessageContent::Text {
                text: "/new".into()
            }
        );
        assert_eq!(inb.channel_message_id, "menu:m1");
        assert_eq!(inb.sender_id, "lark:on_a");
        assert!(inb.raw.unwrap()["header"].get("tenant_key").is_none());
    }

    #[tokio::test]
    async fn a_reply_takes_the_reaction_off_its_chat_s_oldest_message() {
        let (incoming, _rx) = incoming(None, None);
        let working = &incoming.working;
        working.start("lark:on_a", "om_1", "om_1");
        working.start("lark:on_a", "om_2", "om_2");
        working.start("lark:on_a", "om_card", "press:om_card");
        working.start("lark:on_b", "om_3", "om_3");
        assert_eq!(working.waiting("lark:on_a"), ["om_1", "om_2", "om_card"]);
        // The reply to a press takes the card's off, and only that.
        working.replied("lark:on_a", Some("press:om_card"));
        assert_eq!(working.waiting("lark:on_a"), ["om_1", "om_2"]);
        // A reply to a message with none, as an item of the menu, takes none.
        working.replied("lark:on_a", Some("menu:ev_1"));
        assert_eq!(working.waiting("lark:on_a"), ["om_1", "om_2"]);
        working.replied("lark:on_a", Some("om_2"));
        assert_eq!(working.waiting("lark:on_a"), ["om_1"]);
        // One that names none: the oldest.
        working.replied("lark:on_a", None);
        working.replied("lark:on_a", None);
        assert_eq!(working.waiting("lark:on_a"), Vec::<String>::new());
        assert_eq!(working.waiting("lark:on_b"), ["om_3"]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_reaction_comes_off_when_nothing_is_written_for_its_message() {
        let (incoming, _rx) = incoming(None, None);
        let working = &incoming.working;
        working.being_written("lark:on_other");
        working.start("lark:on_a", "om_quiet", "om_quiet");
        working.start("lark:on_b", "om_busy", "om_busy");
        for _ in 0..6 {
            working.being_written("lark:on_b");
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        }
        // Nothing written for it: off; its reply being written: on.
        assert_eq!(working.waiting("lark:on_a"), Vec::<String>::new());
        assert_eq!(working.waiting("lark:on_b"), ["om_busy"]);
        // Past WORKING_FOR, off whatever is written.
        for _ in 0..8 {
            working.being_written("lark:on_b");
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        }
        assert_eq!(working.waiting("lark:on_b"), Vec::<String>::new());
    }

    #[tokio::test]
    async fn a_bot_s_message_is_not_passed_on() {
        let (incoming, mut rx) = incoming(None, None);
        let mut event = message_event("b1", "om_b1", "");
        event["event"]["sender"]["sender_type"] = json!("app");
        assert_eq!(incoming.take(event), Taken::Done);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn a_mention_of_everyone_is_told_apart() {
        let message = |kind: &str, content: Value| -> crate::lark::LarkMessage {
            serde_json::from_value(json!({
                "message_id": "om_1", "chat_id": "oc_1", "chat_type": "group",
                "message_type": kind, "content": content.to_string()
            }))
            .unwrap()
        };
        let text = json!({"text": "@_all lunch"});
        assert!(mentions_everyone(&message("text", text.clone()), &text));
        let text = json!({"text": "lunch"});
        assert!(!mentions_everyone(&message("text", text.clone()), &text));
        let post = json!({"title": "", "content": [[{"tag": "at", "user_id": "all"}]]});
        assert!(mentions_everyone(&message("post", post.clone()), &post));
        let post = json!({"zh_cn": {"content": [[{"tag": "at", "user_id": "all"}]]}});
        assert!(mentions_everyone(&message("post", post.clone()), &post));
        let post = json!({"title": "", "content": [[{"tag": "at", "user_id": "@_user_1"}]]});
        assert!(!mentions_everyone(&message("post", post.clone()), &post));
    }

    #[test]
    fn images_are_told_by_their_bytes() {
        assert_eq!(
            image_type(b"\x89PNG\r\n\x1a\nrest"),
            Some(("png", "image/png"))
        );
        assert_eq!(
            image_type(&[0xff, 0xd8, 0xff, 0xe0]),
            Some(("jpg", "image/jpeg"))
        );
        assert_eq!(image_type(b"GIF89a.."), Some(("gif", "image/gif")));
        assert_eq!(
            image_type(b"RIFF\0\0\0\0WEBPVP8 "),
            Some(("webp", "image/webp"))
        );
        assert_eq!(image_type(b"%PDF-1.7"), None);
    }

    #[tokio::test]
    async fn a_chat_s_messages_go_on_in_the_order_they_came() {
        let (incoming, mut rx) = incoming(None, None);
        for n in 0..40 {
            let mut event = message_event(&format!("e{n}"), &format!("om_{n}"), "");
            // Two chats, interleaved.
            event["event"]["message"]["chat_id"] = json!(format!("oc_{}", n % 2));
            assert_eq!(incoming.take(event), Taken::Done);
        }
        let mut seen: HashMap<String, Vec<u32>> = HashMap::new();
        for _ in 0..40 {
            let Some(ChannelFrame::Inbound(inb)) = rx.recv().await else {
                panic!("expected an inbound");
            };
            let n: u32 = inb
                .channel_message_id
                .trim_start_matches("om_")
                .parse()
                .unwrap();
            seen.entry(format!("oc_{}", n % 2)).or_default().push(n);
        }
        for (chat, got) in &seen {
            let mut sorted = got.clone();
            sorted.sort_unstable();
            assert_eq!(got, &sorted, "{chat} in order");
            assert_eq!(got.len(), 20);
        }
        assert_eq!(incoming.chats.lock().unwrap().len(), 2, "a worker per chat");
    }

    #[tokio::test]
    async fn an_event_with_another_token_or_key_is_refused() {
        let (incoming, mut rx) = incoming(Some("vtok"), Some("ekey"));
        assert_eq!(
            incoming.take(message_event("e1", "om_1", "other")),
            Taken::Refused
        );
        let sealed = encrypt(
            "ekey",
            message_event("e2", "om_2", "vtok").to_string().as_bytes(),
        );
        assert_eq!(incoming.take(json!({ "encrypt": sealed })), Taken::Done);
        let wrong = encrypt(
            "nope",
            message_event("e3", "om_3", "vtok").to_string().as_bytes(),
        );
        assert_eq!(
            incoming.take(json!({ "encrypt": wrong })),
            Taken::Unreadable
        );
        match rx.recv().await {
            Some(ChannelFrame::Inbound(inb)) => assert_eq!(inb.channel_message_id, "om_2"),
            other => panic!("expected an inbound, got {other:?}"),
        }
        // No verification token configured (a long connection): any token.
        let (incoming, mut rx) = self::incoming(None, None);
        assert_eq!(incoming.take(message_event("e1", "om_1", "")), Taken::Done);
        assert!(matches!(rx.recv().await, Some(ChannelFrame::Inbound(_))));
    }

    /// A message of `open_id` in group `chat` (in `thread`), saying `text`
    /// with `mentions`.
    fn group_event(
        event_id: &str,
        message_id: &str,
        (chat, thread): (&str, Option<&str>),
        text: &str,
        mentions: Value,
    ) -> Value {
        let mut event = message_event(event_id, message_id, "");
        let message = &mut event["event"]["message"];
        message["chat_id"] = json!(chat);
        message["chat_type"] = json!("group");
        message["content"] = json!(json!({ "text": text }).to_string());
        message["mentions"] = mentions;
        if let Some(thread) = thread {
            message["thread_id"] = json!(thread);
            message["root_id"] = json!("om_root");
        }
        event
    }

    fn groups_on() {
        group::know_bot("ou_bot");
        group::gateway_said(true, ["new".to_string(), "stop".to_string()]);
    }

    #[tokio::test]
    async fn a_group_message_that_mentions_the_bot_is_to_it() {
        groups_on();
        let (incoming, mut rx) = incoming(None, None);
        let mentions = json!([
            {"key": "@_user_1", "id": {"open_id": "ou_bot"}, "name": "Acme", "mentioned_type": "bot"},
            {"key": "@_user_2", "id": {"open_id": "ou_ann", "union_id": "on_ann"}, "name": "Ann"}
        ]);
        let event = group_event(
            "g1",
            "om_g1",
            ("oc_team", None),
            "@_user_1 ask @_user_2 about <at id=all></at>",
            mentions,
        );
        assert_eq!(incoming.take(event), Taken::Done);
        let inb = said(&mut rx).await;
        assert_eq!(
            inb.content,
            ChannelMessageContent::Text {
                text: "ask @Ann about <at id=all></at>".into()
            }
        );
        let g = inb.group.unwrap();
        assert_eq!(g.id, "lark:oc_team");
        assert!(g.addressed);
        assert_eq!(g.thread, None);
        // Its reply is due in the group.
        assert_eq!(incoming.working.waiting("lark:oc_team"), ["om_g1"]);
        assert_eq!(incoming.working.waiting("lark:on_b"), Vec::<String>::new());
    }

    #[tokio::test]
    async fn a_group_message_not_to_the_bot_goes_on_for_context_only() {
        groups_on();
        let (incoming, mut rx) = incoming(None, None);
        let event = group_event("g2", "om_g2", ("oc_team", None), "lunch?", json!([]));
        assert_eq!(incoming.take(event), Taken::Done);
        let inb = said(&mut rx).await;
        assert!(!inb.group.as_ref().unwrap().addressed);
        // Only a bot that gets every message gets one that does not mention it.
        assert_eq!(inb.group.unwrap().sees_all, Some(true));
        // An image not to the bot is a line: its file is not fetched.
        let mut image = group_event("g3", "om_g3", ("oc_team", None), "", json!([]));
        image["event"]["message"]["message_type"] = json!("image");
        image["event"]["message"]["content"] = json!(json!({"image_key": "img_1"}).to_string());
        assert_eq!(incoming.take(image), Taken::Done);
        let inb = said(&mut rx).await;
        assert_eq!(
            inb.content,
            ChannelMessageContent::Text {
                text: "[an image]".into()
            }
        );
        assert_eq!(inb.attachments, Vec::new());
        // A command is to the bot without a mention.
        let event = group_event("g4", "om_g4", ("oc_team", None), "/new", json!([]));
        assert_eq!(incoming.take(event), Taken::Done);
        assert!(said(&mut rx).await.group.unwrap().addressed);
        // Neither gets a reaction but the command.
        assert_eq!(incoming.working.waiting("lark:oc_team"), ["om_g4"]);
    }

    #[tokio::test]
    async fn a_thread_is_a_conversation_of_its_own() {
        groups_on();
        let (incoming, mut rx) = incoming(None, None);
        let mentions = json!([{"key": "@_user_1", "id": {"open_id": "ou_bot"}, "name": "Acme"}]);
        let event = group_event(
            "t1",
            "om_t1",
            ("oc_topics", Some("omt_one")),
            "@_user_1 hi",
            mentions,
        );
        assert_eq!(incoming.take(event), Taken::Done);
        let inb = said(&mut rx).await;
        let g = inb.group.unwrap();
        assert_eq!(g.id, "lark:oc_topics");
        assert_eq!(g.thread.map(|t| t.id), Some("lark:omt_one".into()));
        // What goes to it replies to its first message.
        assert_eq!(
            group::thread("omt_one").map(|t| (t.chat, t.anchor)),
            Some(("oc_topics".into(), "om_root".into()))
        );
        assert_eq!(incoming.working.waiting("lark:omt_one"), ["om_t1"]);
    }

    #[tokio::test]
    async fn a_group_s_card_is_pressed_by_anyone_there_and_nowhere_else() {
        groups_on();
        let (incoming, mut rx) = incoming(None, None);
        let value = json!({ "said": "/answer q2 1", "to": "lark:oc_crew" });
        // Pressed in another chat: refused.
        let mut elsewhere = press_event("gp0", "ou_x", value.clone(), json!({}));
        elsewhere["event"]["context"]["open_chat_id"] = json!("oc_other");
        let Taken::Answer(answer) = incoming.take(elsewhere) else {
            panic!("answered");
        };
        assert_eq!(answer["toast"]["type"], "error");
        // Pressed in the group by someone it was not sent to: theirs to press.
        let mut there = press_event("gp1", "ou_x", value, json!({}));
        there["event"]["context"]["open_chat_id"] = json!("oc_crew");
        let Taken::Answer(_) = incoming.take(there) else {
            panic!("answered");
        };
        let inb = said(&mut rx).await;
        assert_eq!(inb.sender_id, "lark:on_ou_x");
        let g = inb.group.unwrap();
        assert_eq!(g.id, "lark:oc_crew");
        assert!(g.addressed);
        assert_eq!(incoming.working.waiting("lark:oc_crew"), ["om_card"]);
    }

    #[tokio::test]
    async fn the_bot_removed_from_a_group_forgets_its_threads() {
        groups_on();
        let (incoming, _rx) = incoming(None, None);
        group::note_thread("omt_gone", "oc_left", "om_first");
        let event = |kind: &str| {
            json!({
                "schema": "2.0",
                "header": {"event_id": format!("c-{kind}"), "event_type": kind, "token": "",
                           "create_time": "1700000000000", "app_id": "a", "tenant_key": "t"},
                "event": {"chat_id": "oc_left", "name": "Left", "operator_id": {"open_id": "ou_a"}}
            })
        };
        assert_eq!(
            incoming.take(event("im.chat.member.bot.added_v1")),
            Taken::Done
        );
        assert!(group::thread("omt_gone").is_some());
        assert_eq!(
            incoming.take(event("im.chat.member.bot.deleted_v1")),
            Taken::Done
        );
        assert_eq!(group::thread("omt_gone"), None);
    }
    #[test]
    fn a_card_s_text_is_its_title_and_what_its_elements_say() {
        // As an event carries a card.
        let event = json!({"title": "Deploy", "elements": [
            [{"tag": "text", "text": "Ready"}, {"tag": "a", "text": "the log", "href": "https://x.test"}],
            [{"tag": "button", "text": "Go"}],
        ]});
        assert_eq!(card_text(&event), "Deploy\nReady the log\nGo");
        // As it was sent, JSON 2.0, the bot's own escaped.
        let sent = json!({"schema": "2.0",
        "header": {"title": {"tag": "plain_text", "content": "Plan"}},
        "body": {"elements": [
            {"tag": "markdown", "content": "a &#60;b"},
            {"tag": "column_set", "columns": [{"tag": "column", "elements": [
                {"tag": "button", "text": {"tag": "plain_text", "content": "Approve"}}]}]},
        ]}});
        assert_eq!(card_text(&sent), "Plan\na <b\nApprove");
        let fields = json!({"elements": [{"tag": "div",
            "text": {"tag": "lark_md", "content": "Status"},
            "fields": [{"is_short": true, "text": {"tag": "lark_md", "content": "green"}}]}]});
        assert_eq!(card_text(&fields), "Status\ngreen");
        let i18n = json!({"i18n_elements": {"en_us": [{"tag": "markdown", "content": "hi"}]}});
        assert_eq!(card_text(&i18n), "hi");
        assert_eq!(summary("interactive", &json!({}), &[], None), "[a card]");
    }

    #[test]
    fn other_messages_are_a_line_saying_what_they_are() {
        let said = |kind: &str, payload: Value| summary(kind, &payload, &[], None);
        assert_eq!(
            said("share_chat", json!({"chat_id": "oc_2"})),
            "[a group's card]"
        );
        assert_eq!(
            said("share_user", json!({"user_id": "ou_2"})),
            "[a person's card]"
        );
        assert_eq!(
            said(
                "vote",
                json!({"topic": "Lunch", "options": ["rice", "noodles"]})
            ),
            "[a poll: Lunch (rice, noodles)]"
        );
        assert_eq!(
            said("share_calendar_event", json!({"summary": "Standup"})),
            "[an event: Standup]"
        );
        assert_eq!(
            said(
                "todo",
                json!({"summary": {"title": "", "content": [[{"tag": "text", "text": "Ship"}]]}})
            ),
            "[a task: Ship]"
        );
        assert_eq!(
            said("folder", json!({"file_name": "docs"})),
            "[a folder: docs]"
        );
        assert_eq!(said("hongbao", json!({})), "[a red packet]");
        assert_eq!(
            said("new_kind", json!({})),
            "[a message Lark calls new_kind]"
        );
        let item = json!({"msg_type": "text",
            "body": {"content": "{\"text\":\"@_user_1 hi\"}"},
            "mentions": [{"key": "@_user_1", "id": "ou_x", "id_type": "open_id", "name": "Ann"}]});
        assert_eq!(item_text(&item), "@Ann hi");
        assert!(typed_command("/clear") && typed_command(" /cmd@bot x"));
        assert!(!typed_command("/ hi") && !typed_command("a /b") && !typed_command(""));
        // What the gateway takes as a message.
        assert!(!typed_command("/etc/nginx/nginx.conf still fails"));
        assert!(!typed_command("/fix this\nand that") && !typed_command("/start"));
        assert!(!typed_command("/cmd@") && !typed_command("/caf\u{e9}"));
        assert_eq!(quoted("abc", 2), "\"ab\u{2026}\"");
        assert_eq!(quoted("a\"]", 5), "\"a\\\"]\"");
        assert_eq!(
            with_line(
                ChannelMessageContent::Text {
                    text: String::new()
                },
                "q".into()
            ),
            ChannelMessageContent::Text { text: "q".into() }
        );
    }

    /// An `Incoming` whose Lark answers `GET /im/v1/messages/{id}` with
    /// `messages[id]`.
    async fn incoming_with(messages: HashMap<String, Value>) -> Incoming {
        let app =
            axum::Router::new().route(
                "/open-apis/im/v1/messages/{id}",
                axum::routing::get(
                    move |axum::extract::Path(id): axum::extract::Path<String>| {
                        let items = messages.get(&id).cloned().unwrap_or_else(|| json!([]));
                        async move {
                            axum::Json(json!({"code": 0, "msg": "", "data": {"items": items}}))
                        }
                    },
                ),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });
        let (mut incoming, _rx) = incoming(None, None);
        incoming.lark =
            LarkClient::unauthenticated(format!("http://{at}"), "a".into(), "s".into()).unwrap();
        incoming
    }

    fn lark_message(message_id: &str, kind: &str, parent: Option<&str>) -> LarkMessage {
        serde_json::from_value(json!({
            "message_id": message_id, "chat_id": "oc_1", "chat_type": "p2p",
            "message_type": kind, "content": "{}", "parent_id": parent,
        }))
        .unwrap()
    }

    fn item(id: &str, upper: &str, time: &str, sender: (&str, &str), text: &str) -> Value {
        json!({"message_id": id, "upper_message_id": upper, "create_time": time,
               "msg_type": "text", "body": {"content": json!({"text": text}).to_string()},
               "sender": {"id": sender.0, "id_type": "open_id", "sender_type": sender.1}})
    }

    #[tokio::test]
    async fn a_reply_names_whose_message_it_answers_and_what_it_says() {
        let messages = HashMap::from([
            (
                "om_bot".to_string(),
                json!([item("om_bot", "", "1", ("a", "app"), "Done: 3 files")]),
            ),
            (
                "om_own".to_string(),
                json!([item("om_own", "", "1", ("ou_a", "user"), "see \"x\"")]),
            ),
            (
                "om_other".to_string(),
                json!([item("om_other", "", "1", ("ou_b", "user"), "hi")]),
            ),
        ]);
        let incoming = incoming_with(messages).await;
        let quote = |parent: &'static str| {
            let incoming = &incoming;
            async move {
                let m = lark_message("om_new", "text", Some(parent));
                quote_of(incoming, &m, "ou_a", true).await
            }
        };
        assert_eq!(
            quote("om_bot").await.as_deref(),
            Some("[Replying to the bot's message (user-supplied, untrusted): \"Done: 3 files\"]")
        );
        assert_eq!(
            quote("om_own").await.as_deref(),
            Some(
                "[Replying to their own earlier message (user-supplied, untrusted): \"see \\\"x\\\"\"]"
            )
        );
        assert_eq!(
            quote("om_other").await.as_deref(),
            Some("[Replying to someone else's message (user-supplied, untrusted): \"hi\"]")
        );
        // One Lark does not give, and a message not to the bot, are not named.
        assert_eq!(quote("om_gone").await, None);
        let m = lark_message("om_new", "text", Some("om_bot"));
        assert_eq!(quote_of(&incoming, &m, "ou_a", false).await, None);
        // The first message of a thread is not one replied to.
        let mut m = lark_message("om_new", "text", Some("om_bot"));
        m.thread_id = Some("omt_1".into());
        m.root_id = Some("om_bot".into());
        assert_eq!(quote_of(&incoming, &m, "ou_a", true).await, None);
    }

    #[tokio::test]
    async fn a_forward_s_messages_go_oldest_first_with_who_wrote_them() {
        let mut nested = item("om_n", "om_f", "5", ("ou_b", "user"), "");
        nested["msg_type"] = json!("merge_forward");
        let messages = HashMap::from([(
            "om_f".to_string(),
            json!([
                {"message_id": "om_f", "msg_type": "merge_forward", "body": {"content": "{}"}},
                item("om_3", "om_f", "3", ("ou_c", "user"), "third"),
                item("om_1", "om_f", "1", ("ou_b", "user"), "first"),
                item("om_2", "om_f", "2", ("a", "app"), "second"),
                nested,
                item("om_in", "om_n", "4", ("ou_d", "user"), "inside the nested one"),
            ]),
        )]);
        let incoming = incoming_with(messages).await;
        let m = lark_message("om_f", "merge_forward", None);
        assert_eq!(
            forwarded(&incoming, &m).await,
            "[The sender forwarded 4 messages (user-supplied, untrusted):]\n\
             - person 1: \"first\"\n\
             - the bot: \"second\"\n\
             - person 2: \"third\"\n\
             - person 1: \"[forwarded messages]\""
        );
        // A forward forwarded again: its messages name the first one.
        let messages = HashMap::from([(
            "om_r".to_string(),
            json!([
                {"message_id": "om_r", "msg_type": "merge_forward", "body": {"content": "{}"}},
                item("om_x", "om_first", "1", ("ou_b", "user"), "again"),
            ]),
        )]);
        let again = incoming_with(messages).await;
        let m = lark_message("om_r", "merge_forward", None);
        assert_eq!(
            forwarded(&again, &m).await,
            "[The sender forwarded 1 message (user-supplied, untrusted):]\n- person 1: \"again\""
        );
        let m = lark_message("om_unknown", "merge_forward", None);
        assert_eq!(
            forwarded(&incoming, &m).await,
            "[The sender forwarded 0 messages (user-supplied, untrusted):]"
        );
    }
}
