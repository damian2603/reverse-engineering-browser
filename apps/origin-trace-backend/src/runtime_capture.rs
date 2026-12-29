//! Runtime capture (stage 2-lite): the tool installs a generic page hook
//! itself (document-start for observed origins, evaluate for documents
//! already open) and records WebCrypto and header-setting events with
//! their real runtime values, so Trace value can show how a value arose
//! without the user pasting a hook or setting breakpoints. Sensitive
//! values are recorded only when the session opted in; otherwise the
//! hook redacts them before they leave the page and this module redacts
//! again on ingest.

use serde_json::{Value, json};
use std::{
    io::Write,
    path::PathBuf,
    sync::{Arc, Mutex},
};

pub const HOOK_SOURCE: &str = include_str!("runtime_hook.js");
const MAX_EVENTS: usize = 20_000;
const MAX_EVENT_BYTES: usize = 64 * 1024;

#[derive(Clone)]
pub struct Store {
    inner: Arc<Mutex<Inner>>,
    file: Option<PathBuf>,
    pub sensitive: bool,
}

struct Inner {
    events: Vec<Value>,
    state: Value,
    target: Option<Value>,
}

impl Store {
    pub fn new(file: Option<PathBuf>, sensitive: bool, automatic: bool) -> Self {
        let mut events = Vec::new();
        if let Some(path) = &file
            && let Ok(text) = std::fs::read_to_string(path)
        {
            for line in text.lines().rev().take(MAX_EVENTS) {
                if let Ok(value) = serde_json::from_str::<Value>(line)
                    && value["kind"] == "runtime"
                {
                    events.push(value);
                }
            }
            events.reverse();
        }
        Self {
            inner: Arc::new(Mutex::new(Inner {
                events,
                state: json!({
                    "enabled": true,
                    "automatic": automatic,
                    "sensitive": sensitive,
                    "hook_active": false,
                    "armed_origins": [],
                    "injected_documents": 0,
                    "events": 0,
                    "message": if automatic {
                        "Runtime capture on: hook arms automatically for observed origins; repeat the action if the first request ran before injection."
                    } else {
                        "Runtime capture ready: pick a header in Traffic and choose Hookuj to, then repeat the request."
                    },
                }),
                target: None,
            })),
            file,
            sensitive,
        }
    }

    pub fn ingest(&self, mut event: Value) -> bool {
        if event["kind"] != "runtime" || event.to_string().len() > MAX_EVENT_BYTES {
            return false;
        }
        if !self.sensitive {
            redact(&mut event);
        }
        let mut inner = self.inner.lock().unwrap();
        if inner.events.len() >= MAX_EVENTS {
            inner.events.drain(..MAX_EVENTS / 10);
        }
        if let Some(path) = &self.file
            && let Ok(mut file) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
        {
            let _ = writeln!(file, "{event}");
        }
        inner.events.push(event);
        let count = inner.events.len();
        inner.state["events"] = json!(count);
        true
    }

    pub fn ingest_text(&self, text: &str) -> usize {
        let mut count = 0;
        if let Ok(value) = serde_json::from_str::<Value>(text) {
            match value {
                Value::Array(items) => {
                    for item in items {
                        count += usize::from(self.ingest(item));
                    }
                }
                other => count += usize::from(self.ingest(other)),
            }
        }
        count
    }

    pub fn events(&self) -> Vec<Value> {
        self.inner.lock().unwrap().events.clone()
    }

    pub fn state(&self) -> Value {
        let inner = self.inner.lock().unwrap();
        let mut state = inner.state.clone();
        state["events"] = json!(inner.events.len());
        state["target"] = inner.target.clone().unwrap_or(Value::Null);
        state
    }

    pub fn set_state(&self, patch: Value) {
        let mut inner = self.inner.lock().unwrap();
        if let (Some(state), Some(patch)) = (inner.state.as_object_mut(), patch.as_object()) {
            for (key, value) in patch {
                state.insert(key.clone(), value.clone());
            }
        }
    }

    pub fn arm_target(&self, target: Value) {
        let mut inner = self.inner.lock().unwrap();
        inner.state["message"] = json!(format!(
            "Hook uzbrojony dla {} na {}; powtórz akcję/request, a Trace value pokaże runtime przepływ dla powtórzonego requestu.",
            match target["name"].as_str() {
                Some("payload") => "payloadu (request body)",
                Some("response-payload") => "payloadu odpowiedzi (response body)",
                Some(name) => name,
                None => "wartości",
            },
            target["origin"].as_str().unwrap_or("origin")
        ));
        inner.target = Some(target);
    }

    pub fn target(&self) -> Option<Value> {
        self.inner.lock().unwrap().target.clone()
    }
}

fn redact(event: &mut Value) {
    const SECRET_FIELDS: &[&str] = &[
        "input_text",
        "output_text",
        "body_text",
        "key_text",
        "value",
        "plaintext",
        "secret",
    ];
    if let Some(object) = event.as_object_mut() {
        for field in SECRET_FIELDS {
            if let Some(value) = object.get_mut(*field)
                && value.as_str().is_some_and(|text| !text.is_empty())
            {
                *value = json!("[redacted: sensitive artifacts off]");
            }
        }
        for list in ["headers", "fields"] {
            if let Some(entries) = object.get_mut(list).and_then(Value::as_array_mut) {
                for entry in entries {
                    if let Some(value) = entry.get_mut("value")
                        && value.as_str().is_some_and(|text| !text.is_empty())
                    {
                        *value = json!("[redacted]");
                    }
                }
            }
        }
        if let Some(headers) = object.get_mut("headers").and_then(Value::as_array_mut) {
            for header in headers {
                if let Some(value) = header.get_mut("value") {
                    *value = json!("[redacted]");
                }
            }
        }
    }
}

fn text(event: &Value, field: &str) -> Option<String> {
    event[field]
        .as_str()
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn matches_value(event: &Value, value: &str) -> bool {
    [
        "output_hex",
        "output_text",
        "value",
        "ciphertext_hex",
        "signature_hex",
    ]
    .iter()
    .any(|field| text(event, field).is_some_and(|held| held.eq_ignore_ascii_case(value)))
}


/// Script URLs named in a captured stack, in order, deduplicated.
fn stack_scripts(stack: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for token in stack.split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | '<' | '>')) {
        let token = token.trim_matches(|c| matches!(c, ',' | ';'));
        if (token.starts_with("http://") || token.starts_with("https://"))
            && !out.iter().any(|held| held == token)
        {
            // Strip :line:column suffix for a stable script identity.
            let mut script = token.to_owned();
            for _ in 0..2 {
                if let Some((head, tail)) = script.rsplit_once(':')
                    && !tail.is_empty()
                    && tail.chars().all(|c| c.is_ascii_digit())
                {
                    script = head.to_owned();
                }
            }
            if !out.contains(&script) {
                out.push(script);
            }
        }
        if out.len() >= 8 {
            break;
        }
    }
    out
}

/// Segment analysis for a long opaque token: separators, segment
/// lengths/encodings, entropy and a version-like prefix. Honest guess
/// work: it describes the token's shape, never its producer.
pub fn segment_analysis(value: &str) -> Value {
    let separators: Vec<char> = ['=', '_', '-', '.', '|']
        .into_iter()
        .filter(|sep| value.contains(*sep))
        .collect();
    let segments: Vec<&str> = value
        .split(|c| matches!(c, '=' | '_' | '-' | '.' | '|'))
        .filter(|part| !part.is_empty())
        .collect();
    let encoding_of = |part: &str| -> &'static str {
        if part.len() >= 8 && part.chars().all(|c| c.is_ascii_hexdigit()) {
            "hex?"
        } else if part.len() >= 8
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '-' | '_'))
        {
            "base64/base64url?"
        } else if part.chars().all(|c| c.is_ascii_digit()) {
            "digits"
        } else {
            "text?"
        }
    };
    let mut counts = std::collections::HashMap::new();
    for ch in value.chars() {
        *counts.entry(ch).or_insert(0usize) += 1;
    }
    let total = value.chars().count().max(1) as f64;
    let entropy: f64 = counts
        .values()
        .map(|count| {
            let p = *count as f64 / total;
            -p * p.log2()
        })
        .sum();
    let prefix = value
        .split(|c| matches!(c, '=' | '_' | '-' | '.'))
        .next()
        .filter(|head| head.len() <= 4 && !head.is_empty())
        .map(str::to_owned);
    json!({
        "length": value.chars().count(),
        "separators": separators.iter().map(char::to_string).collect::<Vec<_>>(),
        "segment_count": segments.len(),
        "segments": segments.iter().take(24).map(|part| json!({
            "length": part.chars().count(),
            "encoding": encoding_of(part),
            "head": part.chars().take(12).collect::<String>(),
        })).collect::<Vec<_>>(),
        "entropy_bits_per_char": (entropy * 100.0).round() / 100.0,
        "prefix": prefix,
    })
}

const TIMELINE_OPS: &[&str] = &[
    "storage_get", "storage_set", "cookie_set", "canvas_todataurl",
    "canvas_getimagedata", "webgl_getparameter", "webgl_readpixels",
    "audio_startrendering", "audio_createoscillator", "getRandomValues",
    "randomUUID", "importKey", "deriveBits", "encrypt", "decrypt",
    "digest", "sign", "verify", "text_encode", "json_stringify", "eval",
    "function_constructor", "wasm_compile", "wasm_instantiate",
    "wasm_compileStreaming", "wasm_instantiateStreaming", "worker_create",
    "sharedworker_create", "fetch", "xhr_send", "xhr_open",
];

/// Runtime events in the same document shortly before the anchor event:
/// the fingerprint/storage/crypto activity that preceded a final-only
/// value. Correlation by document and time, labelled as such.
fn preceding_timeline(events: &[Value], anchor: &Value) -> Vec<Value> {
    let anchor_t = anchor["t"].as_i64().unwrap_or(i64::MAX);
    let anchor_url = text(anchor, "url");
    let anchor_origin = text(anchor, "origin");
    let mut timeline: Vec<Value> = events
        .iter()
        .filter(|event| {
            TIMELINE_OPS.contains(&event["op"].as_str().unwrap_or_default())
                && event["t"].as_i64().is_some_and(|t| t <= anchor_t && anchor_t - t <= 120_000)
                && (anchor_url.as_ref().is_some_and(|url| text(event, "url").as_ref() == Some(url))
                    || anchor_origin
                        .as_ref()
                        .is_some_and(|origin| text(event, "origin").as_ref() == Some(origin)))
        })
        .cloned()
        .collect();
    if timeline.len() > 40 {
        timeline.drain(..timeline.len() - 40);
    }
    timeline
}

fn timeline_summary(timeline: &[Value]) -> String {
    let mut counts: Vec<(String, usize)> = Vec::new();
    for event in timeline {
        let op = event["op"].as_str().unwrap_or("runtime").to_owned();
        if let Some(entry) = counts.iter_mut().find(|entry| entry.0 == op) {
            entry.1 += 1;
        } else {
            counts.push((op, 1));
        }
    }
    counts
        .iter()
        .map(|(op, count)| format!("{op}×{count}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Builds the simple runtime flow for a request/response payload body:
/// the send event that carried the body, the operation that produced it
/// (encrypt output, JSON.stringify, TextEncoder) and its plaintext/key
/// inputs. `value` is the retained body text (or its snippet); matching
/// is by body equality/prefix, then by the armed target url/method.
pub fn payload_flow(name: &str, value: &str, events: &[Value], state: &Value) -> Option<Value> {
    let response = name.contains("response");
    let send_ops: &[&str] = if response {
        &["fetch_response", "xhr_response"]
    } else {
        &["fetch", "xhr_send"]
    };
    let body_of = |event: &Value| {
        text(event, "body_text")
            .or_else(|| text(event, "input_text"))
            .or_else(|| text(event, "body_hex"))
    };
    let target = &state["target"];
    let target_url = text(target, "url");
    let target_method = text(target, "method");
    let send = events
        .iter()
        .rev()
        .find(|event| {
            send_ops.contains(&event["op"].as_str().unwrap_or_default())
                && body_of(event).is_some_and(|body| {
                    body == value
                        || (!value.is_empty()
                            && (body.starts_with(value) || value.starts_with(&body)))
                })
        })
        .or_else(|| {
            events.iter().rev().find(|event| {
                send_ops.contains(&event["op"].as_str().unwrap_or_default())
                    && target_url.as_ref().is_some_and(|url| {
                        text(event, "request_url").is_some_and(|held| {
                            held == *url || url.starts_with(&held) || held.starts_with(url)
                        })
                    })
                    && target_method.as_ref().is_none_or(|method| {
                        text(event, "method").is_some_and(|held| held.eq_ignore_ascii_case(method))
                    })
                    && (body_of(event).is_some() || event["fields"].is_array())
            })
        })?
        .clone();
    let body = body_of(&send).unwrap_or_else(|| {
        send["fields"]
            .as_array()
            .map(|fields| {
                fields
                    .iter()
                    .map(|field| {
                        format!(
                            "{}={}",
                            field["name"].as_str().unwrap_or("?"),
                            field["value"].as_str().unwrap_or("[redacted]")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("&")
            })
            .unwrap_or_default()
    });
    let kind = text(&send, "body_kind").unwrap_or_else(|| "text".to_owned());
    let mut nodes: Vec<Value> = Vec::new();
    let mut edges: Vec<Value> = Vec::new();
    let mut matched: Vec<Value> = vec![send.clone()];
    let node =
        |nodes: &mut Vec<Value>, id: &str, label: &str, plain: &str, held: Option<String>| {
            if !nodes.iter().any(|entry| entry["id"] == id) {
                nodes.push(json!({"id": id, "label": label, "plain": plain,
                "value": held, "value_note": "runtime", "confidence": "proven"}));
            }
        };
    let body_id = if response {
        "payload:response"
    } else {
        "payload:body"
    };
    node(
        &mut nodes,
        body_id,
        if response {
            "response payload"
        } else {
            "payload (request body)"
        },
        "body złapane hookiem runtime przy wysyłce/odbiorze",
        Some(body.clone()),
    );
    let mut recipe = format!(
        "{} = body ({kind}) z {} {}",
        name,
        text(&send, "method").unwrap_or_default(),
        text(&send, "request_url").unwrap_or_default()
    );
    // FormData / URLSearchParams fields.
    if let Some(fields) = send["fields"]
        .as_array()
        .filter(|fields| !fields.is_empty())
    {
        let summary = fields
            .iter()
            .map(|field| {
                format!(
                    "{}={}",
                    field["name"].as_str().unwrap_or("?"),
                    field["value"].as_str().unwrap_or("[redacted]")
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        node(
            &mut nodes,
            "payload:fields",
            "pola formularza",
            "pola FormData/URLSearchParams złapane w runtime",
            Some(summary),
        );
        edges.push(json!({"from": "payload:fields", "to": body_id,
            "label": format!("składane jako {kind}"), "confidence": "proven"}));
        recipe = format!(
            "{name} = {kind} z pól formularza, wysłane {} {}",
            text(&send, "method").unwrap_or_default(),
            text(&send, "request_url").unwrap_or_default()
        );
    }
    // Producer of the body: encrypt output, JSON.stringify, TextEncoder.
    let producer = events
        .iter()
        .rev()
        .find(|event| {
            matches!(
                event["op"].as_str(),
                Some("encrypt" | "json_stringify" | "text_encode" | "digest" | "sign")
            ) && ["output_hex", "output_text", "body_text"]
                .iter()
                .any(|field| {
                    text(event, field).is_some_and(|held| {
                        held == body || body.starts_with(&held) || held.starts_with(&body)
                    })
                })
        })
        .cloned();
    if let Some(producer) = &producer {
        matched.push(producer.clone());
        let op = producer["op"].as_str().unwrap_or("runtime");
        let algorithm = text(producer, "algorithm")
            .or_else(|| producer["algorithm"]["name"].as_str().map(str::to_owned))
            .unwrap_or_else(|| op.to_owned());
        let plain = text(producer, "input_text").or_else(|| text(producer, "input_hex"));
        if let Some(plain) = &plain {
            node(
                &mut nodes,
                "payload:plaintext",
                "plaintext / wejście",
                "wartość przed operacją, złapana w runtime",
                Some(plain.clone()),
            );
            edges.push(json!({"from": "payload:plaintext", "to": body_id,
                "label": format!("{algorithm} ({op})"), "confidence": "proven"}));
            recipe = format!("{name} = {algorithm}({op}) z plaintextu, wysłane jako body ({kind})");
        }
        if let Some(iv) = text(producer, "iv_hex") {
            node(
                &mut nodes,
                "payload:iv",
                "IV (losowe bajty)",
                "IV szyfrowania payloadu",
                Some(iv),
            );
            edges.push(json!({"from": "payload:iv", "to": body_id,
                "label": "IV do szyfrowania", "confidence": "proven"}));
        }
        let key_id = producer["key_id"].clone();
        if let Some(import) = events
            .iter()
            .rev()
            .find(|held| held["op"] == "importKey" && held["key_id"] == key_id && !key_id.is_null())
        {
            matched.push(import.clone());
            let material = text(import, "input_text").or_else(|| text(import, "input_hex"));
            node(
                &mut nodes,
                "payload:secret",
                "sekret / materiał klucza",
                "materiał klucza z importKey (runtime)",
                material,
            );
            edges.push(json!({"from": "payload:secret", "to": body_id,
                "label": "klucz do szyfrowania payloadu", "confidence": "proven"}));
        }
    }
    matched.reverse();
    Some(json!({
        "nodes": nodes,
        "edges": edges,
        "recipe": recipe,
        "note": "Prosty przepływ payloadu z PRAWDZIWYCH wartości runtime złapanych automatycznym hookiem toola po powtórzeniu requestu (bez ręcznego hooka i breakpointów).",
        "runtime": true,
        "hook_state": state,
        "events": matched,
    }))
}

/// Builds the simple runtime flow for one traced value from captured
/// events. Returns None when no captured event produced or set the value,
/// so the caller falls back to the static chain honestly.
pub fn runtime_flow(name: &str, value: &str, events: &[Value], state: &Value) -> Option<Value> {
    if name == "payload" || name == "response-payload" || name == "body" {
        return payload_flow(name, value, events, state);
    }
    // Producer: latest event whose output is the value; header-set events
    // naming it are evidence, not production.
    let producer = events
        .iter()
        .rev()
        .find(|event| {
            matches_value(event, value)
                && !matches!(
                    event["op"].as_str(),
                    Some("xhr_header" | "headers_set" | "fetch")
                )
        })
        .cloned();
    let header_event = events.iter().rev().find(|event| {
        text(event, "name").is_some_and(|held| held.eq_ignore_ascii_case(name))
            && text(event, "value").is_some_and(|held| held.eq_ignore_ascii_case(value))
    });
    if producer.is_none() && header_event.is_none() {
        return None;
    }

    let mut nodes: Vec<Value> = Vec::new();
    let mut edges: Vec<Value> = Vec::new();
    let node = |nodes: &mut Vec<Value>,
                id: &str,
                label: &str,
                plain: &str,
                held: Option<String>,
                note: &str| {
        if !nodes.iter().any(|entry| entry["id"] == id) {
            nodes.push(json!({"id": id, "label": label, "plain": plain,
                "value": held, "value_note": note, "confidence": "proven"}));
        }
    };
    let header_id = format!("header:{}", name.to_ascii_lowercase());
    node(
        &mut nodes,
        &header_id,
        name,
        "finalna wartość ustawiona przez skrypt (runtime)",
        Some(value.to_owned()),
        "wartość złapana hookiem runtime",
    );

    let mut recipe = format!("{name} = {value}");
    let mut matched: Vec<Value> = Vec::new();
    if let Some(event) = &producer {
        matched.push(event.clone());
        let op = event["op"].as_str().unwrap_or("crypto");
        let algorithm = text(event, "algorithm")
            .or_else(|| event["algorithm"]["name"].as_str().map(str::to_owned))
            .unwrap_or_else(|| op.to_owned());
        // Input of the producing operation.
        let input = text(event, "input_text").or_else(|| text(event, "input_hex"));
        if let Some(input) = &input {
            node(
                &mut nodes,
                "runtime:input",
                "wejście operacji",
                "prawdziwa wartość wejściowa złapana w runtime",
                Some(input.clone()),
                "runtime",
            );
            edges.push(json!({"from": "runtime:input", "to": header_id,
                "label": format!("{algorithm} ({op})"), "confidence": "proven"}));
        }
        // Encrypt that produced the digest input (ciphertext hex pattern),
        // or encrypt/sign whose key and IV explain the value.
        let encrypt = events.iter().rev().find(|held| {
            held["op"] == "encrypt"
                && (input.as_ref().is_some_and(|input| {
                    text(held, "output_hex").is_some_and(|out| out.eq_ignore_ascii_case(input))
                }) || text(held, "output_hex")
                    .is_some_and(|out| out.eq_ignore_ascii_case(value)))
        });
        if let Some(encrypt) = encrypt {
            matched.push(encrypt.clone());
            let plaintext = text(encrypt, "input_text").or_else(|| text(encrypt, "input_hex"));
            if let Some(plaintext) = &plaintext {
                node(
                    &mut nodes,
                    "runtime:plaintext",
                    "requestToEncrypt (plaintext)",
                    "tekst requestu przed szyfrowaniem, złapany w runtime",
                    Some(plaintext.clone()),
                    "runtime",
                );
                edges.push(json!({"from": "runtime:plaintext", "to": "runtime:input",
                    "label": "szyfrowane AES-CBC", "confidence": "proven"}));
            }
            if let Some(iv) = text(encrypt, "iv_hex") {
                node(
                    &mut nodes,
                    "runtime:iv",
                    "IV (losowe bajty)",
                    "IV szyfrowania; zwykle wysyłany jako powiązany header",
                    Some(iv.clone()),
                    "runtime",
                );
                edges.push(json!({"from": "runtime:iv", "to": "runtime:input",
                    "label": "IV do AES-CBC", "confidence": "proven"}));
                // Related header carrying the IV.
                if let Some(header) = events.iter().rev().find(|held| {
                    text(held, "value").is_some_and(|held| held.eq_ignore_ascii_case(&iv))
                        && text(held, "name").is_some_and(|held| !held.eq_ignore_ascii_case(name))
                }) && let Some(related) = text(header, "name")
                {
                    let related_id = format!("header:{}", related.to_ascii_lowercase());
                    node(
                        &mut nodes,
                        &related_id,
                        &related,
                        "powiązany header z tego samego runtime przepływu",
                        Some(iv.clone()),
                        "runtime",
                    );
                    edges.push(json!({"from": "runtime:iv", "to": related_id,
                        "label": "ustawiane jako header", "confidence": "proven"}));
                }
            }
            // Key material from importKey with the same key id.
            let key_id = encrypt["key_id"].clone();
            if let Some(import) = events.iter().rev().find(|held| {
                held["op"] == "importKey" && held["key_id"] == key_id && !key_id.is_null()
            }) {
                matched.push(import.clone());
                let material = text(import, "input_text").or_else(|| text(import, "input_hex"));
                node(
                    &mut nodes,
                    "runtime:secret",
                    "sekret / materiał klucza",
                    "materiał klucza złapany przy importKey (runtime)",
                    material.clone(),
                    if material.is_some() {
                        "runtime"
                    } else {
                        "ukryty: sensitive artifacts off"
                    },
                );
                edges.push(json!({"from": "runtime:secret", "to": "runtime:input",
                    "label": "klucz do szyfrowania", "confidence": "proven"}));
                recipe = format!(
                    "{name} = {algorithm}(ciphertext hex), gdzie ciphertext = AES-CBC(plaintext requestToEncrypt, klucz z sekretu, IV)"
                );
            }
        } else if op == "digest" || op == "sign" {
            recipe = format!(
                "{name} = {algorithm}({})",
                input.as_deref().unwrap_or("wejście runtime")
            );
        }
    }
    // Setter evidence + preceding timeline + segment analysis. This is
    // the final-only case (bot/fingerprint token): the hook saw the
    // header being set but no crypto producer, so show who set it, from
    // which document/script, what signal activity preceded it in the
    // same document, and the token's shape — honestly labelled.
    let anchor = header_event.cloned().or_else(|| producer.clone());
    let mut timeline: Vec<Value> = Vec::new();
    let mut setter = Value::Null;
    if let Some(anchor) = &anchor {
        timeline = preceding_timeline(events, anchor);
        let stack = text(anchor, "stack").unwrap_or_default();
        let scripts = stack_scripts(&stack);
        setter = json!({
            "op": anchor["op"],
            "t": anchor["t"],
            "document_url": anchor["url"],
            "origin": anchor["origin"],
            "request_url": anchor["request_url"],
            "method": anchor["method"],
            "stack": stack,
            "scripts": scripts,
        });
        let script_label = scripts
            .first()
            .cloned()
            .unwrap_or_else(|| "skrypt bez URL w stacku".to_owned());
        nodes.push(json!({"id": "runtime:setter", "label": "skrypt ustawiający header",
            "plain": format!("dokument {} · {}",
                text(anchor, "url").unwrap_or_default(), script_label),
            "value": if stack.is_empty() { None } else { Some(stack.clone()) },
            "value_note": "stack ustawienia headera (runtime)", "confidence": "proven"}));
        edges.push(json!({"from": "runtime:setter", "to": header_id,
            "label": "ustawiane jako header", "confidence": "proven"}));
        if !timeline.is_empty() {
            nodes.push(json!({"id": "runtime:signals",
                "label": "sygnały fingerprint/storage przed ustawieniem",
                "plain": timeline_summary(&timeline),
                "value": null,
                "value_note": "korelacja czasowa w tym samym dokumencie, nie dowód wejścia do wartości",
                "confidence": "correlated"}));
            edges.push(json!({"from": "runtime:signals", "to": "runtime:setter",
                "label": "poprzedzało ustawienie (korelacja)", "confidence": "correlated"}));
        }
    }
    let segments = segment_analysis(value);
    let final_only = producer.is_none();
    if final_only {
        nodes.push(json!({"id": "runtime:segments", "label": "kształt tokenu (segmenty)",
            "plain": format!("{} znaków, {} segmentów, separatory {}, entropia {} bit/znak{}",
                segments["length"], segments["segment_count"],
                segments["separators"].to_string(), segments["entropy_bits_per_char"],
                segments["prefix"].as_str().map(|p| format!(", prefiks {p}_")).unwrap_or_default()),
            "value": null, "value_note": "analiza kształtu, nie producenta",
            "confidence": "guess"}));
        edges.push(json!({"from": "runtime:segments", "to": header_id,
            "label": "opisuje finalną wartość", "confidence": "guess"}));
        recipe = format!(
            "{name} = finalny token {} znaków ustawiony przez skrypt{}; producent niezaobserwowany hookiem (obfuscated/WASM/worker albo wartość powstała przed wstrzyknięciem). Następny krok: uzbrój hook przed załadowaniem strony (document-start / --runtime-capture od startu sesji) i powtórz akcję, aby złapać producenta.",
            segments["length"],
            setter["scripts"][0].as_str().map(|script| format!(" z {script}")).unwrap_or_default(),
        );
    }
    if let Some(event) = header_event {
        matched.push(event.clone());
    }
    for event in &timeline {
        if !matched.contains(event) {
            matched.push(event.clone());
        }
    }
    matched.sort_by_key(|event| event["t"].as_i64().unwrap_or(0));
    Some(json!({
        "nodes": nodes,
        "edges": edges,
        "recipe": recipe,
        "note": "Prosty przepływ z PRAWDZIWYCH wartości runtime złapanych automatycznym hookiem toola (bez ręcznego hooka i breakpointów). Kroki oznaczone Proven pochodzą z wykonania powtórzonego/zaobserwowanego requestu.",
        "runtime": true,
        "final_only": final_only,
        "setter": setter,
        "timeline": timeline,
        "segments": segments,
        "hook_state": state,
        "events": matched,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scenario() -> Vec<Value> {
        vec![
            json!({"kind":"runtime","op":"importKey","algorithm":"AES-CBC","format":"raw","key_id":1,"input_text":"secret-material-32-chars-long!!","input_hex":"736563726574"}),
            json!({"kind":"runtime","op":"encrypt","algorithm":"AES-CBC","key_id":1,"iv_hex":"aabbcc","input_text":"{\"user\":\"x\"}","output_hex":"deadbeefcafe"}),
            json!({"kind":"runtime","op":"digest","algorithm":{"name":"SHA-256"},"input_text":"deadbeefcafe","output_hex":"abc123hash"}),
            json!({"kind":"runtime","op":"xhr_header","name":"X-R-KEY","value":"aabbcc"}),
            json!({"kind":"runtime","op":"xhr_header","name":"X-R-HASH","value":"abc123hash"}),
        ]
    }

    #[test]
    fn runtime_flow_correlates_encrypt_then_digest() {
        let flow =
            runtime_flow("x-r-hash", "abc123hash", &scenario(), &json!({})).expect("runtime flow");
        let text = flow.to_string();
        assert!(text.contains("secret-material-32-chars-long!!"), "{text}");
        assert!(text.contains("requestToEncrypt"), "{text}");
        assert!(text.contains("aabbcc"), "{text}");
        assert!(text.contains("X-R-KEY"), "{text}");
        assert!(flow["recipe"].as_str().unwrap().contains("SHA-256"));
        assert_eq!(flow["runtime"], true);
    }

    #[test]
    fn redaction_when_sensitive_off() {
        let store = Store::new(None, false, true);
        store.ingest(scenario()[0].clone());
        let events = store.events();
        assert!(!events[0].to_string().contains("secret-material"));
    }

    #[test]
    fn arm_target_accepts_origin_variants_without_automatic_capture() {
        // Variant B: targeted arm in a session that did not start with
        // automatic capture (automatic=false, as with --native-console
        // alone). Origin spellings the UI can send from URL.origin and
        // nearby variants must all arm and name the repeat step.
        for origin in [
            "https://account.tvn.pl",
            "https://account.tvn.pl/",
            "https://account.tvn.pl:8443",
            "https://www.account.tvn.pl",
            "http://localhost:3000",
        ] {
            let store = Store::new(None, true, false);
            store.arm_target(json!({
                "origin": origin,
                "name": "x-r-hash",
                "value": "abc123hash",
                "url": format!("{origin}/login"),
                "method": "POST",
            }));
            let state = store.state();
            assert_eq!(state["enabled"], true, "{origin}");
            assert_eq!(state["automatic"], false, "{origin}");
            assert_eq!(state["target"]["origin"], origin, "{origin}");
            let message = state["message"].as_str().unwrap();
            assert!(message.contains("Hook uzbrojony dla x-r-hash"), "{message}");
            assert!(message.contains(origin), "{message}");
            assert!(message.contains("powtórz akcję/request"), "{message}");
        }
    }

    #[test]
    fn payload_flow_correlates_send_encrypt_and_fields() {
        let events = vec![
            json!({"kind":"runtime","op":"importKey","algorithm":"AES-CBC","key_id":7,"input_text":"payload-secret"}),
            json!({"kind":"runtime","op":"json_stringify","body_kind":"json","body_text":"{\"a\":1}","output_text":"{\"a\":1}"}),
            json!({"kind":"runtime","op":"encrypt","algorithm":"AES-CBC","key_id":7,"iv_hex":"aabb","input_text":"{\"a\":1}","output_hex":"cafe01"}),
            json!({"kind":"runtime","op":"xhr_send","method":"POST","request_url":"https://api.example/login","body_kind":"text","body_text":"cafe01","input_text":"cafe01"}),
            json!({"kind":"runtime","op":"fetch","method":"POST","request_url":"https://api.example/form","body_kind":"formdata","fields":[{"name":"user","value":"x"},{"name":"pass","value":"y"}]}),
        ];
        let state =
            json!({"target":{"name":"payload","url":"https://api.example/login","method":"POST"}});
        let flow = payload_flow("payload", "cafe01", &events, &state).expect("payload flow");
        let text = flow.to_string();
        assert!(text.contains("payload-secret"), "{text}");
        assert!(text.contains("aabb"), "{text}");
        assert!(text.contains("plaintext"), "{text}");
        // FormData target matched by url/method when body snippet differs.
        let state =
            json!({"target":{"name":"payload","url":"https://api.example/form","method":"POST"}});
        let flow = payload_flow("payload", "snippet", &events, &state);
        assert!(
            flow.expect("formdata flow")
                .to_string()
                .contains("pola formularza")
        );
    }


    #[test]
    fn final_only_token_shows_setter_timeline_and_segments() {
        let value = "2_abcDEF123456=GhiJKL789012-MnoPQR345678_stuVWX901234";
        let events = vec![
            json!({"kind":"runtime","op":"storage_get","t":1000,"origin":"https://example.test","url":"https://example.test/login","name":"device_id"}),
            json!({"kind":"runtime","op":"canvas_todataurl","t":2000,"origin":"https://example.test","url":"https://example.test/login","width":300,"height":150}),
            json!({"kind":"runtime","op":"wasm_instantiate","t":3000,"origin":"https://example.test","url":"https://example.test/login","byte_length":123456}),
            json!({"kind":"runtime","op":"cookie_set","t":4000,"origin":"https://example.test","url":"https://example.test/login","name":"fp"}),
            json!({"kind":"runtime","op":"headers_set","t":5000,"origin":"https://example.test","url":"https://example.test/login","name":"ak4yhpa4w0-a0","value":value,"stack":"at set (https://cdn.example.test/bot.js:10:20)\nat run (https://cdn.example.test/bot.js:30:40)"}),
        ];
        let flow = runtime_flow("ak4yhpa4w0-a0", value, &events, &json!({})).expect("flow");
        assert_eq!(flow["final_only"], true);
        let text = flow.to_string();
        assert!(text.contains("bot.js"), "{text}");
        assert!(text.contains("canvas_todataurl"), "{text}");
        assert!(text.contains("wasm_instantiate"), "{text}");
        assert!(text.contains("producent niezaobserwowany"), "{text}");
        assert!(!flow["recipe"].as_str().unwrap().ends_with(value));
        assert_eq!(flow["segments"]["prefix"], "2");
        assert!(flow["segments"]["segment_count"].as_u64().unwrap() >= 4);
        assert_eq!(flow["timeline"].as_array().unwrap().len(), 4);
        assert_eq!(flow["setter"]["scripts"][0], "https://cdn.example.test/bot.js");
    }

    #[test]
    fn no_flow_without_matching_event() {
        assert!(runtime_flow("x", "nope", &scenario(), &json!({})).is_none());
    }
}
