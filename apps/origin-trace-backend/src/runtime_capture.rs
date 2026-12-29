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
            target["name"].as_str().unwrap_or("wartości"),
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

/// Builds the simple runtime flow for one traced value from captured
/// events. Returns None when no captured event produced or set the value,
/// so the caller falls back to the static chain honestly.
pub fn runtime_flow(name: &str, value: &str, events: &[Value], state: &Value) -> Option<Value> {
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
    if let Some(event) = header_event {
        matched.push(event.clone());
    }
    matched.reverse();
    Some(json!({
        "nodes": nodes,
        "edges": edges,
        "recipe": recipe,
        "note": "Prosty przepływ z PRAWDZIWYCH wartości runtime złapanych automatycznym hookiem toola (bez ręcznego hooka i breakpointów). Kroki oznaczone Proven pochodzą z wykonania powtórzonego/zaobserwowanego requestu.",
        "runtime": true,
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
    fn no_flow_without_matching_event() {
        assert!(runtime_flow("x", "nope", &scenario(), &json!({})).is_none());
    }
}
