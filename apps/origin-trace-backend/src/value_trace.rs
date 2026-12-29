//! Trace value (stage 1): a step-by-step timeline of what the retained
//! evidence proves, correlates, or merely suggests about how one header or
//! payload value came to be. It reads only artifacts the session already
//! retained; it never claims causality from time correlation or from an
//! earlier occurrence of the same value. Native header-setter and WebCrypto
//! instrumentation (stage 2) and V8 taint tracking (stage 3) are separate
//! work; this module says so in its verdict instead of guessing.

#[path = "value_trace_chain.rs"]
mod chain;

use crate::app::Query;
use crate::{
    artifact_query::ArtifactFilter,
    artifact_text::{self, SearchRequest},
    error::{Error, Result},
    request_headers::Credentials,
};
use base64::{
    Engine, engine::general_purpose::STANDARD as BASE64,
    engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    path::Path,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

/// Longest value one trace accepts. Header values in retained blocks are
/// far below this; the bound keeps search variants and hash candidates
/// small whatever a caller sends.
pub const MAX_VALUE_BYTES: usize = 8192;
pub const MAX_NAME_BYTES: usize = 256;
const MAX_VARIANTS: usize = 12;
const MAX_OCCURRENCES_PER_VARIANT: usize = 20;
const MAX_SOURCE_HITS: usize = 20;
const MAX_CANDIDATES: usize = 64;

pub struct TraceRequest {
    pub name: String,
    pub value: String,
    pub session_id: Option<String>,
    pub url: Option<String>,
    pub method: Option<String>,
    pub credentials: Credentials,
}

impl TraceRequest {
    pub fn validate(&self) -> Result<()> {
        if self.name.is_empty()
            || self.name.len() > MAX_NAME_BYTES
            || self.name.contains(['\n', '\r'])
        {
            return Err(Error::bad("name must be one line of at most 256 bytes"));
        }
        if self.value.is_empty()
            || self.value.len() > MAX_VALUE_BYTES
            || self.value.contains(['\n', '\r', '\u{2028}', '\u{2029}'])
        {
            return Err(Error::bad("value must be one line of at most 8192 bytes"));
        }
        Ok(())
    }
}

/// One spelling of the value to look for in retained artifacts, and how
/// much a hit proves. The literal value and its exact encodings prove the
/// value existed in that form; a segment of a joined value only suggests.
struct Variant {
    kind: &'static str,
    text: String,
    confidence: &'static str,
}

fn push_variant(
    variants: &mut Vec<Variant>,
    kind: &'static str,
    text: String,
    confidence: &'static str,
) {
    if text.len() < 4 || variants.iter().any(|v| v.text == text) || variants.len() >= MAX_VARIANTS {
        return;
    }
    variants.push(Variant {
        kind,
        text,
        confidence,
    });
}

fn url_encode(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Every spelling worth searching: literal, case variants, URL-encoded,
/// base64/base64url of the text, the other encoding when the value itself
/// is hex or base64, and long segments of a joined value.
fn variants(value: &str) -> Vec<Variant> {
    let mut out = Vec::new();
    push_variant(&mut out, "literal", value.to_owned(), "proven");
    push_variant(&mut out, "lowercase", value.to_ascii_lowercase(), "proven");
    push_variant(&mut out, "uppercase", value.to_ascii_uppercase(), "proven");
    push_variant(&mut out, "url_encoded", url_encode(value), "proven");
    push_variant(
        &mut out,
        "base64",
        BASE64.encode(value.as_bytes()),
        "proven",
    );
    push_variant(
        &mut out,
        "base64url",
        BASE64URL.encode(value.as_bytes()),
        "proven",
    );
    if let Ok(raw) = hex::decode(value) {
        push_variant(
            &mut out,
            "base64_of_hex_bytes",
            BASE64.encode(&raw),
            "proven",
        );
        push_variant(
            &mut out,
            "base64url_of_hex_bytes",
            BASE64URL.encode(&raw),
            "proven",
        );
    }
    if let Ok(raw) = BASE64.decode(value).or_else(|_| BASE64URL.decode(value)) {
        push_variant(&mut out, "hex_of_base64_bytes", hex::encode(&raw), "proven");
        push_variant(
            &mut out,
            "hex_upper_of_base64_bytes",
            hex::encode_upper(&raw),
            "proven",
        );
    }
    for segment in value.split(['.', '_', '-', '+', '/', '=']) {
        if segment.len() >= 8 {
            push_variant(&mut out, "segment", segment.to_owned(), "guess");
        }
    }
    out
}

fn filter(session_id: Option<&str>, kind: Option<&str>) -> Result<ArtifactFilter> {
    let mut raw = String::new();
    if let Some(session) = session_id {
        raw.push_str(&format!("session_id={session}"));
    }
    if let Some(kind) = kind {
        if !raw.is_empty() {
            raw.push('&');
        }
        raw.push_str(&format!("kind={kind}"));
    }
    ArtifactFilter::parse(&Query::new(&raw))
}

fn search(
    root: &Path,
    text: &str,
    session_id: Option<&str>,
    kind: Option<&str>,
    match_case: bool,
    limit: usize,
    credentials: Credentials,
    cancelled: &AtomicBool,
) -> Result<Value> {
    artifact_text::search(
        root,
        &SearchRequest {
            text: SearchRequest::query(text)?,
            regex: false,
            match_case,
            filter: filter(session_id, kind)?,
            offset: 0,
            limit,
            credentials,
        },
        cancelled,
    )
}

/// The identifier or literal right of a header-name occurrence, as in
/// `i["X-R-HASH"]=d` or `"X-R-HASH": token`. A reading of the snippet,
/// not proof that this line ran for this request.
fn right_hand_side(after: &str) -> Option<String> {
    // `"]=d`, `": token`, `"]="literal"`: closing quote/bracket, then the
    // assignment, in that order, so a quoted literal keeps its quotes.
    let rest = after.trim_start();
    let rest = rest.strip_prefix(['"', '\'', '`']).unwrap_or(rest);
    let rest = rest.trim_start_matches([']', ')', ' ', '\t']);
    let rest = rest.strip_prefix([':', '=']).unwrap_or(rest).trim_start();
    if let Some(quote) = rest.chars().next().filter(|c| ['"', '\'', '`'].contains(c)) {
        let literal: String = rest[quote.len_utf8()..]
            .chars()
            .take_while(|c| *c != quote)
            .take(128)
            .collect();
        return (!literal.is_empty()).then(|| format!("{quote}{literal}{quote}"));
    }
    let ident: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '$' || *c == '.')
        .take(128)
        .collect();
    (ident
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == '$'))
    .then_some(ident)
}

/// Quoted literals in a snippet, as hash-input candidates. Bounded and
/// deduplicated; each keeps the label of where it was read.
fn literals(snippet: &str, label: &str, out: &mut Vec<(String, String)>) {
    let bytes: Vec<char> = snippet.chars().collect();
    let mut i = 0;
    while i < bytes.len() && out.len() < MAX_CANDIDATES {
        let quote = bytes[i];
        if ['"', '\'', '`'].contains(&quote) {
            let mut j = i + 1;
            let mut text = String::new();
            while j < bytes.len() && bytes[j] != quote && text.len() < 512 {
                text.push(bytes[j]);
                j += 1;
            }
            if j < bytes.len() && text.len() >= 2 && !out.iter().any(|(_, held)| held == &text) {
                out.push((label.to_owned(), text));
            }
            i = j + 1;
        } else {
            i += 1;
        }
    }
}

fn looks_like_hash(value: &str) -> bool {
    let hex_hash = matches!(value.len(), 32 | 40 | 64 | 96 | 128)
        && value.bytes().all(|b| b.is_ascii_hexdigit());
    let base64_hash = matches!(value.len(), 22 | 24 | 27 | 28 | 43 | 44 | 64 | 86 | 88)
        && BASE64
            .decode(value)
            .is_ok_and(|raw| matches!(raw.len(), 16 | 20 | 32 | 48 | 64));
    hex_hash || base64_hash
}

/// SHA-1 and MD5 are not dependencies of this crate; these small pure
/// implementations exist only to test explicit hash hypotheses against
/// session data, never to protect anything.
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a827999),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6),
            };
            let next = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = next;
        }
        for (slot, add) in h.iter_mut().zip([a, b, c, d, e]) {
            *slot = slot.wrapping_add(add);
        }
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];
    let (mut a0, mut b0, mut c0, mut d0) =
        (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let next = f
                .wrapping_add(a)
                .wrapping_add(K[i])
                .wrapping_add(m[g])
                .rotate_left(S[i])
                .wrapping_add(b);
            a = d;
            d = c;
            c = b;
            b = next;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    for (i, word) in [a0, b0, c0, d0].iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// Whether `digest` is the traced value, in hex or base64 spelling.
fn digest_matches(value: &str, digest: &[u8]) -> bool {
    value.eq_ignore_ascii_case(&hex::encode(digest))
        || value == BASE64.encode(digest)
        || value.trim_end_matches('=') == BASE64URL.encode(digest)
}

/// Explicit hash hypotheses over named candidate inputs. A hit proves the
/// computation; no hit is reported as exactly that, never as a guess.
fn hash_hypotheses(value: &str, candidates: &[(String, String)]) -> Value {
    if !looks_like_hash(value) {
        return json!({"checked": false, "reason": "value does not look like an MD5, SHA-1 or SHA-256 digest", "hits": []});
    }
    let mut hits = Vec::new();
    let mut seen = BTreeSet::new();
    for (label, input) in candidates.iter().take(MAX_CANDIDATES) {
        if !seen.insert(input.clone()) {
            continue;
        }
        for (algorithm, digest) in [
            ("SHA-256", Sha256::digest(input.as_bytes()).to_vec()),
            ("SHA-1", sha1(input.as_bytes()).to_vec()),
            ("MD5", md5(input.as_bytes()).to_vec()),
        ] {
            if digest_matches(value, &digest) {
                hits.push(json!({"algorithm": algorithm, "input_label": label, "input": input}));
            }
        }
    }
    json!({"checked": true, "candidates_checked": seen.len(), "hits": hits})
}

/// One chain node as JSON, recursively: co (what), z czego (inputs),
/// jak (operation), evidence snippet/location and expandable children.
fn chain_step_json(step: &chain::ChainStep) -> Value {
    json!({
        "title": step.title,
        "detail": step.detail,
        "confidence": step.confidence,
        "expression": step.expression,
        "what": step.what,
        "inputs": step.inputs,
        "operation": step.operation,
        "snippet": step.snippet,
        "location": step.location,
        "children": step.children.iter().map(chain_step_json).collect::<Vec<_>>(),
    })
}

/// Header lines of one retained header block, name -> value.
fn header_block_values(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim();
            if !name.is_empty()
                && name.len() <= 80
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            {
                out.push((name.to_owned(), value.trim().to_owned()));
            }
        }
    }
    out
}

fn sensitive_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "secret",
        "token",
        "cookie",
        "authorization",
        "password",
        "passwd",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// Decoded byte length when a value is hex or base64/base64url.
fn decoded_len(value: &str) -> Option<(usize, &'static str)> {
    if value.len() % 2 == 0 && value.bytes().all(|b| b.is_ascii_hexdigit()) {
        if let Ok(raw) = hex::decode(value) {
            return Some((raw.len(), "hex"));
        }
    }
    if let Ok(raw) = BASE64.decode(value) {
        return Some((raw.len(), "base64"));
    }
    let padded = format!(
        "{}{}",
        value.trim_end_matches('='),
        "=".repeat((4 - value.trim_end_matches('=').len() % 4) % 4)
    );
    if let Ok(raw) = BASE64URL.decode(padded) {
        return Some((raw.len(), "base64url"));
    }
    None
}

/// Stage 1.7 simple value flow: a plain diagram/recipe derived from the
/// chain analysis, for readers who want "this combined with that,
/// generated from this, hashed with that" instead of a code dump.
/// Actual values appear only where retained evidence carries them
/// (final + related headers); intermediate runtime values stay honestly
/// unknown, and the secret value is never shown.
fn flow_call(expr: &str) -> Option<(String, Vec<String>)> {
    let expr = expr.trim().trim_start_matches("await ").trim();
    let open = expr.find('(')?;
    if !expr.ends_with(')') {
        return None;
    }
    let callee = expr[..open].trim().to_owned();
    if callee.is_empty() || callee.contains([' ', '+', '=', ';', ',']) {
        return None;
    }
    let inner = &expr[open + 1..expr.len() - 1];
    let mut args = Vec::new();
    let (mut depth, mut start) = (0i32, 0usize);
    for (i, c) in inner.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                args.push(inner[start..i].trim().to_owned());
                start = i + 1;
            }
            _ => {}
        }
    }
    let last = inner[start..].trim();
    if !last.is_empty() {
        args.push(last.to_owned());
    }
    Some((callee, args))
}

fn flow_node(
    id: &str,
    label: String,
    plain: &str,
    value: Option<String>,
    note: &str,
    confidence: &str,
) -> Value {
    json!({"id": id, "label": label, "plain": plain, "value": value,
           "value_note": note, "confidence": confidence})
}

fn simple_flow(request: &TraceRequest, chain: Option<&chain::Chain>, runtime: &[Value]) -> Value {
    let runtime_value = |name: &str| {
        runtime
            .iter()
            .find(|h| {
                h["name"]
                    .as_str()
                    .is_some_and(|n| n.eq_ignore_ascii_case(name))
            })
            .and_then(|h| h["value"].as_str().map(str::to_owned))
    };
    let mut nodes: Vec<Value> = Vec::new();
    let mut edges: Vec<Value> = Vec::new();
    let mut add_node = |nodes: &mut Vec<Value>, node: Value| {
        if !nodes.iter().any(|n| n["id"] == node["id"]) {
            nodes.push(node);
        }
    };
    let header_id = format!("header:{}", request.name.to_ascii_lowercase());
    add_node(
        &mut nodes,
        flow_node(
            &header_id,
            request.name.clone(),
            "finalna wartość wysłana w requeście",
            Some(request.value.clone()),
            "wartość z zachowanego bloku headerów",
            "proven",
        ),
    );
    let Some(chain) = chain else {
        add_node(
            &mut nodes,
            flow_node(
                "source:unknown",
                "źródło nieznane".into(),
                "nie znaleziono w zachowanym kodzie miejsca ustawienia tego headera",
                None,
                "wartość runtime nieznana",
                "guess",
            ),
        );
        edges.push(json!({"from": "source:unknown", "to": header_id,
            "label": "ustawiane jako header", "confidence": "guess"}));
        return json!({"nodes": nodes, "edges": edges,
            "recipe": format!("{} = wartość o nieznanym źródle (brak łańcucha w zachowanym kodzie)", request.name),
            "note": "Diagram pokazuje przepływ z analizy kodu; wartości pośrednie runtime są nieznane bez instrumentacji etapu 2."});
    };
    // Assignments var = expr, parameters, definitions, helpers.
    let mut assignments: Vec<(String, String)> = Vec::new();
    let mut params: Vec<String> = Vec::new();
    let mut secret_seen = false;
    let mut hash_algo = String::new();
    let mut encoder_kind: Option<String> = None;
    let mut walk = |step: &chain::ChainStep,
                    assignments: &mut Vec<(String, String)>,
                    params: &mut Vec<String>,
                    secret_seen: &mut bool,
                    hash_algo: &mut String,
                    encoder_kind: &mut Option<String>| {
        let title = &step.title;
        if let Some(var) = title.strip_suffix(" (function parameter)") {
            params.push(var.to_owned());
        }
        if let (Some(what), Some(expr)) = (&step.what, &step.expression) {
            if what.len() <= 32
                && !what.contains([' ', '(', ')'])
                && !what.eq_ignore_ascii_case(&request.name)
                && title.starts_with(&format!("{what} ="))
                && !assignments.iter().any(|(v, _)| v == what)
            {
                assignments.push((what.clone(), expr.clone()));
            }
        }
        let hay = format!(
            "{} {} {}",
            title,
            step.detail,
            step.operation.clone().unwrap_or_default()
        )
        .to_ascii_lowercase();
        if hay.contains("getsecret")
            || hay.contains("createsecret")
            || (hay.contains("importkey") && hay.contains("secret"))
        {
            *secret_seen = true;
        }
        if hay.contains("hmac") {
            *hash_algo = "HMAC-SHA-256".into();
        } else if hay.contains("sha-256") && hash_algo.is_empty() {
            *hash_algo = "SHA-256".into();
        }
        if title.contains("encoder") {
            if hay.contains("base64url") {
                *encoder_kind = Some("base64url".into());
            } else if hay.contains("base64") {
                *encoder_kind = Some("base64".into());
            } else if hay.contains("hex") {
                *encoder_kind = Some("hex".into());
            }
        }
    };
    fn walk_all(step: &chain::ChainStep, f: &mut impl FnMut(&chain::ChainStep)) {
        f(step);
        for child in &step.children {
            walk_all(child, f);
        }
    }
    for step in &chain.steps {
        walk_all(step, &mut |s| {
            walk(
                s,
                &mut assignments,
                &mut params,
                &mut secret_seen,
                &mut hash_algo,
                &mut encoder_kind,
            )
        });
    }
    if hash_algo.is_empty() {
        hash_algo = "hash".into();
    }
    // Main producing assignment: RHS call that hashes/signs, else first.
    let is_hash_call = |expr: &str| {
        flow_call(expr).is_some_and(|(callee, _)| {
            let leaf = callee
                .rsplit('.')
                .next()
                .unwrap_or(&callee)
                .to_ascii_lowercase();
            leaf.contains("hash") || leaf.contains("hmac") || leaf == "sign" || leaf == "digest"
        })
    };
    let main = assignments
        .iter()
        .find(|(_, e)| is_hash_call(e))
        .or_else(|| assignments.first())
        .cloned();
    let mut recipe_parts: Vec<String> = Vec::new();
    if let Some((result_var, result_expr)) = &main {
        let result_id = format!("var:{result_var}");
        add_node(
            &mut nodes,
            flow_node(
                &result_id,
                result_var.clone(),
                "wynik obliczenia, trafia do headera",
                None,
                "wartość runtime nieznana (tylko finalny header jest zachowany)",
                "correlated",
            ),
        );
        edges.push(json!({"from": result_id, "to": header_id,
            "label": "ustawiane jako header", "confidence": "correlated"}));
        if let Some((callee, args)) = flow_call(result_expr) {
            let leaf = callee.rsplit('.').next().unwrap_or(&callee).to_owned();
            for arg in &args {
                if !arg
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
                {
                    continue;
                }
                let arg_id = format!("var:{arg}");
                let arg_expr = assignments
                    .iter()
                    .find(|(v, _)| v == arg)
                    .map(|(_, e)| e.clone());
                let (plain, note): (String, &str) = match &arg_expr {
                    Some(e) if e.contains("getRandomValues") => {
                        let size = e
                            .split("Uint8Array(")
                            .nth(1)
                            .and_then(|t| t.split(')').next())
                            .unwrap_or("?");
                        (
                            format!("losowe {size} bajtów, świeże dla każdego requestu"),
                            "wartość runtime nieznana; jej kodowana postać może być w powiązanym headerze",
                        )
                    }
                    Some(e) if flow_call(e).is_some() => {
                        let (c2, a2) = flow_call(e).unwrap();
                        (
                            format!(
                                "zbudowane przez {c2}({}) z danych wejściowych",
                                a2.join(", ")
                            ),
                            "wartość runtime nieznana",
                        )
                    }
                    _ => (
                        "dane wejściowe obliczenia".into(),
                        "wartość runtime nieznana",
                    ),
                };
                add_node(
                    &mut nodes,
                    flow_node(&arg_id, arg.clone(), &plain, None, note, "correlated"),
                );
                let verb = if is_hash_call(result_expr) {
                    format!("hashowane ({hash_algo}) przez {leaf}")
                } else {
                    format!("połączone przez {leaf}")
                };
                edges.push(json!({"from": arg_id, "to": result_id,
                    "label": verb, "confidence": "correlated"}));
                recipe_parts.push(format!("{arg} ({plain})"));
                // One level deeper: what the argument itself came from.
                if let Some(e) = &arg_expr {
                    if e.contains("getRandomValues") {
                        add_node(
                            &mut nodes,
                            flow_node(
                                "gen:random",
                                "generator losowy".into(),
                                "crypto.getRandomValues",
                                None,
                                "źródło losowości",
                                "correlated",
                            ),
                        );
                        edges.push(json!({"from": "gen:random", "to": arg_id,
                            "label": "generowane z", "confidence": "correlated"}));
                    } else if let Some((_, inner_args)) = flow_call(e) {
                        for inner in &inner_args {
                            if params.iter().any(|p| p == inner) {
                                let pid = format!("var:{inner}");
                                add_node(
                                    &mut nodes,
                                    flow_node(
                                        &pid,
                                        inner.clone(),
                                        "obiekt requestu przekazany do funkcji (metoda, URL, body…)",
                                        None,
                                        "wartość runtime nieznana",
                                        "correlated",
                                    ),
                                );
                                edges.push(json!({"from": pid, "to": arg_id,
                                    "label": "budowane z pól requestu", "confidence": "correlated"}));
                            }
                        }
                    }
                }
            }
        }
        if secret_seen && is_hash_call(result_expr) {
            add_node(
                &mut nodes,
                flow_node(
                    "secret",
                    "sekret (ukryty)".into(),
                    "zapisany sekret; klucz do hashowania — wartość nigdy nie jest pokazywana",
                    None,
                    "sekret ukryty",
                    "correlated",
                ),
            );
            edges.push(json!({"from": "secret", "to": result_id,
                "label": format!("klucz do hashowania ({hash_algo}, importKey)"),
                "confidence": "correlated"}));
            recipe_parts.push("klucz z zapisanego sekretu".into());
        }
    }
    // Related headers: same block, actual retained values.
    for (name, expr) in &chain.related_headers {
        if name.eq_ignore_ascii_case(&request.name) {
            continue;
        }
        let id = format!("header:{}", name.to_ascii_lowercase());
        let value = runtime_value(name);
        // A UUID also parses as base64url; never label it as encoded bytes.
        let looks_uuid = value
            .as_deref()
            .is_some_and(|v| v.len() == 36 && v.bytes().filter(|b| *b == b'-').count() == 4);
        let decoded = if looks_uuid {
            None
        } else {
            value.as_deref().and_then(decoded_len)
        };
        let plain = match decoded {
            Some((len, kind)) => {
                format!("powiązany header z tego samego requestu ({len} bajtów, {kind})")
            }
            None => "powiązany header z tego samego requestu".into(),
        };
        add_node(
            &mut nodes,
            flow_node(
                &id,
                name.clone(),
                &plain,
                value.clone(),
                if value.is_some() {
                    "wartość z zachowanego bloku headerów"
                } else {
                    "wartość runtime nieznana"
                },
                if value.is_some() {
                    "proven"
                } else {
                    "correlated"
                },
            ),
        );
        if let Some((callee, args)) = flow_call(expr) {
            for arg in &args {
                if assignments.iter().any(|(v, _)| v == arg) {
                    let verb = match &encoder_kind {
                        Some(kind) => format!("kodowane jako {kind} przez {callee}"),
                        None => format!("kodowane przez {callee}"),
                    };
                    edges.push(json!({"from": format!("var:{arg}"), "to": id,
                        "label": verb, "confidence": "correlated"}));
                }
            }
            let leaf = callee
                .rsplit('.')
                .next()
                .unwrap_or(&callee)
                .to_ascii_lowercase();
            if leaf.contains("uuid") {
                add_node(
                    &mut nodes,
                    flow_node(
                        "uuid",
                        "identyfikator konta/urządzenia".into(),
                        "czytany z zapisu (storage), tworzony raz",
                        value.clone(),
                        "wartość jak w headerze",
                        "correlated",
                    ),
                );
                edges.push(json!({"from": "uuid", "to": id,
                    "label": "czytane z zapisu, ustawiane jako header", "confidence": "correlated"}));
            }
        }
    }
    let recipe = if recipe_parts.is_empty() {
        format!(
            "{} = wynik łańcucha z zachowanego kodu (wejścia niepewne)",
            request.name
        )
    } else if main.as_ref().is_some_and(|(_, e)| is_hash_call(e)) {
        format!(
            "{} = {}({})",
            request.name,
            hash_algo,
            recipe_parts.join(" + ")
        )
    } else {
        format!(
            "{} = połączenie: {}",
            request.name,
            recipe_parts.join(" + ")
        )
    };
    json!({"nodes": nodes, "edges": edges, "recipe": recipe,
        "note": "Prosty przepływ z analizy zachowanego kodu. Prawdziwe wartości widać tylko tam, gdzie zachowały się w headerach; wartości pośrednie runtime i sekret są nieznane/ukryte bez instrumentacji etapu 2."})
}

/// Builds the timeline document. `stack` and `signals` are the already-read
/// request-stack and signal-profile documents when the caller could name
/// the request; `stack_note`/`signals_note` say plainly why not otherwise.
pub fn build(
    root: &Path,
    request: &TraceRequest,
    stack: Option<Value>,
    stack_note: &str,
    signals: Option<Value>,
    signals_note: &str,
    cancelled: &AtomicBool,
) -> Result<Value> {
    build_with_runtime(
        root,
        request,
        stack,
        stack_note,
        signals,
        signals_note,
        cancelled,
        &[],
        &Value::Null,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_with_runtime(
    root: &Path,
    request: &TraceRequest,
    stack: Option<Value>,
    stack_note: &str,
    signals: Option<Value>,
    signals_note: &str,
    cancelled: &AtomicBool,
    runtime_events: &[Value],
    runtime_state: &Value,
) -> Result<Value> {
    request.validate()?;
    let session = request.session_id.as_deref();

    // Earlier occurrences of the value and its spellings.
    let mut occurrence_steps = Vec::new();
    let mut earlier = 0usize;
    let mut candidates: Vec<(String, String)> = vec![("header name".into(), request.name.clone())];
    if let Some(url) = &request.url {
        candidates.push(("request URL".into(), url.clone()));
        if let Some(method) = &request.method {
            candidates.push(("method and URL".into(), format!("{method} {url}")));
            candidates.push(("method".into(), method.clone()));
        }
    }
    for variant in variants(&request.value) {
        let answer = search(
            root,
            &variant.text,
            session,
            None,
            true,
            MAX_OCCURRENCES_PER_VARIANT,
            request.credentials,
            cancelled,
        )?;
        let matches = answer["matches"].as_array().cloned().unwrap_or_default();
        let total = answer["total_matches"].as_u64().unwrap_or(0);
        if total == 0 {
            continue;
        }
        let outside_header_blocks = matches
            .iter()
            .filter(|m| {
                !matches!(
                    m["kind"].as_str(),
                    Some("request_headers" | "response_headers")
                )
            })
            .count();
        earlier += outside_header_blocks;
        for found in &matches {
            if let Some(after) = found["after"].as_str() {
                literals(after, "literal after an occurrence", &mut candidates);
            }
        }
        occurrence_steps.push(json!({
            "kind": "occurrence",
            "confidence": variant.confidence,
            "title": format!("Value found as {} ({} match{})", variant.kind, total, if total == 1 { "" } else { "es" }),
            "detail": "Proves the value existed in this form in retained evidence. It does not prove the header value was taken from there.",
            "variant": variant.kind,
            "total_matches": total,
            "matches": matches,
            "coverage_complete": answer["coverage"]["complete"],
        }));
    }

    // Where the header name is set in retained scripts.
    let source_answer = search(
        root,
        &request.name,
        session,
        Some("javascript"),
        false,
        MAX_SOURCE_HITS,
        request.credentials,
        cancelled,
    )?;
    let mut source_hits = Vec::new();
    for found in source_answer["matches"]
        .as_array()
        .cloned()
        .unwrap_or_default()
    {
        let after = found["after"].as_str().unwrap_or_default();
        let rhs = right_hand_side(after);
        literals(
            after,
            "literal near the header name in source",
            &mut candidates,
        );
        if let Some(before) = found["before"].as_str() {
            literals(
                before,
                "literal near the header name in source",
                &mut candidates,
            );
        }
        let mut hit = found;
        hit["right_hand_side"] = json!(rhs);
        source_hits.push(hit);
    }
    let source_total = source_answer["total_matches"].as_u64().unwrap_or(0);

    // Stage 1.5: follow the value backwards in the retained scripts
    // themselves, so the user does not have to search Sources by hand
    // for createHash/getSecret and friends. Distinct artifacts only,
    // deduplicated by chain summary, size-bounded.
    let mut chains: Vec<Value> = Vec::new();
    let mut first_chain: Option<chain::Chain> = None;
    let mut chain_summaries: Vec<String> = Vec::new();
    let mut seen_artifacts: Vec<String> = Vec::new();
    for hit in &source_hits {
        if chains.len() >= 3 {
            break;
        }
        let Some(id) = hit["artifact_id"].as_str() else {
            continue;
        };
        if seen_artifacts.iter().any(|held| held == id) {
            continue;
        }
        seen_artifacts.push(id.to_owned());
        let offset = hit["byte_offset"].as_u64().unwrap_or(0) as usize;
        let Ok(record) =
            crate::artifact_lookup::find(root, id, Instant::now() + Duration::from_secs(10))
        else {
            continue;
        };
        if record["byte_size"].as_u64().unwrap_or(u64::MAX) > 8 * 1024 * 1024 {
            continue;
        }
        let Ok(bytes) = crate::evidence::read(root, &record) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        let Some(found) = chain::analyze(&text, &request.name, offset) else {
            continue;
        };
        if chain_summaries.contains(&found.summary) {
            continue;
        }
        chain_summaries.push(found.summary.clone());
        if first_chain.is_none() {
            first_chain = Some(chain::Chain {
                summary: found.summary.clone(),
                steps: found.steps.clone(),
                related_headers: found.related_headers.clone(),
                debug_labels: found.debug_labels.clone(),
            });
        }
        chains.push(json!({
            "artifact_id": id,
            "summary": found.summary,
            "related_headers": found.related_headers.iter()
                .map(|(name, expr)| json!({"name": name, "expression": expr}))
                .collect::<Vec<_>>(),
            "debug_labels": found.debug_labels,
            "steps": found.steps.iter().map(chain_step_json).collect::<Vec<_>>(),
        }));
    }

    // Runtime evidence from the same retained header block(s) that
    // carried the traced value: related header values, lengths and
    // encodings. Secret-like headers are never shown.
    let mut runtime_headers: Vec<Value> = Vec::new();
    {
        let related_names: Vec<String> = chains
            .iter()
            .filter_map(|c| c["related_headers"].as_array())
            .flatten()
            .filter_map(|h| h["name"].as_str().map(str::to_owned))
            .collect();
        let mut block_ids: Vec<String> = Vec::new();
        for step in &occurrence_steps {
            if let Some(matches) = step["matches"].as_array() {
                for found in matches {
                    if found["kind"].as_str() == Some("request_headers") {
                        if let Some(id) = found["artifact_id"].as_str() {
                            if !block_ids.iter().any(|held| held == id) {
                                block_ids.push(id.to_owned());
                            }
                        }
                    }
                }
            }
        }
        let mut seen_names: Vec<String> = Vec::new();
        for id in block_ids.iter().take(3) {
            let Ok(record) =
                crate::artifact_lookup::find(root, id, Instant::now() + Duration::from_secs(10))
            else {
                continue;
            };
            let Ok(bytes) = crate::evidence::read(root, &record) else {
                continue;
            };
            let text = String::from_utf8_lossy(&bytes);
            for (name, value) in header_block_values(&text) {
                let wanted = name.eq_ignore_ascii_case(&request.name)
                    || related_names
                        .iter()
                        .any(|held| held.eq_ignore_ascii_case(&name));
                if !wanted || sensitive_header(&name) {
                    continue;
                }
                if seen_names
                    .iter()
                    .any(|held| held.eq_ignore_ascii_case(&name))
                {
                    continue;
                }
                seen_names.push(name.clone());
                let decoded = decoded_len(&value);
                runtime_headers.push(json!({
                    "name": name,
                    "value": value,
                    "length": value.len(),
                    "decoded_bytes": decoded.map(|(len, _)| len),
                    "encoding": decoded.map(|(_, kind)| kind),
                }));
            }
        }
    }

    let hashes = hash_hypotheses(&request.value, &candidates);
    let hash_hits = hashes["hits"].as_array().map_or(0, Vec::len);

    let stack_status = stack
        .as_ref()
        .and_then(|doc| doc["status"].as_str())
        .unwrap_or(if stack.is_some() {
            "recorded"
        } else {
            "unavailable"
        })
        .to_owned();
    let stack_recorded =
        stack.is_some() && stack_status != "not_recorded" && stack_status != "outside_scan";

    let mut steps = vec![json!({
        "kind": "final_value",
        "confidence": "proven",
        "title": format!("{}: {}", request.name, request.value),
        "detail": "The final value as retained in the header block, verified by the Headers tab against its SHA-256.",
        "name": request.name,
        "value": request.value,
        "url": request.url,
        "method": request.method,
    })];
    if !runtime_headers.is_empty() {
        let hash_note =
            if request.value.len() == 64 && request.value.bytes().all(|b| b.is_ascii_hexdigit()) {
                " Wartość ma 64 znaki hex, czyli 32 bajty — rozmiar wyjścia SHA-256/HMAC-SHA-256."
            } else {
                ""
            };
        steps.push(json!({
            "kind": "runtime_evidence",
            "confidence": "proven",
            "title": "Dowody z tego requestu: powiązane headery i kodowania".to_owned(),
            "detail": format!("Wartości z tego samego zachowanego bloku headerów, z długościami i rozpoznanym kodowaniem. Headery wyglądające na sekret/token/cookie są pomijane, a sama wartość sekretu nigdy nie jest pokazywana.{hash_note}"),
            "headers": runtime_headers.clone(),
        }));
    }
    steps.extend(occurrence_steps);
    steps.push(json!({
        "kind": "hash_hypotheses",
        "confidence": if hash_hits > 0 { "proven" } else { "guess" },
        "title": if hash_hits > 0 {
            "A simple computation reproduces this value".to_owned()
        } else if hashes["checked"] == true {
            "No simple computation found".to_owned()
        } else {
            "Value does not look like a digest".to_owned()
        },
        "detail": "SHA-256, SHA-1 and MD5 were checked over the header name, request URL and method, and string literals near occurrences and the header name in source. A hit proves that computation; no hit proves nothing about other inputs or algorithms.",
        "hashes": hashes,
    }));
    steps.push(json!({
        "kind": "source_setting",
        "confidence": "correlated",
        "title": format!("Header name in retained scripts ({} hit{})", source_total, if source_total == 1 { "" } else { "s" }),
        "detail": "Places that name this header, with the variable or literal on the right-hand side. Correlated, not proven: without a request stack naming the line, this does not prove which place ran for this request.",
        "total_matches": source_total,
        "matches": source_hits,
    }));
    if !chains.is_empty() {
        steps.push(json!({
            "kind": "source_chain",
            "confidence": "correlated",
            "title": "Automatic source chain: how this value is built in code".to_owned(),
            "detail": "Followed automatically backwards in the retained script: header assignment, the variable behind it, the call that produced it, and each argument in turn. Read from source text, so correlated: it shows how the code builds the value, not proof this line ran for this request.",
            "chains": chains,
        }));
    }
    steps.push(json!({
        "kind": "initiator_stack",
        "confidence": if stack_recorded { "proven" } else { "guess" },
        "title": if stack_recorded { "Request initiator stack recorded" } else { "No request stack for this request" },
        "detail": if stack_recorded {
            "The call stack that started this request. Frames are identities, not values: it shows who sent the request, not how the header value was computed."
        } else {
            stack_note
        },
        "status": stack_status,
        "stack": stack,
    }));
    steps.push(json!({
        "kind": "signals",
        "confidence": "correlated",
        "title": "Fingerprint and storage signals before the request",
        "detail": if signals.is_some() {
            "Time-correlated activity before this request. Correlated only: it does not prove any of it entered this value."
        } else {
            signals_note
        },
        "profile": signals,
    }));

    let runtime_flow = crate::runtime_capture::runtime_flow(
        &request.name,
        &request.value,
        runtime_events,
        runtime_state,
    );
    if let Some(flow) = &runtime_flow {
        steps.insert(1, json!({
            "kind": "runtime_capture",
            "confidence": "proven",
            "title": "Runtime hook: prawdziwe wartości z wykonania".to_owned(),
            "detail": "Automatyczny hook toola złapał operacje WebCrypto i ustawianie headerów dla tego (powtórzonego) requestu. To dowód runtime, nie analiza kodu; pierwotny wybrany request bez hooka pozostaje opisany statycznie poniżej.".to_owned(),
            "events": flow["events"].clone(),
            "hook_state": runtime_state,
        }));
    }
    let verdict = format!(
        "{}{} {} earlier occurrence{} outside header blocks; {} source hit{} naming the header; {}; {}. Simple flow on top shows runtime values when the automatic hook captured this value, otherwise the static chain; detailed code cards are collapsed below. Following a value through arbitrary variables still needs V8 taint tracking (stage 3).",
        if chain_summaries.is_empty() {
            String::new()
        } else {
            format!("{}. ", chain_summaries[0])
        },
        if earlier > 0 { "Found" } else { "No" },
        earlier,
        if earlier == 1 { "" } else { "s" },
        source_total,
        if source_total == 1 { "" } else { "s" },
        if hash_hits > 0 {
            "a simple hash computation reproduces the value"
        } else {
            "no simple hash computation was found"
        },
        if stack_recorded {
            "the request stack is recorded"
        } else {
            "no request stack is recorded for this request"
        },
    );

    Ok(json!({
        "format": "reb-value-trace-v1",
        "name": request.name,
        "value": request.value,
        "session_id": request.session_id,
        "verdict": verdict,
        "simple_flow": runtime_flow.clone().unwrap_or_else(|| simple_flow(request, first_chain.as_ref(), &runtime_headers)),
        "runtime_capture": runtime_state,
        "steps": steps,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_and_md5_match_known_vectors() {
        assert_eq!(
            hex::encode(sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(hex::encode(md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            hex::encode(sha1(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(hex::encode(md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
    }

    #[test]
    fn variants_cover_encodings_and_segments() {
        let hex_value = hex::encode(Sha256::digest(b"seed"));
        let texts: Vec<String> = variants(&hex_value).into_iter().map(|v| v.text).collect();
        assert!(texts.contains(&hex_value));
        assert!(texts.contains(&hex_value.to_ascii_uppercase()));
        assert!(
            texts
                .iter()
                .any(|t| BASE64.decode(t).is_ok_and(|raw| raw.len() == 32))
        );
        let joined = variants("prefix.12345678abcdef.suffix");
        assert!(
            joined.iter().any(|v| v.kind == "segment"
                && v.text == "12345678abcdef"
                && v.confidence == "guess")
        );
    }

    #[test]
    fn hash_hypothesis_hit_and_honest_miss() {
        let value = hex::encode(Sha256::digest(b"candidate-input"));
        let hit = hash_hypotheses(&value, &[("test".into(), "candidate-input".into())]);
        assert_eq!(hit["hits"][0]["algorithm"], "SHA-256");
        let miss = hash_hypotheses(&value, &[("test".into(), "other".into())]);
        assert_eq!(miss["checked"], true);
        assert!(miss["hits"].as_array().unwrap().is_empty());
        let plain = hash_hypotheses("not-a-hash", &[]);
        assert_eq!(plain["checked"], false);
    }

    #[test]
    fn right_hand_side_reads_assignments() {
        assert_eq!(right_hand_side("\"]=d,other").as_deref(), Some("d"));
        assert_eq!(
            right_hand_side("\": tokenValue}").as_deref(),
            Some("tokenValue")
        );
        assert_eq!(
            right_hand_side("\"]=\"literal\"").as_deref(),
            Some("\"literal\"")
        );
    }
    #[test]
    fn simple_flow_shows_recipe_without_secret() {
        let snippet = "var r={getUuid(){return localStorage.getItem('account-uuid')},getSecret(){return localStorage.getItem('hmac-secret')},async createSecret(){const s=crypto.randomUUID();localStorage.setItem('hmac-secret',s)},async createHash(c,n){const key=await crypto.subtle.importKey('raw',new TextEncoder().encode(this.getSecret()),{name:'HMAC',hash:'SHA-256'},false,['sign']);const sig=await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(c));return [...new Uint8Array(sig)].map(b=>b.toString(16).padStart(2,'0')).join('')}},e=n=>btoa(String.fromCharCode(...n)),t=o=>o.method+'\\n'+o.url+'\\n'+JSON.stringify(o.body);const a=async o=>{(!r.getUuid()||!r.getSecret())&&await r.createSecret();const i=o.headers||{},n=window.crypto.getRandomValues(new Uint8Array(16)),c=t(o),d=await r.createHash(c,n);i[\"X-ACCOUNT-ID\"]=r.getUuid(),i[\"X-R-KEY\"]=e(n),i[\"X-R-HASH\"]=d,o.headers=i};";
        let offset = snippet.find("X-R-HASH").unwrap();
        let found = chain::analyze(snippet, "X-R-HASH", offset).expect("chain");
        let request = TraceRequest {
            name: "x-r-hash".into(),
            value: "2dac3ed3c0855d59f429ae754bd0a80e256c53cf309681acc30ca3a7c03ab774".into(),
            session_id: None,
            url: None,
            method: None,
            credentials: Credentials::Withheld,
        };
        let runtime = vec![
            json!({"name": "x-r-key", "value": "AAECAwQFBgcICQoLDA0ODw=="}),
            json!({"name": "x-account-id", "value": "11111111-2222-3333-4444-555555555555"}),
        ];
        let flow = simple_flow(&request, Some(&found), &runtime);
        let text = flow.to_string();
        let labels: Vec<&str> = flow["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|n| n["label"].as_str())
            .collect();
        assert!(
            labels.iter().any(|l| l.contains("sekret (ukryty)")),
            "{labels:?}"
        );
        assert!(labels.contains(&"c") && labels.contains(&"n") && labels.contains(&"d"));
        let edge_labels: Vec<&str> = flow["edges"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["label"].as_str())
            .collect();
        assert!(
            edge_labels.iter().any(|l| l.contains("hashowane")),
            "{edge_labels:?}"
        );
        assert!(edge_labels.iter().any(|l| l.contains("generowane z")));
        assert!(
            edge_labels
                .iter()
                .any(|l| l.contains("kodowane jako base64")),
            "{edge_labels:?}"
        );
        assert!(
            edge_labels
                .iter()
                .any(|l| l.contains("budowane z pól requestu"))
        );
        let recipe = flow["recipe"].as_str().unwrap();
        assert!(
            recipe.contains("HMAC-SHA-256") && recipe.contains("sekretu"),
            "{recipe}"
        );
        // Secret value never present; secret node carries no value.
        let secret = flow["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["id"] == "secret")
            .expect("secret node");
        assert!(secret["value"].is_null());
        assert!(
            !text.contains("hmac-secret"),
            "storage key name leaked into simple flow"
        );
        // Related header keeps its retained runtime value.
        assert!(text.contains("AAECAwQFBgcICQoLDA0ODw=="));
    }
}
