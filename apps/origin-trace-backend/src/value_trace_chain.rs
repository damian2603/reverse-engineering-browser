//! Stage 1.5: automatic source-following for Trace value. Given the
//! retained script text and where a header name occurs in it, this walks
//! the assignment chain backwards in the same scope: header assignment,
//! the variable on its right-hand side, that variable's assignment, the
//! call that produced it, and each argument variable in turn. It is a
//! lexical reading of retained source, bounded and honest: text found in
//! the script is labelled as read from source, ambiguous minified
//! definitions are reported as ambiguous, and nothing here proves the
//! line ran for this request (that needs stage 2 instrumentation).

#[derive(Debug, Clone)]
pub struct ChainStep {
    pub title: String,
    pub detail: String,
    pub confidence: &'static str,
    pub expression: Option<String>,
    /// Stage 1.6 "what / from what / how" reading of this node.
    pub what: Option<String>,
    pub inputs: Vec<String>,
    pub operation: Option<String>,
    pub snippet: Option<String>,
    pub location: Option<String>,
    pub children: Vec<ChainStep>,
}

impl ChainStep {
    fn new(
        title: String,
        detail: String,
        confidence: &'static str,
        expression: Option<String>,
    ) -> Self {
        Self {
            title,
            detail,
            confidence,
            expression,
            what: None,
            inputs: Vec::new(),
            operation: None,
            snippet: None,
            location: None,
            children: Vec::new(),
        }
    }
}

pub struct Chain {
    pub summary: String,
    pub steps: Vec<ChainStep>,
    pub related_headers: Vec<(String, String)>,
    pub debug_labels: Vec<String>,
}

const MAX_DEPTH: usize = 6;
const MAX_STEPS: usize = 40;
const WINDOW: usize = 6000;

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_' || c == '$'
}
fn is_ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '$'
}

/// Case-insensitive search for `needle` in `hay` starting at `from`.
fn find_ci(hay: &str, needle: &str, from: usize) -> Option<usize> {
    let hay_b = hay.as_bytes();
    let needle_b = needle.as_bytes();
    if needle_b.is_empty() || hay_b.len() < needle_b.len() {
        return None;
    }
    let mut i = from.min(hay_b.len() - needle_b.len());
    while i + needle_b.len() <= hay_b.len() {
        if hay_b[i..i + needle_b.len()].eq_ignore_ascii_case(needle_b) {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn floor_boundary(text: &str, mut at: usize) -> usize {
    at = at.min(text.len());
    while at > 0 && !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

/// The expression starting at `start`, up to a top-level `,` or `;`.
/// Strings and nested brackets are respected; result is trimmed and
/// bounded so a minified mega-expression cannot flood the panel.
fn expression_at(text: &str, start: usize) -> String {
    let bytes = text.as_bytes();
    let mut i = start;
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    while i < bytes.len() && i - start < 400 {
        let b = bytes[i];
        match quote {
            Some(q) => {
                if b == b'\\' {
                    i += 1;
                } else if b == q {
                    quote = None;
                }
            }
            None => match b {
                b'"' | b'\'' | b'`' => quote = Some(b),
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => {
                    if depth == 0 {
                        break;
                    }
                    depth -= 1;
                }
                b',' | b';' if depth == 0 => break,
                _ => {}
            },
        }
        i += 1;
    }
    text[start..floor_boundary(text, i)].trim().to_owned()
}

/// Split a call argument list at top-level commas.
fn split_args(args: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = args.as_bytes();
    let (mut start, mut i, mut depth) = (0usize, 0usize, 0i32);
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) => {
                if b == b'\\' {
                    i += 1;
                } else if b == q {
                    quote = None;
                }
            }
            None => match b {
                b'"' | b'\'' | b'`' => quote = Some(b),
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth -= 1,
                b',' if depth == 0 => {
                    out.push(args[start..i].trim().to_owned());
                    start = i + 1;
                }
                _ => {}
            },
        }
        i += 1;
    }
    let last = args[start..].trim();
    if !last.is_empty() {
        out.push(last.to_owned());
    }
    out
}

/// If `expr` is (optionally awaited) a call, its callee and arguments:
/// `await r.createHash(c, n)` -> ("r.createHash", ["c", "n"], true).
fn parse_call(expr: &str) -> Option<(String, Vec<String>, bool)> {
    let mut rest = expr.trim();
    let awaited = rest.starts_with("await ") || rest.starts_with("await(");
    if awaited {
        rest = rest[5..].trim_start();
    }
    let open = rest.find('(')?;
    let callee = rest[..open].trim();
    if callee.is_empty()
        || !callee
            .chars()
            .all(|c| is_ident(c) || c == '.' || c == '?' || c == ' ')
    {
        return None;
    }
    if !rest.ends_with(')') {
        return None;
    }
    Some((
        callee.replace(' ', ""),
        split_args(&rest[open + 1..rest.len() - 1]),
        awaited,
    ))
}

fn is_identifier(expr: &str) -> bool {
    let mut chars = expr.chars();
    chars.next().is_some_and(is_ident_start) && chars.all(is_ident)
}

/// The closest assignment `var = expr` (also `const/let/var var = expr`
/// and comma-chained declarations) before `before`, searching back at
/// most WINDOW bytes. Returns (assignment position, expression).
fn assignment_before(text: &str, var: &str, before: usize) -> Option<(usize, String)> {
    let start = floor_boundary(text, before.saturating_sub(WINDOW));
    let hay = &text[start..before];
    let mut best: Option<(usize, String)> = None;
    let mut from = 0;
    while let Some(rel) = hay[from..].find(var) {
        let at = from + rel;
        let after = at + var.len();
        let prev_ok = at == 0 || !is_ident(hay[..at].chars().next_back().unwrap_or(' '));
        // Not a property (`x.d =`) and not a comparison (`d ==`, `d =>`).
        let prev_char = hay[..at].chars().next_back().unwrap_or(' ');
        let rest = hay[after..].trim_start();
        if prev_ok
            && prev_char != '.'
            && rest.starts_with('=')
            && !rest.starts_with("==")
            && !rest.starts_with("=>")
        {
            let expr_start = start + (hay.len() - rest.len()) + 1;
            let expr = expression_at(
                text,
                expr_start + (text[expr_start..].len() - text[expr_start..].trim_start().len()),
            );
            if !expr.is_empty() {
                best = Some((start + at, expr));
            }
        }
        from = at + var.len();
    }
    best
}

/// One enclosing function scope: where its body starts and the names it
/// binds as parameters. A parameter is a terminal input supplied by the
/// caller; following it into assignments in unrelated functions that
/// happen to reuse the same minified name is a scope collision (the
/// request parameter `o` of a header transformer must not resolve to
/// an unrelated `o = await this.userRepository.getUser(a)` elsewhere).
struct Scope {
    body_start: usize,
    params: Vec<String>,
}

/// Parameter names from a parameter list, defaults stripped.
fn param_names(list: &str) -> Vec<String> {
    let mut names = Vec::new();
    for part in split_args(list) {
        let head = part.split('=').next().unwrap_or("").trim();
        let head = head.trim_start_matches("...");
        // Plain name, or destructuring: collect bound identifiers.
        let mut cur = String::new();
        for c in head.chars().chain(std::iter::once(' ')) {
            if is_ident(c) {
                cur.push(c);
            } else {
                if is_identifier(&cur) && !names.contains(&cur) {
                    names.push(cur.clone());
                }
                cur.clear();
            }
        }
    }
    names
}

/// Matching `(` for the `)` at byte `close`, scanning backwards.
fn matching_open(text: &str, close: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut depth = 0i32;
    let mut i = close + 1;
    while i > 0 {
        i -= 1;
        match bytes[i] {
            b')' => depth += 1,
            b'(' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        if close - i > 2000 {
            return None;
        }
    }
    None
}

/// If the `{` at `brace` opens a function body, its parameters:
/// `async o => {`, `(a, b) => {`, `function name(a) {`,
/// `async name(a) {`, method `name(a) {`. Control-flow blocks and
/// object literals are not function scopes.
fn function_params_before(text: &str, brace: usize) -> Option<Vec<String>> {
    let before = text[..brace].trim_end();
    if let Some(head) = before.strip_suffix("=>") {
        let head = head.trim_end();
        // `async o =>` / `o =>`: single identifier parameter.
        let token_start = head
            .rfind(|c: char| !is_ident(c))
            .map(|i| i + 1)
            .unwrap_or(0);
        let token = &head[token_start..];
        if is_identifier(token) && token != "async" {
            return Some(vec![token.to_owned()]);
        }
        if head.ends_with(')') {
            let close = head.len() - 1;
            let open = matching_open(head, close)?;
            return Some(param_names(&head[open + 1..close]));
        }
        return None;
    }
    if before.ends_with(')') {
        let close = before.len() - 1;
        let open = matching_open(before, close)?;
        let head = before[..open].trim_end();
        let token_start = head
            .rfind(|c: char| !is_ident(c))
            .map(|i| i + 1)
            .unwrap_or(0);
        let name = &head[token_start..];
        if !is_identifier(name) || ["if", "for", "while", "switch", "catch", "with"].contains(&name)
        {
            return None;
        }
        return Some(param_names(&before[open + 1..close]));
    }
    None
}

/// Brace depth from `brace` to `pos`, skipping strings and comments.
/// `None` when the block closes before `pos` (it does not enclose it).
fn encloses(text: &str, brace: usize, pos: usize) -> bool {
    let bytes = text.as_bytes();
    let mut depth = 0i32;
    let mut i = brace;
    while i < pos {
        match bytes[i] {
            b'"' | b'\'' | b'`' => {
                let quote = bytes[i];
                i += 1;
                while i < pos && bytes[i] != quote {
                    if bytes[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
            }
            b'/' if i + 1 < pos && bytes[i + 1] == b'/' => {
                while i < pos && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            b'/' if i + 1 < pos && bytes[i + 1] == b'*' => {
                i += 2;
                while i + 1 < pos && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i += 1;
            }
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth <= 0 {
                    return false;
                }
            }
            _ => {}
        }
        i += 1;
    }
    depth > 0
}

/// Function scopes enclosing `pos`, innermost first, searching back at
/// most WINDOW bytes. Only scopes whose body actually contains `pos`
/// count, so sibling functions reusing the same variable names are
/// never part of the chain.
fn scopes_enclosing(text: &str, pos: usize) -> Vec<Scope> {
    let start = floor_boundary(text, pos.saturating_sub(WINDOW));
    let mut scopes = Vec::new();
    let bytes = text.as_bytes();
    let mut i = start;
    while i < pos {
        if bytes[i] == b'{' {
            if let Some(params) = function_params_before(text, i) {
                if encloses(text, i, pos) {
                    scopes.push(Scope {
                        body_start: i,
                        params,
                    });
                }
            }
        }
        i += 1;
    }
    scopes.reverse();
    scopes
}

/// Assignment of `var` before `before` that belongs to one of the
/// scopes enclosing the use site (or to no function at all when the
/// use site has no enclosing function). Assignments inside unrelated
/// or sibling functions are rejected even when the name matches.
fn assignment_in_scopes(
    text: &str,
    var: &str,
    before: usize,
    scopes: &[Scope],
) -> Option<(usize, String)> {
    // Walk candidates from closest to furthest by re-scanning with a
    // shrinking bound; assignment_before returns the closest match.
    let mut bound = before;
    loop {
        let (pos, expr) = assignment_before(text, var, bound)?;
        let inner = scopes_enclosing(text, pos);
        let belongs = match inner.first() {
            None => scopes.is_empty(),
            Some(scope) => scopes.iter().any(|s| s.body_start == scope.body_start),
        };
        if belongs {
            return Some((pos, expr));
        }
        if pos == 0 {
            return None;
        }
        bound = pos;
    }
}

/// Unique single-letter function definition near the header site:
/// `t = o => ...`, `const t = function...` within WINDOW bytes either
/// side. Exactly one such assignment is followable; several are
/// honestly ambiguous and none means not in retained source nearby.
fn single_letter_definition(text: &str, name: &str, near: usize) -> (usize, Option<Definition>) {
    let start = floor_boundary(text, near.saturating_sub(WINDOW));
    let end = floor_boundary(text, (near + WINDOW).min(text.len()));
    let window = &text[start..end];
    let mut count = 0;
    let mut first: Option<Definition> = None;
    let mut from = 0;
    while let Some(rel) = window[from..].find(name) {
        let at = from + rel;
        let after = at + name.len();
        let prev = window[..at].chars().next_back().unwrap_or(' ');
        let rest = window[after..].trim_start();
        if !is_ident(prev)
            && prev != '.'
            && rest.starts_with('=')
            && !rest.starts_with("==")
            && !rest.starts_with("=>")
        {
            let rhs = rest[1..].trim_start();
            let rhs = rhs.strip_prefix("async ").unwrap_or(rhs).trim_start();
            let is_function = rhs.starts_with("function")
                || rhs.starts_with('(')
                || (is_identifier(rhs.split(|c: char| !is_ident(c)).next().unwrap_or(""))
                    && rhs.contains("=>")
                    && rhs.find("=>").is_some_and(|arrow| arrow < 80));
            if is_function {
                count += 1;
                if first.is_none() {
                    first = Some(make_definition(text, 1, start + at));
                }
            }
        }
        from = at + name.len();
        if count > 8 {
            break;
        }
    }
    (count, first)
}

/// Primitives worth naming when they appear in a definition snippet.
const PRIMITIVES: &[(&str, &str)] = &[
    ("crypto.subtle.sign", "WebCrypto sign (HMAC)"),
    ("crypto.subtle.digest", "WebCrypto digest"),
    ("crypto.subtle.importKey", "WebCrypto importKey"),
    ("crypto.subtle.deriveBits", "WebCrypto deriveBits"),
    ("getRandomValues", "crypto.getRandomValues"),
    ("randomUUID", "crypto.randomUUID"),
    ("HMAC", "HMAC"),
    ("SHA-256", "SHA-256"),
    ("SHA-1", "SHA-1"),
    ("TextEncoder", "TextEncoder"),
    ("localStorage", "localStorage"),
    ("sessionStorage", "sessionStorage"),
    ("indexedDB", "IndexedDB"),
    ("document.cookie", "document.cookie"),
    ("fetch(", "fetch"),
    ("btoa(", "btoa (base64)"),
    ("atob(", "atob (base64)"),
];

fn primitives_in(snippet: &str) -> Vec<&'static str> {
    PRIMITIVES
        .iter()
        .filter(|(needle, _)| snippet.contains(needle))
        .map(|(_, label)| *label)
        .collect()
}

/// Candidate definitions of a property/function `name` in the script:
/// `name:`, `name =`, `async name(`, `function name`, `name(params) {`.
/// Returns (count, first snippet). Call sites (`x.name(...)`) do not
/// count as definitions.
fn definitions(text: &str, name: &str) -> (usize, Option<Definition>) {
    if name.len() < 2 {
        // Single-letter minified names are defined everywhere; searching
        // them would only produce confident-looking noise.
        return (usize::MAX, None);
    }
    let mut count = 0;
    let mut first: Option<Definition> = None;
    let mut from = 0;
    while let Some(rel) = text[from..].find(name) {
        let at = from + rel;
        let after = &text[at + name.len()..];
        let before = &text[..at];
        let prev = before.chars().next_back().unwrap_or(' ');
        let rest = after.trim_start();
        let is_def = (rest.starts_with(':')
            || (rest.starts_with('=') && !rest.starts_with("==") && !rest.starts_with("=>"))
            || before.trim_end().ends_with("async")
            || before.trim_end().ends_with("function")
            || (rest.starts_with('(') && prev != '.'))
            && prev != '.';
        if is_def && !is_ident(prev) {
            count += 1;
            if first.is_none() {
                first = Some(make_definition(text, 1, at));
            }
        }
        from = at + name.len();
        if count > 8 {
            break;
        }
    }
    (count, first)
}

/// One definition candidate: where it starts, a bounded readable
/// snippet, and the extracted body (braced block or arrow expression).
struct Definition {
    #[allow(dead_code)]
    count: usize,
    pos: usize,
    snippet: String,
    body: String,
}

/// Redact long quoted literals that look like embedded secrets/tokens.
/// Short literals (storage key names, algorithm names) stay readable:
/// they are exactly what the user needs to see.
fn redact_snippet(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if ['"', '\'', '`'].contains(&c) {
            let mut j = i + 1;
            let mut lit = String::new();
            while j < chars.len() && chars[j] != c {
                if chars[j] == '\\' && j + 1 < chars.len() {
                    lit.push(chars[j]);
                    lit.push(chars[j + 1]);
                    j += 2;
                } else {
                    lit.push(chars[j]);
                    j += 1;
                }
            }
            let token_like = lit.len() >= 20
                && lit
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || "-_+/=.".contains(ch));
            if token_like {
                out.push(c);
                out.push_str("[redacted]");
                if j < chars.len() {
                    out.push(c);
                }
            } else {
                out.push(c);
                out.push_str(&lit);
                if j < chars.len() {
                    out.push(c);
                }
            }
            i = j + 1;
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

fn bounded(text: &str, max: usize) -> String {
    let clean = redact_snippet(text.trim());
    if clean.chars().count() <= max {
        clean
    } else {
        format!("{}…", clean.chars().take(max).collect::<String>())
    }
}

fn line_col(text: &str, pos: usize) -> String {
    let before = &text[..floor_boundary(text, pos)];
    let line = before.matches('\n').count() + 1;
    let col = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
    format!("line {line}, column {col}")
}

/// Balanced `{...}` block starting at `brace`, strings respected.
fn braced_block(text: &str, brace: usize) -> Option<String> {
    let bytes = text.as_bytes();
    let mut depth = 0i32;
    let mut i = brace;
    let mut quote: Option<u8> = None;
    while i < bytes.len() && i - brace < 6000 {
        let b = bytes[i];
        match quote {
            Some(q) => {
                if b == b'\\' {
                    i += 1;
                } else if b == q {
                    quote = None;
                }
            }
            None => match b {
                b'"' | b'\'' | b'`' => quote = Some(b),
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(text[brace..=i].to_owned());
                    }
                }
                _ => {}
            },
        }
        i += 1;
    }
    None
}

/// Extract a definition body from its start: first braced block after
/// `=>`/`function`/method parens, else the arrow expression.
fn definition_body(text: &str, pos: usize) -> String {
    let window_end = floor_boundary(text, (pos + 6000).min(text.len()));
    let window = &text[pos..window_end];
    let arrow = window.find("=>").filter(|arrow| {
        // Only an arrow definition: `name = (params) =>` with the `=`
        // before the arrow and no body brace before it. A method
        // `async name(params) { ... }` may contain later arrows in
        // neighbouring definitions; those are not this body.
        let head = &window[..*arrow];
        head.contains('=') && !head.contains('{') && *arrow < 200
    });
    if let Some(arrow) = arrow {
        let after = window[arrow + 2..].trim_start();
        let after_at = pos + (window.len() - after.len());
        if after.starts_with('{') {
            if let Some(block) = braced_block(text, after_at) {
                return block;
            }
        }
        return expression_at(text, after_at);
    }
    if let Some(brace) = window.find('{') {
        if let Some(block) = braced_block(text, pos + brace) {
            return block;
        }
    }
    bounded(window, 1200)
}

fn make_definition(text: &str, count: usize, pos: usize) -> Definition {
    let body = definition_body(text, pos);
    let snippet_end = floor_boundary(text, (pos + 1600).min(text.len()));
    Definition {
        count,
        pos,
        snippet: bounded(&text[pos..snippet_end], 1600),
        body,
    }
}

/// Balanced `(...)` contents starting at the `(` byte `open`.
fn call_args_at(text: &str, open: usize) -> Option<(String, usize)> {
    let bytes = text.as_bytes();
    let mut depth = 0i32;
    let mut i = open;
    let mut quote: Option<u8> = None;
    while i < bytes.len() && i - open < 2000 {
        let b = bytes[i];
        match quote {
            Some(q) => {
                if b == b'\\' {
                    i += 1;
                } else if b == q {
                    quote = None;
                }
            }
            None => match b {
                b'"' | b'\'' | b'`' => quote = Some(b),
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some((text[open + 1..i].to_owned(), i));
                    }
                }
                _ => {}
            },
        }
        i += 1;
    }
    None
}

/// Assignment target / return immediately before a call in its statement.
fn statement_target(body: &str, call_at: usize) -> Option<String> {
    let start = body[..call_at]
        .rfind([';', '{', '}'])
        .map(|i| i + 1)
        .unwrap_or(0);
    let stmt = body[start..call_at].trim();
    if stmt.starts_with("return") {
        return Some("return (wynik funkcji)".into());
    }
    if let Some(eq) = stmt.rfind('=') {
        if !stmt[eq..].starts_with("==") && !stmt[eq..].starts_with("=>") {
            let lhs = stmt[..eq].trim();
            let lhs = lhs
                .strip_prefix("const ")
                .or_else(|| lhs.strip_prefix("let "))
                .or_else(|| lhs.strip_prefix("var "))
                .unwrap_or(lhs)
                .trim();
            if is_identifier(lhs) {
                return Some(lhs.to_owned());
            }
        }
    }
    None
}

struct OpSpec {
    needle: &'static str,
    operation: &'static str,
    explain: &'static str,
}

const OPS: &[OpSpec] = &[
    OpSpec { needle: ".encode(", operation: "TextEncoder.encode — tekst na bajty UTF-8", explain: "Koduje tekst do bajtów, bo WebCrypto pracuje na bajtach, nie na stringach." },
    OpSpec { needle: "importKey(", operation: "crypto.subtle.importKey — materiał klucza na CryptoKey", explain: "Importuje sekret/materiał klucza do WebCrypto z podanym algorytmem i użyciem (np. HMAC sign)." },
    OpSpec { needle: "deriveBits(", operation: "crypto.subtle.deriveBits — wyprowadzenie bitów klucza", explain: "Wyprowadza bity klucza z materiału bazowego według parametrów (np. PBKDF2/HKDF)." },
    OpSpec { needle: "deriveKey(", operation: "crypto.subtle.deriveKey — wyprowadzenie klucza", explain: "Wyprowadza klucz kryptograficzny z materiału bazowego." },
    OpSpec { needle: ".sign(", operation: "crypto.subtle.sign — podpis HMAC", explain: "Podpisuje dane kluczem; wynik to bajty podpisu/hasha." },
    OpSpec { needle: ".digest(", operation: "crypto.subtle.digest — skrót kryptograficzny", explain: "Liczy skrót (np. SHA-256) z podanych bajtów." },
    OpSpec { needle: "getRandomValues(", operation: "crypto.getRandomValues — losowe bajty", explain: "Generuje kryptograficznie losowe bajty, świeże przy każdym wywołaniu." },
    OpSpec { needle: "randomUUID(", operation: "crypto.randomUUID — losowy UUID", explain: "Generuje losowy identyfikator UUID." },
    OpSpec { needle: "localStorage.getItem(", operation: "localStorage.getItem — odczyt z localStorage", explain: "Czyta zapisaną wartość spod podanego klucza localStorage." },
    OpSpec { needle: "localStorage.setItem(", operation: "localStorage.setItem — zapis do localStorage", explain: "Zapisuje wartość pod podanym kluczem localStorage, żeby przetrwała odświeżenie." },
    OpSpec { needle: "sessionStorage.getItem(", operation: "sessionStorage.getItem — odczyt z sessionStorage", explain: "Czyta wartość z sessionStorage spod podanego klucza." },
    OpSpec { needle: "sessionStorage.setItem(", operation: "sessionStorage.setItem — zapis do sessionStorage", explain: "Zapisuje wartość w sessionStorage pod podanym kluczem." },
    OpSpec { needle: "indexedDB.open(", operation: "indexedDB.open — otwarcie IndexedDB", explain: "Otwiera bazę IndexedDB; wartość jest trzymana w bazie przeglądarki." },
    OpSpec { needle: "JSON.stringify(", operation: "JSON.stringify — obiekt na tekst JSON", explain: "Zamienia obiekt na tekst JSON, który wchodzi do dalszego obliczenia." },
    OpSpec { needle: "URLSearchParams(", operation: "URLSearchParams — parametry URL", explain: "Buduje/czyta parametry zapytania URL." },
    OpSpec { needle: "encodeURIComponent(", operation: "encodeURIComponent — kodowanie URL", explain: "Koduje tekst bezpiecznie do URL." },
    OpSpec { needle: "btoa(", operation: "btoa — kodowanie base64", explain: "Koduje bajty/tekst do base64." },
    OpSpec { needle: "atob(", operation: "atob — dekodowanie base64", explain: "Dekoduje base64 z powrotem do bajtów/tekstu." },
    OpSpec { needle: ".sort(", operation: "sort — sortowanie przed połączeniem", explain: "Sortuje elementy, żeby kolejność wejścia była deterministyczna." },
    OpSpec { needle: "toString(16)", operation: "toString(16) — bajt na hex", explain: "Zamienia liczbę/bajt na zapis szesnastkowy (hex)." },
    OpSpec { needle: "padStart(", operation: "padStart — dopełnienie zapisu", explain: "Dopełnia zapis do stałej długości, typowe przy hex (np. 2 znaki na bajt)." },
    OpSpec { needle: ".join(", operation: "join — połączenie części w jeden string", explain: "Łączy części tablicy w jeden string podanym separatorem." },
];

/// Ordered sub-steps inside one definition body: each known operation
/// in source order as input -> operation -> output, plus fields read,
/// concatenation order and the return expression. Lexical reading of
/// retained source: correlated, never runtime proof.
fn deep_steps(name: &str, body: &str) -> Vec<ChainStep> {
    let mut found: Vec<(usize, ChainStep)> = Vec::new();
    for spec in OPS {
        let mut from = 0;
        while let Some(rel) = body[from..].find(spec.needle) {
            let at = from + rel;
            let open = at + spec.needle.len() - 1;
            let (args_text, _end) = if spec.needle.ends_with('(') {
                call_args_at(body, open).unwrap_or_default()
            } else {
                (String::new(), at)
            };
            let args = split_args(&args_text);
            let target = statement_target(body, at);
            let stmt_start = body[..at]
                .rfind([';', '{', '}'])
                .map(|i| i + 1)
                .unwrap_or(0);
            let snippet = bounded(
                &expression_at(
                    body,
                    stmt_start + (body[stmt_start..].len() - body[stmt_start..].trim_start().len()),
                ),
                400,
            );
            let mut step = ChainStep::new(
                format!(
                    "{}: {}",
                    target.as_deref().unwrap_or("wynik operacji"),
                    spec.operation
                ),
                spec.explain.to_owned(),
                "correlated",
                Some(bounded(
                    &body[at..floor_boundary(body, (at + 300).min(body.len()))],
                    300,
                )),
            );
            step.what = target.clone().or_else(|| Some("wynik operacji".into()));
            step.inputs = args.iter().map(|a| bounded(a, 160)).collect();
            step.operation = Some(spec.operation.to_owned());
            step.snippet = Some(snippet);
            found.push((at, step));
            from = at + spec.needle.len();
            if found.len() >= 24 {
                break;
            }
        }
    }
    // Fields read from an object parameter (request text builder).
    let mut fields: Vec<String> = Vec::new();
    for field in [
        "method", "url", "params", "body", "data", "headers", "path", "query",
    ] {
        if body.contains(&format!(".{field}")) && !fields.iter().any(|f| f == field) {
            fields.push(field.to_owned());
        }
    }
    if !fields.is_empty() {
        let mut step = ChainStep::new(
            format!("{name}: pola czytane z obiektu wejściowego"),
            format!("Kod czyta pola: {}. To one wchodzą do budowanej wartości, w kolejności wynikającej z kodu poniżej.", fields.join(", ")),
            "correlated",
            None,
        );
        step.what = Some("pola wejściowe".into());
        step.inputs = fields;
        step.operation = Some("odczyt pól obiektu (np. requestu)".into());
        found.push((0, step));
    }
    // Concatenation / template order.
    if body.contains("${") {
        let mut step = ChainStep::new(
            format!("{name}: składanie template stringiem"),
            "Wartość jest składana template stringiem; kolejność wstawek ${...} w kodzie to kolejność wejść.".into(),
            "correlated",
            None,
        );
        step.operation = Some("template string — łączenie części w kolejności zapisu".into());
        step.snippet = Some(bounded(body, 500));
        found.push((1, step));
    } else if body.matches('+').count() >= 2 {
        let mut step = ChainStep::new(
            format!("{name}: łączenie operatorem +"),
            "Wartość jest łączona operatorem +; kolejność składników w kodzie to kolejność wejść."
                .into(),
            "correlated",
            None,
        );
        step.operation = Some("konkatenacja + — łączenie części w kolejności zapisu".into());
        step.snippet = Some(bounded(body, 500));
        found.push((1, step));
    }
    // Storage key names (never values).
    for needle in ["getItem(", "setItem(", "removeItem("] {
        let mut from = 0;
        while let Some(rel) = body[from..].find(needle) {
            let at = from + rel;
            if let Some((args_text, _)) = call_args_at(body, at + needle.len() - 1) {
                let args = split_args(&args_text);
                if let Some(key) = args.first() {
                    let key = key.trim().trim_matches(['"', '\'', '`']);
                    if !key.is_empty() && key.len() <= 80 {
                        let mut step = ChainStep::new(
                            format!("{name}: klucz storage „{key}”"),
                            "Nazwa klucza storage czytana z kodu. Sama wartość sekretu nie jest pokazywana.".into(),
                            "correlated",
                            None,
                        );
                        step.what = Some("klucz storage".into());
                        step.inputs = vec![key.to_owned()];
                        step.operation = Some(needle.trim_end_matches('(').to_owned());
                        found.push((at, step));
                    }
                }
            }
            from = at + needle.len();
        }
    }
    if body.contains("document.cookie") {
        let mut step = ChainStep::new(
            format!("{name}: document.cookie"),
            "Kod czyta albo zapisuje cookie przez document.cookie.".into(),
            "correlated",
            None,
        );
        step.operation = Some("document.cookie".into());
        found.push((2, step));
    }
    // Return expression.
    if let Some(at) = body.rfind("return") {
        let expr = expression_at(
            body,
            at + 6 + (body[at + 6..].len() - body[at + 6..].trim_start().len()),
        );
        if !expr.is_empty() {
            let mut step = ChainStep::new(
                format!("{name}: return {expr}"),
                "To jest wartość zwracana przez funkcję, czyli dokładnie to, co trafia do wywołującego.".into(),
                "correlated",
                Some(bounded(&expr, 300)),
            );
            step.what = Some("wynik funkcji".into());
            step.inputs = vec![bounded(&expr, 200)];
            step.operation = Some("return".into());
            found.push((body.len(), step));
        }
    }
    found.sort_by_key(|(at, _)| *at);
    found.into_iter().map(|(_, step)| step).take(28).collect()
}

/// Encoder classification for a related header expression like e(n).
fn encoder_kind(body: &str) -> Option<&'static str> {
    if body.contains("btoa(") {
        if body.contains("replace")
            && (body.contains("'+'") || body.contains("\"+\"") || body.contains("'-'"))
        {
            return Some("base64url (btoa + zamiana znaków)");
        }
        return Some("base64 (btoa)");
    }
    if body.contains("toString(16)") || body.contains("padStart(2") {
        return Some("hex (bajty na znaki szesnastkowe)");
    }
    if body.contains("TextDecoder") {
        return Some("tekst UTF-8 (TextDecoder)");
    }
    None
}

fn classify_call(callee: &str, expr: &str) -> Option<String> {
    if callee.ends_with("getRandomValues") {
        let size = expr
            .split("Uint8Array(")
            .nth(1)
            .and_then(|tail| tail.split(')').next())
            .map(str::trim)
            .filter(|n| n.chars().all(|c| c.is_ascii_digit()));
        return Some(match size {
            Some(n) => format!(
                "{n} random bytes from crypto.getRandomValues, generated fresh for this request"
            ),
            None => {
                "random bytes from crypto.getRandomValues, generated fresh for this request".into()
            }
        });
    }
    if callee.ends_with("createHash")
        || callee.ends_with("sign")
        || callee.contains("hmac")
        || callee.contains("Hmac")
    {
        return Some("hash/HMAC creation call: its arguments and any secret it reads inside decide the value".into());
    }
    if callee.ends_with("getSecret") {
        return Some("reads the stored secret".into());
    }
    if callee.ends_with("createSecret") {
        return Some("creates the secret when none exists yet".into());
    }
    if callee.ends_with("getUuid") || callee.ends_with("getUUID") {
        return Some("reads the account/device identifier".into());
    }
    if callee.contains("crypto.subtle") {
        return Some("WebCrypto operation".into());
    }
    None
}

struct Walker<'a> {
    text: &'a str,
    steps: Vec<ChainStep>,
    visited: Vec<String>,
    /// Function scopes enclosing the header assignment, innermost
    /// first. Parameters of these scopes are terminal inputs, and
    /// assignments are only followed inside these scopes.
    scopes: Vec<Scope>,
    header_pos: usize,
}

impl Walker<'_> {
    fn push(
        &mut self,
        title: String,
        detail: String,
        confidence: &'static str,
        expression: Option<String>,
    ) {
        self.push_step(ChainStep::new(title, detail, confidence, expression));
    }

    fn push_step(&mut self, step: ChainStep) {
        if self.steps.len() < MAX_STEPS {
            self.steps.push(step);
        }
    }

    /// Follow one expression backwards: identifier -> its assignment;
    /// call -> callee, classification, definition, argument variables.
    fn follow(&mut self, expr: &str, use_pos: usize, depth: usize) {
        if depth > MAX_DEPTH || self.steps.len() >= MAX_STEPS {
            return;
        }
        let expr = expr.trim();
        if is_identifier(expr) {
            if self.visited.iter().any(|v| v == expr) {
                return;
            }
            self.visited.push(expr.to_owned());
            // A parameter of an enclosing function is supplied by the
            // caller (for a header transformer, the request/config
            // object). It is terminal: never resolve it to a
            // same-named assignment in an unrelated function. A local
            // assignment in a scope inside the parameter's scope still
            // shadows it, so only stop when no such assignment exists
            // between the parameter's body start and the use.
            if let Some(scope) = self
                .scopes
                .iter()
                .find(|s| s.params.iter().any(|p| p == expr))
            {
                let shadowed = assignment_in_scopes(self.text, expr, use_pos, &self.scopes)
                    .is_some_and(|(pos, _)| pos > scope.body_start);
                if !shadowed {
                    self.push(
                        format!("{expr} (function parameter)"),
                        format!("{expr} is a parameter of the enclosing function, supplied by its caller (for a header transformer, the request/config object). Terminal input: not followed into same-named assignments in other scopes."),
                        "correlated",
                        None,
                    );
                    return;
                }
            }
            match assignment_in_scopes(self.text, expr, use_pos, &self.scopes) {
                Some((pos, assigned)) => {
                    let mut step = ChainStep::new(
                        format!("{expr} = {assigned}"),
                        format!("Assignment of {expr} in the same scope, read from the retained script before the header is set."),
                        "correlated",
                        Some(assigned.clone()),
                    );
                    step.what = Some(expr.to_owned());
                    step.inputs = vec![assigned.clone()];
                    step.operation = Some("przypisanie w tej samej funkcji".into());
                    step.location = Some(line_col(self.text, pos));
                    self.push_step(step);
                    self.follow(&assigned, pos, depth + 1);
                }
                None => {
                    self.push(
                        format!("{expr}: no assignment found in this scope"),
                        format!("{expr} may be a function parameter or come from an outer scope; stage 1.5 does not guess."),
                        "guess",
                        None,
                    );
                }
            }
            return;
        }
        if let Some((callee, args, awaited)) = parse_call(expr) {
            let mut detail = format!(
                "{}call to {callee} with argument(s): {}",
                if awaited { "Awaited " } else { "" },
                if args.is_empty() {
                    "none".into()
                } else {
                    args.join(", ")
                }
            );
            if let Some(class) = classify_call(&callee, expr) {
                detail.push_str(&format!(". {class}."));
            }
            let mut call_step = ChainStep::new(
                format!("{expr}"),
                detail,
                "correlated",
                Some(expr.to_owned()),
            );
            call_step.what = Some(format!("wynik {callee}(...)"));
            call_step.inputs = args.clone();
            call_step.operation =
                Some(classify_call(&callee, expr).unwrap_or_else(|| format!("wywołanie {callee}")));
            self.push_step(call_step);
            // Definition of the callee's last segment, when it has a
            // real name worth searching. Known platform APIs have no
            // definition in retained scripts by construction.
            let leaf = callee.rsplit('.').next().unwrap_or(&callee);
            if [
                "getRandomValues",
                "randomUUID",
                "digest",
                "sign",
                "importKey",
            ]
            .contains(&leaf)
            {
                for arg in &args {
                    if is_identifier(arg) {
                        self.follow(arg, use_pos, depth + 1);
                    }
                }
                return;
            }
            // Single-letter minified callees are followed only when
            // exactly one function assignment to that name exists near
            // the header site; otherwise they stay honestly ambiguous.
            let (count, snippet) = if leaf.len() < 2 {
                single_letter_definition(self.text, leaf, self.header_pos)
            } else {
                definitions(self.text, leaf)
            };
            if leaf.len() < 2 && count != 1 {
                self.push(
                    format!("{leaf}(...): definition not followed"),
                    if count == 0 {
                        "Single-letter minified name: no function assignment to it near the header site in retained source.".into()
                    } else {
                        format!("Single-letter minified name: {count} function assignments to it near the header site, too many to pick one honestly.")
                    },
                    "guess",
                    None,
                );
            } else if count == 0 {
                self.push(
                    format!("{leaf}: definition not in retained scripts"),
                    "The function may live in a script this session did not retain, or under a different name.".into(),
                    "guess",
                    None,
                );
            } else if let Some(definition) = snippet {
                let prims = primitives_in(&definition.body);
                let mut step = ChainStep::new(
                    format!("{leaf} definition{}", if count > 1 { format!(" ({count} candidates, first shown)") } else { String::new() }),
                    format!(
                        "{}{} Rozwiń podkroki, żeby zobaczyć dokładnie: co wchodzi, jaka operacja jest wykonywana i co wychodzi, w kolejności z kodu.",
                        if prims.is_empty() {
                            "No known crypto/storage primitive named in the definition.".to_owned()
                        } else {
                            format!("Primitives named inside: {}.", prims.join(", "))
                        },
                        if count > 1 { " Ambiguous: more than one definition candidate exists." } else { "" }
                    ),
                    if count > 1 { "guess" } else { "correlated" },
                    Some(bounded(&definition.body, 600)),
                );
                step.what = Some(format!("wynik {leaf}(...)"));
                step.inputs = args.clone();
                step.operation = Some(format!(
                    "definicja {leaf} — operacje w środku w kolejności kodu"
                ));
                step.snippet = Some(definition.snippet.clone());
                step.location = Some(line_col(self.text, definition.pos));
                step.children = deep_steps(leaf, &definition.body);
                if let Some(kind) = encoder_kind(&definition.body) {
                    step.detail.push_str(&format!(" Kodowanie wyniku: {kind}."));
                }
                self.push_step(step);
            }
            for arg in &args {
                if is_identifier(arg) {
                    self.follow(arg, use_pos, depth + 1);
                } else if parse_call(arg).is_some() && !arg.trim_start().starts_with("new ") {
                    self.follow(arg, use_pos, depth + 1);
                }
            }
        }
    }
}

/// Related `["X-..."] = expr` header assignments near `pos`, and
/// `.debug("label", {fields})` labels near it.
fn neighbours(text: &str, pos: usize) -> (Vec<(String, String)>, Vec<String>) {
    let start = floor_boundary(text, pos.saturating_sub(3000));
    let end = floor_boundary(text, (pos + 3000).min(text.len()));
    let window = &text[start..end];
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut from = 0;
    while let Some(rel) = window[from..].find("[\"") {
        let at = from + rel + 2;
        if let Some(close) = window[at..].find("\"]") {
            let name = &window[at..at + close];
            let rest = window[at + close + 2..].trim_start();
            if name.len() >= 3
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                && rest.starts_with('=')
                && !headers
                    .iter()
                    .any(|(held, _)| held.eq_ignore_ascii_case(name))
            {
                let expr_at = start + (window.len() - rest.len()) + 1;
                let expr = expression_at(
                    text,
                    expr_at + (text[expr_at..].len() - text[expr_at..].trim_start().len()),
                );
                headers.push((name.to_owned(), expr));
            }
        }
        from = at;
        if headers.len() >= 8 {
            break;
        }
    }
    let mut labels = Vec::new();
    let mut from = 0;
    while let Some(rel) = window[from..].find(".debug(\"") {
        let at = from + rel + 8;
        if let Some(close) = window[at..].find('"') {
            let label = window[at..at + close].to_owned();
            if !labels.contains(&label) {
                labels.push(label);
            }
        }
        from = at;
    }
    (headers, labels)
}

/// Analyse one header occurrence. `offset` is the byte offset of the
/// header name in `text` from the artifact search; the name is
/// re-located near it so a stale offset cannot mislead the walk.
pub fn analyze(text: &str, header: &str, offset: usize) -> Option<Chain> {
    let near = floor_boundary(text, offset.saturating_sub(64));
    let pos = find_ci(text, header, near)
        .filter(|p| p.abs_diff(offset) <= 4096)
        .or_else(|| find_ci(text, header, 0))?;
    // Expression assigned to the header: after `"]`, `":` or `" =`.
    let after = &text[pos + header.len()..];
    let rest = after.trim_start_matches(['"', '\'', '`', ']', ' ', '\t']);
    if !rest.starts_with(['=', ':']) || rest.starts_with("==") {
        return None;
    }
    let expr_at = text.len() - rest.len() + 1;
    let expr = expression_at(
        text,
        expr_at + (text[expr_at..].len() - text[expr_at..].trim_start().len()),
    );
    if expr.is_empty() {
        return None;
    }
    let (related_headers, debug_labels) = neighbours(text, pos);
    let mut walker = Walker {
        text,
        steps: Vec::new(),
        visited: Vec::new(),
        scopes: scopes_enclosing(text, pos),
        header_pos: pos,
    };
    let mut header_step = ChainStep::new(
        format!("{header} = {expr}"),
        "Header assignment read from the retained script. Correlated: this proves the code exists, not that this line ran for this request.".into(),
        "correlated",
        Some(expr.clone()),
    );
    header_step.what = Some(header.to_owned());
    header_step.inputs = vec![expr.clone()];
    header_step.operation = Some("ustawienie headera w obiekcie requestu".into());
    header_step.location = Some(line_col(text, pos));
    walker.push_step(header_step);
    walker.follow(&expr, pos, 0);
    // Secret/identifier helpers named in the same block are evidence
    // even when they are not arguments of the hash call.
    let start = floor_boundary(text, pos.saturating_sub(WINDOW));
    let block = &text[start..pos];
    for helper in ["getSecret", "createSecret", "getUuid", "getUUID"] {
        if block.contains(helper) && !walker.steps.iter().any(|s| s.title.contains(helper)) {
            let (count, definition) = definitions(text, helper);
            let prims = definition
                .as_ref()
                .map(|d| primitives_in(&d.body))
                .unwrap_or_default();
            let mut step = ChainStep::new(
                format!("{helper} used in the same block"),
                format!(
                    "{}{} Rozwiń podkroki: skąd wartość jest czytana albo jak jest tworzona i gdzie zapisywana (bez pokazywania samej wartości sekretu).",
                    classify_call(helper, helper).unwrap_or_default(),
                    if prims.is_empty() {
                        if count == 0 {
                            "; definition not in retained scripts.".into()
                        } else {
                            ".".into()
                        }
                    } else {
                        format!("; its definition names: {}.", prims.join(", "))
                    }
                ),
                "correlated",
                definition.as_ref().map(|d| bounded(&d.body, 600)),
            );
            step.what = Some(helper.to_owned());
            step.operation = Some(format!("cykl życia wartości: {helper}"));
            if let Some(definition) = definition {
                step.snippet = Some(definition.snippet.clone());
                step.location = Some(line_col(text, definition.pos));
                step.children = deep_steps(helper, &definition.body);
            }
            walker.push_step(step);
        }
    }
    // Encoder behind a related header (e.g. X-R-KEY = e(n)): show
    // exactly how the random bytes become the header text.
    for (name, expr) in &related_headers {
        if let Some((callee, args, _)) = parse_call(expr) {
            let leaf = callee.rsplit('.').next().unwrap_or(&callee).to_owned();
            let (count, definition) = if leaf.len() < 2 {
                single_letter_definition(text, &leaf, pos)
            } else {
                definitions(text, &leaf)
            };
            if let Some(definition) = definition {
                let kind = encoder_kind(&definition.body);
                let mut step = ChainStep::new(
                    format!("{name} encoder: {expr}"),
                    format!(
                        "Jak {} powstaje z {}: {}{}",
                        name,
                        args.join(", "),
                        kind.map(|k| format!("kodowanie {k}.")).unwrap_or_else(|| {
                            "definicja poniżej, kodowania nie rozpoznano jednoznacznie.".into()
                        }),
                        if count > 1 {
                            " Kilku kandydatów definicji, pokazany pierwszy."
                        } else {
                            ""
                        }
                    ),
                    if count > 1 { "guess" } else { "correlated" },
                    Some(bounded(&definition.body, 600)),
                );
                step.what = Some(name.clone());
                step.inputs = args;
                step.operation = kind.map(|k| format!("kodowanie: {k}"));
                step.snippet = Some(definition.snippet.clone());
                step.location = Some(line_col(text, definition.pos));
                step.children = deep_steps(&leaf, &definition.body);
                walker.push_step(step);
            }
        }
    }
    if !related_headers.is_empty() {
        walker.push(
            "Headers set in the same block".into(),
            related_headers
                .iter()
                .map(|(n, e)| format!("{n} = {e}"))
                .collect::<Vec<_>>()
                .join("; "),
            "correlated",
            None,
        );
    }
    if !debug_labels.is_empty() {
        walker.push(
            "Debug label in the same block".into(),
            debug_labels.join("; "),
            "correlated",
            None,
        );
    }
    let chain_titles: Vec<String> = walker
        .steps
        .iter()
        .take(6)
        .map(|s| s.title.clone())
        .collect();
    let summary = format!("Automatic source chain: {}", chain_titles.join(" <- "));
    Some(Chain {
        summary,
        steps: walker.steps,
        related_headers,
        debug_labels,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SNIPPET: &str = "var r={getUuid(){return localStorage.getItem('account-uuid')},getSecret(){return localStorage.getItem('hmac-secret')},async createSecret(){const s=crypto.randomUUID();const k=await crypto.subtle.importKey('raw',new TextEncoder().encode(s),{name:'PBKDF2'},false,['deriveBits']);const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:new TextEncoder().encode('salt'),iterations:1000,hash:'SHA-256'},k,256);localStorage.setItem('hmac-secret',s)},async createHash(c,n){const key=await crypto.subtle.importKey('raw',new TextEncoder().encode(this.getSecret()),{name:'HMAC',hash:'SHA-256'},false,['sign']);const data=new TextEncoder().encode(c);const sig=await crypto.subtle.sign('HMAC',key,data);return [...new Uint8Array(sig)].map(b=>b.toString(16).padStart(2,'0')).join('')}},e=n=>btoa(String.fromCharCode(...n)),t=o=>o.method+'\\n'+o.url+'\\n'+JSON.stringify(o.body);const a=async o=>{(!r.getUuid()||!r.getSecret())&&await r.createSecret();const i=o.headers||{},n=window.crypto.getRandomValues(new Uint8Array(16)),c=t(o),d=await r.createHash(c,n);i[\"X-ACCOUNT-ID\"]=r.getUuid(),i[\"X-R-KEY\"]=e(n),i[\"X-R-HASH\"]=d,o.headers=i,l.debug(\"frontApiRequestTransformer.createHmacHeaders\",{requestToEncrypt:c,secret:r.getSecret(),hash:d})};";

    #[test]
    fn follows_hash_chain_automatically() {
        let offset = SNIPPET.find("X-R-HASH").unwrap();
        let chain = analyze(SNIPPET, "X-R-HASH", offset).expect("chain");
        let titles: Vec<&str> = chain.steps.iter().map(|s| s.title.as_str()).collect();
        assert!(
            titles.iter().any(|t| t.contains("X-R-HASH = d")),
            "{titles:?}"
        );
        assert!(
            titles
                .iter()
                .any(|t| t.contains("d = await r.createHash(c,n)")),
            "{titles:?}"
        );
        assert!(titles.iter().any(|t| t.contains("c = t(o)")), "{titles:?}");
        assert!(
            titles
                .iter()
                .any(|t| t.contains("n = window.crypto.getRandomValues")),
            "{titles:?}"
        );
        let details: Vec<&str> = chain.steps.iter().map(|s| s.detail.as_str()).collect();
        assert!(
            details.iter().any(|d| d.contains("16 random bytes")),
            "{details:?}"
        );
        assert!(
            details.iter().any(|d| d.contains("WebCrypto sign")),
            "{details:?}"
        );
        assert!(chain.related_headers.iter().any(|(n, _)| n == "X-R-KEY"));
        assert!(chain
            .related_headers
            .iter()
            .any(|(n, _)| n == "X-ACCOUNT-ID"));
        assert!(chain
            .debug_labels
            .iter()
            .any(|l| l.contains("createHmacHeaders")));
        assert!(chain.summary.contains("createHash"));
    }

    #[test]
    fn ambiguous_single_letter_definition_is_honest() {
        // A second function assignment to `t` near the header site
        // makes the single-letter callee honestly ambiguous.
        let text = format!("var t=q=>q;{SNIPPET}");
        let offset = text.find("X-R-HASH").unwrap();
        let chain = analyze(&text, "X-R-HASH", offset).expect("chain");
        assert!(chain
            .steps
            .iter()
            .any(|s| s.detail.contains("Single-letter")));
    }

    #[test]
    fn unique_single_letter_definition_is_followed() {
        let offset = SNIPPET.find("X-R-HASH").unwrap();
        let chain = analyze(SNIPPET, "X-R-HASH", offset).expect("chain");
        assert!(
            chain.steps.iter().any(|s| s.title == "t definition"),
            "{:?}",
            chain.steps.iter().map(|s| &s.title).collect::<Vec<_>>()
        );
    }

    #[test]
    fn request_parameter_is_not_resolved_in_unrelated_scope() {
        // Damian's session: `o` is the transformer parameter, but an
        // unrelated function nearby assigns `o` from getUser. The
        // chain must stop at the parameter, never reach getUser.
        let text = format!(
            "async function load(a){{const o=await this.userRepository.getUser(a);return o}}{SNIPPET}"
        );
        let offset = text.find("X-R-HASH").unwrap();
        let chain = analyze(&text, "X-R-HASH", offset).expect("chain");
        let titles: Vec<&str> = chain.steps.iter().map(|s| s.title.as_str()).collect();
        assert!(
            titles.iter().any(|t| *t == "o (function parameter)"),
            "{titles:?}"
        );
        assert!(
            !chain
                .steps
                .iter()
                .any(|s| s.title.contains("getUser") || s.detail.contains("getUser")),
            "{titles:?}"
        );
        assert!(
            titles
                .iter()
                .any(|t| t.contains("d = await r.createHash(c,n)")),
            "{titles:?}"
        );
    }

    #[test]
    fn deep_steps_show_what_from_what_and_how() {
        let offset = SNIPPET.find("X-R-HASH").unwrap();
        let chain = analyze(SNIPPET, "X-R-HASH", offset).expect("chain");
        let dump = format!("{:#?}", chain.steps);
        // createHash body expanded in source order.
        let create = chain
            .steps
            .iter()
            .find(|s| s.title.starts_with("createHash definition"))
            .expect("createHash definition");
        assert!(
            create
                .snippet
                .as_deref()
                .is_some_and(|s| s.contains("importKey")),
            "{dump}"
        );
        assert!(create.location.is_some());
        let ops: Vec<&str> = create
            .children
            .iter()
            .filter_map(|c| c.operation.as_deref())
            .collect();
        let pos = |needle: &str| {
            ops.iter()
                .position(|o| o.contains(needle))
                .unwrap_or_else(|| panic!("{needle} in {ops:?}"))
        };
        assert!(
            pos("importKey") < pos("TextEncoder.encode") || pos("TextEncoder.encode") < pos("sign")
        );
        assert!(pos("sign") < pos("toString(16)"), "{ops:?}");
        assert!(create
            .children
            .iter()
            .any(|c| c.what.as_deref() == Some("key")));
        assert!(create.children.iter().any(|c| c.title.contains("return")));
        // t(o) fields and concatenation.
        let tdef = chain
            .steps
            .iter()
            .find(|s| s.title == "t definition")
            .expect("t definition");
        assert!(
            tdef.children
                .iter()
                .any(|c| c.inputs.iter().any(|i| i == "method")
                    && c.inputs.iter().any(|i| i == "url")
                    && c.inputs.iter().any(|i| i == "body")),
            "{dump}"
        );
        assert!(tdef.children.iter().any(|c| c
            .operation
            .as_deref()
            .is_some_and(|o| o.contains("JSON.stringify"))));
        // Secret lifecycle with storage key, encoder base64.
        assert!(dump.contains("hmac-secret"), "{dump}");
        assert!(dump.contains("deriveBits"), "{dump}");
        assert!(
            chain
                .steps
                .iter()
                .any(|s| s.title.contains("X-R-KEY encoder") && s.detail.contains("base64")),
            "{dump}"
        );
        // No secret value leakage: planted literal is redacted.
        let planted = format!("var fallbackSecret='supersecretvalue123456789';{SNIPPET}");
        let offset = planted.find("X-R-HASH").unwrap();
        let chain2 = analyze(&planted, "X-R-HASH", offset).expect("chain2");
        assert!(!format!("{:#?}", chain2.steps).contains("supersecretvalue123456789"));
    }
}
