//! Stage 1.5: automatic source-following for Trace value. Given the
//! retained script text and where a header name occurs in it, this walks
//! the assignment chain backwards in the same scope: header assignment,
//! the variable on its right-hand side, that variable's assignment, the
//! call that produced it, and each argument variable in turn. It is a
//! lexical reading of retained source, bounded and honest: text found in
//! the script is labelled as read from source, ambiguous minified
//! definitions are reported as ambiguous, and nothing here proves the
//! line ran for this request (that needs stage 2 instrumentation).

pub struct ChainStep {
    pub title: String,
    pub detail: String,
    pub confidence: &'static str,
    pub expression: Option<String>,
}

pub struct Chain {
    pub summary: String,
    pub steps: Vec<ChainStep>,
    pub related_headers: Vec<(String, String)>,
    pub debug_labels: Vec<String>,
}

const MAX_DEPTH: usize = 6;
const MAX_STEPS: usize = 24;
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
fn single_letter_definition(text: &str, name: &str, near: usize) -> (usize, Option<String>) {
    let start = floor_boundary(text, near.saturating_sub(WINDOW));
    let end = floor_boundary(text, (near + WINDOW).min(text.len()));
    let window = &text[start..end];
    let mut count = 0;
    let mut first: Option<String> = None;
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
                    let snippet_end = floor_boundary(text, (start + at + 700).min(text.len()));
                    first = Some(text[start + at..snippet_end].trim().to_owned());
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
fn definitions(text: &str, name: &str) -> (usize, Option<String>) {
    if name.len() < 2 {
        // Single-letter minified names are defined everywhere; searching
        // them would only produce confident-looking noise.
        return (usize::MAX, None);
    }
    let mut count = 0;
    let mut first: Option<String> = None;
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
                let end = floor_boundary(text, (at + 700).min(text.len()));
                first = Some(text[at..end].trim().to_owned());
            }
        }
        from = at + name.len();
        if count > 8 {
            break;
        }
    }
    (count, first)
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
        if self.steps.len() < MAX_STEPS {
            self.steps.push(ChainStep {
                title,
                detail,
                confidence,
                expression,
            });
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
                    self.push(
                        format!("{expr} = {assigned}"),
                        format!("Assignment of {expr} in the same scope, read from the retained script before the header is set."),
                        "correlated",
                        Some(assigned.clone()),
                    );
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
            self.push(
                format!("{expr}"),
                detail,
                "correlated",
                Some(expr.to_owned()),
            );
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
            } else if let Some(snippet) = snippet {
                let prims = primitives_in(&snippet);
                self.push(
                    format!("{leaf} definition{}", if count > 1 { format!(" ({count} candidates, first shown)") } else { String::new() }),
                    format!(
                        "{}{}",
                        if prims.is_empty() {
                            "No known crypto/storage primitive named in the first part of the definition.".to_owned()
                        } else {
                            format!("Primitives named inside: {}.", prims.join(", "))
                        },
                        if count > 1 { " Ambiguous: more than one definition candidate exists." } else { "" }
                    ),
                    if count > 1 { "guess" } else { "correlated" },
                    Some(snippet.chars().take(400).collect()),
                );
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
    walker.push(
        format!("{header} = {expr}"),
        "Header assignment read from the retained script. Correlated: this proves the code exists, not that this line ran for this request.".into(),
        "correlated",
        Some(expr.clone()),
    );
    walker.follow(&expr, pos, 0);
    // Secret/identifier helpers named in the same block are evidence
    // even when they are not arguments of the hash call.
    let start = floor_boundary(text, pos.saturating_sub(WINDOW));
    let block = &text[start..pos];
    for helper in ["getSecret", "createSecret", "getUuid", "getUUID"] {
        if block.contains(helper) && !walker.steps.iter().any(|s| s.title.contains(helper)) {
            let (count, snippet) = definitions(text, helper);
            let prims = snippet.as_deref().map(primitives_in).unwrap_or_default();
            walker.push(
                format!("{helper} used in the same block"),
                format!(
                    "{}{}",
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
                snippet.map(|s| s.chars().take(400).collect()),
            );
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

    const SNIPPET: &str = "var r={getUuid(){return localStorage.getItem('u')},getSecret(){return localStorage.getItem('s')},async createSecret(){localStorage.setItem('s','x')},async createHash(c,n){const k=await crypto.subtle.importKey('raw',new TextEncoder().encode(this.getSecret()),{name:'HMAC',hash:'SHA-256'},false,['sign']);return hex(await crypto.subtle.sign('HMAC',k,new TextEncoder().encode(c)))}},e=n=>btoa(String.fromCharCode(...n)),t=o=>o.method+o.url;const a=async o=>{(!r.getUuid()||!r.getSecret())&&await r.createSecret();const i=o.headers||{},n=window.crypto.getRandomValues(new Uint8Array(16)),c=t(o),d=await r.createHash(c,n);i[\"X-ACCOUNT-ID\"]=r.getUuid(),i[\"X-R-KEY\"]=e(n),i[\"X-R-HASH\"]=d,o.headers=i,l.debug(\"frontApiRequestTransformer.createHmacHeaders\",{requestToEncrypt:c,secret:r.getSecret(),hash:d})};";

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
}
