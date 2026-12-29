//! Filtered, cursor-paged reads of the artifact manifest, with the same
//! scanner and cursor rules as filtered event reads. Records are validated
//! exactly as `/api/artifacts` validates them and keep only public fields.
use crate::{
    app::Query,
    artifact_lookup,
    error::{Error, Result},
    event_query::{self, Cursor, Page},
    evidence::{self, ARTIFACT_KINDS},
};
use serde_json::{Map, Value, json};
use std::{collections::HashSet, path::Path};

/// The longest manifest record: its URL, at most url::kMaxURLChars (2 MiB,
/// include/reb/artifact.hpp kMaxArtifactUrlBytes), and its MIME type, at most
/// 255 bytes, each byte JSON-escaped to at most six, and the other fields.
pub const MANIFEST_RECORD_BYTES: usize = 6 * (2 * 1024 * 1024 + 255) + 1024;
const ID_FIELDS: [&str; 5] = [
    "artifact_id",
    "session_id",
    "navigation_id",
    "frame_id",
    "execution_context_id",
];
pub const ARTIFACT_QUERY_KEYS: [&str; 10] = [
    "kind",
    "artifact_id",
    "session_id",
    "navigation_id",
    "frame_id",
    "execution_context_id",
    "sha256",
    "host",
    "after",
    "before",
];

#[derive(Default)]
pub struct ArtifactFilter {
    kinds: Vec<String>,
    ids: Vec<(&'static str, u64)>,
    sha256: Option<String>,
    host: Option<String>,
}
impl ArtifactFilter {
    pub fn parse(q: &Query) -> Result<Self> {
        let mut filter = Self::default();
        if let Some(text) = q.one("kind")? {
            filter.kinds = event_query::names(text, "kind")?;
            if !(filter.kinds.iter()).all(|kind| ARTIFACT_KINDS.contains(&kind.as_str())) {
                return Err(event_query::no_such("kind", ARTIFACT_KINDS));
            }
        }
        for field in ID_FIELDS {
            if q.one(field)?.is_some() {
                filter.ids.push((field, q.number(field, None, 64, false)?));
            }
        }
        if let Some(text) = q.one("sha256")? {
            if text.len() != 64
                || !text
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            {
                return Err(Error::bad(
                    "sha256 must be 64 lowercase hexadecimal characters",
                ));
            }
            filter.sha256 = Some(text.to_owned());
        }
        if let Some(text) = q.one("host")? {
            let host = text.to_ascii_lowercase();
            if host.is_empty()
                || host.len() > 253
                || !host
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b".-:[]_".contains(&byte))
            {
                return Err(Error::bad(
                    "host must be a URL host name such as example.com",
                ));
            }
            filter.host = Some(host);
        }
        Ok(filter)
    }
    pub(crate) fn matches(&self, artifact: &Value) -> bool {
        let host = || {
            artifact["url"]
                .as_str()
                .and_then(|url| url::Url::parse(url).ok())
                .and_then(|url| url.host_str().map(str::to_ascii_lowercase))
        };
        (self.kinds.is_empty()
            || artifact["kind"]
                .as_str()
                .is_some_and(|kind| self.kinds.iter().any(|k| k == kind)))
            && self.ids.iter().all(|(field, value)| {
                artifact[*field]
                    .as_str()
                    .and_then(|text| text.parse::<u64>().ok())
                    == Some(*value)
            })
            && self
                .sha256
                .as_ref()
                .is_none_or(|digest| artifact["sha256"] == digest.as_str())
            && self
                .host
                .as_ref()
                .is_none_or(|expected| host().as_deref() == Some(expected.as_str()))
    }
    /// The artifact IDs the filter names, if any.
    pub fn artifact_ids(&self) -> Vec<String> {
        self.ids
            .iter()
            .filter(|(field, _)| *field == "artifact_id")
            .map(|(_, value)| value.to_string())
            .collect()
    }
    pub fn echo(&self) -> Value {
        let mut object = Map::new();
        if !self.kinds.is_empty() {
            object.insert("kind".into(), json!(self.kinds));
        }
        for (field, value) in &self.ids {
            object.insert((*field).into(), json!(value.to_string()));
        }
        if let Some(digest) = &self.sha256 {
            object.insert("sha256".into(), json!(digest));
        }
        if let Some(host) = &self.host {
            object.insert("host".into(), json!(host));
        }
        Value::Object(object)
    }
}

/// Parses, validates and publicly projects one manifest record. A line that is
/// no record, or one that repeats an artifact ID inside the scanned scope, is
/// counted and left out, so it hides nothing else.
pub fn visitor<'a>(
    seen: &'a mut HashSet<String>,
    left_out: &'a mut u64,
    mut select: impl FnMut(&Value) -> bool + 'a,
) -> impl FnMut(&[u8]) -> Result<Option<Value>> + 'a {
    move |line| {
        let artifact = (line.len() <= MANIFEST_RECORD_BYTES)
            .then(|| serde_json::from_slice::<Value>(line).ok())
            .flatten()
            .and_then(|mut artifact| {
                evidence::validate_artifact(&mut artifact).ok()?;
                seen.insert(artifact["artifact_id"].as_str()?.to_owned())
                    .then_some(artifact)
            });
        let Some(artifact) = artifact else {
            *left_out += 1;
            return Ok(None);
        };
        let artifact = evidence::public_artifact(&artifact);
        Ok(select(&artifact).then_some(artifact))
    }
}

/// One page, and how many of its lines were left out.
pub fn read(
    root: &Path,
    filter: &ArtifactFilter,
    cursor: Cursor,
    limit: usize,
) -> Result<(Page, u64)> {
    // A read that names artifact IDs is answered from the index (with
    // its manifest-scan fallback), not by scanning pages of the
    // manifest from byte 0: the UI's payload lookup asks after=0 with
    // limit=1, and a manifest whose earlier records carry long URLs
    // can spend its whole scan budget before the named record, which
    // then reads as "acknowledgment is pending" for a body the
    // manifest already holds.
    let named = filter.artifact_ids();
    if !named.is_empty() {
        let store_end = std::fs::metadata(root.join("manifest.jsonl"))
            .map_or(0, |metadata| metadata.len());
        if let Cursor::After(from) = cursor
            && from > 0
        {
            // The named records were the whole answer of the first
            // page; a later cursor has nothing after them.
            return Ok((
                Page {
                    records: Vec::new(),
                    scan_start: from,
                    scan_end: from.max(store_end),
                    store_end,
                    limited: false,
                    exhausted: false,
                },
                0,
            ));
        }
        let ids: Vec<&str> = named.iter().map(String::as_str).collect();
        let found = artifact_lookup::find_many(
            root,
            &ids,
            std::time::Instant::now() + artifact_lookup::LOOKUP_DEADLINE,
        )?;
        let mut records: Vec<Value> = named
            .iter()
            .filter_map(|id| found.get(id))
            .map(evidence::public_artifact)
            .filter(|artifact| filter.matches(artifact))
            .collect();
        let limited = records.len() > limit;
        records.truncate(limit);
        return Ok((
            Page {
                records,
                scan_start: 0,
                scan_end: store_end,
                store_end,
                limited,
                exhausted: false,
            },
            0,
        ));
    }
    let mut seen = HashSet::new();
    let mut left_out = 0;
    let page = event_query::read_page(
        &root.join("manifest.jsonl"),
        cursor,
        limit,
        event_query::SCAN_BYTES,
        MANIFEST_RECORD_BYTES,
        visitor(&mut seen, &mut left_out, |artifact| {
            filter.matches(artifact)
        }),
    )?;
    Ok((page, left_out))
}

pub fn query_document(
    page: &Page,
    left_out: u64,
    filter: &ArtifactFilter,
    cursor: Cursor,
    limit: usize,
) -> Value {
    let direction = if matches!(cursor, Cursor::After(_)) {
        "forward"
    } else {
        "backward"
    };
    let mut query = page.paging(direction, limit);
    query["filters"] = filter.echo();
    query["scope"] = json!(page.scope());
    query["scan_start"] = json!(page.scan_start.to_string());
    query["scan_end"] = json!(page.scan_end.to_string());
    query["malformed_lines"] = json!(left_out);
    query
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;

    /// The UI's payload lookup (after=0, limit=1, artifact_id and
    /// session_id) is answered by ID, so earlier records with long
    /// URLs cannot spend a scan budget before the named record and
    /// leave a retained body reading as acknowledgment pending.
    #[test]
    fn a_named_read_finds_its_record_past_long_earlier_records() {
        let root = tempfile::tempdir().unwrap();
        let line = |id: u64, url: String| {
            let hash = "a".repeat(64);
            let value = json!({"protocol_version":1,"artifact_id":id.to_string(),
                "session_id":"1","navigation_id":"1","frame_id":"1",
                "parent_artifact_id":"0","creator_event_id":"1",
                "execution_context_id":"0","capture_origin":"network_request",
                "kind":"request_body","url":url,"mime_type":"application/json",
                "byte_size":1,"sha256":hash,"sensitive":true,
                "content_path":format!("blobs/{hash}.bin")});
            format!("{value}\n")
        };
        let long = format!("https://synthetic.invalid/{}", "a".repeat(1024 * 1024));
        let mut manifest = String::new();
        for id in 1..=8u64 {
            manifest.push_str(&line(id, long.clone()));
        }
        manifest.push_str(&line(716, "https://synthetic.invalid/login".into()));
        fs::write(root.path().join("manifest.jsonl"), manifest).unwrap();
        let filter = ArtifactFilter {
            ids: vec![("artifact_id", 716), ("session_id", 1)],
            ..ArtifactFilter::default()
        };
        let (page, left_out) =
            read(root.path(), &filter, event_query::Cursor::After(0), 1).unwrap();
        assert_eq!(left_out, 0);
        assert!(!page.exhausted);
        assert_eq!(page.records.len(), 1);
        assert_eq!(page.records[0]["artifact_id"], "716");
    }
}
