//! Automatic and targeted runtime capture: borrow the ready live binding
//! briefly, arm the tool's own hook for observed origins (document-start
//! top+child), evaluate it into documents already open, and drain its
//! events into the runtime store. No user hook, no breakpoints. Without
//! --runtime-capture nothing is injected until Traffic arms a target.

use super::{Inner, live::LiveBridge};
use crate::runtime_capture;
use serde_json::{Value, json};
use std::{collections::BTreeSet, sync::Arc, time::Duration};

#[derive(Default)]
pub(super) struct RuntimeLoopState {
    armed_origins: BTreeSet<String>,
    injected_targets: BTreeSet<u64>,
    cursor: u64,
    started: bool,
}

fn hook_source(sensitive: bool) -> String {
    format!(
        "const __rebSensitive={};\n{}",
        if sensitive { "true" } else { "false" },
        runtime_capture::HOOK_SOURCE
    )
}

fn evaluate_source(sensitive: bool) -> String {
    format!(
        "(function(){{const report=undefined;\n{}\nreturn 'reb-runtime-hook';}})()",
        hook_source(sensitive)
    )
}

const DRAIN_SOURCE: &str = "(function(){var q=window.__rebRuntimeQueueV1;if(!q||!q.length)return '[]';var out=q.splice(0,q.length);return JSON.stringify(out.map(function(x){try{return JSON.parse(x)}catch(e){return x}}));})()";

impl Inner {
    pub(super) fn start_runtime_loop(self: &Arc<Self>) {
        let Some(store) = self.runtime_store() else {
            return;
        };
        {
            let mut state = self.runtime_loop.lock().unwrap();
            if state.started {
                return;
            }
            state.started = true;
        }
        let inner = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(700)).await;
                inner.runtime_cycle(&store).await;
            }
        });
    }

    async fn runtime_cycle(&self, store: &runtime_capture::Store) {
        let automatic = self.runtime_automatic;
        let target = store.target();
        if !automatic && target.is_none() {
            return;
        }
        // Borrow the ready binding; a connected Console keeps it.
        let mut session = {
            let mut live = self.live.lock().await;
            match std::mem::replace(&mut *live, LiveBridge::Connected) {
                LiveBridge::Ready(session) => *session,
                other => {
                    let name = other.name();
                    *live = other;
                    if name == "absent" || name == "lost" {
                        store.set_state(json!({
                            "hook_active": false,
                            "message": "Runtime hook nieaktywny: binding Console niedostępny (helper reb-console albo document-start). Uruchom sesję z --native-console --runtime-capture; jeśli dalej niedostępny, wklej początkowy output sesji i log backendu."
                        }));
                    }
                    return;
                }
            }
        };
        let result = self
            .runtime_cycle_session(store, &mut session, automatic, target.as_ref())
            .await;
        if let Err(message) = result {
            store.set_state(json!({"hook_active": false, "message": message}));
        }
        // Hand the binding back unless it ended under us.
        let mut live = self.live.lock().await;
        if matches!(*live, LiveBridge::Connected) {
            if session.ended().is_some() {
                self.lose(&mut live, Some(session), super::live::LOST_EXCHANGE)
                    .await;
            } else {
                *live = LiveBridge::Ready(Box::new(session));
            }
        } else {
            session.stop().await;
        }
    }

    async fn runtime_cycle_session(
        &self,
        store: &runtime_capture::Store,
        session: &mut super::session::Session,
        automatic: bool,
        target: Option<&Value>,
    ) -> Result<(), String> {
        let listing = session
            .list_live()
            .await
            .map_err(|error| format!("Runtime hook: listing failed: {}", error.message))?;
        let targets = listing["targets"].as_array().cloned().unwrap_or_default();
        // The armed target names the *request* origin (often an API
        // origin), while documents live on the page origin that ran the
        // script producing the value. Matching documents against the
        // request origin therefore injected nothing whenever the two
        // differed, yet the status still claimed the hook was armed.
        // Arming a target is the operator's explicit consent, so a
        // targeted arm hooks every open http(s) document, like the
        // automatic mode, and correlation prioritises the target.
        let target_origin = target.and_then(|t| t["origin"].as_str().map(str::to_owned));
        let wanted = |_origin: &str| automatic || target.is_some();
        let mut seen_origins: Vec<String> = Vec::new();
        let mut evaluate_errors: Vec<String> = Vec::new();
        let sensitive = store.sensitive;
        let mut armed_now: Vec<String> = Vec::new();
        let mut injected_now = 0usize;
        for entry in &targets {
            let Some(origin) = entry["origin"].as_str() else {
                continue;
            };
            if !origin.starts_with("http://") && !origin.starts_with("https://") {
                continue;
            }
            if !seen_origins.iter().any(|held| held == origin) {
                seen_origins.push(origin.to_owned());
            }
            if !wanted(origin) {
                continue;
            }
            // Arm document-start top+child once per origin.
            let needs_arm = !self
                .runtime_loop
                .lock()
                .unwrap()
                .armed_origins
                .contains(origin);
            if needs_arm && session.document_start && self.live_document_start_permitted {
                let scripts = ["top", "child"]
                    .iter()
                    .map(|frame| {
                        json!({"origin": origin, "frame": frame,
                               "source": hook_source(sensitive)})
                    })
                    .collect::<Vec<_>>();
                let command = json!({"operation": "add", "scripts": scripts});
                session.document_start_armed = true;
                match session
                    .exchange(4, 0, &serde_json::to_string(&command).unwrap())
                    .await
                {
                    Ok(answer) if answer["document_start"]["status"] == "ok" => {
                        self.runtime_loop
                            .lock()
                            .unwrap()
                            .armed_origins
                            .insert(origin.to_owned());
                        armed_now.push(origin.to_owned());
                    }
                    // A refused document-start arm must not block the
                    // evaluate injection into the open document.
                    Ok(answer) => evaluate_errors.push(format!(
                        "document-start {origin}: {}",
                        answer["document_start"]["text"]
                            .as_str()
                            .unwrap_or("refused")
                    )),
                    Err(error) => evaluate_errors
                        .push(format!("document-start {origin}: {}", error.message)),
                }
            }
            // Evaluate into the already-open document once per document id.
            if let Some(id) = entry["id"].as_str().and_then(|id| id.parse::<u64>().ok()) {
                let needs_inject = !self
                    .runtime_loop
                    .lock()
                    .unwrap()
                    .injected_targets
                    .contains(&id);
                if needs_inject {
                    let command = json!({"operation": "evaluate",
                        "source": evaluate_source(sensitive)});
                    // Count an injection only when the page confirms the
                    // hook ran; a transport-level Ok can still carry a
                    // refused or failed evaluate.
                    match session
                        .exchange(3, id, &serde_json::to_string(&command).unwrap())
                        .await
                    {
                        Ok(answer)
                            if answer["runtime"]["status"] == "ok"
                                && answer["runtime"]["value"]["text"]
                                    .as_str()
                                    .is_some_and(|text| text.contains("reb-runtime-hook")) =>
                        {
                            self.runtime_loop
                                .lock()
                                .unwrap()
                                .injected_targets
                                .insert(id);
                            injected_now += 1;
                        }
                        Ok(answer) => evaluate_errors.push(format!(
                            "{origin}: {}",
                            answer["runtime"]["value"]["text"]
                                .as_str()
                                .or_else(|| answer["text"].as_str())
                                .unwrap_or("evaluate refused")
                        )),
                        Err(error) => {
                            evaluate_errors.push(format!("{origin}: {}", error.message))
                        }
                    }
                }
                // Drain the evaluate queue of injected documents only.
                if !self
                    .runtime_loop
                    .lock()
                    .unwrap()
                    .injected_targets
                    .contains(&id)
                {
                    continue;
                }
                let command = json!({"operation": "evaluate", "source": DRAIN_SOURCE});
                if let Ok(answer) = session
                    .exchange(3, id, &serde_json::to_string(&command).unwrap())
                    .await
                    && let Some(text) = answer["runtime"]["value"]["text"].as_str()
                {
                    store.ingest_text(text);
                    if let Ok(unquoted) = serde_json::from_str::<String>(text) {
                        store.ingest_text(&unquoted);
                    }
                }
            }
        }
        // Drain document-start report records.
        if session.document_start {
            let cursor = self.runtime_loop.lock().unwrap().cursor;
            let command = json!({"operation": "state", "after": cursor.to_string()});
            if let Ok(answer) = session
                .exchange(4, 0, &serde_json::to_string(&command).unwrap())
                .await
            {
                let output = &answer["document_start"]["output"];
                if let Some(records) = output["records"].as_array() {
                    for record in records {
                        if record["record"] == "report"
                            && let Some(text) = record["text"].as_str()
                        {
                            store.ingest_text(text);
                        }
                        if let Some(sequence) = record["sequence"]
                            .as_str()
                            .and_then(|s| s.parse::<u64>().ok())
                        {
                            let mut state = self.runtime_loop.lock().unwrap();
                            state.cursor = state.cursor.max(sequence);
                        }
                    }
                }
                if let Some(next) = output["next_sequence"]
                    .as_str()
                    .and_then(|s| s.parse::<u64>().ok())
                {
                    let mut state = self.runtime_loop.lock().unwrap();
                    state.cursor = state.cursor.max(next.saturating_sub(1));
                }
            }
        }
        let (armed, injected) = {
            let state = self.runtime_loop.lock().unwrap();
            (
                state.armed_origins.iter().cloned().collect::<Vec<_>>(),
                state.injected_targets.len(),
            )
        };
        let _ = (armed_now, injected_now);
        let active = !armed.is_empty() || injected > 0;
        let message = if active && automatic {
            "Runtime hook aktywny dla zaobserwowanych originów (document-start + wstrzyknięcie do otwartych dokumentów). Pierwszy request przed wstrzyknięciem mógł umknąć; powtórz akcję.".to_owned()
        } else if active {
            format!(
                "Hook aktywny: wstrzyknięty do {injected} dokumentu(ów), document-start dla {} originu(ów); powtórz akcję/request, a Trace value pokaże runtime przepływ.",
                armed.len()
            )
        } else if seen_origins.is_empty() {
            "Hook uzbrojony, ale nieaktywny: binding nie widzi żadnego otwartego dokumentu http(s). Otwórz testowaną stronę w Brave sesji i powtórz akcję.".to_owned()
        } else if !evaluate_errors.is_empty() {
            format!(
                "Hook uzbrojony, ale nieaktywny: wstrzyknięcie evaluate nie powiodło się ({}) i document-start nie jest uzbrojony (obsługiwany: {}, dozwolony: {}). Powtórz akcję po przeładowaniu strony; jeśli dalej nieaktywny, wklej początkowy output sesji.",
                evaluate_errors.join("; "),
                session.document_start,
                self.live_document_start_permitted
            )
        } else {
            format!(
                "Hook uzbrojony, ale jeszcze nieaktywny: widziane originy dokumentów: {}; origin requestu celu: {}. Powtórz akcję/request.",
                seen_origins.join(", "),
                target_origin.as_deref().unwrap_or("brak")
            )
        };
        store.set_state(json!({
            "hook_active": active,
            "armed_origins": armed,
            "injected_documents": injected,
            "seen_origins": seen_origins,
            "target_origin": target_origin,
            "message": message,
        }));
        Ok(())
    }
}
