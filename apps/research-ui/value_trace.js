// Trace value (stage 1): a "Trace value" button beside each header line
// asks the backend for a step-by-step timeline of what retained evidence
// proves, correlates, or merely suggests about that value. Captured text
// is only ever assigned as text. Correlation is labelled as correlation,
// never as origin.
const VALUE_TRACE_LABELS = {proven: 'Proven', correlated: 'Correlated', guess: 'Guess'};

function valueTraceNode(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

// The request identity a trace can name, from the request's own events:
// the initiated/started record carries session, process, request and the
// root sequence the signal profile is keyed by.
function valueTraceContext(request, block) {
  const events = Array.isArray(request?.events) ? request.events : [];
  const root = events.find(event => event.type === 'request_initiated' && String(event.request_id ?? '0') !== '0')
    ?? events.find(event => event.type === 'request_started' && String(event.request_id ?? '0') !== '0')
    ?? events.find(event => String(event.request_id ?? '0') !== '0');
  return {
    sessionId: block?.sessionId ?? root?.session_id ?? null,
    requestId: root ? String(root.request_id) : null,
    processId: root?.process_id ?? null,
    rootSequenceNumber: root ? String(root.sequence_number) : null,
    url: typeof trafficRequestUrl === 'function' ? trafficRequestUrl(request, null) : (request?.url ?? null),
    method: request?.method ?? null
  };
}

function valueTraceParams(line, context) {
  const params = new URLSearchParams({name: line.name, value: line.value, credential_values: '1'});
  if (context?.sessionId) params.set('session_id', String(context.sessionId));
  if (context?.requestId) params.set('request_id', String(context.requestId));
  if (context?.processId !== null && context?.processId !== undefined) {
    params.set('process_id', String(context.processId));
  }
  if (context?.rootSequenceNumber) params.set('root_sequence_number', String(context.rootSequenceNumber));
  if (context?.url) params.set('url', String(context.url));
  if (context?.method) params.set('method', String(context.method));
  return params;
}

function valueTraceMatchLine(match) {
  const where = `artifact ${match.artifact_id} (${match.kind ?? 'unknown kind'}) line ${match.line}, column ${match.column}`;
  const snippet = `${match.before ?? ''}[${match.match ?? ''}]${match.after ?? ''}`;
  const rhs = match.right_hand_side ? ` — right-hand side: ${match.right_hand_side}` : '';
  return `${where}: ${snippet}${rhs}`;
}


// One chain node as an expandable card: co (what), z czego (inputs),
// jak (operation), evidence snippet/location, then child sub-steps.
function valueTraceChainNode(link, depth) {
  const label = VALUE_TRACE_LABELS[link.confidence] ?? 'Guess';
  const card = valueTraceNode('details', 'value-trace-node');
  if (depth < 2) card.open = true;
  const head = valueTraceNode('summary', 'value-trace-node-head');
  head.append(
    valueTraceNode('span', `value-trace-badge value-trace-${link.confidence ?? 'guess'}`, label),
    valueTraceNode('span', 'value-trace-step-title', String(link.title ?? '')));
  card.append(head);
  const body = valueTraceNode('div', 'value-trace-node-body');
  const rows = [
    ['Co', link.what],
    ['Z czego', Array.isArray(link.inputs) && link.inputs.length ? link.inputs.join('  +  ') : null],
    ['Jak', link.operation],
    ['Gdzie w kodzie', link.location],
  ];
  for (const [name, value] of rows) {
    if (!value) continue;
    const row = valueTraceNode('p', 'value-trace-node-row');
    row.append(valueTraceNode('strong', '', `${name}: `), document.createTextNode(String(value)));
    body.append(row);
  }
  if (link.detail) body.append(valueTraceNode('p', 'value-trace-step-detail', String(link.detail)));
  if (link.snippet) {
    const pre = valueTraceNode('pre', 'value-trace-snippet', String(link.snippet));
    body.append(valueTraceNode('p', 'value-trace-node-row', 'Dowód (kod):'), pre);
  } else if (link.expression) {
    body.append(valueTraceNode('pre', 'value-trace-snippet', String(link.expression)));
  }
  const children = Array.isArray(link.children) ? link.children : [];
  if (children.length) {
    const list = valueTraceNode('ol', 'value-trace-children');
    for (const child of children) {
      const item = valueTraceNode('li', '');
      item.append(valueTraceChainNode(child, depth + 1));
      list.append(item);
    }
    body.append(list);
  }
  card.append(body);
  return card;
}

// Stage 1.7 simple value flow: plain nodes + labelled arrows + recipe,
// readable at a glance. Detailed code cards live below, collapsed.
function valueTraceFlowBox(node) {
  const box = valueTraceNode('div', 'value-trace-flow-box');
  const head = valueTraceNode('div', 'value-trace-flow-head');
  head.append(
    valueTraceNode('span', `value-trace-badge value-trace-${node.confidence ?? 'guess'}`,
      VALUE_TRACE_LABELS[node.confidence] ?? 'Guess'),
    valueTraceNode('strong', '', String(node.label ?? '')));
  box.append(head);
  if (node.plain) box.append(valueTraceNode('p', 'value-trace-flow-plain', String(node.plain)));
  if (node.value) box.append(valueTraceNode('p', 'value-trace-flow-value', String(node.value)));
  else if (node.value_note) box.append(valueTraceNode('p', 'value-trace-flow-note', String(node.value_note)));
  return box;
}

function valueTraceSimpleFlow(flow) {
  const section = valueTraceNode('section', 'value-trace-flow');
  section.append(valueTraceNode('h4', 'value-trace-flow-title', 'Prosty przepływ wartości'));
  const nodes = new Map((Array.isArray(flow.nodes) ? flow.nodes : []).map(n => [n.id, n]));
  const edges = Array.isArray(flow.edges) ? flow.edges : [];
  if (!edges.length) {
    for (const node of nodes.values()) section.append(valueTraceFlowBox(node));
  }
  for (const edge of edges) {
    const row = valueTraceNode('div', 'value-trace-flow-row');
    const from = nodes.get(edge.from);
    const to = nodes.get(edge.to);
    if (from) row.append(valueTraceFlowBox(from));
    const arrow = valueTraceNode('div', 'value-trace-flow-arrow');
    arrow.append(
      valueTraceNode('span', 'value-trace-flow-verb', String(edge.label ?? '')),
      valueTraceNode('span', 'value-trace-flow-arrow-mark', '──▶'));
    row.append(arrow);
    if (to) row.append(valueTraceFlowBox(to));
    section.append(row);
  }
  if (flow.recipe) {
    const recipe = valueTraceNode('p', 'value-trace-flow-recipe');
    recipe.append(valueTraceNode('strong', '', 'Receptura: '),
      document.createTextNode(String(flow.recipe)));
    section.append(recipe);
  }
  if (flow.note) section.append(valueTraceNode('p', 'value-trace-flow-note', String(flow.note)));
  // Final-only token evidence: setter stack, preceding signal timeline
  // and segment shape, so a bot/fingerprint header is not just itself.
  if (flow.setter && (flow.setter.stack || flow.setter.document_url)) {
    const setter = valueTraceNode('div', 'value-trace-flow-setter');
    setter.append(valueTraceNode('strong', '', 'Kto ustawił: '),
      document.createTextNode(
        `${flow.setter.document_url ?? ''} ${(flow.setter.scripts ?? []).join(', ')}`.trim()));
    if (flow.setter.stack) {
      setter.append(valueTraceNode('pre', 'value-trace-snippet', String(flow.setter.stack)));
    }
    section.append(setter);
  }
  if (Array.isArray(flow.timeline) && flow.timeline.length) {
    const timeline = valueTraceNode('div', 'value-trace-flow-timeline');
    timeline.append(valueTraceNode('strong', '',
      'Timeline sygnałów przed ustawieniem (korelacja czasowa):'));
    const list = valueTraceNode('ul', 'value-trace-matches');
    for (const event of flow.timeline.slice(-40)) {
      const when = event.t ? new Date(event.t).toLocaleTimeString() : '';
      list.append(valueTraceNode('li', '',
        `${when} ${event.op ?? 'runtime'} ${event.name ?? event.request_url ?? ''}`.trim()));
    }
    timeline.append(list);
    section.append(timeline);
  }
  if (flow.segments && flow.final_only) {
    const seg = flow.segments;
    section.append(valueTraceNode('p', 'value-trace-flow-note',
      `Segmenty tokenu: ${seg.length} znaków, ${seg.segment_count} segmentów, ` +
      `separatory ${(seg.separators ?? []).join(' ')}, entropia ${seg.entropy_bits_per_char} bit/znak` +
      `${seg.prefix ? `, prefiks ${seg.prefix}_` : ''}; długości: ` +
      `${(seg.segments ?? []).map(part => `${part.length} (${part.encoding})`).join(', ')}`));
  }
  return section;
}

function valueTraceRender(panel, document_) {
  panel.replaceChildren();
  if (!document_ || document_.format !== 'reb-value-trace-v1' || !Array.isArray(document_.steps)) {
    panel.append(valueTraceNode('p', 'value-trace-error', 'Malformed trace answer from the backend.'));
    return;
  }
  if (document_.runtime_capture?.message) {
    panel.append(valueTraceNode('p', 'value-trace-flow-note',
      `Runtime hook: ${document_.runtime_capture.hook_active ? 'aktywny' : 'nieaktywny'} — ${document_.runtime_capture.message}`));
  }
  if (document_.simple_flow && Array.isArray(document_.simple_flow.nodes)) {
    panel.append(valueTraceSimpleFlow(document_.simple_flow));
  }
  const details = valueTraceNode('details', 'value-trace-details');
  details.append(valueTraceNode('summary', 'value-trace-details-head',
    'Szczegóły kodu (debugger) — karty, fragmenty kodu i dowody'));
  details.append(valueTraceNode('p', 'value-trace-verdict', String(document_.verdict ?? '')));
  const list = valueTraceNode('ol', 'value-trace-steps');
  for (const step of document_.steps) {
    const item = valueTraceNode('li', 'value-trace-step');
    const head = valueTraceNode('div', 'value-trace-step-head');
    head.append(
      valueTraceNode('span', `value-trace-badge value-trace-${step.confidence ?? 'guess'}`,
        VALUE_TRACE_LABELS[step.confidence] ?? 'Guess'),
      valueTraceNode('span', 'value-trace-step-title', String(step.title ?? '')));
    item.append(head, valueTraceNode('p', 'value-trace-step-detail', String(step.detail ?? '')));
    const matches = Array.isArray(step.matches) ? step.matches : [];
    if (matches.length) {
      const hits = valueTraceNode('ul', 'value-trace-matches');
      for (const match of matches.slice(0, 20)) {
        hits.append(valueTraceNode('li', '', valueTraceMatchLine(match)));
      }
      item.append(hits);
    }
    const hashHits = step.hashes?.hits;
    if (Array.isArray(hashHits) && hashHits.length) {
      const hits = valueTraceNode('ul', 'value-trace-matches');
      for (const hit of hashHits) {
        hits.append(valueTraceNode('li', '', `${hit.algorithm} of ${hit.input_label}: ${hit.input}`));
      }
      item.append(hits);
    }
    if (step.kind === 'source_chain' && Array.isArray(step.chains)) {
      for (const chain of step.chains) {
        item.append(valueTraceNode('p', 'value-trace-step-detail', String(chain.summary ?? '')));
        const chainList = valueTraceNode('ol', 'value-trace-children');
        for (const link of Array.isArray(chain.steps) ? chain.steps : []) {
          const entry = valueTraceNode('li', '');
          entry.append(valueTraceChainNode(link, 0));
          chainList.append(entry);
        }
        item.append(chainList);
      }
    }
    if (step.kind === 'runtime_capture' && Array.isArray(step.events)) {
      const hits = valueTraceNode('ul', 'value-trace-matches');
      for (const event of step.events) {
        hits.append(valueTraceNode('li', '',
          `${event.op ?? 'runtime'} ${event.algorithm ?? ''} ${event.name ?? ''} ${event.output_hex ?? event.value ?? ''}`.trim()));
      }
      item.append(hits);
    }
    if (step.kind === 'runtime_evidence' && Array.isArray(step.headers)) {
      const hits = valueTraceNode('ul', 'value-trace-matches');
      for (const header of step.headers) {
        const decoded = header.decoded_bytes !== null && header.decoded_bytes !== undefined
          ? ` = ${header.decoded_bytes} bajtów (${header.encoding})` : '';
        hits.append(valueTraceNode('li', '',
          `${header.name}: ${header.value} (${header.length} znaków${decoded})`));
      }
      item.append(hits);
    }
    if (step.kind === 'initiator_stack' && step.stack) {
      const frames = Array.isArray(step.stack.frames) ? step.stack.frames : [];
      item.append(valueTraceNode('p', 'value-trace-step-detail',
        `Stack status: ${step.status ?? 'unknown'}; ${frames.length} frame(s) listed. Open the Initiator tab for the full stack.`));
    }
    if (step.kind === 'signals' && step.profile) {
      const signals = Array.isArray(step.profile.signals) ? step.profile.signals : [];
      item.append(valueTraceNode('p', 'value-trace-step-detail',
        `${signals.length} signal group(s) correlated before this request. Open the Signals tab for detail.`));
    }
    list.append(item);
  }
  details.append(list);
  panel.append(details);
}


// Arm the targeted runtime hook for one selected value (header or
// payload) and poll the real hook state into the status element.
async function runtimeHookArm(target, status, button) {
  if (button) button.disabled = true;
  status.textContent = 'Uzbrajam hook…';
  try {
    const response = await fetch('/api/runtime-capture/arm', {
      method: 'POST', cache: 'no-store',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify(target),
      signal: AbortSignal.timeout(30000)});
    const answer = await response.json().catch(() => null);
    if (!response.ok) throw new Error(answer?.error ?? `backend returned ${response.status}`);
    status.textContent = answer?.message ??
      `Hook uzbrojony dla ${target.name} na ${target.origin}; powtórz akcję/request, potem otwórz Trace value przy nowym requeście.`;
    for (let attempt = 0; attempt < 8; attempt += 1) {
      await new Promise((resolve) => setTimeout(resolve, 1000));
      const stateResponse = await fetch('/api/runtime-capture',
        {cache: 'no-store', signal: AbortSignal.timeout(10000)}).catch(() => null);
      const state = await stateResponse?.json().catch(() => null);
      if (!state?.message) break;
      status.textContent =
        `Runtime hook: ${state.hook_active ? 'aktywny' : 'nieaktywny'} — ${state.message}`;
      if (state.hook_active) break;
    }
  } catch (error) {
    status.textContent = `Hook nieuzbrojony: ${String(error?.message ?? error)}`;
  } finally {
    if (button) button.disabled = false;
  }
}

// Payload provenance controls for the Payload tab: hook this body and
// repeat the request, then trace how the repeated body arose at runtime.
function payloadTraceControl(request, body, bodyText, shown) {
  const wrap = valueTraceNode('span', 'value-trace-buttons');
  const hookButton = valueTraceNode('button', 'traffic-header-copy value-trace-hook-button',
    'Hookuj to i powtórz request');
  hookButton.type = 'button';
  hookButton.title = 'Uzbrój automatyczny hook runtime dla tego payloadu; potem powtórz akcję/request w Brave';
  const traceButton = valueTraceNode('button', 'traffic-header-copy value-trace-button', 'Trace payload');
  traceButton.type = 'button';
  traceButton.title = 'Pokaż, jak ten payload powstał (runtime po powtórzeniu requestu)';
  const status = valueTraceNode('span', 'value-trace-flow-note', shown?.payloadHookStatus ?? '');
  const panel = valueTraceNode('div', 'value-trace-panel');
  panel.hidden = !shown?.payloadTraceOpen;
  if (shown?.payloadTrace) valueTraceRender(panel, shown.payloadTrace);
  const context = valueTraceContext(request, body);
  hookButton.addEventListener('click', async () => {
    try {
      const url = context?.url ? new URL(String(context.url)) : null;
      if (!url) throw new Error('brak URL requestu, nie znam originu');
      await runtimeHookArm({origin: url.origin, name: 'payload',
        value: String(bodyText ?? '').slice(0, 8192),
        url: String(context.url), method: context?.method ?? null}, status, hookButton);
    } catch (error) {
      status.textContent = `Hook nieuzbrojony: ${String(error?.message ?? error)}`;
    }
    if (shown) shown.payloadHookStatus = status.textContent;
  });
  traceButton.addEventListener('click', async () => {
    const open = panel.hidden;
    panel.hidden = !open;
    if (shown) shown.payloadTraceOpen = open;
    if (!open) return;
    panel.replaceChildren(valueTraceNode('p', 'value-trace-status', 'Tracing this payload in retained evidence…'));
    try {
      const line = {name: 'payload', value: String(bodyText ?? '').slice(0, 8192)};
      const response = await fetch(`/api/value-trace?${valueTraceParams(line, context)}`,
        {cache: 'no-store', signal: AbortSignal.timeout(60000)});
      if (!response.ok) {
        const failure = await response.json().catch(() => null);
        throw new Error(typeof failure?.error === 'string' ? failure.error : `backend returned ${response.status}`);
      }
      const document_ = await response.json();
      if (shown) shown.payloadTrace = document_;
      valueTraceRender(panel, document_);
    } catch (error) {
      panel.replaceChildren(valueTraceNode('p', 'value-trace-error',
        `Trace payload failed: ${String(error?.message ?? error)}. Click Trace payload again to retry.`));
    }
  });
  wrap.append(hookButton, traceButton, status);
  return {button: wrap, panel};
}

// One header row's Trace value control plus its panel. The panel is a
// sibling row so the header grid stays readable at narrow widths.
function valueTraceControl(line, context) {
  const button = valueTraceNode('span', 'value-trace-buttons');
  const traceButton = valueTraceNode('button', 'traffic-header-copy value-trace-button', 'Trace value');
  const hookButton = valueTraceNode('button', 'traffic-header-copy value-trace-hook-button',
    'Hookuj to i powtórz request');
  hookButton.type = 'button';
  hookButton.title = 'Uzbrój automatyczny hook runtime dla tego headera i originu; potem powtórz akcję/request w Brave';
  const hookStatus = valueTraceNode('span', 'value-trace-flow-note', '');
  hookButton.addEventListener('click', async () => {
    try {
      const url = context?.url ? new URL(String(context.url)) : null;
      if (!url) throw new Error('brak URL requestu, nie znam originu');
      await runtimeHookArm({origin: url.origin, name: line.name, value: line.value,
        url: String(context.url), method: context?.method ?? null}, hookStatus, hookButton);
    } catch (error) {
      hookStatus.textContent = `Hook nieuzbrojony: ${String(error?.message ?? error)}`;
    }
  });
  button.append(traceButton, hookButton, hookStatus);
  traceButton.type = 'button';
  traceButton.setAttribute('aria-label', `Trace how the ${line.name} value arose`);
  traceButton.setAttribute('aria-expanded', 'false');
  const panel = valueTraceNode('div', 'value-trace-panel');
  panel.hidden = true;
  let loaded = false;
  traceButton.addEventListener('click', async () => {
    const open = panel.hidden;
    panel.hidden = !open;
    traceButton.setAttribute('aria-expanded', String(open));
    if (!open || loaded) return;
    loaded = true;
    panel.replaceChildren(valueTraceNode('p', 'value-trace-status', 'Tracing this value in retained evidence…'));
    try {
      const response = await fetch(`/api/value-trace?${valueTraceParams(line, context)}`,
        {cache: 'no-store', signal: AbortSignal.timeout(60000)});
      if (!response.ok) {
        const failure = await response.json().catch(() => null);
        throw new Error(typeof failure?.error === 'string' ? failure.error : `backend returned ${response.status}`);
      }
      valueTraceRender(panel, await response.json());
    } catch (error) {
      loaded = false;
      panel.replaceChildren(valueTraceNode('p', 'value-trace-error',
        `Trace value failed: ${String(error?.message ?? error)}. Click Trace value again to retry.`));
    }
  });
  return {button, panel};
}

if (typeof module === 'object' && module?.exports) {
  module.exports = {valueTraceParams, valueTraceContext, valueTraceMatchLine, valueTraceChainNode, valueTraceSimpleFlow, runtimeHookArm, payloadTraceControl, VALUE_TRACE_LABELS};
}
