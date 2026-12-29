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

function valueTraceRender(panel, document_) {
  panel.replaceChildren();
  if (!document_ || document_.format !== 'reb-value-trace-v1' || !Array.isArray(document_.steps)) {
    panel.append(valueTraceNode('p', 'value-trace-error', 'Malformed trace answer from the backend.'));
    return;
  }
  panel.append(valueTraceNode('p', 'value-trace-verdict', String(document_.verdict ?? '')));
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
        const chainList = valueTraceNode('ol', 'value-trace-matches');
        for (const link of Array.isArray(chain.steps) ? chain.steps : []) {
          const label = VALUE_TRACE_LABELS[link.confidence] ?? 'Guess';
          chainList.append(valueTraceNode('li', '',
            `[${label}] ${link.title ?? ''} — ${link.detail ?? ''}`));
        }
        item.append(chainList);
      }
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
  panel.append(list);
}

// One header row's Trace value control plus its panel. The panel is a
// sibling row so the header grid stays readable at narrow widths.
function valueTraceControl(line, context) {
  const button = valueTraceNode('button', 'traffic-header-copy value-trace-button', 'Trace value');
  button.type = 'button';
  button.setAttribute('aria-label', `Trace how the ${line.name} value arose`);
  button.setAttribute('aria-expanded', 'false');
  const panel = valueTraceNode('div', 'value-trace-panel');
  panel.hidden = true;
  let loaded = false;
  button.addEventListener('click', async () => {
    const open = panel.hidden;
    panel.hidden = !open;
    button.setAttribute('aria-expanded', String(open));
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
  module.exports = {valueTraceParams, valueTraceContext, valueTraceMatchLine, VALUE_TRACE_LABELS};
}
