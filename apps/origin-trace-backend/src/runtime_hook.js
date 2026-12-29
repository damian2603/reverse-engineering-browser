// reverse-engineering-browser stage2-lite: runtime capture hook.
//
// Installation modes:
//   1. Document-start snippet: backend wraps this body as
//        function (report) { const __rebSensitive = true|false; <this file> }
//      Events are JSON strings passed to report(string).
//   2. Evaluate into an open document (report may be undefined):
//        const __rebSensitive = true|false; <this file>
//      Events are queued as JSON strings on window.__rebRuntimeQueueV1
//      (non-enumerable) for a backend drain evaluate.
//
// If __rebSensitive is false/absent, secret material (key data, plaintext,
// derived bits, random bytes/UUIDs, storage values, header values, request
// bodies, digest/sign/verify inputs) is redacted: only lengths are kept.
// Public correlation data (ciphertext, digest/signature output, IV, header
// names, methods, URLs) is still reported. If true, values are included
// capped at 8192 chars (hex and text separately) with truncated flags.
(() => {
  'use strict';

  var CAP = 8192;
  var QUEUE_CAP = 2000;
  var G = (typeof window !== 'undefined' && window) ? window : globalThis;
  var SENSITIVE = (typeof __rebSensitive !== 'undefined' && !!__rebSensitive);
  var reportFn = (typeof report === 'function') ? report : null;

  // ---- queue / idempotent marker (non-enumerable) -------------------------
  function ensureQueue() {
    try {
      if (!Array.isArray(G.__rebRuntimeQueueV1)) {
        Object.defineProperty(G, '__rebRuntimeQueueV1', {
          value: [], writable: true, enumerable: false, configurable: true,
        });
      }
    } catch (e) { /* queue unavailable; report path may still work */ }
    return G.__rebRuntimeQueueV1;
  }
  ensureQueue();

  var emitting = false;
  var suppress = 0;
  function emit(ev) {
    if (emitting) return;
    emitting = true;
    suppress += 1;
    try {
      var s;
      try { s = JSON.stringify(ev); } catch (e) { return; }
      if (typeof s !== 'string') return;
      if (reportFn) {
        try { reportFn(s); return; } catch (e) { /* fall through to queue */ }
      }
      var q = ensureQueue();
      if (q) {
        q.push(s);
        if (q.length > QUEUE_CAP) q.splice(0, q.length - QUEUE_CAP);
      }
    } catch (e) { /* never break the page */ } finally {
      suppress -= 1;
      emitting = false;
    }
  }

  function baseEvent(op) {
    var loc = null;
    try { loc = G.location || null; } catch (e) { loc = null; }
    return {
      v: 1,
      kind: 'runtime',
      op: op,
      t: Date.now(),
      origin: loc ? String(loc.origin || '') : '',
      url: loc ? String(loc.href || '') : '',
      sensitive: SENSITIVE,
    };
  }

  var alreadyInstalled = false;
  try { alreadyInstalled = !!G.__rebRuntimeHookV1; } catch (e) { alreadyInstalled = false; }
  if (alreadyInstalled) {
    var dup = baseEvent('hook_active');
    dup.already_installed = true;
    emit(dup);
    return;
  }
  try {
    Object.defineProperty(G, '__rebRuntimeHookV1', {
      value: { version: 1, installed_at: Date.now(), sensitive: SENSITIVE },
      writable: false, enumerable: false, configurable: true,
    });
  } catch (e) { /* continue; wrapped-function markers still guard */ }

  // ---- encoding helpers ----------------------------------------------------
  var encoder = (typeof TextEncoder !== 'undefined') ? new TextEncoder() : null;
  var decoder = (typeof TextDecoder !== 'undefined')
    ? new TextDecoder('utf-8', { fatal: true }) : null;

  function bytesFrom(data) {
    // Returns a copied Uint8Array, or null if data is not string/BufferSource.
    suppress += 1;
    try {
      if (typeof data === 'string') {
        return encoder ? encoder.encode(data) : null;
      }
      if (typeof ArrayBuffer !== 'undefined' && ArrayBuffer.isView(data)) {
        return new Uint8Array(data.buffer, data.byteOffset, data.byteLength).slice();
      }
      if (data && typeof data === 'object' &&
          typeof data.byteLength === 'number' &&
          typeof data.slice === 'function' &&
          Object.prototype.toString.call(data) === '[object ArrayBuffer]') {
        return new Uint8Array(data.slice(0));
      }
    } catch (e) { return null; } finally { suppress -= 1; }
    return null;
  }

  function hexOf(bytes, capChars) {
    var maxBytes = Math.floor(capChars / 2);
    var n = Math.min(bytes.length, maxBytes);
    var out = '';
    for (var i = 0; i < n; i++) {
      var h = bytes[i].toString(16);
      out += (h.length === 1 ? '0' : '') + h;
    }
    return out;
  }

  function printableText(bytes) {
    if (!decoder || bytes.length === 0) return bytes.length === 0 ? '' : null;
    var text;
    try { text = decoder.decode(bytes); } catch (e) { return null; }
    for (var i = 0; i < text.length; i++) {
      var c = text.charCodeAt(i);
      if ((c < 0x20 && c !== 0x09 && c !== 0x0a && c !== 0x0d) || c === 0x7f) return null;
    }
    return text;
  }

  function capString(s) {
    s = String(s);
    return { value: s.length > CAP ? s.slice(0, CAP) : s, truncated: s.length > CAP };
  }

  // Assign <prefix>_length/_hex/_text/_truncated (and aliases) for a blob.
  // opts.secret: redact hex/text unless SENSITIVE.
  function assignData(ev, prefixes, data, opts) {
    suppress += 1;
    try { return assignDataInner(ev, prefixes, data, opts); }
    finally { suppress -= 1; }
  }
  function assignDataInner(ev, prefixes, data, opts) {
    opts = opts || {};
    var bytes = bytesFrom(data);
    var text = null;
    if (bytes === null && data !== null && data !== undefined) {
      // JWK objects and other JSON-able key material.
      try {
        var json = JSON.stringify(data);
        if (typeof json === 'string') {
          text = json;
          bytes = encoder ? encoder.encode(json) : null;
        }
      } catch (e) { /* leave null */ }
    }
    if (typeof data === 'string') text = data;
    var length = bytes ? bytes.length : (text !== null ? text.length : 0);
    var redact = !!opts.secret && !SENSITIVE;
    var hex = null;
    var outText = null;
    var truncated = false;
    if (!redact && bytes) {
      hex = hexOf(bytes, CAP);
      if (bytes.length * 2 > CAP) truncated = true;
      var pt = (text !== null) ? text : printableText(bytes);
      if (pt !== null) {
        if (pt.length > CAP) { outText = pt.slice(0, CAP); truncated = true; }
        else outText = pt;
      }
    } else if (!redact && text !== null) {
      var capped = capString(text);
      outText = capped.value;
      truncated = capped.truncated;
    }
    for (var i = 0; i < prefixes.length; i++) {
      var p = prefixes[i];
      ev[p + '_length'] = length;
      ev[p + '_truncated'] = truncated;
      if (redact) ev[p + '_redacted'] = true;
      if (hex !== null) ev[p + '_hex'] = hex;
      if (outText !== null) ev[p + '_text'] = outText;
    }
    return bytes;
  }

  // Header / storage / UUID style string value.
  function assignValue(ev, value, secret) {
    var s = (value === null || value === undefined) ? null : String(value);
    ev.value_length = (s === null) ? 0 : s.length;
    if (s === null) { ev.value = null; ev.value_truncated = false; return; }
    if (secret && !SENSITIVE) {
      ev.value_redacted = true;
      ev.value_truncated = false;
      return;
    }
    var capped = capString(s);
    ev.value = capped.value;
    ev.value_truncated = capped.truncated;
  }

  function trimmedStack() {
    try {
      var stack = String(new Error().stack || '');
      var lines = stack.split('\n').slice(1) // drop "Error"
        .filter(function (l) { return l.indexOf('trimmedStack') === -1; })
        .slice(0, 12);
      var joined = lines.join('\n');
      return joined.length > 2048 ? joined.slice(0, 2048) : joined;
    } catch (e) { return ''; }
  }

  function errorInfo(err) {
    try {
      return {
        name: String((err && err.name) || 'Error'),
        message: capString(String((err && err.message) || err)).value,
      };
    } catch (e) { return { name: 'Error', message: '' }; }
  }

  // ---- key ids --------------------------------------------------------------
  var keyIds = (typeof WeakMap !== 'undefined') ? new WeakMap() : null;
  var nextKeyId = 1;
  function keyId(key) {
    if (!key || (typeof key !== 'object' && typeof key !== 'function') || !keyIds) return null;
    var id = keyIds.get(key);
    if (!id) { id = nextKeyId++; keyIds.set(key, id); }
    return id;
  }
  function describeKey(ev, key, prefix) {
    prefix = prefix || 'key';
    var id = keyId(key);
    if (id !== null) ev[prefix + '_id'] = id;
    try { if (key && key.type) ev[prefix + '_type'] = String(key.type); } catch (e) {}
    try { if (key && key.extractable !== undefined) ev[prefix + '_extractable'] = !!key.extractable; } catch (e) {}
    try {
      if (key && key.usages) ev[prefix + '_usages'] = Array.prototype.slice.call(key.usages).map(String);
    } catch (e) {}
    try {
      if (key && key.algorithm) ev[prefix + '_algorithm'] = sanitizeAlgorithm(key.algorithm, null);
    } catch (e) {}
  }

  // ---- algorithm sanitization ------------------------------------------------
  // Public byte params (iv/counter/additionalData) are always reported as hex;
  // salt/label/info only when SENSITIVE (length otherwise).
  var PUBLIC_BYTE_FIELDS = { iv: 1, counter: 1, additionalData: 1 };
  var SECRET_BYTE_FIELDS = { salt: 1, label: 1, info: 1, publicExponent: 0 };

  function sanitizeAlgorithm(alg, ev) {
    if (alg === null || alg === undefined) return null;
    if (typeof alg === 'string') return { name: alg };
    if (typeof alg !== 'object') return { name: String(alg) };
    var out = {};
    var fields = ['name', 'length', 'iterations', 'namedCurve', 'modulusLength',
      'hash', 'iv', 'counter', 'additionalData', 'salt', 'label', 'info',
      'publicExponent'];
    for (var i = 0; i < fields.length; i++) {
      var f = fields[i];
      var val;
      try { val = alg[f]; } catch (e) { continue; }
      if (val === undefined || val === null) continue;
      if (f === 'hash') {
        out.hash = (typeof val === 'string') ? val
          : String((val && val.name) || val);
        continue;
      }
      if (f in PUBLIC_BYTE_FIELDS || f in SECRET_BYTE_FIELDS) {
        var bytes = bytesFrom(val);
        if (!bytes) continue;
        var includeHex = (f in PUBLIC_BYTE_FIELDS) || SENSITIVE || f === 'publicExponent';
        out[f + '_length'] = bytes.length;
        if (includeHex) {
          out[f + '_hex'] = hexOf(bytes, CAP);
          if (bytes.length * 2 > CAP) out[f + '_truncated'] = true;
        } else {
          out[f + '_redacted'] = true;
        }
        if (ev && f === 'iv') {
          ev.iv_length = bytes.length;
          ev.iv_hex = hexOf(bytes, CAP);
          ev.iv_truncated = bytes.length * 2 > CAP;
        }
        continue;
      }
      if (typeof val === 'string') out[f] = capString(val).value;
      else if (typeof val === 'number' || typeof val === 'boolean') out[f] = val;
    }
    if (!out.name) {
      try { if (alg.name) out.name = String(alg.name); } catch (e) {}
    }
    return out;
  }

  // ---- generic wrap plumbing ---------------------------------------------------
  var installed = [];
  function installOn(obj, name, makeWrapped) {
    try {
      if (!obj) return false;
      var orig = obj[name];
      if (typeof orig !== 'function') return false;
      if (orig.__rebWrapped) return false;
      var wrapped = makeWrapped(orig);
      try {
        Object.defineProperty(wrapped, '__rebWrapped', { value: true, enumerable: false });
        Object.defineProperty(wrapped, 'name', { value: name, configurable: true });
        Object.defineProperty(wrapped, 'length', { value: orig.length, configurable: true });
      } catch (e) {}
      try { obj[name] = wrapped; } catch (e) { /* fall through to defineProperty */ }
      if (obj[name] !== wrapped) {
        Object.defineProperty(obj, name, {
          value: wrapped, writable: true, enumerable: false, configurable: true,
        });
      }
      if (obj[name] === wrapped) { installed.push(name); return true; }
    } catch (e) { /* one failed surface must not break the rest */ }
    return false;
  }

  // Attach settle handlers without changing the returned promise identity.
  function observePromise(result, onOk, onErr) {
    try {
      if (result && typeof result.then === 'function') {
        result.then(
          function (v) { try { onOk(v); } catch (e) {} },
          function (err) { try { onErr(err); } catch (e) {} }
        );
        return true;
      }
    } catch (e) {}
    return false;
  }

  // ---- crypto.subtle ------------------------------------------------------------
  var cryptoObj = null;
  try { cryptoObj = G.crypto || null; } catch (e) { cryptoObj = null; }
  var subtle = null;
  try { subtle = cryptoObj ? cryptoObj.subtle : null; } catch (e) { subtle = null; }

  function subtleWrapper(op) {
    return function (orig) {
      return function () {
        var self = this;
        var args = Array.prototype.slice.call(arguments);
        if (emitting) return orig.apply(self, args);
        var ev = baseEvent(op);
        try { prepareSubtleEvent(op, ev, args); } catch (e) {}
        var result;
        try {
          result = orig.apply(self, args);
        } catch (err) {
          ev.error = errorInfo(err);
          emit(ev);
          throw err;
        }
        var isPromise = observePromise(result,
          function (value) { finishSubtleEvent(op, ev, value); emit(ev); },
          function (err) { ev.error = errorInfo(err); emit(ev); });
        if (!isPromise) {
          try { finishSubtleEvent(op, ev, result); } catch (e) {}
          emit(ev);
        }
        return result;
      };
    };
  }

  function prepareSubtleEvent(op, ev, args) {
    if (op === 'importKey') {
      // importKey(format, keyData, algorithm, extractable, keyUsages)
      ev.format = String(args[0]);
      ev.algorithm = sanitizeAlgorithm(args[2], ev);
      ev.extractable = !!args[3];
      try { ev.usages = Array.prototype.slice.call(args[4] || []).map(String); }
      catch (e) { ev.usages = []; }
      assignData(ev, ['input', 'key_data'], args[1], { secret: true });
    } else if (op === 'deriveBits') {
      // deriveBits(algorithm, baseKey, length)
      ev.algorithm = sanitizeAlgorithm(args[0], ev);
      describeKey(ev, args[1], 'base_key');
      if (args[1]) ev.key_id = keyId(args[1]);
      ev.derived_bits = (typeof args[2] === 'number') ? args[2] : null;
      ev.length = ev.derived_bits;
    } else if (op === 'encrypt' || op === 'decrypt') {
      // encrypt/decrypt(algorithm, key, data)
      ev.algorithm = sanitizeAlgorithm(args[0], ev);
      describeKey(ev, args[1], 'key');
      if (op === 'encrypt') assignData(ev, ['input', 'plaintext'], args[2], { secret: true });
      else assignData(ev, ['input', 'ciphertext'], args[2], { secret: false });
    } else if (op === 'digest') {
      // digest(algorithm, data)
      ev.algorithm = sanitizeAlgorithm(args[0], ev);
      assignData(ev, ['input'], args[1], { secret: true });
    } else if (op === 'sign') {
      // sign(algorithm, key, data)
      ev.algorithm = sanitizeAlgorithm(args[0], ev);
      describeKey(ev, args[1], 'key');
      assignData(ev, ['input'], args[2], { secret: true });
    } else if (op === 'verify') {
      // verify(algorithm, key, signature, data)
      ev.algorithm = sanitizeAlgorithm(args[0], ev);
      describeKey(ev, args[1], 'key');
      assignData(ev, ['signature'], args[2], { secret: false });
      assignData(ev, ['input'], args[3], { secret: true });
    }
  }

  function finishSubtleEvent(op, ev, value) {
    if (op === 'importKey') {
      describeKey(ev, value, 'key');
      // Prefer the caller's extractable/usages already recorded; describeKey
      // added key_extractable/key_usages/key_algorithm/key_type/key_id.
    } else if (op === 'deriveBits') {
      assignData(ev, ['output'], value, { secret: true });
    } else if (op === 'encrypt') {
      assignData(ev, ['output', 'ciphertext'], value, { secret: false });
    } else if (op === 'decrypt') {
      assignData(ev, ['output', 'plaintext'], value, { secret: true });
    } else if (op === 'digest') {
      assignData(ev, ['output'], value, { secret: false });
    } else if (op === 'sign') {
      assignData(ev, ['output', 'signature'], value, { secret: false });
    } else if (op === 'verify') {
      ev.result = !!value;
      ev.verified = !!value;
      ev.output_text = String(!!value);
      ev.output_length = ev.output_text.length;
      ev.output_truncated = false;
    }
  }

  if (subtle) {
    ['importKey', 'deriveBits', 'encrypt', 'decrypt', 'digest', 'sign', 'verify']
      .forEach(function (op) { installOn(subtle, op, subtleWrapper(op)); });
  }

  // ---- crypto.getRandomValues / randomUUID ---------------------------------------
  if (cryptoObj) {
    installOn(cryptoObj, 'getRandomValues', function (orig) {
      return function (array) {
        var result = orig.apply(this, arguments);
        if (!emitting) {
          try {
            var ev = baseEvent('getRandomValues');
            try {
              ev.array_type = (array && array.constructor && array.constructor.name) || '';
            } catch (e) { ev.array_type = ''; }
            assignData(ev, ['output'], result, { secret: true });
            emit(ev);
          } catch (e) {}
        }
        return result;
      };
    });
    installOn(cryptoObj, 'randomUUID', function (orig) {
      return function () {
        var result = orig.apply(this, arguments);
        if (!emitting) {
          try {
            var ev = baseEvent('randomUUID');
            assignValue(ev, result, true);
            if (SENSITIVE) {
              ev.output_text = ev.value;
              ev.output_length = ev.value_length;
              ev.output_truncated = ev.value_truncated;
            } else {
              ev.output_length = ev.value_length;
              ev.output_redacted = true;
              ev.output_truncated = false;
            }
            emit(ev);
          } catch (e) {}
        }
        return result;
      };
    });
  }


  // ---- request/response body description -----------------------------------
  // Payload provenance needs the body kind and fields, not "[object
  // FormData]": string/JSON text, bytes, FormData and URLSearchParams
  // fields (values only when SENSITIVE), Blob metadata.
  function bodyField(name, value, extra) {
    var entry = { name: String(name) };
    if (extra) for (var k in extra) entry[k] = extra[k];
    var text = (value === null || value === undefined) ? '' : String(value);
    entry.value_length = text.length;
    if (SENSITIVE) {
      var capped = capString(text);
      entry.value = capped.value;
      entry.value_truncated = capped.truncated;
    } else {
      entry.value_redacted = true;
      entry.value_truncated = false;
    }
    return entry;
  }

  function describeBody(ev, body) {
    suppress += 1;
    try { describeBodyInner(ev, body); } finally { suppress -= 1; }
  }
  function describeBodyInner(ev, body) {
    try {
      if (typeof body === 'string') {
        var trimmed = body.trim();
        ev.body_kind = (trimmed.startsWith('{') || trimmed.startsWith('[')) ? 'json' : 'text';
        assignData(ev, ['input', 'body'], body, { secret: true });
        return;
      }
      var bytes = bytesFrom(body);
      if (bytes !== null) {
        ev.body_kind = 'bytes';
        assignData(ev, ['input', 'body'], bytes, { secret: true });
        return;
      }
      var ctor = body && body.constructor && body.constructor.name;
      if (ctor === 'URLSearchParams' && typeof body.forEach === 'function') {
        ev.body_kind = 'urlsearchparams';
        ev.fields = [];
        body.forEach(function (value, name) {
          if (ev.fields.length < 200) ev.fields.push(bodyField(name, value));
        });
        assignData(ev, ['input', 'body'], String(body), { secret: true });
        return;
      }
      if (ctor === 'FormData' && typeof body.forEach === 'function') {
        ev.body_kind = 'formdata';
        ev.fields = [];
        body.forEach(function (value, name) {
          if (ev.fields.length >= 200) return;
          if (value && typeof value === 'object' && typeof value.size === 'number') {
            ev.fields.push(bodyField(name, '', {
              filename: String(value.name || ''), type: String(value.type || ''),
              size: value.size,
            }));
          } else {
            ev.fields.push(bodyField(name, value));
          }
        });
        ev.input_length = 0;
        ev.body_length = 0;
        return;
      }
      if (ctor === 'Blob' || ctor === 'File') {
        ev.body_kind = 'blob';
        ev.body_type = String(body.type || '');
        ev.body_size = body.size;
        ev.input_length = body.size;
        ev.body_length = body.size;
        return;
      }
      ev.body_kind = ctor ? String(ctor) : typeof body;
      assignData(ev, ['input', 'body'], String(body), { secret: true });
    } catch (e) { /* body description must not break the request */ }
  }

  // TextEncoder.encode and JSON.stringify: the two steps that usually
  // turn a payload object into the bytes/text that is sent or encrypted.
  var TextEncoderCtor = null;
  try { TextEncoderCtor = G.TextEncoder || null; } catch (e) { TextEncoderCtor = null; }
  if (TextEncoderCtor && TextEncoderCtor.prototype) {
    installOn(TextEncoderCtor.prototype, 'encode', function (orig) {
      return function (input) {
        var result = orig.apply(this, arguments);
        if (!emitting && suppress === 0) {
          try {
            var ev = baseEvent('text_encode');
            assignData(ev, ['input'], input === undefined ? '' : String(input), { secret: true });
            assignData(ev, ['output'], result, { secret: true });
            emit(ev);
          } catch (e) {}
        }
        return result;
      };
    });
  }
  if (typeof JSON !== 'undefined' && JSON) {
    installOn(JSON, 'stringify', function (orig) {
      return function () {
        var result = orig.apply(this, arguments);
        if (!emitting && suppress === 0 && typeof result === 'string' && result.length <= CAP) {
          try {
            var ev = baseEvent('json_stringify');
            ev.body_kind = 'json';
            assignData(ev, ['output', 'body'], result, { secret: true });
            emit(ev);
          } catch (e) {}
        }
        return result;
      };
    });
  }

  // ---- XMLHttpRequest --------------------------------------------------------------
  var xhrInfo = (typeof WeakMap !== 'undefined') ? new WeakMap() : null;
  var XHR = null;
  try { XHR = G.XMLHttpRequest || null; } catch (e) { XHR = null; }
  if (XHR && XHR.prototype) {
    installOn(XHR.prototype, 'open', function (orig) {
      return function (method, url) {
        var result = orig.apply(this, arguments);
        if (!emitting) {
          try {
            var info = {
              method: String(method || ''),
              request_url: String(url || ''),
              headers: [],
            };
            if (xhrInfo) xhrInfo.set(this, info);
            var ev = baseEvent('xhr_open');
            ev.method = info.method;
            ev.request_url = capString(info.request_url).value;
            emit(ev);
          } catch (e) {}
        }
        return result;
      };
    });
    installOn(XHR.prototype, 'setRequestHeader', function (orig) {
      return function (name, value) {
        var stack = trimmedStack();
        var result = orig.apply(this, arguments);
        if (!emitting) {
          try {
            var info = xhrInfo ? xhrInfo.get(this) : null;
            if (info) info.headers.push({ name: String(name), value: String(value) });
            var ev = baseEvent('xhr_header');
            ev.method = info ? info.method : '';
            ev.request_url = info ? capString(info.request_url).value : '';
            ev.name = String(name);
            assignValue(ev, value, true);
            ev.stack = stack;
            emit(ev);
          } catch (e) {}
        }
        return result;
      };
    });
    installOn(XHR.prototype, 'send', function (orig) {
      return function (body) {
        var bodyCopy = null;
        var hasBody = body !== null && body !== undefined;
        if (hasBody) { try { bodyCopy = bytesFrom(body); } catch (e) {} }
        var xhrSelf = this;
        try {
          xhrSelf.addEventListener('loadend', function () {
            if (emitting) return;
            try {
              var info = xhrInfo ? xhrInfo.get(xhrSelf) : null;
              var ev = baseEvent('xhr_response');
              ev.method = info ? info.method : '';
              ev.request_url = info ? capString(info.request_url).value : '';
              ev.status = xhrSelf.status;
              var text = null;
              try { text = xhrSelf.responseText; } catch (e) { text = null; }
              if (typeof text === 'string') describeBody(ev, text);
              emit(ev);
            } catch (e) {}
          }, { once: true });
        } catch (e) {}
        var result = orig.apply(this, arguments);
        if (!emitting) {
          try {
            var info = xhrInfo ? xhrInfo.get(this) : null;
            var ev = baseEvent('xhr_send');
            ev.method = info ? info.method : '';
            ev.request_url = info ? capString(info.request_url).value : '';
            ev.headers = (info ? info.headers : []).map(function (h) {
              var entry = { name: h.name, value_length: h.value.length };
              if (SENSITIVE) {
                var capped = capString(h.value);
                entry.value = capped.value;
                entry.value_truncated = capped.truncated;
              } else {
                entry.value_redacted = true;
                entry.value_truncated = false;
              }
              return entry;
            });
            if (hasBody) {
              describeBody(ev, body);
            } else {
              ev.input_length = 0;
              ev.body_length = 0;
            }
            emit(ev);
          } catch (e) {}
        }
        return result;
      };
    });
  }

  // ---- Headers ----------------------------------------------------------------------
  function headerEntry(name, value) {
    var entry = { name: String(name), value_length: String(value).length };
    if (SENSITIVE) {
      var capped = capString(String(value));
      entry.value = capped.value;
      entry.value_truncated = capped.truncated;
    } else {
      entry.value_redacted = true;
      entry.value_truncated = false;
    }
    return entry;
  }

  function extractHeaders(headers) {
    var out = [];
    if (!headers) return out;
    try {
      if (Array.isArray(headers)) {
        headers.forEach(function (pair) {
          if (pair && pair.length >= 2) out.push(headerEntry(pair[0], pair[1]));
        });
        return out;
      }
      if (typeof headers.forEach === 'function' &&
          (typeof headers.get === 'function' || typeof headers.has === 'function')) {
        headers.forEach(function (value, name) { out.push(headerEntry(name, value)); });
        return out;
      }
      if (typeof headers.entries === 'function') {
        var it = headers.entries();
        var step;
        while (!(step = it.next()).done) {
          if (step.value && step.value.length >= 2) {
            out.push(headerEntry(step.value[0], step.value[1]));
          }
          if (out.length >= 200) break;
        }
        return out;
      }
      if (typeof headers === 'object') {
        Object.keys(headers).slice(0, 200).forEach(function (name) {
          out.push(headerEntry(name, headers[name]));
        });
      }
    } catch (e) { /* return what we have */ }
    return out;
  }

  var HeadersCtor = null;
  try { HeadersCtor = G.Headers || null; } catch (e) { HeadersCtor = null; }
  if (HeadersCtor && HeadersCtor.prototype) {
    ['set', 'append'].forEach(function (action) {
      installOn(HeadersCtor.prototype, action, function (orig) {
        return function (name, value) {
          var stack = trimmedStack();
          var result = orig.apply(this, arguments);
          if (!emitting) {
            try {
              var ev = baseEvent('headers_set');
              ev.header_action = action;
              ev.name = String(name);
              assignValue(ev, value, true);
              ev.stack = stack;
              emit(ev);
            } catch (e) {}
          }
          return result;
        };
      });
    });
  }

  // ---- fetch ---------------------------------------------------------------------------
  installOn(G, 'fetch', function (orig) {
    return function (input, init) {
      if (emitting) return orig.apply(this, arguments);
      try {
        var ev = baseEvent('fetch');
        var method = 'GET';
        var requestUrl = '';
        var headers = null;
        var body;
        var hasBody = false;
        if (typeof input === 'string') {
          requestUrl = input;
        } else if (input && typeof input === 'object') {
          if (typeof input.url === 'string') requestUrl = input.url; // Request
          else requestUrl = String(input); // URL instance
          if (input.method) method = String(input.method);
          if (input.headers) headers = input.headers;
        }
        if (init && typeof init === 'object') {
          if (init.method) method = String(init.method);
          if (init.headers !== undefined && init.headers !== null) headers = init.headers;
          if (init.body !== undefined && init.body !== null) { body = init.body; hasBody = true; }
        }
        ev.method = method;
        ev.request_url = capString(requestUrl).value;
        ev.headers = extractHeaders(headers);
        ev.stack = trimmedStack();
        if (hasBody) describeBody(ev, body);
        emit(ev);
      } catch (e) { /* observation must not break fetch */ }
      var fetchResult = orig.apply(this, arguments);
      try {
        if (fetchResult && typeof fetchResult.then === 'function') {
          fetchResult.then(function (response) {
            try {
              if (!response || typeof response.clone !== 'function') return;
              var clone = response.clone();
              if (typeof clone.text !== 'function') return;
              clone.text().then(function (text) {
                if (emitting) return;
                var rev = baseEvent('fetch_response');
                rev.method = method;
                rev.request_url = capString(requestUrl).value;
                rev.status = response.status;
                describeBody(rev, text);
                emit(rev);
              }, function () {});
            } catch (e) {}
          }, function () {});
        }
      } catch (e) {}
      return fetchResult;
    };
  });

  // ---- localStorage / sessionStorage ------------------------------------------------------
  function storageKind(self) {
    try { if (self && self === G.localStorage) return 'local'; } catch (e) {}
    try { if (self && self === G.sessionStorage) return 'session'; } catch (e) {}
    return 'unknown';
  }

  function wrapStorageOn(target, fixedKind) {
    var okGet = installOn(target, 'getItem', function (orig) {
      return function (key) {
        var result = orig.apply(this, arguments);
        if (!emitting) {
          try {
            var ev = baseEvent('storage_get');
            ev.storage = fixedKind || storageKind(this);
            ev.name = String(key);
            ev.key = ev.name;
            assignValue(ev, result, true);
            emit(ev);
          } catch (e) {}
        }
        return result;
      };
    });
    var okSet = installOn(target, 'setItem', function (orig) {
      return function (key, value) {
        var result = orig.apply(this, arguments);
        if (!emitting) {
          try {
            var ev = baseEvent('storage_set');
            ev.storage = fixedKind || storageKind(this);
            ev.name = String(key);
            ev.key = ev.name;
            assignValue(ev, value, true);
            emit(ev);
          } catch (e) {}
        }
        return result;
      };
    });
    return okGet || okSet;
  }

  var StorageCtor = null;
  try { StorageCtor = G.Storage || null; } catch (e) { StorageCtor = null; }
  var storageWrapped = false;
  if (StorageCtor && StorageCtor.prototype &&
      typeof StorageCtor.prototype.getItem === 'function') {
    storageWrapped = wrapStorageOn(StorageCtor.prototype, null);
  }
  if (!storageWrapped) {
    // Fallback: wrap each storage object directly (mocks, exotic hosts).
    try { if (G.localStorage) wrapStorageOn(G.localStorage, 'local'); } catch (e) {}
    try { if (G.sessionStorage) wrapStorageOn(G.sessionStorage, 'session'); } catch (e) {}
  }


  // ---- fingerprint / obfuscation surfaces (final-only token producers) -----
  // Bot/fingerprint tokens are often built by obfuscated JS or WASM and
  // only the final headers_set is visible. These hooks record the signals
  // that precede such a value: cookie writes, canvas/WebGL/audio reads,
  // eval/Function, WASM compile/instantiate and Worker creation. Per-op
  // caps keep a chatty page from flooding the queue; values follow the
  // same sensitive gating as the rest of the hook.
  var opCounts = {};
  function capped(op, cap) {
    opCounts[op] = (opCounts[op] || 0) + 1;
    return opCounts[op] > (cap || 200);
  }
  function signalEvent(op, fill) {
    if (emitting || suppress !== 0 || capped(op)) return;
    try {
      var ev = baseEvent(op);
      ev.stack = trimmedStack();
      if (fill) fill(ev);
      emit(ev);
    } catch (e) {}
  }

  // document.cookie writes (name + value gated like storage).
  try {
    var DocProto = G.Document && G.Document.prototype;
    var cookieDesc = DocProto && Object.getOwnPropertyDescriptor(DocProto, 'cookie');
    if (cookieDesc && cookieDesc.set && cookieDesc.configurable) {
      Object.defineProperty(DocProto, 'cookie', {
        configurable: true, enumerable: cookieDesc.enumerable,
        get: cookieDesc.get,
        set: function (value) {
          var result = cookieDesc.set.call(this, value);
          signalEvent('cookie_set', function (ev) {
            var text = String(value || '');
            ev.name = text.split('=')[0].trim();
            assignValue(ev, text, true);
          });
          return result;
        },
      });
      installed.push('document.cookie');
    }
  } catch (e) {}

  // Canvas fingerprint reads.
  try {
    var CanvasProto = G.HTMLCanvasElement && G.HTMLCanvasElement.prototype;
    if (CanvasProto) {
      installOn(CanvasProto, 'toDataURL', function (orig) {
        return function () {
          var result = orig.apply(this, arguments);
          var self = this;
          signalEvent('canvas_todataurl', function (ev) {
            ev.width = self.width; ev.height = self.height;
            assignValue(ev, result, true);
          });
          return result;
        };
      });
    }
    var Ctx2d = G.CanvasRenderingContext2D && G.CanvasRenderingContext2D.prototype;
    if (Ctx2d) {
      installOn(Ctx2d, 'getImageData', function (orig) {
        return function () {
          var result = orig.apply(this, arguments);
          signalEvent('canvas_getimagedata', function (ev) {
            ev.width = result && result.width; ev.height = result && result.height;
          });
          return result;
        };
      });
    }
  } catch (e) {}

  // WebGL fingerprint reads.
  ['WebGLRenderingContext', 'WebGL2RenderingContext'].forEach(function (name) {
    try {
      var Proto = G[name] && G[name].prototype;
      if (!Proto) return;
      installOn(Proto, 'getParameter', function (orig) {
        return function (param) {
          var result = orig.apply(this, arguments);
          if (!capped('webgl_getparameter', 500)) {
            try {
              var ev = baseEvent('webgl_getparameter');
              ev.stack = trimmedStack();
              ev.param = param;
              if (typeof result === 'string' || typeof result === 'number') {
                assignValue(ev, result, false);
              }
              emit(ev);
            } catch (e) {}
          }
          return result;
        };
      });
      installOn(Proto, 'readPixels', function (orig) {
        return function () {
          var result = orig.apply(this, arguments);
          var args = arguments;
          signalEvent('webgl_readpixels', function (ev) {
            ev.width = args[2]; ev.height = args[3];
          });
          return result;
        };
      });
    } catch (e) {}
  });

  // Audio fingerprint surfaces.
  try {
    var OfflineAudio = G.OfflineAudioContext && G.OfflineAudioContext.prototype;
    if (OfflineAudio) {
      installOn(OfflineAudio, 'startRendering', function (orig) {
        return function () {
          signalEvent('audio_startrendering', function (ev) {
            ev.length = this.length; ev.sample_rate = this.sampleRate;
          }.bind(this));
          return orig.apply(this, arguments);
        };
      });
    }
    var AudioCtx = G.AudioContext && G.AudioContext.prototype;
    if (AudioCtx) {
      installOn(AudioCtx, 'createOscillator', function (orig) {
        return function () {
          signalEvent('audio_createoscillator', null);
          return orig.apply(this, arguments);
        };
      });
    }
  } catch (e) {}

  // eval / Function: obfuscated producers often materialize here.
  try {
    installOn(G, 'eval', function (orig) {
      return function (code) {
        signalEvent('eval', function (ev) {
          assignValue(ev, typeof code === 'string' ? code : '', true);
        });
        return orig.apply(this, arguments);
      };
    });
  } catch (e) {}
  try {
    var OrigFunction = G.Function;
    if (typeof OrigFunction === 'function' && !OrigFunction.__rebWrapped) {
      var WrappedFunction = function () {
        var args = Array.prototype.slice.call(arguments);
        signalEvent('function_constructor', function (ev) {
          assignValue(ev, args.length ? String(args[args.length - 1]) : '', true);
        });
        return OrigFunction.apply(this, args);
      };
      WrappedFunction.prototype = OrigFunction.prototype;
      try {
        Object.defineProperty(WrappedFunction, '__rebWrapped', { value: true, enumerable: false });
        Object.defineProperty(WrappedFunction, 'name', { value: 'Function', configurable: true });
      } catch (e) {}
      G.Function = WrappedFunction;
      installed.push('Function');
    }
  } catch (e) {}

  // WASM compile/instantiate: byte size + import surface, never the module.
  try {
    var Wasm = G.WebAssembly;
    if (Wasm) {
      ['compile', 'instantiate'].forEach(function (op) {
        installOn(Wasm, op, function (orig) {
          return function (source) {
            var bytes = null;
            try { bytes = bytesFrom(source); } catch (e) {}
            signalEvent('wasm_' + op, function (ev) {
              ev.byte_length = bytes ? bytes.length : null;
            });
            return orig.apply(this, arguments);
          };
        });
      });
      ['compileStreaming', 'instantiateStreaming'].forEach(function (op) {
        installOn(Wasm, op, function (orig) {
          return function () {
            signalEvent('wasm_' + op, null);
            return orig.apply(this, arguments);
          };
        });
      });
    }
  } catch (e) {}

  // Worker creation: producers may run off the main thread entirely.
  ['Worker', 'SharedWorker'].forEach(function (name) {
    try {
      var Orig = G[name];
      if (typeof Orig !== 'function' || Orig.__rebWrapped) return;
      var Wrapped = function (url, options) {
        signalEvent(name === 'Worker' ? 'worker_create' : 'sharedworker_create',
          function (ev) { ev.request_url = capString(String(url || '')).value; });
        return new Orig(url, options);
      };
      Wrapped.prototype = Orig.prototype;
      try {
        Object.defineProperty(Wrapped, '__rebWrapped', { value: true, enumerable: false });
        Object.defineProperty(Wrapped, 'name', { value: name, configurable: true });
      } catch (e) {}
      G[name] = Wrapped;
      installed.push(name);
    } catch (e) {}
  });

  // ---- active ------------------------------------------------------------------------------
  var active = baseEvent('hook_active');
  active.already_installed = false;
  active.installed = installed.slice();
  active.has_report = !!reportFn;
  emit(active);
})();
