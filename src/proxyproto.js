import { isIP } from 'node:net';
import { Server as HttpServer } from 'node:http';
import { EventEmitter } from 'node:events';

// PROXY protocol (HAProxy) v1/v2 reader plus a temporary net.createServer
// patch. installProxyProtocol(net) is meant to bracket only the NET-module
// startup loop in app.js: servers created while it is active get one
// dispatcher listener, which peeks at the first bytes, strips a PROXY
// header when present, replays any leftover bytes, and only then calls the
// original connection handler(s) with remoteAddress/remotePort overridden
// to the claimed peer. Direct clients (no header) proceed unstripped after
// a short peek: immediately when the first bytes cannot be a header, or
// after the timeout when the client sends nothing (server-first protocols
// would otherwise wait forever for a header that never comes).
//
// Named ESM imports (`import { createServer } from 'node:net'`, used by
// telnet and several other listeners) bypass a patched net.createServer
// property, so install also intercepts 'connection' registrations on
// net.Server.prototype while active. The internal createServer(handler)
// call in Node itself goes through server.on('connection', ...), which is
// what makes both styles converge on the same dispatcher. HTTP servers
// (trap/dashboard) are excluded: they inherit net.Server but are created
// before install in app.js, and PROXY stripping is never wanted there.
// dgram (UDP) is untouched. Uninstall restores net.createServer and the
// Server.prototype methods; servers already patched keep their dispatcher
// and per-instance listener wrappers, so their peek still runs.

const V1_MAX = 107; // v1 line including CRLF, per spec
const PEEK_MAX = 4096; // longest header we wait for; beyond this, unstripped
const DEFAULT_TIMEOUT_MS = 500;
// Standard v2 signature is 12 bytes ("QUIT\n"); the 11-byte form without
// the trailing LF is also accepted (header fields then start one byte early).
const V2_SIG = Buffer.from([0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a]);
const V2_SIG_SHORT = V2_SIG.subarray(0, 11);
const HANDLED = Symbol('trapman.proxyProtocolHandled');

// A claimed source IP is only honoured when the real peer is trusted:
// trustedPeers may be a BlockList-like { has(ip) }, a predicate function,
// or undefined (library default: trust everyone, for direct unit use).
// app.js always passes the cfg.net.proxyTrust checker, so a direct client
// cannot spoof its address merely by sending a PROXY header.
function peerTrusted(trustedPeers, ip) {
  if (trustedPeers === undefined || trustedPeers === null) return true;
  const plain = String(ip || '').replace(/^::ffff:/i, '');
  try {
    if (typeof trustedPeers === 'function') return !!trustedPeers(plain);
    if (typeof trustedPeers.has === 'function') return !!trustedPeers.has(plain);
  } catch { return false; }
  return false;
}

function toBuffer(input) {
  if (Buffer.isBuffer(input)) return input;
  if (input instanceof Uint8Array) return Buffer.from(input.buffer, input.byteOffset, input.byteLength);
  if (typeof input === 'string') return Buffer.from(input, 'latin1');
  return null;
}

const startsWithPrefix = (buf, prefix) => {
  const n = Math.min(buf.length, prefix.length);
  return buf.subarray(0, n).equals(prefix.subarray(0, n));
};

function formatIpv6(bytes) {
  const groups = [];
  for (let i = 0; i < 8; i++) groups.push(bytes.readUInt16BE(i * 2));
  // Longest run of two or more zero groups compresses to '::' (first on a tie).
  let bestAt = -1, bestLen = 0, at = -1, len = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) { if (at < 0) { at = i; len = 1; } else len++; if (len > bestLen) { bestAt = at; bestLen = len; } }
    else { at = -1; len = 0; }
  }
  const hex = (g) => g.toString(16);
  if (bestLen < 2) return groups.map(hex).join(':');
  const left = groups.slice(0, bestAt).map(hex).join(':');
  const right = groups.slice(bestAt + bestLen).map(hex).join(':');
  return `${left}::${right}`;
}

function parsePort(text) {
  if (!/^\d+$/.test(text)) return null;
  const n = Number(text);
  return Number.isInteger(n) && n >= 0 && n <= 65535 ? n : null;
}

function parseV1(buf) {
  const crlf = buf.indexOf('\r\n');
  if (crlf < 0) {
    if (buf.length > V1_MAX) return false;
    if (buf.length < 6) return 'PROXY '.startsWith(buf.toString('latin1')) ? null : false;
    const head = buf.toString('latin1');
    if (!head.startsWith('PROXY ')) return false;
    const rest = head.slice(6);
    if (rest === '') return null;
    // Still a possible header? Possibilities: "TCP4", "TCP6" or "UNKNOWN"
    // typed so far, or the exact token plus a space and partial fields.
    for (const token of ['TCP4', 'TCP6', 'UNKNOWN']) {
      if (rest === token || token.startsWith(rest) || rest.startsWith(`${token} `)) return null;
    }
    return false;
  }
  if (crlf + 2 > V1_MAX) return false;
  const rest = Buffer.from(buf.subarray(crlf + 2));
  const none = { version: 1, srcIp: null, srcPort: null, dstIp: null, dstPort: null, rest };
  const line = buf.subarray(0, crlf).toString('latin1');
  if (line === 'PROXY UNKNOWN' || line.startsWith('PROXY UNKNOWN ')) return none;
  const parts = line.split(' ');
  if (parts.length !== 6 || parts.some((p) => p === '')) return false;
  const [magic, proto, srcIp, dstIp, srcPortText, dstPortText] = parts;
  if (magic !== 'PROXY') return false;
  const wantFamily = proto === 'TCP4' ? 4 : proto === 'TCP6' ? 6 : 0;
  if (!wantFamily) return false;
  if (isIP(srcIp) !== wantFamily || isIP(dstIp) !== wantFamily) return false;
  const srcPort = parsePort(srcPortText), dstPort = parsePort(dstPortText);
  if (srcPort === null || dstPort === null) return false;
  return { version: 1, srcIp, srcPort, dstIp, dstPort, rest };
}

function parseV2(buf) {
  if (buf.length < V2_SIG_SHORT.length) return null; // verified signature prefix
  if (buf.length === V2_SIG_SHORT.length) return null; // could still gain the LF (standard) or ver_cmd
  // base = signature length; ver_cmd/fam/len then follow at base..base+3.
  let base;
  if (buf.subarray(0, V2_SIG.length).equals(V2_SIG)) base = V2_SIG.length;
  else if ((buf[V2_SIG_SHORT.length] >> 4) === 2) base = V2_SIG_SHORT.length;
  else return false;
  if (buf.length < base + 4) return null;
  const verCmd = buf[base], famProto = buf[base + 1];
  if ((verCmd >> 4) !== 2) return false;
  const cmd = verCmd & 0x0f;
  if (cmd > 1) return false;
  const fam = famProto >> 4, transport = famProto & 0x0f;
  if (fam > 3 || transport > 2) return false;
  const len = buf.readUInt16BE(base + 2);
  const addrAt = base + 4;
  const total = addrAt + len;
  if (buf.length < total) return null;
  const rest = Buffer.from(buf.subarray(total));
  const none = { version: 2, srcIp: null, srcPort: null, dstIp: null, dstPort: null, rest };
  if (cmd === 0 || fam === 0) return none; // LOCAL / unspecified: keep the real peer
  if (fam === 1) {
    if (len < 12) return false;
    return {
      version: 2,
      srcIp: [...buf.subarray(addrAt, addrAt + 4)].join('.'), dstIp: [...buf.subarray(addrAt + 4, addrAt + 8)].join('.'),
      srcPort: buf.readUInt16BE(addrAt + 8), dstPort: buf.readUInt16BE(addrAt + 10), rest,
    };
  }
  if (fam === 2) {
    if (len < 36) return false;
    return {
      version: 2,
      srcIp: formatIpv6(buf.subarray(addrAt, addrAt + 16)), dstIp: formatIpv6(buf.subarray(addrAt + 16, addrAt + 32)),
      srcPort: buf.readUInt16BE(addrAt + 32), dstPort: buf.readUInt16BE(addrAt + 34), rest,
    };
  }
  // AF_UNIX: fixed 108-byte paths each. Reported as the address strings;
  // the installer only overrides for IP sources, so these pass through.
  if (len < 216) return false;
  const path = (from) => buf.subarray(from, from + 108).toString('latin1').split('\0')[0] || null;
  return { version: 2, srcIp: path(addrAt), dstIp: path(addrAt + 108), srcPort: null, dstPort: null, rest };
}

// parseProxyHeader(buffer) -> header | null (incomplete, could still become
// a header) | false (not a PROXY header). `rest` is what follows the header.
export function parseProxyHeader(input) {
  const buf = toBuffer(input);
  if (!buf) return false;
  if (buf.length === 0) return null;
  if (buf[0] === 0x0d) return startsWithPrefix(buf, V2_SIG_SHORT) ? parseV2(buf) : false;
  return startsWithPrefix(buf, Buffer.from('PROXY ')) ? parseV1(buf) : false;
}

// ---------------------------------------------------------------------------
// Installer. One dispatcher per patched server; handlers registered through
// any style while installed (createServer arg, .on, .once, prepend*) are
// stored in order and invoked only after the peek settles for that socket.

const patchedServers = new WeakSet();
const serverStates = new WeakMap();
let active = null; // { netObj, ServerClass, originals, patchedCreateServer, timeoutMs, refs }

function setPeer(socket, key, value) {
  try { Object.defineProperty(socket, key, { value, configurable: true, writable: true }); return; } catch { /* fall through */ }
  try { socket[key] = value; } catch { /* read-only socket: keep the real peer */ }
}

function offListener(socket, event, fn) {
  try { socket.off?.(event, fn); return; } catch { /* try the alias */ }
  try { socket.removeListener?.(event, fn); } catch { /* no listener API */ }
}

function isPatchableServer(server) {
  try {
    if (!active?.ServerClass || !server || typeof server !== 'object') return false;
    if (!(server instanceof active.ServerClass)) return false;
    if (HttpServer && server instanceof HttpServer) return false;
    return true;
  } catch { return false; }
}

function ensureDispatcher(server, state) {
  if (state.dispatcherRegistered) return;
  state.dispatcherRegistered = true;
  const dispatcher = (socket) => handleConnection(server, state, socket);
  state.dispatcher = dispatcher;
  try { state.orig.on.call(server, 'connection', dispatcher); } catch {
    try { server.on?.('connection', dispatcher); } catch { /* server has no listener API */ }
  }
}

function registerHandler(server, state, fn, { once = false, prepend = false } = {}) {
  if (typeof fn !== 'function') return;
  const entry = { fn, once };
  if (prepend) state.handlers.unshift(entry); else state.handlers.push(entry);
  ensureDispatcher(server, state);
}

function stateFor(server, timeoutMs) {
  const existing = serverStates.get(server);
  if (existing) return existing;
  // Capture delegation methods before any instance patch shadows them.
  // Real servers delegate to the pre-patch prototype methods; fake servers
  // (tests) delegate to their own captured methods.
  const protoOrig = active?.ServerClass && server instanceof active.ServerClass ? active.originals : null;
  const captured = (name) => (typeof server?.[name] === 'function' ? server[name] : undefined);
  const state = {
    handlers: [],
    // Captured per server, like timeoutMs, so both survive uninstall: a
    // patched server keeps peeking (and gating) after the patch is removed.
    trustedPeers: active?.trustedPeers,
    timeoutMs: Number.isFinite(timeoutMs) && timeoutMs >= 0 ? timeoutMs : DEFAULT_TIMEOUT_MS,
    dispatcherRegistered: false,
    orig: {
      on: protoOrig?.on || captured('on') || EventEmitter.prototype.on,
      addListener: protoOrig?.addListener || captured('addListener') || captured('on') || EventEmitter.prototype.on,
      once: protoOrig?.once || captured('once') || EventEmitter.prototype.once,
      prependListener: protoOrig?.prependListener || captured('prependListener') || EventEmitter.prototype.prependListener,
      prependOnceListener: protoOrig?.prependOnceListener || captured('prependOnceListener') || EventEmitter.prototype.prependOnceListener,
      off: protoOrig?.off || captured('off') || captured('removeListener') || EventEmitter.prototype.off,
      removeListener: protoOrig?.removeListener || captured('removeListener') || captured('off') || EventEmitter.prototype.removeListener,
      removeAllListeners: protoOrig?.removeAllListeners || captured('removeAllListeners') || EventEmitter.prototype.removeAllListeners,
    },
  };
  serverStates.set(server, state);
  patchedServers.add(server);
  installInstancePatches(server, state);
  return state;
}

function installInstancePatches(server, state) {
  const delegate = (name, event, fn) => (event === undefined ? state.orig[name].call(server) : state.orig[name].call(server, event, fn));
  const on = (event, fn) => {
    if (event !== 'connection' || typeof fn !== 'function') return delegate('on', event, fn);
    registerHandler(server, state, fn);
    return server;
  };
  const once = (event, fn) => {
    if (event !== 'connection' || typeof fn !== 'function') return delegate('once', event, fn);
    registerHandler(server, state, fn, { once: true });
    return server;
  };
  const prependListener = (event, fn) => {
    if (event !== 'connection' || typeof fn !== 'function') return delegate('prependListener', event, fn);
    registerHandler(server, state, fn, { prepend: true });
    return server;
  };
  const prependOnceListener = (event, fn) => {
    if (event !== 'connection' || typeof fn !== 'function') return delegate('prependOnceListener', event, fn);
    registerHandler(server, state, fn, { once: true, prepend: true });
    return server;
  };
  const off = (event, fn) => {
    if (event === 'connection' && typeof fn === 'function') {
      const at = state.handlers.findIndex((e) => e.fn === fn);
      if (at >= 0) { state.handlers.splice(at, 1); return server; }
    }
    return delegate('off', event, fn);
  };
  const removeAllListeners = (event) => {
    if (event === 'connection') { state.handlers = []; return server; }
    if (event === undefined) {
      state.handlers = [];
      const out = delegate('removeAllListeners', event);
      state.dispatcherRegistered = false; // the delegate removed the dispatcher too
      return out;
    }
    return delegate('removeAllListeners', event);
  };
  const assign = (key, fn) => {
    try { Object.defineProperty(server, key, { value: fn, configurable: true, writable: true }); } catch { /* frozen server */ }
  };
  assign('on', on);
  assign('addListener', on);
  assign('once', once);
  assign('prependListener', prependListener);
  assign('prependOnceListener', prependOnceListener);
  assign('off', off);
  assign('removeListener', off);
  assign('removeAllListeners', removeAllListeners);
}

function handleConnection(server, state, socket) {
  const invokeHandlers = (header, rest) => {
    // The header bytes are stripped either way; the claimed peer is only
    // honoured from a trusted frontend (see peerTrusted).
    if (header?.srcIp && isIP(header.srcIp) && peerTrusted(state.trustedPeers, socket?.remoteAddress)) {
      setPeer(socket, 'remoteAddress', header.srcIp);
      if (Number.isInteger(header.srcPort)) setPeer(socket, 'remotePort', header.srcPort);
    }
    let unshiftFailed = false;
    if (rest && rest.length) {
      if (typeof socket?.unshift === 'function') {
        try { socket.unshift(rest); } catch { unshiftFailed = true; }
      } else unshiftFailed = true;
    }
    // Resume before invoking: our peek paused the socket, and handlers add
    // their 'data' listener without resuming (the normal paused-at-connect
    // socket only starts flowing when a handler attaches, which requires
    // readableFlowing !== false). Resuming with no listener yet just leaves
    // the bytes buffered for the first handler listener.
    try { socket?.resume?.(); } catch { /* fake or ended socket */ }
    const entries = [...state.handlers];
    state.handlers = state.handlers.filter((e) => !e.once || !entries.includes(e));
    for (const entry of entries) {
      try { entry.fn.call(server, socket); } catch {
        try { socket?.destroy?.(); } catch { /* gone */ }
        break;
      }
    }
    if (unshiftFailed && rest?.length && typeof socket?.emit === 'function') {
      try { socket.emit('data', rest); } catch { /* no data listener survived */ }
    }
  };

  if (!socket || (typeof socket !== 'object' && typeof socket !== 'function') || typeof socket.on !== 'function') {
    invokeHandlers(null, Buffer.alloc(0));
    return;
  }
  try {
    if (socket[HANDLED]) { invokeHandlers(null, Buffer.alloc(0)); return; }
    Object.defineProperty(socket, HANDLED, { value: true, configurable: true });
  } catch { /* non-extensible socket: peek anyway, handlers run once via dispatcher */ }

  let buf = Buffer.alloc(0);
  let settled = false;
  const cleanup = () => {
    offListener(socket, 'data', onData);
    offListener(socket, 'end', onEnd);
    offListener(socket, 'close', onClose);
    offListener(socket, 'error', onError);
  };
  const finish = (header, rest, { skip = false } = {}) => {
    if (settled) return;
    settled = true;
    clearTimeout(timer);
    cleanup();
    if (skip) return; // peer already gone: registering a session would leak it
    invokeHandlers(header, rest);
  };
  const decideWithBuffered = () => {
    let parsed = null;
    try { parsed = parseProxyHeader(buf); } catch { parsed = false; }
    if (parsed) finish(parsed, parsed.rest);
    else finish(null, buf);
  };
  const onData = (chunk) => {
    try { socket.pause?.(); } catch { /* ignore */ }
    const piece = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    buf = buf.length ? Buffer.concat([buf, piece]) : piece;
    let parsed = null;
    try { parsed = parseProxyHeader(buf); } catch { parsed = false; }
    if (parsed === false) finish(null, buf);
    else if (parsed) finish(parsed, parsed.rest);
    else if (buf.length > PEEK_MAX) finish(null, buf);
    else { try { socket.resume?.(); } catch { /* ignore */ } }
  };
  const onEnd = () => decideWithBuffered();
  const onClose = () => finish(null, buf, { skip: true });
  const onError = () => finish(null, buf, { skip: true });
  const timer = setTimeout(() => finish(null, buf), state.timeoutMs);
  timer.unref?.();
  try {
    socket.on('data', onData);
    socket.on('end', onEnd);
    socket.on('close', onClose);
    socket.on('error', onError);
  } catch {
    finish(null, buf);
  }
}

function trustedFrom(options) {
  if (!options || typeof options !== 'object') return undefined;
  for (const key of ['trustedPeers', 'trusted', 'trust', 'proxyTrust']) {
    if (options[key] !== undefined) return options[key];
  }
  return undefined;
}

function timeoutFrom(options) {
  if (typeof options === 'number') return options;
  if (options && typeof options === 'object') {
    for (const key of ['timeoutMs', 'timeout', 'ms', 'headerTimeoutMs', 'proxyTimeoutMs']) {
      if (Number.isFinite(Number(options[key])) && options[key] !== '') return Number(options[key]);
    }
  }
  return undefined;
}

// installProxyProtocol(netModule[, { timeoutMs, trustedPeers } | ms]) -> uninstall()
// Patching an already-installed module only raises the reference count.
export function installProxyProtocol(netModule, options) {
  let netObj = netModule && typeof netModule === 'object' ? netModule : null;
  if (netObj?.default && typeof netObj.default === 'object') netObj = netObj.default;
  if (!netObj || typeof netObj.createServer !== 'function') throw new TypeError('installProxyProtocol(netModule): a net module with createServer is required');
  const timeoutMs = timeoutFrom(options);
  const trustedPeers = trustedFrom(options);

  if (active && active.netObj === netObj) {
    active.refs++;
    if (timeoutMs !== undefined && timeoutMs >= 0) active.timeoutMs = timeoutMs;
    if (trustedPeers !== undefined) active.trustedPeers = trustedPeers;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      if (active) active.refs = Math.max(0, active.refs - 1);
    };
  }
  if (active) { // a different module object: stack a fresh patch on top is overkill; share the refcounted one
    active.refs++;
    let released = false;
    return () => { if (!released) { released = true; if (active) active.refs = Math.max(0, active.refs - 1); } };
  }

  const ServerClass = typeof netObj.Server === 'function' ? netObj.Server : null;
  const originals = {};
  const proto = ServerClass?.prototype || null;
  for (const name of ['on', 'addListener', 'once', 'prependListener', 'prependOnceListener', 'off', 'removeListener', 'removeAllListeners']) {
    try { originals[name] = proto[name]; } catch { originals[name] = undefined; }
  }
  const originalCreateServer = netObj.createServer;

  const patchedOn = function (event, fn) {
    if (event !== 'connection' || typeof fn !== 'function' || !isPatchableServer(this)) return originals.on.call(this, event, fn);
    registerHandler(this, stateFor(this, stateTimeout()), fn);
    return this;
  };
  const patchedOnce = function (event, fn) {
    if (event !== 'connection' || typeof fn !== 'function' || !isPatchableServer(this)) return originals.once.call(this, event, fn);
    registerHandler(this, stateFor(this, stateTimeout()), fn, { once: true });
    return this;
  };
  const patchedPrepend = function (event, fn) {
    if (event !== 'connection' || typeof fn !== 'function' || !isPatchableServer(this)) return originals.prependListener.call(this, event, fn);
    registerHandler(this, stateFor(this, stateTimeout()), fn, { prepend: true });
    return this;
  };
  const patchedPrependOnce = function (event, fn) {
    if (event !== 'connection' || typeof fn !== 'function' || !isPatchableServer(this)) return originals.prependOnceListener.call(this, event, fn);
    registerHandler(this, stateFor(this, stateTimeout()), fn, { once: true, prepend: true });
    return this;
  };
  const patchedOff = function (event, fn) {
    if (event === 'connection' && typeof fn === 'function' && isPatchableServer(this)) {
      const state = serverStates.get(this);
      const at = state?.handlers.findIndex((e) => e.fn === fn) ?? -1;
      if (at >= 0) { state.handlers.splice(at, 1); return this; }
    }
    return originals.off.call(this, event, fn);
  };
  const patchedRemoveAll = function (event) {
    if (isPatchableServer(this)) {
      const state = serverStates.get(this);
      if (event === 'connection') { if (state) state.handlers = []; return this; }
      if (event === undefined && state) {
        state.handlers = [];
        const out = originals.removeAllListeners.call(this);
        state.dispatcherRegistered = false;
        return out;
      }
    }
    return event === undefined ? originals.removeAllListeners.call(this) : originals.removeAllListeners.call(this, event);
  };
  const stateTimeout = () => active?.timeoutMs ?? DEFAULT_TIMEOUT_MS;

  const patchedCreateServer = (...args) => {
    let optionsArg = null, handler = null;
    if (typeof args[0] === 'function') handler = args[0];
    else {
      optionsArg = args[0] ?? null;
      if (typeof args[1] === 'function') handler = args[1];
    }
    if (optionsArg && typeof optionsArg === 'object' && optionsArg.path) return originalCreateServer(...args); // IPC: no TCP peer to claim
    const server = optionsArg ? originalCreateServer(optionsArg) : originalCreateServer();
    try {
      const state = stateFor(server, stateTimeout());
      if (handler) registerHandler(server, state, handler);
    } catch {
      if (handler) { try { server.on?.('connection', handler); } catch { /* leave unpatched */ } }
    }
    return server;
  };

  active = {
    netObj, ServerClass, originals, patchedCreateServer,
    timeoutMs: timeoutMs !== undefined && timeoutMs >= 0 ? timeoutMs : DEFAULT_TIMEOUT_MS,
    trustedPeers,
    refs: 1,
  };
  try { netObj.createServer = patchedCreateServer; } catch { /* read-only module object: prototype patch still applies */ }
  const assignProto = (name, fn) => { if (!proto || !originals[name]) return; try { proto[name] = fn; } catch { /* frozen prototype */ } };
  assignProto('on', patchedOn);
  assignProto('addListener', patchedOn);
  assignProto('once', patchedOnce);
  assignProto('prependListener', patchedPrepend);
  assignProto('prependOnceListener', patchedPrependOnce);
  assignProto('off', patchedOff);
  assignProto('removeListener', patchedOff);
  assignProto('removeAllListeners', patchedRemoveAll);

  let released = false;
  return function uninstall() {
    if (released) return;
    released = true;
    if (!active || active.refs <= 0) return;
    active.refs--;
    if (active.refs > 0) return;
    try { if (netObj.createServer === patchedCreateServer) netObj.createServer = originalCreateServer; } catch { /* ignore */ }
    for (const name of Object.keys(originals)) {
      try {
        if (originals[name] === undefined) delete proto[name];
        else proto[name] = originals[name];
      } catch { /* frozen prototype */ }
    }
    active = null;
    // Patched servers keep their state, dispatcher and instance wrappers.
  };
}

// Default export is the installer itself, with the parser attached, so both
// `import { installProxyProtocol }` and default-import callers work.
export default Object.assign(installProxyProtocol, { parseProxyHeader, installProxyProtocol });
