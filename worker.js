import { connect } from 'cloudflare:sockets';

const SECRET_DEFAULT = '1234';
const NAT64_PREFIXES = [
  '2602:fc59:b0:64::',
  '2602:fc59:11:64::',
  '2a02:898:146:64::',
]; // برای غیرفعال کردن NAT64 در ورکر، آرایه را [] کنید
const PROXY_CONCURRENT_DIAL = 2;
const TCP_CONCURRENT_DIAL = 2;
const TCP_CONNECT_TIMEOUT_MS = 4000;
const MAX_DOH_CACHE_ENTRIES = 256;
const MAX_QUEUE_BYTES = 8 * 1024 * 1024;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();
const okBytes = textEncoder.encode('OK');

function xorBuf(buf, key) {
  const src = toUint8Array(buf);
  const len = src.length;
  const out = new Uint8Array(len);
  if (len === 0) return out;

  const kLen = key.length;
  if (kLen === 16 && len >= 32) {
    const keyCopy = new Uint8Array(16);
    keyCopy.set(key);
    const kDv = new DataView(keyCopy.buffer, keyCopy.byteOffset, 16);
    const kWords = [
      kDv.getUint32(0, true),
      kDv.getUint32(4, true),
      kDv.getUint32(8, true),
      kDv.getUint32(12, true),
    ];

    const outDv = new DataView(out.buffer, out.byteOffset, out.byteLength);
    const srcDv = new DataView(src.buffer, src.byteOffset, src.byteLength);

    const alignedWords = len >> 2;
    for (let w = 0; w < alignedWords; w++) {
      const off = w * 4;
      const val = srcDv.getUint32(off, true) ^ kWords[w & 3];
      outDv.setUint32(off, val, true);
    }

    const tailStart = alignedWords * 4;
    for (let i = tailStart; i < len; i++) {
      out[i] = src[i] ^ keyCopy[i & 15];
    }
    return out;
  }

  for (let i = 0; i < len; i++) {
    out[i] = src[i] ^ key[i % kLen];
  }
  return out;
}

async function hmacSha256(key, data) {
  const k = await crypto.subtle.importKey(
    'raw',
    key,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, data));
}

function createTcpConnector(request) {
  if (typeof connect === 'function') {
    return (options, init) => (init === undefined ? connect(options) : connect(options, init));
  }
  const fetcher = request?.fetcher;
  if (fetcher && typeof fetcher.connect === 'function') {
    return (options, init) =>
      init === undefined ? fetcher.connect(options) : fetcher.connect(options, init);
  }
  throw new Error('TCP connect unavailable');
}

export default {
  async fetch(req, env) {
    try {
      const up = (req.headers.get('Upgrade') || '').toLowerCase();
      if (up !== 'websocket') {
        return new Response(html(), {
          status: 200,
          headers: { 'content-type': 'text/html;charset=utf-8' },
        });
      }
      return await wsHandler(req, env);
    } catch (err) {
      console.error('fetch error:', err);
      return new Response('Internal Server Error', { status: 500 });
    }
  },
};

function getNat64Prefixes(env) {
  if (env && env.NAT64_PREFIXES !== undefined && String(env.NAT64_PREFIXES).trim() !== '') {
    return String(env.NAT64_PREFIXES)
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  }
  if (env && env.NAT64_PREFIX !== undefined && String(env.NAT64_PREFIX).trim() !== '') {
    return String(env.NAT64_PREFIX)
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  }
  return NAT64_PREFIXES;
}

async function wsHandler(req, env) {
  const pair = new WebSocketPair();
  const client = pair[0];
  const server = pair[1];
  server.accept({ allowHalfOpen: true });
  server.binaryType = 'arraybuffer';

  const subproto = 'chat.v2';
  const rawSecret =
    env && env.SECRET !== undefined && env.SECRET !== ''
      ? String(env.SECRET)
      : SECRET_DEFAULT;

  const st = {
    ready: false,
    key: null,
    sock: null,
    wr: null,
    q: [],
    qHead: 0,
    qb: 0,
    dead: false,
    secret: rawSecret,
    nat64Prefixes: getNat64Prefixes(env),
    tcpConnect: null,
  };

  server.addEventListener('message', async (ev) => {
    if (st.dead) return;
    try {
      const d = toUint8Array(ev.data);
      if (!st.ready) {
        if (!st.secret || st.secret.length < 1) {
          safeClose(server, 1002, '');
          st.dead = true;
          return;
        }
        const hs = parseInit(d, st.secret);
        if (!hs.ok) {
          safeClose(server, 1002, '');
          st.dead = true;
          return;
        }
        st.ready = true;
        st.key = hs.key;
        st.tcpConnect = createTcpConnector(req);
        await dial(server, st, hs);
        const ackRaw = await hmacSha256(st.key, okBytes);
        await safeSend(server, xorBuf(ackRaw.subarray(0, 16), st.key));
        if (hs.payload && hs.payload.byteLength > 0) {
          await write(st, hs.payload);
        }
        await drain(st);
      } else if (st.wr) {
        await write(st, xorBuf(d, st.key));
      } else {
        if (st.qb + d.byteLength > MAX_QUEUE_BYTES) {
          safeClose(server, 1009, '');
          st.dead = true;
          destroy(st);
          return;
        }
        const decoded = xorBuf(d, st.key);
        st.q.push(decoded);
        st.qb += decoded.byteLength;
      }
    } catch (e) {
      console.error('ws msg:', e);
      st.dead = true;
      destroy(st);
      safeClose(server, 1011, '');
    }
  });

  server.addEventListener('close', () => {
    st.dead = true;
    destroy(st);
  });

  server.addEventListener('error', () => {
    st.dead = true;
    destroy(st);
  });

  return new Response(null, {
    status: 101,
    webSocket: client,
    headers: { 'sec-websocket-protocol': subproto },
  });
}

/**
 * Encrypted init body format (after 16-byte nonce):
 * [1B cmd] [2B port] [1B atype] [addr...] [2B proxyipLen] [proxyip utf8 bytes] [payload...]
 */
function parseInit(data, secret) {
  if (!data || data.byteLength < 16 + 1 + 2 + 1 + 2) return { ok: false };
  const nonce = data.subarray(0, 16);
  const tb = textEncoder.encode(secret);
  if (tb.length < 1) return { ok: false };

  const key = new Uint8Array(16);
  for (let i = 0; i < 16; i++) key[i] = tb[i % tb.length] ^ nonce[i];

  const body = xorBuf(data.subarray(16), key);
  if (body.byteLength < 1 + 2 + 1 + 2) return { ok: false };

  let p = 0;
  const cmd = body[p++];
  if (cmd !== 1 && cmd !== 2) return { ok: false };

  const port = (body[p] << 8) | body[p + 1];
  p += 2;
  if (port <= 0 || port > 65535) return { ok: false };

  const at = body[p++];
  let host = '';
  if (at === 1) {
    if (p + 4 > body.byteLength) return { ok: false };
    host = `${body[p]}.${body[p + 1]}.${body[p + 2]}.${body[p + 3]}`;
    p += 4;
  } else if (at === 2) {
    if (p + 1 > body.byteLength) return { ok: false };
    const l = body[p++];
    if (l === 0 || p + l > body.byteLength) return { ok: false };
    host = textDecoder.decode(body.subarray(p, p + l));
    p += l;
  } else if (at === 3) {
    if (p + 16 > body.byteLength) return { ok: false };
    const a = [];
    for (let i = 0; i < 8; i++) {
      a.push(((body[p + i * 2] << 8) | body[p + i * 2 + 1]).toString(16));
    }
    host = a.join(':');
    p += 16;
  } else {
    return { ok: false };
  }
  if (!host) return { ok: false };

  if (p + 2 > body.byteLength) return { ok: false };
  const proxyLen = (body[p] << 8) | body[p + 1];
  p += 2;
  if (p + proxyLen > body.byteLength) return { ok: false };

  const proxyip =
    proxyLen > 0 ? textDecoder.decode(body.subarray(p, p + proxyLen)).trim() : '';
  p += proxyLen;

  return {
    ok: true,
    hostname: host,
    port,
    proxyip,
    key,
    payload: body.subarray(p),
  };
}

function parseIpv4Quad(host) {
  const m = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const bytes = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (bytes.some((b) => b < 0 || b > 255)) return null;
  return bytes;
}

function parseNat64Prefix96(prefix) {
  if (!prefix) return null;
  const clean = prefix.trim().replace(/^\[|\]$/g, '').split('/')[0];
  if (!clean.includes(':')) return null;

  const parts = clean.split('::');
  if (parts.length > 2) return null;

  const head = parts[0] ? parts[0].split(':').filter(Boolean) : [];
  const tail = parts.length === 2 && parts[1] ? parts[1].split(':').filter(Boolean) : [];
  const missing = 8 - (head.length + tail.length);
  if (missing < 0) return null;

  const full = parts.length === 2
    ? [...head, ...Array(missing).fill('0'), ...tail]
    : head;
  if (full.length !== 8) return null;

  const bytes = new Uint8Array(12);
  for (let i = 0; i < 6; i++) {
    const v = parseInt(full[i], 16);
    if (Number.isNaN(v) || v < 0 || v > 0xffff) return null;
    bytes[i * 2] = (v >> 8) & 0xff;
    bytes[i * 2 + 1] = v & 0xff;
  }
  return bytes;
}

function formatNat64Address(prefix12, v4Bytes) {
  const full = new Uint8Array(16);
  full.set(prefix12, 0);
  full.set(v4Bytes, 12);
  const hextets = [];
  for (let i = 0; i < 16; i += 2) {
    hextets.push(((full[i] << 8) | full[i + 1]).toString(16));
  }
  return hextets.join(':');
}

async function resolveNat64Targets(hostname, prefixes) {
  const prefix12List = prefixes.map(parseNat64Prefix96).filter(Boolean);
  if (!prefix12List.length) return [];

  const clean = hostname.trim().replace(/^\[|\]$/g, '');
  let v4List = [];
  const directV4 = parseIpv4Quad(clean);
  if (directV4) {
    v4List = [directV4];
  } else if (!clean.includes(':')) {
    const aRes = await dohQuery(clean, 'A');
    v4List = aRes
      .filter((r) => r.type === 1)
      .map((r) => parseIpv4Quad(r.data))
      .filter(Boolean);
  }

  const out = [];
  for (const p12 of prefix12List) {
    for (const v4 of v4List) {
      out.push(formatNat64Address(p12, v4));
    }
  }
  return [...new Set(out)];
}

// DoH cache
const dohCache = new Map();

function putDohCache(key, entry) {
  if (dohCache.size >= MAX_DOH_CACHE_ENTRIES) {
    const oldestKey = dohCache.keys().next().value;
    if (oldestKey !== undefined) dohCache.delete(oldestKey);
  }
  dohCache.set(key, entry);
}

async function dohQuery(domain, rtype, doh = 'https://cloudflare-dns.com/dns-query') {
  const key = `${domain}:${rtype}`;
  const now = Date.now();
  const cached = dohCache.get(key);
  if (cached && now < cached.exp) return cached.data;

  const qtype = { A: 1, TXT: 16, AAAA: 28 }[rtype] || 1;
  const parts = domain.replace(/\.$/, '').split('.').filter(Boolean);
  if (!parts.length) return [];

  const qnameParts = [];
  for (const label of parts) {
    const b = textEncoder.encode(label);
    if (b.length === 0 || b.length > 63) return [];
    qnameParts.push(new Uint8Array([b.length]), b);
  }
  qnameParts.push(new Uint8Array([0]));
  const qname = concat(qnameParts);

  const q = new Uint8Array(12 + qname.length + 4);
  const dv = new DataView(q.buffer, q.byteOffset, q.byteLength);
  dv.setUint16(0, Math.floor(Math.random() * 65535), false);
  dv.setUint16(2, 0x0100, false);
  dv.setUint16(4, 1, false);
  q.set(qname, 12);
  dv.setUint16(12 + qname.length, qtype, false);
  dv.setUint16(12 + qname.length + 2, 1, false);

  try {
    const resp = await fetch(doh, {
      method: 'POST',
      headers: {
        'content-type': 'application/dns-message',
        accept: 'application/dns-message',
      },
      body: q,
    });
    if (!resp.ok) return [];
    const buf = new Uint8Array(await resp.arrayBuffer());
    if (buf.byteLength < 12) return [];

    const rdv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    const qd = rdv.getUint16(4, false);
    const an = rdv.getUint16(6, false);
    let off = 12;

    for (let i = 0; i < qd; i++) {
      while (off < buf.length && buf[off] !== 0) {
        if ((buf[off] & 0xc0) === 0xc0) {
          off += 2;
          break;
        }
        off += buf[off] + 1;
      }
      if (off < buf.length && buf[off] === 0) off += 1;
      off += 4;
    }

    const ans = [];
    for (let i = 0; i < an && off + 10 <= buf.length; i++) {
      while (off < buf.length && buf[off] !== 0) {
        if ((buf[off] & 0xc0) === 0xc0) {
          off += 2;
          break;
        }
        off += buf[off] + 1;
      }
      if (off < buf.length && buf[off] === 0) off += 1;
      if (off + 10 > buf.length) break;

      const type = rdv.getUint16(off, false);
      off += 2;
      off += 2; // class
      const ttl = rdv.getUint32(off, false);
      off += 4;
      const rdlen = rdv.getUint16(off, false);
      off += 2;
      if (off + rdlen > buf.length) break;

      const rdata = buf.subarray(off, off + rdlen);
      off += rdlen;

      let data = '';
      if (type === 1 && rdlen === 4) {
        data = `${rdata[0]}.${rdata[1]}.${rdata[2]}.${rdata[3]}`;
      } else if (type === 28 && rdlen === 16) {
        const s = [];
        for (let j = 0; j < 16; j += 2) {
          s.push(((rdata[j] << 8) | rdata[j + 1]).toString(16));
        }
        data = s.join(':');
      } else if (type === 16) {
        let o = 0;
        const ps = [];
        while (o < rdlen) {
          const l = rdata[o++];
          if (o + l > rdlen) break;
          ps.push(textDecoder.decode(rdata.subarray(o, o + l)));
          o += l;
        }
        data = ps.join('');
      }
      ans.push({ type, data, ttl });
    }

    const related = ans.filter((a) => a.type === qtype);
    const minTTL = related.length ? Math.min(...related.map((a) => a.ttl)) : 300;
    putDohCache(key, { data: ans, exp: now + Math.max(minTTL || 300, 300) * 1000 });
    return ans;
  } catch (e) {
    return [];
  }
}

function concat(arrays) {
  const total = arrays.reduce((s, a) => s + a.byteLength, 0);
  const out = new Uint8Array(total);
  let o = 0;
  for (const a of arrays) {
    out.set(a, o);
    o += a.byteLength;
  }
  return out;
}

function isIP(s) {
  return (
    /^\d{1,3}(\.\d{1,3}){3}$/.test(s) ||
    (s.includes(':') && /^[0-9a-fA-F:]+$/.test(s))
  );
}

async function resolveAddressPort(proxyIP, targetDomain, seedSource) {
  const proxyList = proxyIP
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const allAddrs = [];

  function parseHostPort(s) {
    if (s.startsWith('[')) {
      const m = s.match(/^\[([^\]]+)\]:(\d+)$/);
      if (m) return [m[1], parseInt(m[2], 10)];
    }
    const idx = s.lastIndexOf(':');
    if (idx > 0 && /^\d+$/.test(s.slice(idx + 1))) {
      return [s.slice(0, idx), parseInt(s.slice(idx + 1), 10)];
    }
    return [s, 443];
  }

  function parseTXT(txtData) {
    return txtData
      .flatMap((d) => {
        if (d.startsWith('"') && d.endsWith('"')) d = d.slice(1, -1);
        return d
          .replace(/\\010/g, ',')
          .replace(/\n/g, ',')
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean);
      })
      .map((p) => parseHostPort(p));
  }

  for (const raw of proxyList) {
    let [host, port] = parseHostPort(raw);
    const tp = raw.match(/\.tp(\d+)/);
    if (tp) port = parseInt(tp[1], 10);
    if (isIP(host)) {
      allAddrs.push([host, port]);
      continue;
    }
    const [txt, a] = await Promise.all([dohQuery(host, 'TXT'), dohQuery(host, 'A')]);
    const txtData = txt.filter((r) => r.type === 16).map((r) => r.data);
    const txtAddrs = parseTXT(txtData);
    if (txtAddrs.length) {
      allAddrs.push(...txtAddrs);
      continue;
    }
    const aData = a.filter((r) => r.type === 1).map((r) => r.data);
    if (aData.length) {
      allAddrs.push(...aData.map((ip) => [ip, port]));
      continue;
    }
    const aaaa = await dohQuery(host, 'AAAA');
    const aaaaData = aaaa.filter((r) => r.type === 28).map((r) => `[${r.data}]`);
    if (aaaaData.length) {
      allAddrs.push(...aaaaData.map((ip) => [ip, port]));
    } else {
      allAddrs.push([host, port]);
    }
  }

  const targetRoot = targetDomain.includes('.')
    ? targetDomain.split('.').slice(-2).join('.')
    : targetDomain;
  let seed = [...(targetRoot + seedSource)].reduce((a, c) => a + c.charCodeAt(0), 0);
  allAddrs.sort((a, b) => a[0].localeCompare(b[0]));
  const shuffled = [...allAddrs].sort(
    () => ((seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff) - 0.5
  );
  return shuffled.slice(0, 8);
}

async function connectProxyIP(
  tcpConnect,
  allAddrs,
  initialData,
  fallbackHost,
  fallbackPort,
  fallback = true
) {
  if (allAddrs && allAddrs.length > 0) {
    const concurrency = Math.max(1, PROXY_CONCURRENT_DIAL);
    for (let i = 0; i < allAddrs.length; i += concurrency) {
      const candidates = [];
      for (let j = 0; j < concurrency && i + j < allAddrs.length; j++) {
        const [h, p] = allAddrs[i + j];
        candidates.push({ hostname: h, port: p });
      }
      try {
        const winner = await openConcurrentCandidates(tcpConnect, candidates);
        if (dataLength(initialData) > 0) await writeInitial(winner.socket, initialData);
        return winner.socket;
      } catch (e) {
        console.error(`[proxyip] batch ${i} fail:`, e?.message || e);
      }
    }
  }
  if (fallback) {
    const sock = await openTcpSocket(tcpConnect, fallbackHost, fallbackPort);
    if (dataLength(initialData) > 0) await writeInitial(sock, initialData);
    return sock;
  }
  throw new Error('[proxyip] all failed');
}

async function openConcurrentCandidates(tcpConnect, candidates) {
  if (candidates.length === 1) {
    return {
      socket: await openTcpSocket(tcpConnect, candidates[0].hostname, candidates[0].port),
      candidate: candidates[0],
    };
  }
  const attempts = candidates.map((c) =>
    openTcpSocket(tcpConnect, c.hostname, c.port).then((s) => ({ socket: s, candidate: c }))
  );
  const winner = await Promise.any(attempts);
  for (const a of attempts) {
    a.then((w) => {
      if (w.socket !== winner.socket) {
        try {
          w.socket.close();
        } catch {}
      }
    }).catch(() => {});
  }
  return winner;
}

async function openTcpSocket(tcpConnect, host, port) {
  const sock = tcpConnect({ hostname: host, port });
  await withTimeout(sock.opened, TCP_CONNECT_TIMEOUT_MS, `connect ${host}:${port}`);
  return sock;
}

async function writeInitial(sock, data) {
  if (dataLength(data) <= 0) return;
  const w = sock.writable.getWriter();
  try {
    await w.write(toUint8Array(data));
  } finally {
    try {
      w.releaseLock();
    } catch {}
  }
}

function toUint8Array(d) {
  if (d instanceof Uint8Array) return d;
  if (d instanceof ArrayBuffer) return new Uint8Array(d);
  if (ArrayBuffer.isView(d)) return new Uint8Array(d.buffer, d.byteOffset, d.byteLength);
  return new Uint8Array(d || 0);
}

function dataLength(d) {
  return d ? d.byteLength ?? d.length ?? 0 : 0;
}

async function dial(server, st, hs) {
  const { hostname, port, proxyip, payload } = hs;
  let sock = null;
  const errs = [];

  if (Array.isArray(st.nat64Prefixes) && st.nat64Prefixes.length > 0) {
    try {
      const nat64Targets = await resolveNat64Targets(hostname, st.nat64Prefixes);
      for (let i = 0; i < nat64Targets.length && !sock; i += TCP_CONCURRENT_DIAL) {
        const candidates = nat64Targets
          .slice(i, i + TCP_CONCURRENT_DIAL)
          .map((h) => ({ hostname: h, port }));
        try {
          sock = await openConcurrentCandidates(st.tcpConnect, candidates).then((r) => r.socket);
          if (dataLength(payload) > 0) await writeInitial(sock, payload);
        } catch (batchErr) {
          errs.push(`nat64[${i}]: ${batchErr?.message || batchErr}`);
          sock = null;
        }
      }
    } catch (e) {
      errs.push('nat64: ' + (e?.message || e));
      sock = null;
    }
  }

  if (!sock) {
    try {
      sock = await openConcurrentCandidates(
        st.tcpConnect,
        Array.from({ length: TCP_CONCURRENT_DIAL }, () => ({ hostname, port }))
      ).then((r) => r.socket);
      if (dataLength(payload) > 0) await writeInitial(sock, payload);
    } catch (e) {
      errs.push('direct: ' + (e?.message || e));
      sock = null;
    }
  }

  if (!sock && proxyip) {
    try {
      const allAddrs = await resolveAddressPort(proxyip, hostname, st.secret);
      sock = await connectProxyIP(st.tcpConnect, allAddrs, payload, hostname, port, true);
    } catch (e) {
      errs.push('proxyip: ' + (e?.message || e));
      sock = null;
    }
  }

  if (!sock) {
    console.error('dial all failed:', errs.join(' | '));
    throw new Error('dial all failed: ' + errs.join(' | '));
  }

  st.sock = sock;
  st.wr = sock.writable.getWriter();

  (async () => {
    const rd = sock.readable.getReader();
    try {
      for (;;) {
        const { done, value } = await rd.read();
        if (done) break;
        if (!value?.byteLength) continue;
        if (st.dead) break;
        await safeSend(server, xorBuf(value, st.key));
      }
    } catch (e) {
      console.error('remote read:', e);
    } finally {
      try {
        rd.releaseLock();
      } catch {}
      st.dead = true;
      destroy(st);
      safeClose(server, 1000, '');
    }
  })();
}

async function safeSend(ws, data) {
  try {
    await ws.send(data);
  } catch {}
}

function safeClose(ws, code = 1000, reason = '') {
  try {
    ws.close(code, reason);
  } catch {}
}

async function withTimeout(p, ms, label) {
  let t;
  try {
    return await Promise.race([
      p,
      new Promise((_, rej) => {
        t = setTimeout(() => rej(new Error(label + ' timeout')), ms);
      }),
    ]);
  } finally {
    clearTimeout(t);
  }
}

async function write(st, b) {
  if (!st.wr) throw new Error('no writer');
  await st.wr.write(b);
}

async function drain(st) {
  while (st.qHead < st.q.length && st.wr) {
    const c = st.q[st.qHead++];
    st.qb -= c.byteLength;
    await write(st, c);
  }
  st.q.length = 0;
  st.qHead = 0;
  st.qb = 0;
}

function destroy(st) {
  try {
    st.wr?.releaseLock();
  } catch {}
  try {
    st.sock?.close();
  } catch {}
  st.wr = null;
  st.sock = null;
  st.q.length = 0;
  st.qHead = 0;
  st.qb = 0;
}

function html() {
  return '<!doctype html><html><head><title>nginx</title></head><body><h1>Welcome to nginx!</h1></body></html>';
}
