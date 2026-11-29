let DoH = "cloudflare-dns.com";
let jsonDoH = `https://${DoH}/resolve`;
let dnsDoH = `https://${DoH}/dns-query`;
let DoH路径 = 'dns-query';

// ============ 自定义 hosts 解析模块 ============
// 在 Worker 变量里添加文本变量 HOSTS（多行，格式同系统 hosts），可选 HOSTS_TTL（秒，默认 60）：
//   1.2.3.4       example.com www.example.com
//   2606:4700::1  example.com
//   10.0.0.8      *.internal.example.com
let HOSTS文本 = '';
let HOSTS_TTL = 60;

const TYPE = { A: 1, NS: 2, CNAME: 5, MX: 15, TXT: 16, AAAA: 28, SVCB: 64, HTTPS: 65, ANY: 255 };

let _cache = { src: null, table: null };

function ipv4ToBytes(s) {
  const p = s.split('.');
  if (p.length !== 4) return null;
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    if (!/^\d{1,3}$/.test(p[i])) return null;
    const n = +p[i];
    if (n > 255) return null;
    out[i] = n;
  }
  return out;
}

function ipv6ToBytes(s) {
  if (!s.includes(':')) return null;
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const split = h => (h === '' ? [] : h.split(':'));
  const head = split(halves[0]);
  const tail = halves.length === 2 ? split(halves[1]) : [];
  const total = head.length + tail.length;
  if (halves.length === 1 && total !== 8) return null;
  if (halves.length === 2 && total > 7) return null;
  const groups = [...head, ...Array(8 - total).fill('0'), ...tail];
  const out = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(groups[i])) return null;
    const n = parseInt(groups[i], 16);
    out[i * 2] = n >> 8;
    out[i * 2 + 1] = n & 255;
  }
  return out;
}

function parseHosts(text) {
  if (_cache.src === text) return _cache.table;
  const exact = new Map();
  const wild = new Map();
  for (let line of text.split(/\r?\n/)) {
    line = line.replace(/#.*/, '').trim();
    if (!line) continue;
    const parts = line.split(/\s+/);
    if (parts.length < 2) continue;
    const ip = parts[0];
    const v4 = ipv4ToBytes(ip);
    const v6 = v4 ? null : ipv6ToBytes(ip);
    if (!v4 && !v6) continue;
    for (let name of parts.slice(1)) {
      name = name.toLowerCase().replace(/\.$/, '');
      const isWild = name.startsWith('*.');
      const key = isWild ? name.slice(2) : name;
      const map = isWild ? wild : exact;
      if (!map.has(key)) map.set(key, { a: [], aaaa: [] });
      const entry = map.get(key);
      if (v4) entry.a.push({ text: ip, bytes: v4 });
      else entry.aaaa.push({ text: ip, bytes: v6 });
    }
  }
  const table = { exact, wild };
  _cache = { src: text, table };
  return table;
}

function lookup(table, name) {
  if (table.exact.has(name)) return table.exact.get(name);
  let rest = name;
  while (rest.includes('.')) {
    rest = rest.slice(rest.indexOf('.') + 1);
    if (table.wild.has(rest)) return table.wild.get(rest);
  }
  return null;
}

function b64urlDecode(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function parseQuestion(buf) {
  if (buf.length < 12) return null;
  const v = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  if (v.getUint16(4) !== 1) return null; // 只处理单个问题
  const flags = v.getUint16(2);
  if (((flags >> 11) & 0xf) !== 0) return null; // 只处理标准查询
  let off = 12;
  const labels = [];
  for (;;) {
    const len = buf[off];
    if (len === undefined) return null;
    if (len === 0) { off++; break; }
    if (len & 0xc0) return null;
    labels.push(new TextDecoder().decode(buf.subarray(off + 1, off + 1 + len)));
    off += 1 + len;
  }
  if (off + 4 > buf.length) return null;
  return {
    id: v.getUint16(0),
    flags,
    name: labels.join('.').toLowerCase(),
    qtype: v.getUint16(off),
    qclass: v.getUint16(off + 2),
    qEnd: off + 4,
  };
}

function buildResponse(buf, q, records, ttl) {
  const qlen = q.qEnd - 12;
  let size = 12 + qlen;
  for (const r of records) size += 12 + r.rdata.length;
  const out = new Uint8Array(size);
  const dv = new DataView(out.buffer);
  dv.setUint16(0, q.id);
  dv.setUint16(2, 0x8000 | (q.flags & 0x0100) | 0x0080); // QR + RD(回显) + RA
  dv.setUint16(4, 1);
  dv.setUint16(6, records.length);
  out.set(buf.subarray(12, q.qEnd), 12);
  let off = 12 + qlen;
  for (const r of records) {
    dv.setUint16(off, 0xc00c); // 指向问题段中的域名
    dv.setUint16(off + 2, r.type);
    dv.setUint16(off + 4, 1);
    dv.setUint32(off + 6, ttl);
    dv.setUint16(off + 10, r.rdata.length);
    out.set(r.rdata, off + 12);
    off += 12 + r.rdata.length;
  }
  return out;
}

function pickRecords(entry, qtype) {
  if (qtype === TYPE.A) return entry.a.map(x => ({ type: TYPE.A, rdata: x.bytes, text: x.text }));
  if (qtype === TYPE.AAAA) return entry.aaaa.map(x => ({ type: TYPE.AAAA, rdata: x.bytes, text: x.text }));
  return []; // 其它类型（含 HTTPS/SVCB）返回 NODATA，避免绕过自定义解析
}

const CORS = { 'access-control-allow-origin': '*' };

// 供内部 JSON 查询使用：命中返回 JSON 对象，否则返回 null
function hostsJsonResult(name, type) {
  if (!HOSTS文本) return null;
  name = String(name).toLowerCase().replace(/\.$/, '');
  const t = String(type || 'A').toUpperCase();
  const qtype = /^\d+$/.test(t) ? +t : TYPE[t];
  if (!qtype) return null;
  const entry = lookup(parseHosts(HOSTS文本), name);
  if (!entry) return null;
  const recs = pickRecords(entry, qtype);
  return {
    Status: 0, TC: false, RD: true, RA: true, AD: false, CD: false,
    Question: [{ name, type: qtype }],
    ...(recs.length ? { Answer: recs.map(r => ({ name, type: r.type, TTL: HOSTS_TTL, data: r.text })) } : {})
  };
}

// 命中自定义 hosts 返回 Response，否则返回 null（交给原逻辑转发上游）
async function handleHosts(request) {
  const r = await handleHosts内部(request);
  if (r) HOSTS命中.add(r);
  return r;
}

async function handleHosts内部(request) {
  if (!HOSTS文本) return null;
  const url = new URL(request.url);
  const ct = request.headers.get('content-type') || '';
  let wire = null;
  if (request.method === 'GET' && url.searchParams.has('dns')) {
    try { wire = b64urlDecode(url.searchParams.get('dns')); } catch { return null; }
  } else if (request.method === 'POST' && ct.includes('application/dns-message')) {
    wire = new Uint8Array(await request.clone().arrayBuffer());
  }

  if (wire) {
    const q = parseQuestion(wire);
    if (!q || q.qclass !== 1) return null;
    const entry = lookup(parseHosts(HOSTS文本), q.name);
    if (!entry) return null;
    const body = buildResponse(wire, q, pickRecords(entry, q.qtype), HOSTS_TTL);
    return new Response(body, {
      headers: { 'content-type': 'application/dns-message', 'cache-control': `max-age=${HOSTS_TTL}`, ...CORS }
    });
  }

  if (request.method === 'GET' && url.searchParams.has('name')) {
    const json = hostsJsonResult(url.searchParams.get('name'), url.searchParams.get('type') || 'A');
    if (!json) return null;
    return new Response(JSON.stringify(json), {
      headers: { 'content-type': 'application/json', 'cache-control': `max-age=${HOSTS_TTL}`, ...CORS }
    });
  }
  return null;
}

// 域名是否命中自定义 hosts（命中后任意记录类型都由本地应答）
function 域名命中Hosts(name) {
  if (!HOSTS文本) return false;
  return !!lookup(parseHosts(HOSTS文本), String(name).toLowerCase().replace(/\.$/, ''));
}

// 网页解析界面使用：先查自定义 hosts，未命中再查上游 DoH
// 不同上游的 JSON 格式不一：Question 可能是对象而非数组，这里统一成数组，避免合并结果时报错
function 规范化JSON(r) {
  if (!r || typeof r !== 'object') return r;
  for (const k of ['Question', 'Answer', 'Authority', 'Additional']) {
    if (r[k] && !Array.isArray(r[k])) r[k] = [r[k]];
  }
  return r;
}

let JSON用resolve = null; // 记住哪个上游的 /dns-query 不支持 JSON，之后直接走 /resolve
async function queryLocal(domain, type, ecs) {
  return 规范化JSON(await queryLocal内部(domain, type, ecs));
}

async function queryLocal内部(domain, type, ecs) {
  const 本地 = hostsJsonResult(domain, type);
  if (本地) return 本地;
  // 优先使用标准二进制 DoH（所有上游都支持），失败再回退到 JSON 接口
  try {
    return await 二进制查询JSON(domain, type, ecs);
  } catch (e) {
    console.error('二进制查询失败，回退 JSON 接口:', e && e.message);
  }
  if (JSON用resolve === DoH) return await queryDns(jsonDoH, domain, type, ecs);
  try {
    return await queryDns(dnsDoH, domain, type, ecs);
  } catch (e) {
    // 如 dns.google：/dns-query 只支持二进制格式，JSON 需走 /resolve
    const 结果 = await queryDns(jsonDoH, domain, type, ecs);
    JSON用resolve = DoH;
    return 结果;
  }
}
// ============ 自定义 hosts 解析模块结束 ============

// ============ EDNS Client Subnet（ECS）：把真实客户端网段传给上游 ============
// 变量（均可选）：ECS=0/false/off 关闭；ECS_V4 IPv4 前缀长度（默认 24）；ECS_V6 IPv6 前缀长度（默认 56）
// 出于隐私只发送截断后的网段（默认 /24、/56），不发送完整 IP。
let ECS开关 = true;
let ECS_V4 = 24;
let ECS_V6 = 56;

function b64urlEncode(u8) {
  let s = '';
  for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// 根据 CF-Connecting-IP 生成 ECS 信息；不可用时返回 null
function 客户端ECS(request) {
  if (!ECS开关) return null;
  const ip = request.headers.get('CF-Connecting-IP');
  if (!ip) return null;
  let family, bytes, prefix;
  const v4 = ipv4ToBytes(ip);
  if (v4) {
    family = 1; bytes = v4; prefix = ECS_V4;
  } else {
    const v6 = ipv6ToBytes(ip);
    if (!v6) return null;
    family = 2; bytes = v6; prefix = ECS_V6;
  }
  const nbytes = Math.ceil(prefix / 8);
  const addr = bytes.slice(0, nbytes);
  const rem = prefix % 8;
  if (rem) addr[nbytes - 1] &= (0xff << (8 - rem)) & 0xff; // 清零多余的位
  const full = new Uint8Array(family === 1 ? 4 : 16);
  full.set(addr);
  let text;
  if (family === 1) {
    text = [...full].join('.');
  } else {
    const g = [];
    for (let i = 0; i < 16; i += 2) g.push(((full[i] << 8) | full[i + 1]).toString(16));
    text = g.join(':');
  }
  return { family, prefix, addr, text: text + '/' + prefix };
}

// 向二进制 DNS 查询报文注入（或替换）ECS 选项；解析失败时原样返回，保证不影响正常解析
function 注入ECS(buf, ecs) {
  try {
    if (buf.length < 12) return buf;
    const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    const qd = dv.getUint16(4), an = dv.getUint16(6), ns = dv.getUint16(8), ar = dv.getUint16(10);
    let off = 12;
    const skipName = () => {
      for (;;) {
        const l = buf[off];
        if (l === undefined) throw new Error('bad');
        if (l === 0) { off++; return; }
        if ((l & 0xc0) === 0xc0) { off += 2; return; }
        off += 1 + l;
      }
    };
    for (let i = 0; i < qd; i++) { skipName(); off += 4; }
    for (let i = 0; i < an + ns; i++) { skipName(); off += 8; off += 2 + dv.getUint16(off); }

    let optStart = -1, optEnd = -1, optClass = 4096, optTtl = 0;
    const opts = [];
    for (let i = 0; i < ar; i++) {
      const start = off;
      skipName();
      const type = dv.getUint16(off), cls = dv.getUint16(off + 2), ttl = dv.getUint32(off + 4), rl = dv.getUint16(off + 8);
      const rdStart = off + 10, end = rdStart + rl;
      if (end > buf.length) throw new Error('bad');
      if (type === 41 && optStart < 0) {
        optStart = start; optEnd = end; optClass = cls; optTtl = ttl;
        let p = rdStart;
        while (p + 4 <= end) {
          const code = dv.getUint16(p), len = dv.getUint16(p + 2);
          if (p + 4 + len > end) throw new Error('bad');
          opts.push({ code, data: buf.subarray(p + 4, p + 4 + len) });
          p += 4 + len;
        }
      }
      off = end;
    }

    // 客户端自己声明了「不要使用我的网段」（source prefix = 0）时，尊重其隐私选择
    const old = opts.find(o => o.code === 8);
    if (old && old.data.length >= 4 && old.data[2] === 0) return buf;

    const ecsData = new Uint8Array(4 + ecs.addr.length);
    ecsData[0] = 0; ecsData[1] = ecs.family; ecsData[2] = ecs.prefix; ecsData[3] = 0;
    ecsData.set(ecs.addr, 4);
    const keep = opts.filter(o => o.code !== 8);
    let rdlen = 4 + ecsData.length;
    for (const o of keep) rdlen += 4 + o.data.length;

    const rr = new Uint8Array(11 + rdlen);
    const rv = new DataView(rr.buffer);
    rr[0] = 0; // 根域名
    rv.setUint16(1, 41);
    rv.setUint16(3, optClass);
    rv.setUint32(5, optTtl);
    rv.setUint16(9, rdlen);
    let p = 11;
    for (const o of keep) { rv.setUint16(p, o.code); rv.setUint16(p + 2, o.data.length); rr.set(o.data, p + 4); p += 4 + o.data.length; }
    rv.setUint16(p, 8); rv.setUint16(p + 2, ecsData.length); rr.set(ecsData, p + 4);

    let out;
    if (optStart >= 0) {
      out = new Uint8Array(optStart + rr.length + (buf.length - optEnd));
      out.set(buf.subarray(0, optStart), 0);
      out.set(rr, optStart);
      out.set(buf.subarray(optEnd), optStart + rr.length);
    } else {
      out = new Uint8Array(buf.length + rr.length);
      out.set(buf, 0);
      out.set(rr, buf.length);
      new DataView(out.buffer).setUint16(10, ar + 1);
    }
    return out;
  } catch (e) {
    return buf;
  }
}
// ============ ECS 模块结束 ============

// ============ 二进制 DoH 查询 → JSON ============
// 部分上游（如阿里 dns.alidns.com）的 JSON 接口需要账号认证，但标准二进制 DoH 所有服务都支持。
// 这里用二进制格式向上游查询，再转换成 Google 风格的 JSON，供网页工具和 JSON 客户端使用。
const DNS类型表 = { A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, SRV: 33, HTTPS: 65, CAA: 257, ANY: 255 };

function 构造查询(domain, qtype) {
  let host = String(domain).trim().replace(/\.$/, '');
  try { host = new URL('http://' + host).hostname; } catch (e) { /* 保持原样 */ }
  const bytes = [0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]; // id=0, RD=1, QDCOUNT=1
  for (const label of host.split('.')) {
    const e = new TextEncoder().encode(label);
    if (!e.length || e.length > 63) throw new Error('域名格式错误');
    bytes.push(e.length, ...e);
  }
  bytes.push(0, (qtype >> 8) & 255, qtype & 255, 0, 1);
  return Uint8Array.from(bytes);
}

function 读域名(buf, off) {
  const labels = [];
  let p = off, next = -1, jumps = 0;
  for (;;) {
    if (p >= buf.length) throw new Error('报文格式错误');
    const l = buf[p];
    if (l === 0) { p++; break; }
    if ((l & 0xc0) === 0xc0) {
      if (next < 0) next = p + 2;
      p = ((l & 0x3f) << 8) | buf[p + 1];
      if (++jumps > 20) throw new Error('报文格式错误');
      continue;
    }
    if (l & 0xc0) throw new Error('报文格式错误');
    labels.push(new TextDecoder().decode(buf.subarray(p + 1, p + 1 + l)));
    p += 1 + l;
  }
  return { name: labels.join('.') + '.', next: next < 0 ? p : next };
}

function ipv6文本(b) {
  const g = [];
  for (let i = 0; i < 16; i += 2) g.push((b[i] << 8) | b[i + 1]);
  let bs = -1, bl = 0;
  for (let i = 0; i < 8;) {
    if (g[i] === 0) {
      let j = i;
      while (j < 8 && g[j] === 0) j++;
      if (j - i > bl) { bs = i; bl = j - i; }
      i = j;
    } else i++;
  }
  const hex = x => x.toString(16);
  if (bl < 2) return g.map(hex).join(':');
  return g.slice(0, bs).map(hex).join(':') + '::' + g.slice(bs + bl).map(hex).join(':');
}

// 解析一条资源记录；OPT 记录返回 null
function 读记录(buf, dv, off) {
  const n = 读域名(buf, off);
  off = n.next;
  const type = dv.getUint16(off), ttl = dv.getUint32(off + 4), rl = dv.getUint16(off + 8);
  const rs = off + 10, re = rs + rl;
  if (re > buf.length) throw new Error('报文格式错误');
  let data;
  switch (type) {
    case 1: data = [...buf.subarray(rs, rs + 4)].join('.'); break;
    case 28: data = ipv6文本(buf.subarray(rs, rs + 16)); break;
    case 2: case 5: case 12: data = 读域名(buf, rs).name; break;
    case 15: data = dv.getUint16(rs) + ' ' + 读域名(buf, rs + 2).name; break;
    case 16: {
      const parts = [];
      for (let p = rs; p < re; p += 1 + buf[p]) parts.push(new TextDecoder().decode(buf.subarray(p + 1, p + 1 + buf[p])));
      data = '"' + parts.join('') + '"';
      break;
    }
    case 6: {
      const m = 读域名(buf, rs), r = 读域名(buf, m.next), q = r.next;
      data = [m.name, r.name, dv.getUint32(q), dv.getUint32(q + 4), dv.getUint32(q + 8), dv.getUint32(q + 12), dv.getUint32(q + 16)].join(' ');
      break;
    }
    case 33: data = dv.getUint16(rs) + ' ' + dv.getUint16(rs + 2) + ' ' + dv.getUint16(rs + 4) + ' ' + 读域名(buf, rs + 6).name; break;
    case 41: return { rec: null, next: re };
    default: data = '\\# ' + rl + ' ' + [...buf.subarray(rs, re)].map(x => x.toString(16).padStart(2, '0')).join('');
  }
  return { rec: { name: n.name, type, TTL: ttl, data }, next: re };
}

function 解析响应为JSON(buf) {
  if (buf.length < 12) throw new Error('响应报文过短');
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const flags = dv.getUint16(2);
  const qd = dv.getUint16(4), counts = [dv.getUint16(6), dv.getUint16(8), dv.getUint16(10)];
  let off = 12;
  const Question = [];
  for (let i = 0; i < qd; i++) {
    const n = 读域名(buf, off);
    Question.push({ name: n.name, type: dv.getUint16(n.next) });
    off = n.next + 4;
  }
  const sections = [[], [], []];
  for (let s = 0; s < 3; s++) {
    for (let i = 0; i < counts[s]; i++) {
      const r = 读记录(buf, dv, off);
      off = r.next;
      if (r.rec) sections[s].push(r.rec);
    }
  }
  const out = {
    Status: flags & 0xf, TC: !!(flags & 0x0200), RD: !!(flags & 0x0100), RA: !!(flags & 0x0080),
    AD: !!(flags & 0x0020), CD: !!(flags & 0x0010), Question
  };
  if (sections[0].length) out.Answer = sections[0];
  if (sections[1].length) out.Authority = sections[1];
  if (sections[2].length) out.Additional = sections[2];
  return out;
}

async function 二进制查询JSON(domain, type, ecs) {
  const t = String(type || 'A').toUpperCase();
  const qtype = /^\d+$/.test(t) ? +t : DNS类型表[t];
  if (!qtype) throw new Error('不支持的记录类型: ' + type);
  let q = 构造查询(domain, qtype);
  if (ecs) q = 注入ECS(q, ecs);
  let r = await fetch(dnsDoH, {
    method: 'POST',
    headers: { 'Accept': 'application/dns-message', 'Content-Type': 'application/dns-message' },
    body: q
  });
  if (!r.ok) { // 个别上游不接受 POST，改用 GET
    r = await fetch(dnsDoH + '?dns=' + b64urlEncode(q), { headers: { 'Accept': 'application/dns-message' } });
  }
  if (!r.ok) throw new Error('DoH 服务器返回错误 (' + r.status + ')');
  return 解析响应为JSON(new Uint8Array(await r.arrayBuffer()));
}
// ============ 二进制 DoH 查询模块结束 ============

// ============ 数据大屏 / 用户使用统计模块 ============
// 依赖：D1 数据库绑定（变量名 DB）。未绑定时不统计，也不影响原有功能。
// 变量：STATS_TOKEN（看板口令，未设置则回退 TOKEN，都没有则看板关闭）
//       STATS_PATH（看板路径，默认 stats）、STATS_TITLE（标题）
//       STATS_SALT（访客哈希盐，可选）、STATS_KEEP_DAYS（数据保留天数，默认 90）
// 隐私：只保存「小时 × 地区 × 类型」的计数，不保存 IP 和被查询的域名；
//       独立访客用「盐+日期+IP」的 SHA-256 截断值去重，每天一个不同的值，不可跨天关联。
const HOSTS命中 = new WeakSet();
let 表已建 = null;

function 看板Token(env) {
  return env.STATS_TOKEN || env.TOKEN || '';
}

function 初始化表(db) {
  if (!表已建) {
    表已建 = db.batch([
      db.prepare("CREATE TABLE IF NOT EXISTS stats (ts INTEGER NOT NULL, country TEXT NOT NULL, region TEXT NOT NULL, city TEXT NOT NULL, kind TEXT NOT NULL, hit INTEGER NOT NULL, lat REAL, lon REAL, cnt INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (ts, country, region, city, kind, hit))"),
      db.prepare("CREATE TABLE IF NOT EXISTS visitors (day INTEGER NOT NULL, h TEXT NOT NULL, country TEXT NOT NULL, region TEXT NOT NULL, city TEXT NOT NULL, PRIMARY KEY (day, h))")
    ]).catch(e => { 表已建 = null; throw e; });
  }
  return 表已建;
}

async function 哈希(s) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(d)].slice(0, 8).map(b => b.toString(16).padStart(2, '0')).join('');
}

// kind: doh（标准 DoH）/ json（JSON DoH）/ tool（网页解析工具）/ page（首页访问）
function 记录(request, env, ctx, kind, hit) {
  if (!env.DB || !ctx) return;
  ctx.waitUntil((async () => {
    try {
      const db = env.DB;
      await 初始化表(db);
      const cf = request.cf || {};
      const now = Math.floor(Date.now() / 1000);
      const ts = now - (now % 3600);
      const day = Math.floor(now / 86400);
      const country = cf.country || '', region = cf.region || '', city = cf.city || '';
      const lat = parseFloat(cf.latitude), lon = parseFloat(cf.longitude);
      const stmts = [
        db.prepare("INSERT INTO stats (ts, country, region, city, kind, hit, lat, lon, cnt) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1) ON CONFLICT (ts, country, region, city, kind, hit) DO UPDATE SET cnt = cnt + 1, lat = excluded.lat, lon = excluded.lon")
          .bind(ts, country, region, city, kind, hit ? 1 : 0, isNaN(lat) ? null : lat, isNaN(lon) ? null : lon)
      ];
      const ip = request.headers.get('CF-Connecting-IP');
      if (ip) {
        const h = await 哈希((env.STATS_SALT || 看板Token(env) || 'doh') + '|' + day + '|' + ip);
        stmts.push(db.prepare("INSERT OR IGNORE INTO visitors (day, h, country, region, city) VALUES (?, ?, ?, ?, ?)").bind(day, h, country, region, city));
      }
      if (Math.random() < 0.01) { // 低频清理过期数据
        const keep = parseInt(env.STATS_KEEP_DAYS) || 90;
        stmts.push(db.prepare("DELETE FROM stats WHERE ts < ?").bind(now - keep * 86400));
        stmts.push(db.prepare("DELETE FROM visitors WHERE day < ?").bind(day - keep));
      }
      await db.batch(stmts);
    } catch (e) {
      console.error('统计写入失败:', e && e.message);
    }
  })());
}

async function 统计API(env, url) {
  const hours = Math.min(Math.max(parseInt(url.searchParams.get('hours')) || 24, 1), 2160);
  const now = Math.floor(Date.now() / 1000);
  const since = now - hours * 3600;
  const sinceDay = Math.floor(since / 86400);
  const bucket = hours <= 168 ? 3600 : 86400;
  const db = env.DB;
  await 初始化表(db);
  const [k, s, c, u, d] = await db.batch([
    db.prepare("SELECT kind, hit, SUM(cnt) AS c FROM stats WHERE ts >= ? GROUP BY kind, hit").bind(since),
    db.prepare("SELECT CAST(ts / ? AS INTEGER) * ? AS b, SUM(cnt) AS c FROM stats WHERE ts >= ? AND kind != 'page' GROUP BY b ORDER BY b").bind(bucket, bucket, since),
    db.prepare("SELECT country, region, city, SUM(cnt) AS c, AVG(lat) AS lat, AVG(lon) AS lon FROM stats WHERE ts >= ? AND kind != 'page' GROUP BY country, region, city ORDER BY c DESC LIMIT 500").bind(since),
    db.prepare("SELECT country, region, city, COUNT(*) AS u FROM visitors WHERE day >= ? GROUP BY country, region, city").bind(sinceDay),
    db.prepare("SELECT day, COUNT(*) AS u FROM visitors WHERE day >= ? GROUP BY day ORDER BY day").bind(sinceDay)
  ]);
  const uvMap = new Map(u.results.map(r => [r.country + '|' + r.region + '|' + r.city, r.u]));
  return new Response(JSON.stringify({
    hours, now, bucket, today: Math.floor(now / 86400),
    kinds: k.results,
    series: s.results.map(r => [r.b, r.c]),
    cities: c.results.map(r => ({ ...r, u: uvMap.get(r.country + '|' + r.region + '|' + r.city) || 0 })),
    uvDaily: d.results.map(r => [r.day, r.u])
  }), { headers: { 'content-type': 'application/json; charset=UTF-8', 'cache-control': 'no-store' } });
}

function 转义(s) {
  return String(s).replace(/[&<>"']/g, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
}

function 看板HTML(title) {
  return 看板页面.replace(/__TITLE__/g, 转义(title || 'DoH 数据看板'));
}

const 看板页面 = String.raw`<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><meta name="referrer" content="no-referrer"><title>__TITLE__</title>
<style>
:root{--bg:#050d1f;--card:rgba(12,30,62,.72);--line:rgba(56,189,248,.28);--text:#d7e6ff;--dim:#7f9bc4;--c1:#38bdf8}
*{box-sizing:border-box}
html,body{margin:0;min-height:100vh;background:radial-gradient(1200px 700px at 50% -10%,#0d2a55 0%,var(--bg) 60%);color:var(--text);font-family:"PingFang SC","Microsoft YaHei",system-ui,sans-serif}
header{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;padding:16px 24px}
h1{margin:0;font-size:26px;letter-spacing:2px;background:linear-gradient(90deg,#7dd3fc,#c4b5fd);-webkit-background-clip:text;background-clip:text;color:transparent}
.tools{display:flex;gap:10px;align-items:center;flex-wrap:wrap;color:var(--dim);font-size:13px}
.tools span{display:inline-flex;gap:6px}
button{background:transparent;border:1px solid var(--line);color:var(--text);padding:5px 12px;border-radius:6px;cursor:pointer}
button.on{background:rgba(56,189,248,.2);border-color:var(--c1)}
.grid{display:grid;grid-template-columns:repeat(12,1fr);gap:14px;padding:0 24px 24px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px;box-shadow:inset 0 0 24px rgba(56,189,248,.06);min-width:0}
.card h3{margin:0 0 6px;font-size:14px;font-weight:600;color:#9fd0ff}
.kpi{grid-column:span 3}
.kpi .v{font-size:34px;font-weight:700;color:var(--c1);font-variant-numeric:tabular-nums}
.kpi .s{font-size:12px;color:var(--dim)}
.chart{width:100%;height:calc(100% - 26px)}
.s8{grid-column:span 8;height:520px}.s4{grid-column:span 4;height:520px}
.s6{grid-column:span 6;height:300px}.s3{grid-column:span 3;height:300px}
@media(max-width:1000px){.s8,.s4,.s6,.s3{grid-column:span 12}.kpi{grid-column:span 6}}
#msg{padding:0 24px 8px;color:#fca5a5}
</style></head><body>
<header><h1>__TITLE__</h1><div class="tools"><span id="rg"></span><span id="mp"></span><span id="up"></span></div></header>
<div id="msg"></div>
<div class="grid">
<div class="card kpi"><h3>本站 DoH 请求总数</h3><div class="v" id="k1">-</div><div class="s" id="k1s">&nbsp;</div></div>
<div class="card kpi"><h3>今日独立访客（UTC）</h3><div class="v" id="k2">-</div><div class="s" id="k2s">&nbsp;</div></div>
<div class="card kpi"><h3>自定义 hosts 命中</h3><div class="v" id="k3">-</div><div class="s" id="k3s">&nbsp;</div></div>
<div class="card kpi"><h3>覆盖城市数</h3><div class="v" id="k4">-</div><div class="s" id="k4s">&nbsp;</div></div>
<div class="card s8"><h3>用户地域分布（精确到地市）</h3><div class="chart" id="map"></div></div>
<div class="card s4"><h3>城市请求排行 TOP 10</h3><div class="chart" id="rank"></div></div>
<div class="card s6"><h3>请求趋势</h3><div class="chart" id="trend"></div></div>
<div class="card s3"><h3>每日独立访客</h3><div class="chart" id="uv"></div></div>
<div class="card s3"><h3>请求类型</h3><div class="chart" id="kind"></div></div>
<div class="card s6"><h3>省份 / 地区分布</h3><div class="chart" id="prov"></div></div>
<div class="card s6"><h3>来源国家 / 地区</h3><div class="chart" id="country"></div></div>
</div>
<script src="https://cdn.jsdelivr.net/npm/echarts@5.5.0/dist/echarts.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/echarts@4.9.0/map/js/china.js"></script>
<script src="https://cdn.jsdelivr.net/npm/echarts@4.9.0/map/js/world.js"></script>
<script>
(function(){
var qs=new URLSearchParams(location.search),token=qs.get('token')||'';
var api=location.pathname.replace(/\/+$/,'')+'/api';
var hours=24,mapMode=null,last=null,charts={};
var CN=['CN','HK','MO','TW'];
var PROV={'Beijing':'北京','Shanghai':'上海','Tianjin':'天津','Chongqing':'重庆','Guangdong':'广东','Zhejiang':'浙江','Jiangsu':'江苏','Shandong':'山东','Sichuan':'四川','Hubei':'湖北','Hunan':'湖南','Henan':'河南','Hebei':'河北','Fujian':'福建','Anhui':'安徽','Liaoning':'辽宁','Shaanxi':'陕西','Shanxi':'山西','Jiangxi':'江西','Yunnan':'云南','Guizhou':'贵州','Guangxi':'广西','Heilongjiang':'黑龙江','Jilin':'吉林','Gansu':'甘肃','Qinghai':'青海','Hainan':'海南','Ningxia':'宁夏','Xinjiang':'新疆','Tibet':'西藏','Inner Mongolia':'内蒙古','Hong Kong':'香港','Macao':'澳门','Macau':'澳门','Taiwan':'台湾'};
var CITY={'Beijing':'北京','Shanghai':'上海','Tianjin':'天津','Chongqing':'重庆','Guangzhou':'广州','Shenzhen':'深圳','Hangzhou':'杭州','Nanjing':'南京','Chengdu':'成都','Wuhan':'武汉',"Xi'an":'西安','Xian':'西安','Suzhou':'苏州','Zhengzhou':'郑州','Changsha':'长沙','Shenyang':'沈阳','Qingdao':'青岛','Dalian':'大连','Ningbo':'宁波','Xiamen':'厦门','Fuzhou':'福州','Jinan':'济南','Harbin':'哈尔滨','Changchun':'长春','Kunming':'昆明','Hefei':'合肥','Nanchang':'南昌','Taiyuan':'太原','Shijiazhuang':'石家庄','Nanning':'南宁','Guiyang':'贵阳','Lanzhou':'兰州','Urumqi':'乌鲁木齐','Hohhot':'呼和浩特','Haikou':'海口','Lhasa':'拉萨','Xining':'西宁','Yinchuan':'银川','Wuxi':'无锡','Dongguan':'东莞','Foshan':'佛山','Zhuhai':'珠海','Wenzhou':'温州','Changzhou':'常州','Nantong':'南通','Xuzhou':'徐州','Yantai':'烟台','Luoyang':'洛阳','Quanzhou':'泉州','Zhongshan':'中山','Huizhou':'惠州','Jiaxing':'嘉兴','Shaoxing':'绍兴','Taizhou':'台州','Jinhua':'金华','Yangzhou':'扬州','Tangshan':'唐山','Baoding':'保定','Weifang':'潍坊','Linyi':'临沂','Mianyang':'绵阳','Hong Kong':'香港','Macao':'澳门','Taipei':'台北','New Taipei':'新北','Taoyuan':'桃园','Taichung':'台中','Tainan':'台南','Kaohsiung':'高雄','Hsinchu':'新竹','Keelung':'基隆','Changhua':'彰化','Changhua City':'彰化'};
function $(i){return document.getElementById(i)}
function ch(id){if(!charts[id])charts[id]=echarts.init($(id));return charts[id]}
function fmt(n){return Number(n||0).toLocaleString()}
function prov(r){if(!r)return '未知';for(var k in PROV)if(r.indexOf(k)>=0)return PROV[k];return r}
function label(c){if(c.city)return CITY[c.city]||c.city;return c.region?prov(c.region)+'（未定位城市）':'未知'}
var rn;try{rn=new Intl.DisplayNames(['zh-CN'],{type:'region'})}catch(e){}
function country(cc){if(!cc)return '未知';try{return rn?rn.of(cc):cc}catch(e){return cc}}
var AX={axisLine:{lineStyle:{color:'#2b5d93'}},axisLabel:{color:'#9bb6dd'},splitLine:{lineStyle:{color:'rgba(56,189,248,.1)'}}};
var TT={backgroundColor:'rgba(8,20,45,.92)',borderColor:'#2b5d93',textStyle:{color:'#d7e6ff'}};
var PAL=['#38bdf8','#a78bfa','#f59e0b','#34d399','#f472b6','#fb7185','#60a5fa','#fbbf24'];
function grad(a,b){return new echarts.graphic.LinearGradient(0,0,1,0,[{offset:0,color:a},{offset:1,color:b}])}
function topN(map,n){return Object.keys(map).map(function(k){return {name:k,value:map[k]}}).sort(function(a,b){return b.value-a.value}).slice(0,n)}

function renderMap(d){
  var el=$('map');
  if(!(echarts.getMap&&echarts.getMap(mapMode))){el.innerHTML='<div style="padding:20px;color:#fca5a5">地图资源加载失败（需要访问 cdn.jsdelivr.net）</div>';delete charts.map;return}
  var pts=d.cities.filter(function(c){return c.lat!=null&&c.lon!=null&&(mapMode==='china'?CN.indexOf(c.country)>=0:true)});
  var max=Math.max.apply(null,pts.map(function(p){return p.c}).concat([1]));
  var data=pts.map(function(p){return {name:prov(p.region)+' · '+label(p),value:[p.lon,p.lat,p.c],uv:p.u}});
  var top=data.slice().sort(function(a,b){return b.value[2]-a.value[2]}).slice(0,8);
  ch('map').setOption({backgroundColor:'transparent',
    tooltip:Object.assign({trigger:'item',formatter:function(p){return p.data&&p.data.value?p.data.name+'<br/>请求 '+fmt(p.data.value[2])+' · 访客 '+fmt(p.data.uv):''}},TT),
    geo:{map:mapMode,roam:true,itemStyle:{areaColor:'#0f2a4a',borderColor:'#2b5d93'},emphasis:{itemStyle:{areaColor:'#173e6b'},label:{show:false}},label:{show:false}},
    series:[
      {type:'scatter',coordinateSystem:'geo',data:data,symbolSize:function(v){return 5+Math.sqrt(v[2]/max)*20},itemStyle:{color:'rgba(56,189,248,.75)'}},
      {type:'effectScatter',coordinateSystem:'geo',data:top,symbolSize:function(v){return 8+Math.sqrt(v[2]/max)*20},rippleEffect:{brightness:2.5,scale:3},itemStyle:{color:'#fbbf24',shadowBlur:10,shadowColor:'#fbbf24'}}
    ]},true);
}

function render(d){
  last=d;
  var q=0,hit=0,page=0,kinds={},KN={doh:'DoH 标准请求',json:'DoH JSON 请求',tool:'网页工具（本站）',page:'页面访问'};
  d.kinds.forEach(function(r){if(r.kind==='page')page+=r.c;else{q+=r.c;if(r.hit)hit+=r.c}kinds[KN[r.kind]||r.kind]=(kinds[KN[r.kind]||r.kind]||0)+r.c});
  var cs={},ct={},pv={},cc={},uvT=0,uvS=0,i;
  d.uvDaily.forEach(function(r){uvS+=r[1];if(r[0]===d.today)uvT=r[1]});
  d.cities.forEach(function(c){
    if(c.city)cs[c.country+c.city]=1;ct[c.country]=1;
    var pk=CN.indexOf(c.country)>=0?prov(c.region):(country(c.country)+(c.region?' '+c.region:''));
    pv[pk]=(pv[pk]||0)+c.c;cc[country(c.country)]=(cc[country(c.country)]||0)+c.c;
  });
  $('k1').textContent=fmt(q);$('k1s').textContent='页面访问 '+fmt(page);
  $('k2').textContent=fmt(uvT);$('k2s').textContent='区间累计 '+fmt(uvS)+' 人·天';
  $('k3').textContent=fmt(hit);$('k3s').textContent='占比 '+(q?(hit/q*100).toFixed(1):'0')+'%';
  $('k4').textContent=fmt(Object.keys(cs).length);$('k4s').textContent='来自 '+Object.keys(ct).length+' 个国家/地区';

  if(!mapMode){var t={};d.cities.forEach(function(c){t[c.country]=(t[c.country]||0)+c.c});var tc=topN(t,1)[0];mapMode=tc&&CN.indexOf(tc.name)>=0?'china':'world';controls()}
  renderMap(d);

  var top=d.cities.slice(0,10).reverse();
  ch('rank').setOption({backgroundColor:'transparent',tooltip:Object.assign({trigger:'axis',axisPointer:{type:'shadow'}},TT),grid:{left:8,right:36,top:8,bottom:8,containLabel:true},
    xAxis:Object.assign({type:'value'},AX),yAxis:Object.assign({type:'category',data:top.map(label)},AX),
    series:[{type:'bar',data:top.map(function(c){return c.c}),barWidth:14,itemStyle:{borderRadius:[0,7,7,0],color:grad('#2563eb','#38bdf8')},label:{show:true,position:'right',color:'#9bb6dd'}}]},true);

  ch('trend').setOption({backgroundColor:'transparent',tooltip:Object.assign({trigger:'axis'},TT),grid:{left:8,right:20,top:16,bottom:8,containLabel:true},
    xAxis:Object.assign({type:'time'},AX),yAxis:Object.assign({type:'value'},AX),
    series:[{type:'line',smooth:true,showSymbol:false,lineStyle:{color:'#38bdf8',width:2},areaStyle:{color:'rgba(56,189,248,.18)'},data:d.series.map(function(r){return [r[0]*1000,r[1]]})}]},true);

  ch('uv').setOption({backgroundColor:'transparent',tooltip:Object.assign({trigger:'axis'},TT),grid:{left:8,right:12,top:16,bottom:8,containLabel:true},
    xAxis:Object.assign({type:'category',data:d.uvDaily.map(function(r){return new Date(r[0]*86400000).toISOString().slice(5,10)})},AX),yAxis:Object.assign({type:'value',minInterval:1},AX),
    series:[{type:'bar',data:d.uvDaily.map(function(r){return r[1]}),itemStyle:{color:grad('#7c3aed','#a78bfa'),borderRadius:[4,4,0,0]}}]},true);

  ch('kind').setOption({backgroundColor:'transparent',color:PAL,tooltip:Object.assign({trigger:'item'},TT),legend:{bottom:0,textStyle:{color:'#9bb6dd'}},
    series:[{type:'pie',radius:['45%','68%'],center:['50%','45%'],label:{show:false},data:topN(kinds,8)}]},true);

  var pp=topN(pv,10);
  ch('prov').setOption({backgroundColor:'transparent',tooltip:Object.assign({trigger:'axis',axisPointer:{type:'shadow'}},TT),grid:{left:8,right:12,top:16,bottom:8,containLabel:true},
    xAxis:Object.assign({type:'category',data:pp.map(function(x){return x.name}),axisLabel:{color:'#9bb6dd',interval:0,rotate:pp.length>6?30:0}},{axisLine:AX.axisLine}),yAxis:Object.assign({type:'value'},AX),
    series:[{type:'bar',data:pp.map(function(x){return x.value}),itemStyle:{color:grad('#0d9488','#34d399'),borderRadius:[4,4,0,0]}}]},true);

  ch('country').setOption({backgroundColor:'transparent',color:PAL,tooltip:Object.assign({trigger:'item'},TT),legend:{orient:'vertical',right:10,top:'middle',textStyle:{color:'#9bb6dd'}},
    series:[{type:'pie',radius:['40%','68%'],center:['36%','50%'],label:{show:false},data:topN(cc,8)}]},true);
}

function btns(id,items,cur,cb){
  var h='';items.forEach(function(it){h+='<button data-v="'+it[0]+'" class="'+(String(it[0])===String(cur)?'on':'')+'">'+it[1]+'</button>'});
  $(id).innerHTML=h;
  Array.prototype.forEach.call($(id).children,function(b){b.onclick=function(){cb(b.getAttribute('data-v'))}});
}
function controls(){
  btns('rg',[[24,'24小时'],[168,'7天'],[720,'30天']],hours,function(v){hours=+v;controls();load()});
  btns('mp',[['china','中国'],['world','世界']],mapMode,function(v){mapMode=v;controls();if(last)renderMap(last)});
}
function load(){
  fetch(api+'?token='+encodeURIComponent(token)+'&hours='+hours,{cache:'no-store'})
    .then(function(r){return r.json().then(function(j){if(!r.ok)throw new Error(j.error||('HTTP '+r.status));return j})})
    .then(function(d){$('msg').textContent='';render(d);$('up').textContent='更新于 '+new Date().toLocaleTimeString()})
    .catch(function(e){$('msg').textContent='加载失败：'+e.message});
}
window.addEventListener('resize',function(){for(var k in charts)charts[k].resize()});
controls();load();setInterval(load,30000);
})();
</script></body></html>`;
// ============ 数据大屏模块结束 ============

export default {
  async fetch(request, env, ctx) {
    HOSTS文本 = env.HOSTS || '';
    HOSTS_TTL = parseInt(env.HOSTS_TTL) || 60;
    ECS开关 = !/^(0|false|off|no)$/i.test(String(env.ECS || ''));
    ECS_V4 = Math.min(Math.max(parseInt(env.ECS_V4) || 24, 1), 32);
    ECS_V6 = Math.min(Math.max(parseInt(env.ECS_V6) || 56, 1), 128);
    DoH = "cloudflare-dns.com"; // 每次请求先恢复默认值，避免删除 DOH 变量后旧值残留
    if (env.DOH) {
      DoH = env.DOH;
      const match = DoH.match(/:\/\/([^\/]+)/);
      if (match) {
        DoH = match[1];
      }
    }
    // 修复：上游地址需在读取 env.DOH 之后重新生成，否则自定义 DOH 变量不生效
    jsonDoH = `https://${DoH}/resolve`;
    dnsDoH = `https://${DoH}/dns-query`;
    DoH路径 = env.PATH || env.TOKEN || DoH路径;//DoH路径也单独设置 变量PATH
    if (DoH路径.includes("/")) DoH路径 = DoH路径.split("/")[1];
    const url = new URL(request.url);
    const path = url.pathname;
    const hostname = url.hostname;

    // 处理 OPTIONS 预检请求
    if (request.method === 'OPTIONS') {
      return new Response(null, {
        headers: {
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
          'Access-Control-Allow-Headers': '*',
          'Access-Control-Max-Age': '86400'
        }
      });
    }

    // 数据大屏：/stats?token=xxx（页面）与 /stats/api（数据）
    const 看板路径 = '/' + (env.STATS_PATH || 'stats').replace(/^\/+|\/+$/g, '');
    if (path === 看板路径 || path === 看板路径 + '/api' || path === 看板路径 + '/diag') {
      const 口令 = 看板Token(env);
      if (!口令) return new Response('未配置 STATS_TOKEN，数据大屏已关闭', { status: 403 });
      if (url.searchParams.get('token') !== 口令) return new Response('Forbidden', { status: 403 });
      if (path.endsWith('/diag')) {
        // 诊断：查看变量是否被读到、实际上游地址；加 &probe=1 会实际探测上游连通性
        const info = {
          当前环境变量名: Object.keys(env),
          DOH变量值: env.DOH === undefined ? null : env.DOH,
          实际上游_dns: dnsDoH,
          实际上游_json: jsonDoH,
          DoH路径,
          已绑定DB: !!env.DB,
          ECS: { 开关: ECS开关, IPv4前缀: ECS_V4, IPv6前缀: ECS_V6, 本次请求将发送的网段: (客户端ECS(request) || {}).text || null },
          hosts规则行数: HOSTS文本 ? HOSTS文本.split(/\r?\n/).filter(l => l.replace(/#.*/, '').trim()).length : 0
        };
        if (url.searchParams.get('probe') === '1') {
          // 标准二进制格式（浏览器、安卓私人 DNS 等真实客户端使用的方式）
          const wire = Uint8Array.from([0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, ...new TextEncoder().encode('example'), 3, ...new TextEncoder().encode('com'), 0, 0, 1, 0, 1]);
          const b64 = btoa(String.fromCharCode(...wire)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
          const 探测 = async (名称, 地址, accept) => {
            const t0 = Date.now();
            try {
              const r = await fetch(地址, { headers: { Accept: accept } });
              info[名称] = { 状态码: r.status, 耗时ms: Date.now() - t0 };
            } catch (e) {
              info[名称] = { 错误: String(e && e.message || e), 耗时ms: Date.now() - t0 };
            }
          };
          await 探测('探测_标准二进制(dns-query)', dnsDoH + '?dns=' + b64, 'application/dns-message');
          await 探测('探测_JSON(dns-query)', dnsDoH + '?name=example.com&type=A', 'application/dns-json');
          await 探测('探测_JSON(resolve)', jsonDoH + '?name=example.com&type=A', 'application/dns-json');
          {
            const t0 = Date.now();
            try {
              const j = await 二进制查询JSON('example.com', 'A', 客户端ECS(request));
              info['探测_二进制转JSON(网页工具实际使用)'] = { Status: j.Status, 记录数: (j.Answer || []).length, 示例: (j.Answer || [])[0] || null, 耗时ms: Date.now() - t0 };
            } catch (e) {
              info['探测_二进制转JSON(网页工具实际使用)'] = { 错误: String(e && e.message || e), 耗时ms: Date.now() - t0 };
            }
          }
        }
        return new Response(JSON.stringify(info, null, 2), {
          headers: { 'content-type': 'application/json; charset=UTF-8', 'cache-control': 'no-store' }
        });
      }
      if (path.endsWith('/api')) {
        if (!env.DB) {
          return new Response(JSON.stringify({ error: '未绑定 D1 数据库（变量名需为 DB）' }), {
            status: 503, headers: { 'content-type': 'application/json; charset=UTF-8' }
          });
        }
        try {
          return await 统计API(env, url);
        } catch (e) {
          return new Response(JSON.stringify({ error: String(e && e.message || e) }), {
            status: 500, headers: { 'content-type': 'application/json; charset=UTF-8' }
          });
        }
      }
      return new Response(看板HTML(env.STATS_TITLE), {
        headers: { 'content-type': 'text/html; charset=UTF-8', 'cache-control': 'no-store', 'referrer-policy': 'no-referrer', 'x-robots-tag': 'noindex' }
      });
    }

    // 如果请求路径，则作为 DoH 服务器处理
    if (path === `/${DoH路径}`) {
      const resp = await DOHRequest(request);
      if (resp.ok) 记录(request, env, ctx, request.method === 'GET' && url.searchParams.has('name') ? 'json' : 'doh', HOSTS命中.has(resp));
      return resp;
    }

    // 添加IP地理位置信息查询代理
    if (path === '/ip-info') {
      if (env.TOKEN) {
        const token = url.searchParams.get('token');
        if (token != env.TOKEN) {
          return new Response(JSON.stringify({ 
            status: "error",
            message: "Token不正确",
            code: "AUTH_FAILED",
            timestamp: new Date().toISOString()
          }, null, 4), {
            status: 403,
            headers: {
              "content-type": "application/json; charset=UTF-8",
              'Access-Control-Allow-Origin': '*'
            }
          });
        }
      }

      const ip = url.searchParams.get('ip') || request.headers.get('CF-Connecting-IP');
      if (!ip) {
        return new Response(JSON.stringify({ 
          status: "error",
          message: "IP参数未提供",
          code: "MISSING_PARAMETER",
          timestamp: new Date().toISOString()
        }, null, 4), {
          status: 400,
          headers: {
            "content-type": "application/json; charset=UTF-8",
            'Access-Control-Allow-Origin': '*'
          }
        });
      }

      try {
        // 使用Worker代理请求HTTP的IP API
        const response = await fetch(`http://ip-api.com/json/${ip}?lang=zh-CN`);

        if (!response.ok) {
          throw new Error(`HTTP error: ${response.status}`);
        }

        const data = await response.json();
        
        // 添加时间戳到成功的响应数据中
        data.timestamp = new Date().toISOString();

        // 返回数据给客户端，并添加CORS头
        return new Response(JSON.stringify(data, null, 4), {
          headers: {
            "content-type": "application/json; charset=UTF-8",
            'Access-Control-Allow-Origin': '*'
          }
        });

      } catch (error) {
        console.error("IP查询失败:", error);
        return new Response(JSON.stringify({
          status: "error",
          message: `IP查询失败: ${error.message}`,
          code: "API_REQUEST_FAILED",
          query: ip,
          timestamp: new Date().toISOString(),
          details: {
            errorType: error.name,
            stack: error.stack ? error.stack.split('\n')[0] : null
          }
        }, null, 4), {
          status: 500,
          headers: {
            "content-type": "application/json; charset=UTF-8",
            'Access-Control-Allow-Origin': '*'
          }
        });
      }
    }

    // 如果请求参数中包含 domain 和 doh，则执行 DNS 解析
    if (url.searchParams.has("doh")) {
      const domain = url.searchParams.get("domain") || url.searchParams.get("name") || "www.google.com";
      const doh = url.searchParams.get("doh") || dnsDoH;
      const type = url.searchParams.get("type") || "all"; // 默认同时查询 A 和 AAAA

      // 如果使用的是当前站点，则使用 DoH 服务
      if (doh.includes(url.host)) {
        const resp = await handleLocalDohRequest(domain, type, hostname, 客户端ECS(request));
        // 只统计走本站 DoH 且成功的查询；选择其他 DoH 服务器的查询不统计
        if (resp.ok) 记录(request, env, ctx, 'tool', 域名命中Hosts(domain));
        return resp;
      }

      try {
        // 根据请求类型进行不同的处理
        if (type === "all") {
          // 同时请求 A、AAAA 和 NS 记录，使用新的查询函数
          const ipv4Result = await queryDns(doh, domain, "A");
          const ipv6Result = await queryDns(doh, domain, "AAAA");
          const nsResult = await queryDns(doh, domain, "NS");

          // 合并结果 - 修改Question字段处理方式以兼容不同格式
          const combinedResult = {
            Status: ipv4Result.Status || ipv6Result.Status || nsResult.Status,
            TC: ipv4Result.TC || ipv6Result.TC || nsResult.TC,
            RD: ipv4Result.RD || ipv6Result.RD || nsResult.RD,
            RA: ipv4Result.RA || ipv6Result.RA || nsResult.RA,
            AD: ipv4Result.AD || ipv6Result.AD || nsResult.AD,
            CD: ipv4Result.CD || ipv6Result.CD || nsResult.CD,

            // 修改处理Question字段的方式，兼容对象格式和数组格式
            Question: [],

            Answer: [...(ipv4Result.Answer || []), ...(ipv6Result.Answer || [])],
            ipv4: {
              records: ipv4Result.Answer || []
            },
            ipv6: {
              records: ipv6Result.Answer || []
            },
            ns: {
              records: []
            }
          };

          // 正确处理Question字段，无论是对象还是数组
          if (ipv4Result.Question) {
            if (Array.isArray(ipv4Result.Question)) {
              combinedResult.Question.push(...ipv4Result.Question);
            } else {
              combinedResult.Question.push(ipv4Result.Question);
            }
          }

          if (ipv6Result.Question) {
            if (Array.isArray(ipv6Result.Question)) {
              combinedResult.Question.push(...ipv6Result.Question);
            } else {
              combinedResult.Question.push(ipv6Result.Question);
            }
          }

          if (nsResult.Question) {
            if (Array.isArray(nsResult.Question)) {
              combinedResult.Question.push(...nsResult.Question);
            } else {
              combinedResult.Question.push(nsResult.Question);
            }
          }

          // 处理NS记录 - 可能在Answer或Authority部分
          const nsRecords = [];

          // 从Answer部分收集NS记录
          if (nsResult.Answer && nsResult.Answer.length > 0) {
            nsResult.Answer.forEach(record => {
              if (record.type === 2) { // NS记录类型是2
                nsRecords.push(record);
              }
            });
          }

          // 从Authority部分收集NS和SOA记录
          if (nsResult.Authority && nsResult.Authority.length > 0) {
            nsResult.Authority.forEach(record => {
              if (record.type === 2 || record.type === 6) { // NS=2, SOA=6
                nsRecords.push(record);
                // 也添加到总Answer数组
                combinedResult.Answer.push(record);
              }
            });
          }

          // 设置NS记录集合
          combinedResult.ns.records = nsRecords;

          return new Response(JSON.stringify(combinedResult, null, 2), {
            headers: { "content-type": "application/json; charset=UTF-8" }
          });
        } else {
          // 普通的单类型查询，使用新的查询函数
          const result = await queryDns(doh, domain, type);
          return new Response(JSON.stringify(result, null, 2), {
            headers: { "content-type": "application/json; charset=UTF-8" }
          });
        }
      } catch (err) {
        console.error("DNS 查询失败:", err);
        return new Response(JSON.stringify({
          error: `DNS 查询失败: ${err.message}`,
          doh: doh,
          domain: domain,
          stack: err.stack
        }, null, 2), {
          headers: { "content-type": "application/json; charset=UTF-8" },
          status: 500
        });
      }
    }

    if (env.URL302) return Response.redirect(env.URL302, 302);
    else if (env.URL) {
      if (env.URL.toString().toLowerCase() == 'nginx') {
        return new Response(await nginx(), {
          headers: {
            'Content-Type': 'text/html; charset=UTF-8',
          },
        });
      } else return await 代理URL(env.URL, url);
    } else {
      if (path === '/') 记录(request, env, ctx, 'page', false);
      return await HTML();
    }
  }
}

// 查询DNS的通用函数
async function queryDns(dohServer, domain, type, ecs) {
  // 构造 DoH 请求 URL
  const dohUrl = new URL(dohServer);
  dohUrl.searchParams.set("name", domain);
  dohUrl.searchParams.set("type", type);
  if (ecs) dohUrl.searchParams.set("edns_client_subnet", ecs.text); // 仅用于本站 DoH 的上游查询

  // 尝试多种请求头格式
  const fetchOptions = [
    // 标准 application/dns-json
    {
      headers: { 'Accept': 'application/dns-json' }
    },
    // 部分服务使用没有指定 Accept 头的请求
    {
      headers: {}
    },
    // 另一个尝试 application/json
    {
      headers: { 'Accept': 'application/json' }
    },
    // 稳妥起见，有些服务可能需要明确的用户代理
    {
      headers: {
        'Accept': 'application/dns-json',
        'User-Agent': 'Mozilla/5.0 DNS Client'
      }
    }
  ];

  let lastError = null;

  // 依次尝试不同的请求头组合
  for (const options of fetchOptions) {
    try {
      const response = await fetch(dohUrl.toString(), options);

      // 如果请求成功，解析JSON
      if (response.ok) {
        const contentType = response.headers.get('content-type') || '';
        // 检查内容类型是否兼容
        if (contentType.includes('json') || contentType.includes('dns-json')) {
          return await response.json();
        } else {
          // 对于非标准的响应，仍尝试进行解析
          const textResponse = await response.text();
          try {
            return JSON.parse(textResponse);
          } catch (jsonError) {
            throw new Error(`无法解析响应为JSON: ${jsonError.message}, 响应内容: ${textResponse.substring(0, 100)}`);
          }
        }
      }

      // 错误情况记录，继续尝试下一个选项
      const errorText = await response.text();
      lastError = new Error(`DoH 服务器返回错误 (${response.status}): ${errorText.substring(0, 200)}`);

    } catch (err) {
      // 记录错误，继续尝试下一个选项
      lastError = err;
    }
  }

  // 所有尝试都失败，抛出最后一个错误
  throw lastError || new Error("无法完成 DNS 查询");
}

// 处理本地 DoH 请求的函数 - 直接调用 DoH，而不是自身服务
async function handleLocalDohRequest(domain, type, hostname, ecs) {
  try {
    if (type === "all") {
      // 同时请求 A、AAAA 和 NS 记录
      const ipv4Promise = queryLocal(domain, "A", ecs);
      const ipv6Promise = queryLocal(domain, "AAAA", ecs);
      const nsPromise = queryLocal(domain, "NS", ecs);

      // 等待所有请求完成
      const [ipv4Result, ipv6Result, nsResult] = await Promise.all([ipv4Promise, ipv6Promise, nsPromise]);

      // 准备NS记录数组
      const nsRecords = [];

      // 从Answer和Authority部分收集NS记录
      if (nsResult.Answer && nsResult.Answer.length > 0) {
        nsRecords.push(...nsResult.Answer.filter(record => record.type === 2));
      }

      if (nsResult.Authority && nsResult.Authority.length > 0) {
        nsRecords.push(...nsResult.Authority.filter(record => record.type === 2 || record.type === 6));
      }

      // 合并结果
      const combinedResult = {
        Status: ipv4Result.Status || ipv6Result.Status || nsResult.Status,
        TC: ipv4Result.TC || ipv6Result.TC || nsResult.TC,
        RD: ipv4Result.RD || ipv6Result.RD || nsResult.RD,
        RA: ipv4Result.RA || ipv6Result.RA || nsResult.RA,
        AD: ipv4Result.AD || ipv6Result.AD || nsResult.AD,
        CD: ipv4Result.CD || ipv6Result.CD || nsResult.CD,
        Question: [...(ipv4Result.Question || []), ...(ipv6Result.Question || []), ...(nsResult.Question || [])],
        Answer: [
          ...(ipv4Result.Answer || []),
          ...(ipv6Result.Answer || []),
          ...nsRecords
        ],
        ipv4: {
          records: ipv4Result.Answer || []
        },
        ipv6: {
          records: ipv6Result.Answer || []
        },
        ns: {
          records: nsRecords
        }
      };

      return new Response(JSON.stringify(combinedResult, null, 2), {
        headers: {
          "content-type": "application/json; charset=UTF-8",
          'Access-Control-Allow-Origin': '*'
        }
      });
    } else {
      // 普通的单类型查询
      const result = await queryLocal(domain, type, ecs);
      return new Response(JSON.stringify(result, null, 2), {
        headers: {
          "content-type": "application/json; charset=UTF-8",
          'Access-Control-Allow-Origin': '*'
        }
      });
    }
  } catch (err) {
    console.error("DoH 查询失败:", err);
    return new Response(JSON.stringify({
      error: `DoH 查询失败: ${err.message}`,
      stack: err.stack
    }, null, 2), {
      headers: {
        "content-type": "application/json; charset=UTF-8",
        'Access-Control-Allow-Origin': '*'
      },
      status: 500
    });
  }
}

// DoH 请求处理函数
async function DOHRequest(request) {
  const { method, headers, body } = request;
  const UA = headers.get('User-Agent') || 'DoH Client';
  const url = new URL(request.url);
  const { searchParams } = url;
  const ecs = 客户端ECS(request); // 真实客户端网段，null 表示不传

  try {
    // 直接访问端点的处理
    if (method === 'GET' && !url.search) {
      // 如果是直接访问或浏览器访问，返回友好信息
      return new Response('Bad Request', {
        status: 400,
        headers: {
          'Content-Type': 'text/plain; charset=utf-8',
          'Access-Control-Allow-Origin': '*'
        }
      });
    }

    // 自定义 hosts：命中则直接返回，不再转发上游
    const hostsHit = await handleHosts(request);
    if (hostsHit) return hostsHit;

    // 根据请求方法和参数构建转发请求
    let response;

    if (method === 'GET' && searchParams.has('name')) {
      let searchDoH = searchParams.has('type') ? url.search : url.search + '&type=A';
      if (ecs && !searchParams.has('edns_client_subnet')) searchDoH += '&edns_client_subnet=' + encodeURIComponent(ecs.text);
      // 处理 JSON 格式的 DoH 请求
      response = await fetch(dnsDoH + searchDoH, {
        headers: {
          'Accept': 'application/dns-json',
          'User-Agent': UA
        }
      });
      // 如果 DoHUrl 请求非成功（状态码 200），则再请求 jsonDoH
      if (!response.ok) response = await fetch(jsonDoH + searchDoH, {
        headers: {
          'Accept': 'application/dns-json',
          'User-Agent': UA
        }
      });
      // 上游 JSON 接口不可用（如需要认证）时，改用二进制格式查询并转换为 JSON
      if (!response.ok) {
        try {
          const j = await 二进制查询JSON(searchParams.get('name'), searchParams.get('type') || 'A', ecs);
          response = new Response(JSON.stringify(j), { headers: { 'content-type': 'application/dns-json' } });
        } catch (e) { /* 保留上游原始错误响应 */ }
      }
    } else if (method === 'GET') {
      // 处理 base64url 格式的 GET 请求
      let wireSearch = url.search;
      if (ecs && searchParams.has('dns')) {
        try {
          const sp = new URLSearchParams(url.search);
          sp.set('dns', b64urlEncode(注入ECS(b64urlDecode(searchParams.get('dns')), ecs)));
          wireSearch = '?' + sp.toString();
        } catch (e) { /* 解析失败则原样转发 */ }
      }
      response = await fetch(dnsDoH + wireSearch, {
        headers: {
          'Accept': 'application/dns-message',
          'User-Agent': UA
        }
      });
    } else if (method === 'POST') {
      // 处理 POST 请求
      response = await fetch(dnsDoH, {
        method: 'POST',
        headers: {
          'Accept': 'application/dns-message',
          'Content-Type': 'application/dns-message',
          'User-Agent': UA
        },
        body: ecs ? 注入ECS(new Uint8Array(await request.arrayBuffer()), ecs) : body
      });

    } else {
      // 其他不支持的请求方式
      return new Response('不支持的请求格式: DoH请求需要包含name或dns参数，或使用POST方法', {
        status: 400,
        headers: {
          'Content-Type': 'text/plain; charset=utf-8',
          'Access-Control-Allow-Origin': '*'
        }
      });
    }

    if (!response.ok) {
      const errorText = await response.text();
      throw new Error(`DoH 返回错误 (${response.status}): ${errorText.substring(0, 200)}`);
    }

    // 创建一个新的响应头对象
    const responseHeaders = new Headers(response.headers);
    // 设置跨域资源共享 (CORS) 的头部信息
    responseHeaders.set('Access-Control-Allow-Origin', '*');
    responseHeaders.set('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    responseHeaders.set('Access-Control-Allow-Headers', '*');
    
    // 检查是否为JSON格式的DoH请求，确保设置正确的Content-Type
    if (method === 'GET' && searchParams.has('name')) {
      // 对于JSON格式的DoH请求，明确设置Content-Type为application/json
      responseHeaders.set('Content-Type', 'application/json');
    }

    // 返回响应
    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers: responseHeaders
    });
  } catch (error) {
    console.error("DoH 请求处理错误:", error);
    return new Response(JSON.stringify({
      error: `DoH 请求处理错误: ${error.message}`,
      stack: error.stack
    }, null, 4), {
      status: 500,
      headers: {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': '*'
      }
    });
  }
}

async function HTML() {
  // 否则返回 HTML 页面
  const html = `<!DOCTYPE html>
<html lang="zh-CN">

<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>DNS-over-HTTPS Resolver</title>
  <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css">
  <link rel="icon"
    href="https://cf-assets.www.cloudflare.com/dzlvafdwdttg/6TaQ8Q7BDmdAFRoHpDCb82/8d9bc52a2ac5af100de3a9adcf99ffaa/security-shield-protection-2.svg"
    type="image/x-icon">
  <style>
    body {
      font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
      min-height: 100vh;
      padding: 0;
      margin: 0;
      line-height: 1.6;
      background: url('https://cf-assets.www.cloudflare.com/dzlvafdwdttg/5B5shLB8bSKIyB9NJ6R1jz/87e7617be2c61603d46003cb3f1bd382/Hero-globe-bg-takeover-xxl.png'),
        linear-gradient(135deg, rgba(253, 101, 60, 0.85) 0%, rgba(251,152,30, 0.85) 100%);
      background-size: cover;
      background-position: center center;
      background-repeat: no-repeat;
      background-attachment: fixed;
      padding: 30px 20px;
      box-sizing: border-box;
    }

    .page-wrapper {
      width: 100%;
      max-width: 800px;
      margin: 0 auto;
    }

    .container {
      width: 100%;
      max-width: 800px;
      margin: 20px auto;
      background-color: rgba(255, 255, 255, 0.65);
      border-radius: 16px;
      box-shadow: 0 8px 32px rgba(0, 0, 0, 0.15);
      padding: 30px;
      backdrop-filter: blur(10px);
      -webkit-backdrop-filter: blur(10px);
      border: 1px solid rgba(255, 255, 255, 0.4);
    }

    h1 {
      /* 创建文字渐变效果 */
      background-image: linear-gradient(to right, rgb(249, 171, 76), rgb(252, 103, 60));
      /* 回退颜色，用于不支持渐变文本的浏览器 */
      color: rgb(252, 103, 60);
      -webkit-background-clip: text;
      -moz-background-clip: text;
      background-clip: text;
      -webkit-text-fill-color: transparent;
      -moz-text-fill-color: transparent;
      
      font-weight: 600;
      /* 注意：渐变文本和阴影效果同时使用可能不兼容，暂时移除阴影 */
      text-shadow: none;
    }

    .card {
      margin-bottom: 20px;
      border: none;
      box-shadow: 0 2px 10px rgba(0, 0, 0, 0.05);
      background-color: rgba(255, 255, 255, 0.8);
      backdrop-filter: blur(5px);
      -webkit-backdrop-filter: blur(5px);
    }

    .card-header {
      background-color: rgba(255, 242, 235, 0.9);
      font-weight: 600;
      padding: 12px 20px;
      border-bottom: none;
    }

    .form-label {
      font-weight: 500;
      margin-bottom: 8px;
      color: rgb(70, 50, 40);
    }

    .form-select,
    .form-control {
      border-radius: 6px;
      padding: 10px;
      border: 1px solid rgba(253, 101, 60, 0.3);
      background-color: rgba(255, 255, 255, 0.9);
    }

    .btn-primary {
      background-color: rgb(253, 101, 60);
      border: none;
      border-radius: 6px;
      padding: 10px 20px;
      font-weight: 500;
      transition: all 0.2s ease;
    }

    .btn-primary:hover {
      background-color: rgb(230, 90, 50);
      transform: translateY(-1px);
    }

    pre {
      background-color: rgba(255, 245, 240, 0.9);
      padding: 15px;
      border-radius: 6px;
      border: 1px solid rgba(253, 101, 60, 0.2);
      white-space: pre-wrap;
      word-break: break-all;
      font-family: Consolas, Monaco, 'Andale Mono', monospace;
      font-size: 14px;
      max-height: 400px;
      overflow: auto;
    }

    .loading {
      display: none;
      text-align: center;
      padding: 20px 0;
    }

    .loading-spinner {
      border: 4px solid rgba(0, 0, 0, 0.1);
      border-left: 4px solid rgb(253, 101, 60);
      border-radius: 50%;
      width: 30px;
      height: 30px;
      animation: spin 1s linear infinite;
      margin: 0 auto 10px;
    }

    .badge {
      margin-left: 5px;
      font-size: 11px;
      vertical-align: middle;
    }

    @keyframes spin {
      0% {
        transform: rotate(0deg);
      }

      100% {
        transform: rotate(360deg);
      }
    }

    .footer {
      margin-top: 30px;
      text-align: center;
      color: rgba(255, 255, 255, 0.9);
      font-size: 14px;
    }

    .beian-info {
      text-align: center;
      font-size: 13px;
    }

    .beian-info a {
      color: var(--primary-color);
      text-decoration: none;
      border-bottom: 1px dashed var(--primary-color);
      padding-bottom: 2px;
    }

    .beian-info a:hover {
      border-bottom-style: solid;
    }

    @media (max-width: 576px) {
      .container {
        padding: 20px;
      }

      .github-corner:hover .octo-arm {
        animation: none;
      }

      .github-corner .octo-arm {
        animation: octocat-wave 560ms ease-in-out;
      }
    }

    .error-message {
      color: #e63e00;
      margin-top: 10px;
    }

    .success-message {
      color: #e67e22;
    }

    .nav-tabs .nav-link {
      border-top-left-radius: 6px;
      border-top-right-radius: 6px;
      padding: 8px 16px;
      font-weight: 500;
      color: rgb(150, 80, 50);
    }

    .nav-tabs .nav-link.active {
      background-color: rgba(255, 245, 240, 0.8);
      border-bottom-color: rgba(255, 245, 240, 0.8);
      color: rgb(253, 101, 60);
    }

    .tab-content {
      background-color: rgba(255, 245, 240, 0.8);
      border-radius: 0 0 6px 6px;
      padding: 15px;
      border: 1px solid rgba(253, 101, 60, 0.2);
      border-top: none;
    }

    .ip-record {
      padding: 5px 10px;
      margin-bottom: 5px;
      border-radius: 4px;
      background-color: rgba(255, 255, 255, 0.9);
      border: 1px solid rgba(253, 101, 60, 0.15);
    }

    .ip-record:hover {
      background-color: rgba(255, 235, 225, 0.9);
    }

    .ip-address {
      font-family: monospace;
      font-weight: 600;
      min-width: 130px;
      color: rgb(80, 60, 50);
      cursor: pointer;
      position: relative;
      transition: color 0.2s ease;
      display: inline-block;
    }

    .ip-address:hover {
      color: rgb(253, 101, 60);
    }

    .ip-address:after {
      content: '';
      position: absolute;
      left: 100%;  /* 从IP地址的右侧开始定位 */
      top: 0;
      opacity: 0;
      white-space: nowrap;
      font-size: 12px;
      color: rgb(253, 101, 60);
      transition: opacity 0.3s ease;
      font-family: 'Segoe UI', sans-serif;
      font-weight: normal;
    }

    .ip-address.copied:after {
      content: '✓ 已复制';
      opacity: 1;
    }

    .result-summary {
      margin-bottom: 15px;
      padding: 10px;
      background-color: rgba(255, 235, 225, 0.8);
      border-radius: 6px;
    }

    .result-tabs {
      margin-bottom: 20px;
    }

    .geo-info {
      margin: 0 10px;
      font-size: 0.85em;
      flex-grow: 1;
      text-align: center;
    }

    .geo-country {
      color: rgb(230, 90, 50);
      font-weight: 500;
      padding: 2px 6px;
      background-color: rgba(255, 245, 240, 0.8);
      border-radius: 4px;
      display: inline-block;
    }

    .geo-as {
      color: rgb(253, 101, 60);
      padding: 2px 6px;
      background-color: rgba(255, 245, 240, 0.8);
      border-radius: 4px;
      margin-left: 5px;
      display: inline-block;
    }

    .geo-blocked {
      color: #ffffff;
      background-color: #dc3545;
      padding: 2px 8px;
      border-radius: 4px;
      font-weight: 600;
      display: inline-block;
      animation: pulse-red 2s infinite;
    }

    @keyframes pulse-red {
      0% { box-shadow: 0 0 0 0 rgba(220, 53, 69, 0.7); }
      70% { box-shadow: 0 0 0 10px rgba(220, 53, 69, 0); }
      100% { box-shadow: 0 0 0 0 rgba(220, 53, 69, 0); }
    }

    .geo-loading {
      color: rgb(150, 100, 80);
      font-style: italic;
    }

    .ttl-info {
      min-width: 80px;
      text-align: right;
      color: rgb(180, 90, 60);
    }

    .copy-link {
      color: rgb(253, 101, 60);
      text-decoration: none;
      border-bottom: 1px dashed rgb(253, 101, 60);
      padding-bottom: 2px;
      cursor: pointer;
      position: relative;
    }

    .copy-link:hover {
      border-bottom-style: solid;
    }

    .copy-link:after {
      content: '';
      position: absolute;
      top: 0;
      right: -65px;
      opacity: 0;
      white-space: nowrap;
      color: rgb(253, 101, 60);
      font-size: 12px;
      transition: opacity 0.3s ease;
    }

    .copy-link.copied:after {
      content: '✓ 已复制';
      opacity: 1;
    }

    .github-corner svg {
      fill: rgb(255, 255, 255);
      color: rgb(251,152,30);
      position: absolute;
      top: 0;
      right: 0;
      border: 0;
      width: 80px;
      height: 80px;
    }

    .github-corner:hover .octo-arm {
      animation: octocat-wave 560ms ease-in-out;
    }

    /* 添加章鱼猫挥手动画关键帧 */
    @keyframes octocat-wave {
      0%, 100% { transform: rotate(0); }
      20%, 60% { transform: rotate(-25deg); }
      40%, 80% { transform: rotate(10deg); }
    }

    @media (max-width: 576px) {
      .container {
        padding: 20px;
      }

      .github-corner:hover .octo-arm {
        animation: none;
      }

      .github-corner .octo-arm {
        animation: octocat-wave 560ms ease-in-out;
      }
    }
  </style>
</head>

<body>
  <a href="https://github.com/cmliu/CF-Workers-DoH" target="_blank" class="github-corner" aria-label="View source on Github">
    <svg viewBox="0 0 250 250" aria-hidden="true">
      <path d="M0,0 L115,115 L130,115 L142,142 L250,250 L250,0 Z"></path>
      <path
        d="M128.3,109.0 C113.8,99.7 119.0,89.6 119.0,89.6 C122.0,82.7 120.5,78.6 120.5,78.6 C119.2,72.0 123.4,76.3 123.4,76.3 C127.3,80.9 125.5,87.3 125.5,87.3 C122.9,97.6 130.6,101.9 134.4,103.2"
        fill="currentColor" style="transform-origin: 130px 106px;" class="octo-arm"></path>
      <path
        d="M115.0,115.0 C114.9,115.1 118.7,116.5 119.8,115.4 L133.7,101.6 C136.9,99.2 139.9,98.4 142.2,98.6 C133.8,88.0 127.5,74.4 143.8,58.0 C148.5,53.4 154.0,51.2 159.7,51.0 C160.3,49.4 163.2,43.6 171.4,40.1 C171.4,40.1 176.1,42.5 178.8,56.2 C183.1,58.6 187.2,61.8 190.9,65.4 C194.5,69.0 197.7,73.2 200.1,77.6 C213.8,80.2 216.3,84.9 216.3,84.9 C212.7,93.1 206.9,96.0 205.4,96.6 C205.1,102.4 203.0,107.8 198.3,112.5 C181.9,128.9 168.3,122.5 157.7,114.1 C157.9,116.9 156.7,120.9 152.7,124.9 L141.0,136.5 C139.8,137.7 141.6,141.9 141.8,141.8 Z"
        fill="currentColor" class="octo-body"></path>
    </svg>
  </a>
  <div class="container">
    <h1 class="text-center mb-4">DNS-over-HTTPS Resolver</h1>
    <div class="card">
      <div class="card-header">DNS 查询设置</div>
      <div class="card-body">
        <form id="resolveForm">
          <div class="mb-3">
            <label for="dohSelect" class="form-label">选择 DoH 地址:</label>
            <select id="dohSelect" class="form-select">
              <option value="current" selected id="currentDohOption">自动 (当前站点)</option>
              <option value="https://dns.alidns.com/resolve">https://dns.alidns.com/resolve (阿里)</option>
              <option value="https://sm2.doh.pub/dns-query">https://sm2.doh.pub/dns-query (腾讯)</option>
              <option value="https://doh.360.cn/resolve">https://doh.360.cn/resolve (360)</option>
              <option value="https://cloudflare-dns.com/dns-query">https://cloudflare-dns.com/dns-query (Cloudflare)</option>
              <option value="https://dns.google/resolve">https://dns.google/resolve (谷歌)</option>
              <option value="https://dns.adguard-dns.com/resolve">https://dns.adguard-dns.com/resolve (AdGuard)</option>
              <option value="https://dns.sb/dns-query">https://dns.sb/dns-query (DNS.SB)</option>
              <option value="https://zero.dns0.eu/">https://zero.dns0.eu (dns0.eu)</option>
              <option value="https://dns.nextdns.io">	https://dns.nextdns.io (NextDNS)</option>
              <option value="https://dns.rabbitdns.org/dns-query">https://dns.rabbitdns.org/dns-query (Rabbit DNS)</option>
              <option value="https://basic.rethinkdns.com/">https://basic.rethinkdns.com (RethinkDNS)</option>
              <option value="https://v.recipes/dns-query">https://v.recipes/dns-query (v.recipes DNS)</option>
              <option value="custom">自定义...</option>
            </select>
          </div>
          <div id="customDohContainer" class="mb-3" style="display:none;">
            <label for="customDoh" class="form-label">输入自定义 DoH 地址:</label>
            <input type="text" id="customDoh" class="form-control" placeholder="https://example.com/dns-query">
          </div>
          <div class="mb-3">
            <label for="domain" class="form-label">待解析域名:</label>
            <div class="input-group">
              <input type="text" id="domain" class="form-control" value="www.google.com"
                placeholder="输入域名，如 example.com">
              <button type="button" class="btn btn-outline-secondary" id="clearBtn">清除</button>
            </div>
          </div>
          <div class="d-flex gap-2">
            <button type="submit" class="btn btn-primary flex-grow-1">解析</button>
            <button type="button" class="btn btn-outline-primary" id="getJsonBtn">Get Json</button>
          </div>
        </form>
      </div>
    </div>

    <div class="card">
      <div class="card-header d-flex justify-content-between align-items-center">
        <span>解析结果</span>
        <button class="btn btn-sm btn-outline-secondary" id="copyBtn" style="display: none;">复制结果</button>
      </div>
      <div class="card-body">
        <div id="loading" class="loading">
          <div class="loading-spinner"></div>
          <p>正在查询中，请稍候...</p>
        </div>

        <!-- 结果展示区，包含选项卡 -->
        <div id="resultContainer" style="display: none;">
          <ul class="nav nav-tabs result-tabs" id="resultTabs" role="tablist">
            <li class="nav-item" role="presentation">
              <button class="nav-link active" id="ipv4-tab" data-bs-toggle="tab" data-bs-target="#ipv4" type="button"
                role="tab">IPv4 地址</button>
            </li>
            <li class="nav-item" role="presentation">
              <button class="nav-link" id="ipv6-tab" data-bs-toggle="tab" data-bs-target="#ipv6" type="button"
                role="tab">IPv6 地址</button>
            </li>
            <li class="nav-item" role="presentation">
              <button class="nav-link" id="ns-tab" data-bs-toggle="tab" data-bs-target="#ns" type="button" role="tab">NS
                记录</button>
            </li>
            <li class="nav-item" role="presentation">
              <button class="nav-link" id="raw-tab" data-bs-toggle="tab" data-bs-target="#raw" type="button"
                role="tab">原始数据</button>
            </li>
          </ul>
          <div class="tab-content" id="resultTabContent">
            <div class="tab-pane fade show active" id="ipv4" role="tabpanel" aria-labelledby="ipv4-tab">
              <div class="result-summary" id="ipv4Summary"></div>
              <div id="ipv4Records"></div>
            </div>
            <div class="tab-pane fade" id="ipv6" role="tabpanel" aria-labelledby="ipv6-tab">
              <div class="result-summary" id="ipv6Summary"></div>
              <div id="ipv6Records"></div>
            </div>
            <div class="tab-pane fade" id="ns" role="tabpanel" aria-labelledby="ns-tab">
              <div class="result-summary" id="nsSummary"></div>
              <div id="nsRecords"></div>
            </div>
            <div class="tab-pane fade" id="raw" role="tabpanel" aria-labelledby="raw-tab">
              <pre id="result">等待查询...</pre>
            </div>
          </div>
        </div>

        <!-- 错误信息区域 -->
        <div id="errorContainer" style="display: none;">
          <pre id="errorMessage" class="error-message"></pre>
        </div>
      </div>
    </div>

    <div class="beian-info">
      <p><strong>DNS-over-HTTPS：<span id="dohUrlDisplay" class="copy-link" title="点击复制">https://<span
              id="currentDomain">...</span>/${DoH路径}</span></strong><br>基于 Cloudflare Workers 上游 ${DoH} 的 DoH (DNS over HTTPS)
        解析服务</p>
    </div>
  </div>

  <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
  <script>
    // 获取当前页面的 URL 和主机名
    const currentUrl = window.location.href;
    const currentHost = window.location.host;
    const currentProtocol = window.location.protocol;
    const currentDohPath = '${DoH路径}';
    const currentDohUrl = currentProtocol + '//' + currentHost + '/' + currentDohPath;

    // 记录当前使用的 DoH 地址
    let activeDohUrl = currentDohUrl;

    // 阻断IP列表
    const 阻断IPv4 = [
      '104.21.16.1',
      '104.21.32.1',
      '104.21.48.1',
      '104.21.64.1',
      '104.21.80.1',
      '104.21.96.1',
      '104.21.112.1'
    ];

    const 阻断IPv6 = [
      '2606:4700:3030::6815:1001',
      '2606:4700:3030::6815:3001',
      '2606:4700:3030::6815:7001',
      '2606:4700:3030::6815:5001'
    ];

    // 检查IP是否在阻断列表中
    function isBlockedIP(ip) {
      return 阻断IPv4.includes(ip) || 阻断IPv6.includes(ip);
    }

    // 显示当前正在使用的 DoH 服务
    function updateActiveDohDisplay() {
      const dohSelect = document.getElementById('dohSelect');
      if (dohSelect.value === 'current') {
        activeDohUrl = currentDohUrl;
      }
    }

    // 初始更新
    updateActiveDohDisplay();

    // 当选择自定义时显示输入框
    document.getElementById('dohSelect').addEventListener('change', function () {
      const customContainer = document.getElementById('customDohContainer');
      customContainer.style.display = (this.value === 'custom') ? 'block' : 'none';

      if (this.value === 'current') {
        activeDohUrl = currentDohUrl;
      } else if (this.value !== 'custom') {
        activeDohUrl = this.value;
      }
    });

    // 清除按钮功能
    document.getElementById('clearBtn').addEventListener('click', function () {
      document.getElementById('domain').value = '';
      document.getElementById('domain').focus();
    });

    // 复制结果功能
    document.getElementById('copyBtn').addEventListener('click', function () {
      const resultText = document.getElementById('result').textContent;
      navigator.clipboard.writeText(resultText).then(function () {
        const originalText = this.textContent;
        this.textContent = '已复制';
        setTimeout(() => {
          this.textContent = originalText;
        }, 2000);
      }.bind(this)).catch(function (err) {
        console.error('无法复制文本: ', err);
      });
    });

    // 格式化 TTL
    function formatTTL(seconds) {
      if (seconds < 60) return seconds + '秒';
      if (seconds < 3600) return Math.floor(seconds / 60) + '分钟';
      if (seconds < 86400) return Math.floor(seconds / 3600) + '小时';
      return Math.floor(seconds / 86400) + '天';
    }

    // 查询 IP 地理位置信息 - 使用我们自己的代理API而非直接访问HTTP地址
    async function queryIpGeoInfo(ip) {
      try {
        // 改为使用我们自己的代理接口
        const response = await fetch(\`./ip-info?ip=\${ip}&token=${DoH路径}\`);
            if (!response.ok) {
              throw new Error(\`HTTP 错误: \${response.status}\`);
            }
            return await response.json();
          } catch (error) {
            console.error('IP 地理位置查询失败:', error);
            return null;
          }
        }
        
        // 处理点击复制功能
        function handleCopyClick(element, textToCopy) {
          navigator.clipboard.writeText(textToCopy).then(function() {
            // 添加复制成功的反馈
            element.classList.add('copied');
            
            // 2秒后移除复制成功效果
            setTimeout(() => {
              element.classList.remove('copied');
            }, 2000);
          }).catch(function(err) {
            console.error('复制失败:', err);
          });
        }
        
        // 显示记录
        function displayRecords(data) {
          document.getElementById('resultContainer').style.display = 'block';
          document.getElementById('errorContainer').style.display = 'none';
          document.getElementById('result').textContent = JSON.stringify(data, null, 2);
          
          // IPv4 记录
          const ipv4Records = data.ipv4?.records || [];
          const ipv4Container = document.getElementById('ipv4Records');
          ipv4Container.innerHTML = '';
          
          if (ipv4Records.length === 0) {
            document.getElementById('ipv4Summary').innerHTML = \`<strong>未找到 IPv4 记录</strong>\`;
          } else {
            document.getElementById('ipv4Summary').innerHTML = \`<strong>找到 \${ipv4Records.length} 条 IPv4 记录</strong>\`;
            
            ipv4Records.forEach(record => {
              const recordDiv = document.createElement('div');
              recordDiv.className = 'ip-record';
              
              if (record.type === 5) { // CNAME 记录
                recordDiv.innerHTML = \`
                  <div class="d-flex justify-content-between align-items-center">
                    <span class="ip-address" data-copy="\${record.data}">\${record.data}</span>
                    <span class="badge bg-success">CNAME</span>
                    <span class="text-muted ttl-info">TTL: \${formatTTL(record.TTL)}</span>
                  </div>
                \`;
                ipv4Container.appendChild(recordDiv);
                
                // 添加点击事件
                const copyElem = recordDiv.querySelector('.ip-address');
                copyElem.addEventListener('click', function() {
                  handleCopyClick(this, this.getAttribute('data-copy'));
                });
                
              } else if (record.type === 1) {  // A记录
                recordDiv.innerHTML = \`
                  <div class="d-flex justify-content-between align-items-center">
                    <span class="ip-address" data-copy="\${record.data}">\${record.data}</span>
                    <span class="geo-info geo-loading">正在获取位置信息...</span>
                    <span class="text-muted ttl-info">TTL: \${formatTTL(record.TTL)}</span>
                  </div>
                \`;
                ipv4Container.appendChild(recordDiv);
                
                // 添加点击事件
                const copyElem = recordDiv.querySelector('.ip-address');
                copyElem.addEventListener('click', function() {
                  handleCopyClick(this, this.getAttribute('data-copy'));
                });
                
                // 添加地理位置信息
                const geoInfoSpan = recordDiv.querySelector('.geo-info');
                
                // 检查是否为阻断IP
                if (isBlockedIP(record.data)) {
                  // 异步查询 IP 地理位置信息获取AS信息
                  queryIpGeoInfo(record.data).then(geoData => {
                    geoInfoSpan.innerHTML = '';
                    geoInfoSpan.classList.remove('geo-loading');
                    
                    // 显示阻断IP标识（替代国家信息）
                    const blockedSpan = document.createElement('span');
                    blockedSpan.className = 'geo-blocked';
                    blockedSpan.textContent = '阻断IP';
                    geoInfoSpan.appendChild(blockedSpan);
                    
                    // 如果有AS信息，正常显示
                    if (geoData && geoData.status === 'success' && geoData.as) {
                      const asSpan = document.createElement('span');
                      asSpan.className = 'geo-as';
                      asSpan.textContent = geoData.as;
                      geoInfoSpan.appendChild(asSpan);
                    }
                  }).catch(() => {
                    // 查询失败时仍显示阻断IP标识
                    geoInfoSpan.innerHTML = '';
                    geoInfoSpan.classList.remove('geo-loading');
                    
                    const blockedSpan = document.createElement('span');
                    blockedSpan.className = 'geo-blocked';
                    blockedSpan.textContent = '阻断IP';
                    geoInfoSpan.appendChild(blockedSpan);
                  });
                } else {
                  // 异步查询 IP 地理位置信息
                  queryIpGeoInfo(record.data).then(geoData => {
                    if (geoData && geoData.status === 'success') {
                      // 更新为实际的地理位置信息
                      geoInfoSpan.innerHTML = '';
                      geoInfoSpan.classList.remove('geo-loading');
                      
                      // 添加国家信息
                      const countrySpan = document.createElement('span');
                      countrySpan.className = 'geo-country';
                      countrySpan.textContent = geoData.country || '未知国家';
                      geoInfoSpan.appendChild(countrySpan);
                      
                      // 添加 AS 信息
                      const asSpan = document.createElement('span');
                      asSpan.className = 'geo-as';
                      asSpan.textContent = geoData.as || '未知 AS';
                      geoInfoSpan.appendChild(asSpan);
                    } else {
                      // 查询失败或无结果
                      geoInfoSpan.textContent = '位置信息获取失败';
                    }
                  });
                }
              }
            });
          }
          
          // IPv6 记录
          const ipv6Records = data.ipv6?.records || [];
          const ipv6Container = document.getElementById('ipv6Records');
          ipv6Container.innerHTML = '';
          
          if (ipv6Records.length === 0) {
            document.getElementById('ipv6Summary').innerHTML = \`<strong>未找到 IPv6 记录</strong>\`;
          } else {
            document.getElementById('ipv6Summary').innerHTML = \`<strong>找到 \${ipv6Records.length} 条 IPv6 记录</strong>\`;
            
            ipv6Records.forEach(record => {
              const recordDiv = document.createElement('div');
              recordDiv.className = 'ip-record';
              
              if (record.type === 5) { // CNAME 记录
                recordDiv.innerHTML = \`
                  <div class="d-flex justify-content-between align-items-center">
                    <span class="ip-address" data-copy="\${record.data}">\${record.data}</span>
                    <span class="badge bg-success">CNAME</span>
                    <span class="text-muted ttl-info">TTL: \${formatTTL(record.TTL)}</span>
                  </div>
                \`;
                ipv6Container.appendChild(recordDiv);
                
                // 添加点击事件
                const copyElem = recordDiv.querySelector('.ip-address');
                copyElem.addEventListener('click', function() {
                  handleCopyClick(this, this.getAttribute('data-copy'));
                });
                
              } else if (record.type === 28) {  // AAAA记录
                recordDiv.innerHTML = \`
                  <div class="d-flex justify-content-between align-items-center">
                    <span class="ip-address" data-copy="\${record.data}">\${record.data}</span>
                    <span class="geo-info geo-loading">正在获取位置信息...</span>
                    <span class="text-muted ttl-info">TTL: \${formatTTL(record.TTL)}</span>
                  </div>
                \`;
                ipv6Container.appendChild(recordDiv);
                
                // 添加点击事件
                const copyElem = recordDiv.querySelector('.ip-address');
                copyElem.addEventListener('click', function() {
                  handleCopyClick(this, this.getAttribute('data-copy'));
                });
                
                // 添加地理位置信息
                const geoInfoSpan = recordDiv.querySelector('.geo-info');
                
                // 检查是否为阻断IP
                if (isBlockedIP(record.data)) {
                  // 异步查询 IP 地理位置信息获取AS信息
                  queryIpGeoInfo(record.data).then(geoData => {
                    geoInfoSpan.innerHTML = '';
                    geoInfoSpan.classList.remove('geo-loading');
                    
                    // 显示阻断IP标识（替代国家信息）
                    const blockedSpan = document.createElement('span');
                    blockedSpan.className = 'geo-blocked';
                    blockedSpan.textContent = '阻断IP';
                    geoInfoSpan.appendChild(blockedSpan);
                    
                    // 如果有AS信息，正常显示
                    if (geoData && geoData.status === 'success' && geoData.as) {
                      const asSpan = document.createElement('span');
                      asSpan.className = 'geo-as';
                      asSpan.textContent = geoData.as;
                      geoInfoSpan.appendChild(asSpan);
                    }
                  }).catch(() => {
                    // 查询失败时仍显示阻断IP标识
                    geoInfoSpan.innerHTML = '';
                    geoInfoSpan.classList.remove('geo-loading');
                    
                    const blockedSpan = document.createElement('span');
                    blockedSpan.className = 'geo-blocked';
                    blockedSpan.textContent = '阻断IP';
                    geoInfoSpan.appendChild(blockedSpan);
                  });
                } else {
                  // 异步查询 IP 地理位置信息
                  queryIpGeoInfo(record.data).then(geoData => {
                    if (geoData && geoData.status === 'success') {
                      // 更新为实际的地理位置信息
                      geoInfoSpan.innerHTML = '';
                      geoInfoSpan.classList.remove('geo-loading');
                      
                      // 添加国家信息
                      const countrySpan = document.createElement('span');
                      countrySpan.className = 'geo-country';
                      countrySpan.textContent = geoData.country || '未知国家';
                      geoInfoSpan.appendChild(countrySpan);
                      
                      // 添加 AS 信息
                      const asSpan = document.createElement('span');
                      asSpan.className = 'geo-as';
                      asSpan.textContent = geoData.as || '未知 AS';
                      geoInfoSpan.appendChild(asSpan);
                    } else {
                      // 查询失败或无结果
                      geoInfoSpan.textContent = '位置信息获取失败';
                    }
                  });
                }
              }
            });
          }
          
          // NS 记录
          const nsRecords = data.ns?.records || [];
          const nsContainer = document.getElementById('nsRecords');
          nsContainer.innerHTML = '';
          
          if (nsRecords.length === 0) {
            document.getElementById('nsSummary').innerHTML = \`<strong>未找到 NS 记录</strong>\`;
          } else {
            document.getElementById('nsSummary').innerHTML = \`<strong>找到 \${nsRecords.length} 条名称服务器记录</strong>\`;
            
            nsRecords.forEach(record => {
              const recordDiv = document.createElement('div');
              recordDiv.className = 'ip-record';
              
              // 不同类型的记录使用不同的显示方式
              if (record.type === 2) {  // NS 记录
                recordDiv.innerHTML = \`
                  <div class="d-flex justify-content-between align-items-center">
                    <span class="ip-address" data-copy="\${record.data}">\${record.data}</span>
                    <span class="badge bg-info">NS</span>
                    <span class="text-muted ttl-info">TTL: \${formatTTL(record.TTL)}</span>
                  </div>
                \`;
                
                // 添加点击事件
                const copyElem = recordDiv.querySelector('.ip-address');
                copyElem.addEventListener('click', function() {
                  handleCopyClick(this, this.getAttribute('data-copy'));
                });
                
              } else if (record.type === 6) {  // SOA 记录
                // SOA 记录格式: primary_ns admin_email serial refresh retry expire minimum
                const soaParts = record.data.split(' ');
                let adminEmail = soaParts[1].replace('.', '@');
                if (adminEmail.endsWith('.')) adminEmail = adminEmail.slice(0, -1);
                recordDiv.innerHTML = \`
                  <div class="d-flex justify-content-between align-items-center mb-2">
                    <span class="ip-address" data-copy="\${record.name}">\${record.name}</span>
                    <span class="badge bg-warning">SOA</span>
                    <span class="text-muted ttl-info">TTL: \${formatTTL(record.TTL)}</span>
                  </div>
                  <div class="ps-3 small">
                    <div><strong>主 NS:</strong> <span class="ip-address" data-copy="\${soaParts[0]}">\${soaParts[0]}</span></div>
                    <div><strong>管理邮箱:</strong> <span class="ip-address" data-copy="\${adminEmail}">\${adminEmail}</span></div>
                    <div><strong>序列号:</strong> \${soaParts[2]}</div>
                    <div><strong>刷新间隔:</strong> \${formatTTL(soaParts[3])}</div>
                    <div><strong>重试间隔:</strong> \${formatTTL(soaParts[4])}</div>
                    <div><strong>过期时间:</strong> \${formatTTL(soaParts[5])}</div>
                    <div><strong>最小 TTL:</strong> \${formatTTL(soaParts[6])}</div>
                  </div>
                \`;
                
                // 添加点击事件，为SOA记录中的所有可点击元素添加事件
                const copyElems = recordDiv.querySelectorAll('.ip-address');
                copyElems.forEach(elem => {
                  elem.addEventListener('click', function() {
                    handleCopyClick(this, this.getAttribute('data-copy'));
                  });
                });
                
              } else {
                // 其他类型的记录
                recordDiv.innerHTML = \`
                  <div class="d-flex justify-content-between align-items-center">
                    <span class="ip-address" data-copy="\${record.data}">\${record.data}</span>
                    <span class="badge bg-secondary">类型: \${record.type}</span>
                    <span class="text-muted ttl-info">TTL: \${formatTTL(record.TTL)}</span>
                  </div>
                \`;
                
                // 添加点击事件
                const copyElem = recordDiv.querySelector('.ip-address');
                copyElem.addEventListener('click', function() {
                  handleCopyClick(this, this.getAttribute('data-copy'));
                });
              }
              
              nsContainer.appendChild(recordDiv);
            });
          }
          
          // 当用户切换到IPv4或IPv6选项卡时，确保显示已加载的地理位置信息
          document.getElementById('ipv4-tab').addEventListener('click', function() {
            // 如果还有加载中的地理位置信息，可以在这里处理
          });
          
          document.getElementById('ipv6-tab').addEventListener('click', function() {
            // 如果还有加载中的地理位置信息，可以在这里处理
          });
          
          // 显示复制按钮
          document.getElementById('copyBtn').style.display = 'block';
        }
        
        // 显示错误
        function displayError(message) {
          document.getElementById('resultContainer').style.display = 'none';
          document.getElementById('errorContainer').style.display = 'block';
          document.getElementById('errorMessage').textContent = message;
          document.getElementById('copyBtn').style.display = 'none';
        }
        
        // 表单提交后发起 DNS 查询请求
        document.getElementById('resolveForm').addEventListener('submit', async function(e) {
          e.preventDefault();
          const dohSelect = document.getElementById('dohSelect').value;
          let doh;
          
          if(dohSelect === 'current') {
            doh = currentDohUrl;
          } else if(dohSelect === 'custom') {
            doh = document.getElementById('customDoh').value;
            if (!doh) {
              alert('请输入自定义 DoH 地址');
              return;
            }
          } else {
            doh = dohSelect;
          }
          
          const domain = document.getElementById('domain').value;
          if (!domain) {
            alert('请输入需要解析的域名');
            return;
          }
          
          // 显示加载状态
          document.getElementById('loading').style.display = 'block';
          document.getElementById('resultContainer').style.display = 'none';
          document.getElementById('errorContainer').style.display = 'none';
          document.getElementById('copyBtn').style.display = 'none';
          
          try {
            // 发起查询，参数采用 GET 请求方式，type=all 表示同时查询 A 和 AAAA
            const response = await fetch(\`?doh=\${encodeURIComponent(doh)}&domain=\${encodeURIComponent(domain)}&type=all\`);
            
            if (!response.ok) {
              throw new Error(\`HTTP 错误: \${response.status}\`);
            }
            
            const json = await response.json();
            
            // 检查响应是否包含错误
            if (json.error) {
              displayError(json.error);
            } else {
              displayRecords(json);
            }
          } catch (error) {
            displayError('查询失败: ' + error.message);
          } finally {
            // 隐藏加载状态
            document.getElementById('loading').style.display = 'none';
          }
        });
        
        // 页面加载完成后执行
        document.addEventListener('DOMContentLoaded', function() {
          // 使用本地存储记住最后使用的域名
          const lastDomain = localStorage.getItem('lastDomain');
          if (lastDomain) {
            document.getElementById('domain').value = lastDomain;
          }
          
          // 监听域名输入变化并保存
          document.getElementById('domain').addEventListener('input', function() {
            localStorage.setItem('lastDomain', this.value);
          });

          // 更新显示当前域名
          document.getElementById('currentDomain').textContent = currentHost;
          
          // 更新DoH下拉选择框的自动选项，显示完整URL
          const currentDohOption = document.getElementById('currentDohOption');
          if (currentDohOption) {
            currentDohOption.textContent = currentDohUrl + ' (当前站点)';
          }
          
          // 设置DoH链接复制功能
          const dohUrlDisplay = document.getElementById('dohUrlDisplay');
          if (dohUrlDisplay) {
            dohUrlDisplay.addEventListener('click', function() {
              const textToCopy = currentProtocol + '//' + currentHost + '/' + currentDohPath;
              navigator.clipboard.writeText(textToCopy).then(function() {
                dohUrlDisplay.classList.add('copied');
                setTimeout(() => {
                  dohUrlDisplay.classList.remove('copied');
                }, 2000);
              }).catch(function(err) {
                console.error('复制失败:', err);
              });
            });
          }

          // 添加Get Json按钮的点击事件
          document.getElementById('getJsonBtn').addEventListener('click', function() {
            const dohSelect = document.getElementById('dohSelect').value;
            let dohUrl;
            
            // 获取当前选择的DoH服务器URL
            if(dohSelect === 'current') {
              dohUrl = currentDohUrl;
            } else if(dohSelect === 'custom') {
              dohUrl = document.getElementById('customDoh').value;
              if (!dohUrl) {
                alert('请输入自定义 DoH 地址');
                return;
              }
            } else {
              dohUrl = dohSelect;
            }
            
            // 获取域名
            const domain = document.getElementById('domain').value;
            if (!domain) {
              alert('请输入需要解析的域名');
              return;
            }
            
            // 构建完整的查询URL
            let jsonUrl = new URL(dohUrl);
            // 使用name参数(标准DNS-JSON格式)
            jsonUrl.searchParams.set('name', domain);
            
            // 在新标签页打开
            window.open(jsonUrl.toString(), '_blank');
          });
        });
  </script>
</body>

</html>`;

  return new Response(html, {
    headers: { "content-type": "text/html;charset=UTF-8" }
  });
}

async function 代理URL(代理网址, 目标网址) {
  const 网址列表 = await 整理(代理网址);
  const 完整网址 = 网址列表[Math.floor(Math.random() * 网址列表.length)];

  // 解析目标 URL
  const 解析后的网址 = new URL(完整网址);
  console.log(解析后的网址);
  // 提取并可能修改 URL 组件
  const 协议 = 解析后的网址.protocol.slice(0, -1) || 'https';
  const 主机名 = 解析后的网址.hostname;
  let 路径名 = 解析后的网址.pathname;
  const 查询参数 = 解析后的网址.search;

  // 处理路径名
  if (路径名.charAt(路径名.length - 1) == '/') {
    路径名 = 路径名.slice(0, -1);
  }
  路径名 += 目标网址.pathname;

  // 构建新的 URL
  const 新网址 = `${协议}://${主机名}${路径名}${查询参数}`;

  // 反向代理请求
  const 响应 = await fetch(新网址);

  // 创建新的响应
  let 新响应 = new Response(响应.body, {
    status: 响应.status,
    statusText: 响应.statusText,
    headers: 响应.headers
  });

  // 添加自定义头部，包含 URL 信息
  //新响应.headers.set('X-Proxied-By', 'Cloudflare Worker');
  //新响应.headers.set('X-Original-URL', 完整网址);
  新响应.headers.set('X-New-URL', 新网址);

  return 新响应;
}

async function 整理(内容) {
  // 将制表符、双引号、单引号和换行符都替换为逗号
  // 然后将连续的多个逗号替换为单个逗号
  var 替换后的内容 = 内容.replace(/[	|"'\r\n]+/g, ',').replace(/,+/g, ',');

  // 删除开头和结尾的逗号（如果有的话）
  if (替换后的内容.charAt(0) == ',') 替换后的内容 = 替换后的内容.slice(1);
  if (替换后的内容.charAt(替换后的内容.length - 1) == ',') 替换后的内容 = 替换后的内容.slice(0, 替换后的内容.length - 1);

  // 使用逗号分割字符串，得到地址数组
  const 地址数组 = 替换后的内容.split(',');

  return 地址数组;
}

async function nginx() {
  const text = `
	<!DOCTYPE html>
	<html>
	<head>
	<title>Welcome to nginx!</title>
	<style>
		body {
			width: 35em;
			margin: 0 auto;
			font-family: Tahoma, Verdana, Arial, sans-serif;
		}
	</style>
	</head>
	<body>
	<h1>Welcome to nginx!</h1>
	<p>If you see this page, the nginx web server is successfully installed and
	working. Further configuration is required.</p>
	
	<p>For online documentation and support please refer to
	<a href="http://nginx.org/">nginx.org</a>.<br/>
	Commercial support is available at
	<a href="http://nginx.com/">nginx.com</a>.</p>
	
	<p><em>Thank you for using nginx.</em></p>
	</body>
	</html>
	`
  return text;
}
