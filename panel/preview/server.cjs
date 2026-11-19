'use strict';
// Explicit local-only demo. Does not import production code, run processes or write files.
const http = require('node:http');
const { readFile } = require('node:fs/promises');
const path = require('node:path');
const { randomUUID, randomBytes, createHash } = require('node:crypto');
const { validate, controller, IspError } = require('../server/ispExit');
const ispProfiles = {
  naive: validate({ enabled: true, type: 'socks5', host: 'naive.example.test', port: 1080,
    username: 'demo', password: 'demo-key' }),
  mieru: validate({ enabled: false, type: 'http-connect', host: 'mieru.example.test', port: 3128,
    username: '', password: '' })
};
const isp = controller({
  read: name => ispProfiles[name],
  write: (name, next) => { ispProfiles[name] = next; },
  preflight() {},
  probe(profile) {
    if (profile.host === 'offline.example.test') throw new IspError('probeFailed');
    return profile.type === 'socks5' ? '198.51.100.21' : '203.0.113.45';
  },
  status(name, profile) {
    if (!profile.enabled) return { state: 'disabled', blocked: false };
    if (profile.host === 'unstable.example.test') return { state: 'unavailable', blocked: true };
    return { state: 'ready', blocked: true, ip: name === 'naive' ? '198.51.100.21' : '203.0.113.45' };
  },
  prepare(name, previous, next) {
    return {
      run() {
        ispProfiles[name] = next;
        if (next.host === 'rollback.example.test') throw new IspError('systemError');
      },
      rollback() { ispProfiles[name] = previous; }
    };
  }
});
const publicDir = path.resolve(__dirname, '../public');
const started = Date.now();
const demoMessage = 'DEMO: simulated in memory; no system commands or network changes.';
const sessions = new Map();
const sockets = new Map();
let stub = '<!doctype html><title>Demo site</title><h1>Preview placeholder</h1>';
let config = {
  domain: 'vpn.example.test', serverIp: '192.0.2.10', adminUser: 'demo',
  naivePort: 443, mieruPortStart: 2012, mieruPortEnd: 2022, hy2Port: 443,
  mtu: 1400, trafficPattern: 'NOOP', udpEnabled: true, language: 'ru',
  stack: { naive: true, mieru: true, hy2: true },
  fakeSiteUrl: 'https://example.test', subBaseUrl: '', serverFlag: '🇳🇱 Demo',
  probeMode: 'bare', probeSecretSet: false, cascadeEnabled: false,
  cascadeNaiveUpstream: '', cascadeMieru: {}, warpEnabled: false, warpPersist: false,
  exposePanel: false, panelDomain: 'panel.example.test', webBasePath: 'demo-panel',
  panelBasicAuthUser: 'demo', panelBasicAuthSet: false, federationTokenSet: true,
  federationNodes: [{ id: 'demo-node', name: 'Amsterdam · demo', url: 'https://peer.example.test', tokenSet: true, enabled: true }],
};
const future = days => new Date(Date.now() + days * 86400000).toISOString();
let users = [
  { id: 'demo-1', username: 'alex', email: 'alex@example.test', protocols: ['naive','mieru','hy2'], quotaMB: 51200, usedMB: 12840, expiry: future(30), lastSeen: future(0) },
  { id: 'demo-2', username: 'maria', email: 'maria@example.test', protocols: ['naive','mieru'], quotaMB: 20480, usedMB: 17900, expiry: future(7), lastSeen: future(-0.02) },
  { id: 'demo-3', username: 'travel', email: 'travel@example.test', protocols: ['hy2'], quotaMB: 10240, usedMB: 10010, expiry: future(-2), lastSeen: future(-4) },
  { id: 'demo-4', username: 'home', email: '', protocols: ['naive','mieru'], quotaMB: 0, usedMB: 3790, expiry: null, lastSeen: null },
].map(u => ({ ...u, password: 'DemoPass123!', createdAt: future(-20), bonusLinks: [] }));
const services = {
  naive: { active: true, version: 'Caddy 2.10 · demo' },
  mieru: { active: true, version: 'Mieru 3.20 · demo' },
  hy2: { installed: true, active: true, version: 'Hysteria2 · demo', port: 443 },
  panel: { active: true },
};
function json(res, data, status = 200, headers = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers });
  res.end(JSON.stringify(data));
}
function fail(status, message) { throw Object.assign(new Error(message), { status }); }
async function version() { return (await readFile(path.resolve(__dirname, '../../VERSION'), 'utf8')).trim(); }
async function visibleConfig() { return { ...config, version: await version() }; }
function session(req) {
  const token = /(?:^|;\s*)vpn_preview=([\w-]+)/.exec(req.headers.cookie || '')?.[1];
  return token && sessions.has(token) ? token : null;
}
function metrics() {
  return { type: 'metrics', cpu: Math.round(17 + Math.sin((Date.now()-started)/10000)*6),
    ramUsedMB: 1260, ramTotalMB: 4096, naive: services.naive.active, mieru: services.mieru.active };
}
async function status() {
  return { services, domain: config.domain, serverIp: config.serverIp, language: config.language,
    panel: { userCount: users.length, version: await version() },
    system: { cpuPercent: metrics().cpu, ramUsedMB: 1260, ramTotalMB: 4096,
      diskUsedGB: 18, diskTotalGB: 80, uptime: 172800 + Math.floor((Date.now()-started)/1000),
      os: 'Ubuntu 24.04 LTS · DEMO', arch: 'x86_64' } };
}
async function body(req) {
  let text = '';
  for await (const chunk of req) {
    text += chunk;
    if (text.length > 2 * 1024 * 1024) fail(413, 'Demo request limit is 2 MB');
  }
  try { return text ? JSON.parse(text) : {}; } catch { fail(400, 'Invalid JSON'); }
}
function publicUser(u) { const { password, bonusLinks, ...rest } = u; return rest; }
function validateUser(data, id) {
  if (!/^[\w.-]{1,64}$/.test(data.username || '')) fail(400, 'Demo username: 1–64 letters, digits, dots, dashes or underscores');
  if (users.some(u => u.id !== id && u.username === data.username)) fail(409, 'Username already exists');
  if (data.email && users.some(u => u.id !== id && u.email === data.email)) fail(409, 'Email already exists');
  if (!Array.isArray(data.protocols) || !data.protocols.length || data.protocols.some(p => !['naive','mieru','hy2'].includes(p))) fail(400, 'Select a protocol');
  if ((!id || data.password) && String(data.password || '').length < 8) fail(400, 'Password must be at least 8 characters');
  return Object.fromEntries(['username','email','protocols','quotaMB','expiry','password'].filter(k => data[k] !== undefined).map(k => [k,data[k]]));
}
function download(res, name, data) {
  json(res, data, 200, { 'Content-Disposition': `attachment; filename="${name}"` });
}
async function api(req, res, url) {
  const p = url.pathname, method = req.method;
  if (p === '/api/login' && method === 'POST') {
    const b = await body(req);
    if (b.username !== 'demo' || b.password !== 'demo') return json(res, { error: 'Demo login: demo / demo' }, 401);
    const token = randomUUID(); sessions.set(token, true);
    return json(res, { username: 'demo', authenticated: true }, 200,
      { 'Set-Cookie': `vpn_preview=${token}; HttpOnly; SameSite=Strict; Path=/` });
  }
  if (p === '/api/me') return json(res, { authenticated: !!session(req), username: session(req) ? 'demo' : '' });
  if (!session(req)) return json(res, { error: 'Demo login required: demo / demo' }, 401);
  if (p === '/api/logout' && method === 'POST') {
    const token = session(req); sessions.delete(token);
    for (const [socket, owner] of sockets) if (owner === token) closeSocket(socket);
    return json(res, { ok: true }, 200, { 'Set-Cookie': 'vpn_preview=; Max-Age=0; HttpOnly; SameSite=Strict; Path=/' });
  }
  const b = ['POST','PUT','DELETE'].includes(method) ? await body(req) : {};
  const ispRoute = p.match(/^\/api\/settings\/isp-exit\/(naive|mieru)(\/check)?$/);
  if (ispRoute) {
    const [, name, check] = ispRoute;
    try {
      if (check && method === 'POST') return json(res, isp.check(name, b));
      if (!check && method === 'GET') return json(res, isp.status(name));
      if (!check && method === 'PUT') return json(res, { pending: false, profile: isp.save(name, b) });
    } catch (err) {
      return json(res, { error: err instanceof IspError ? err.code : 'systemError' }, 400);
    }
    return json(res, { error: 'Method not allowed' }, 405);
  }
  const key = `${method} ${p}`;
  switch (key) {
    case 'GET /api/status': return json(res, await status());
    case 'GET /api/config': return json(res, await visibleConfig());
    case 'POST /api/config': {
      // No prototypes, secrets, paths, commands or real credentials are accepted into config.
      for (const k of ['subBaseUrl','fakeSiteUrl','serverFlag','federationNodes']) if (Object.hasOwn(b,k)) config[k] = b[k];
      if (Object.hasOwn(b,'federationToken')) config.federationTokenSet = !!b.federationToken;
      config.federationNodes = config.federationNodes.map(n => ({ id: n.id || randomUUID(), name: n.name,
        url: n.url, enabled: n.enabled !== false, tokenSet: !!(n.token || n.tokenSet) }));
      return json(res, { ok: true, message: demoMessage });
    }
    case 'GET /api/users': return json(res, users.map(publicUser));
    case 'POST /api/users': {
      const data = validateUser(b);
      const u = { ...data, id: randomUUID(), usedMB: 0, lastSeen: null, createdAt: future(0), bonusLinks: [] };
      users.push(u); return json(res, { ...publicUser(u), ok: true });
    }
    case 'GET /api/stats/users': return json(res, { users: users.map(u => ({ ...publicUser(u),
      naiveMB: Math.round(u.usedMB * .42), mieruMB: Math.round(u.usedMB * .38), hy2MB: Math.round(u.usedMB * .2),
      uploadMB: Math.round(u.usedMB * .2), downloadMB: Math.round(u.usedMB * .8) })), naiveServerTotalMB: 0 });
    case 'GET /api/apply-status': return json(res, { pending: false, ok: true });
    case 'GET /api/password/generate': return json(res, { password: 'Demo-' + randomBytes(8).toString('hex') });
    case 'GET /api/panel/webbasepath/generate': return json(res, { webBasePath: 'demo-' + randomBytes(6).toString('hex') });
    case 'GET /api/federation/token/generate': return json(res, { token: 'demo-' + randomBytes(16).toString('hex') });
    case 'POST /api/federation/nodes/test': return json(res, { results: config.federationNodes.map(n => ({ ...n, ok: true, message: demoMessage, ms: 42 })) });
    case 'GET /api/panel/stub': return json(res, { html: stub });
    case 'POST /api/panel/stub': stub = String(b.html || ''); return json(res, { ok: true, message: demoMessage });
    case 'POST /api/panel/external-access':
      Object.assign(config, { exposePanel: !!b.enabled, panelDomain: b.panelDomain || config.panelDomain,
        webBasePath: b.webBasePath || config.webBasePath, panelBasicAuthUser: b.basicAuthUser || 'demo',
        panelBasicAuthSet: config.panelBasicAuthSet || !!b.basicAuthPass });
      return json(res, { ok: true, exposePanel: config.exposePanel, message: demoMessage,
        url: 'https://panel.example.test/demo-only/' });
    case 'GET /api/settings/hy2': return json(res, { ...services.hy2, port: config.hy2Port, stack: config.stack, hy2UserCount: users.filter(u=>u.protocols.includes('hy2')).length });
    case 'GET /api/settings/warp': return json(res, { warpEnabled: config.warpEnabled, warpPersist: config.warpPersist,
      cascadeEnabled: config.cascadeEnabled, ramMB: 4096, lowRam: false, lowRamWarning: '' });
    case 'GET /api/settings/cascade': return json(res, { cascadeEnabled: config.cascadeEnabled, cascadeNaiveUpstream: config.cascadeNaiveUpstream, cascadeMieru: config.cascadeMieru });
    case 'GET /api/settings/warp/status':
    case 'GET /api/settings/cascade/status': return json(res, { ok: true, output: demoMessage, enabled: config.warpEnabled });
    case 'POST /api/settings/naive-port': config.naivePort = b.port; break;
    case 'POST /api/settings/mieru-ports': config.mieruPortStart = b.portStart; config.mieruPortEnd = b.portEnd; break;
    case 'POST /api/settings/hy2/install': services.hy2.installed = services.hy2.active = true; config.stack.hy2 = true; config.hy2Port = b.port; break;
    case 'POST /api/settings/hy2-port': config.hy2Port = b.port; break;
    case 'POST /api/settings/hy2/enroll-all': users.forEach(u => { if (!u.protocols.includes('hy2')) u.protocols.push('hy2'); }); break;
    case 'POST /api/settings/udp-toggle': config.udpEnabled = !!b.enabled; break;
    case 'POST /api/settings/traffic-pattern': config.trafficPattern = b.pattern; config.mtu = b.mtu; break;
    case 'POST /api/settings/language': config.language = b.language; break;
    case 'POST /api/settings/probe-mode': config.probeMode = b.probeMode || b.mode; config.probeSecretSet = !!b.probeSecret || config.probeSecretSet; break;
    case 'POST /api/settings/probe-secret': config.probeSecretSet = !!b.probeSecret; break;
    case 'POST /api/settings/cascade':
      config.cascadeEnabled = !!b.cascadeEnabled; config.cascadeNaiveUpstream = b.cascadeNaiveUpstream;
      config.cascadeMieru = { ...b.cascadeMieru, pass: !!b.cascadeMieru?.pass };
      if (config.cascadeEnabled) config.warpEnabled = false;
      break;
    case 'POST /api/settings/cascade/reset': config.cascadeEnabled = false; config.cascadeMieru = {}; config.cascadeNaiveUpstream = ''; break;
    case 'POST /api/settings/warp':
      config.warpEnabled = !!b.warpEnabled; config.warpPersist = !!b.persist;
      if (config.warpEnabled) config.cascadeEnabled = false;
      break;
    case 'POST /api/settings/warp/reset': config.warpEnabled = false; config.warpPersist = false; break;
    case 'POST /api/config/password':
      // Demonstrates submission only; the documented demo credentials always stay demo/demo.
      return json(res, { ok: true, message: 'DEMO: password form accepted; demo/demo remains unchanged.' });
    case 'POST /api/services/rebuild-all': break;
    case 'GET /api/backup/export': return download(res, 'vpn-preview-backup.json', {
      format: 'rixxx-panel-backup', version: 1, demo: true, config: await visibleConfig(), users });
    case 'POST /api/backup/import':
      if (b.backup?.format !== 'rixxx-panel-backup' || !Array.isArray(b.backup.users)) fail(400, 'Invalid demo backup');
      // Only accept exports from this preview: never ask for production backups/secrets.
      if (b.backup.demo !== true) fail(400, 'Preview accepts only its own demo exports. Do not upload real backups.');
      users = b.backup.users.map((u,i) => ({ ...publicUser(u), id: `import-${i}`, password: 'DemoPass123!', bonusLinks: [] }));
      return json(res, { ok: true, restoredUsers: users.length, servicesReloaded: true,
        message: 'DEMO: users imported in memory; server configuration unchanged.' });
    case 'GET /api/diagnostics': return json(res, { ports: { naive: true, mieru: true }, naiveVersionOk: true,
      naiveConfigExists: true, naiveVersion: services.naive.version, caddyfileUsers: users.length,
      probeSecretSet: config.probeSecretSet, mitaStatus: demoMessage + '\nActive (simulated)',
      mitaConfig: JSON.stringify({ demo: true, users: users.map(u=>u.username) }, null, 2) });
    default: {
      const match = p.match(/^\/api\/users\/([^/]+)(?:\/(.*))?$/);
      if (match) {
        const [,id,sub] = match, u = users.find(u=>u.id === id);
        if (!u) fail(404, 'Demo user not found');
        if (!sub && method === 'PUT') { Object.assign(u, validateUser(b,id)); return json(res, { ...publicUser(u), ok: true }); }
        if (!sub && method === 'DELETE') { users = users.filter(row=>row.id !== id); return json(res, { ok: true }); }
        if (sub === 'bonus-links') {
          if (method === 'PUT') { if (!Array.isArray(b.links)) fail(400,'Expected links array'); u.bonusLinks = b.links; }
          if (['GET','PUT'].includes(method)) return json(res, { links: u.bonusLinks });
        }
        if (method === 'POST' && /^federation\/(deploy|undeploy)$/.test(sub)) return json(res, { ok: true,
          email: u.email, results: config.federationNodes.map(n=>({ id: n.id, name: n.name, ok: true, message: demoMessage })) });
        if (method === 'GET' && sub === 'sub-link') return json(res, { link: `https://vpn.example.test/sub/demo-${id}`, username: u.username });
        if (method === 'GET' && /^config\/(naive|mieru-link|hy2)$/.test(sub)) {
          const scheme = sub.endsWith('naive') ? 'naive+https' : sub.endsWith('hy2') ? 'hysteria2' : 'mierus';
          return json(res, { link: `${scheme}://${encodeURIComponent(u.username)}:DemoPass123!@vpn.example.test:443#DEMO` });
        }
        if (method === 'GET' && /^config\/(mieru|universal)$/.test(sub)) return download(res, 'demo-client-config.json', {
          demo: true, warning: 'Visual preview only; not a functional VPN configuration', user: u.username, server: 'vpn.example.test' });
      }
      const service = p.match(/^\/api\/service\/(caddy-naive|caddy|naive|mieru|mita|hy2|hysteria-server|panel)\/(start|stop|restart|reload)$/);
      if (method === 'POST' && service) {
        const names = { 'caddy-naive':'naive', caddy:'naive', mita:'mieru', 'hysteria-server':'hy2' };
        services[names[service[1]] || service[1]].active = service[2] !== 'stop';
        return json(res, { ok: true, message: demoMessage });
      }
      const logs = p.match(/^\/api\/logs\/(caddy|mieru|hy2|panel)$/);
      if (method === 'GET' && logs) return json(res, { logs: Array.from({length: 18}, (_,i)=>
        `${new Date(started+i*1000).toISOString()} [${logs[1]}] ${i===5?'WARN demo quota nearing limit':'INFO demo request completed'} — simulated`).join('\n') });
      return json(res, { error: `No demo handler for ${key}` }, 404);
    }
  }
  return json(res, { ok: true, message: demoMessage, output: demoMessage, cascadeOutput: demoMessage,
    warpEnabled: config.warpEnabled, cascadeDisabled: config.warpEnabled,
    warpResult: { severity: 'success', message: demoMessage }, caddyOk: true, mitaOk: true });
}
const types = { '.html':'text/html; charset=utf-8', '.js':'text/javascript; charset=utf-8',
  '.css':'text/css; charset=utf-8', '.json':'application/json; charset=utf-8', '.svg':'image/svg+xml', '.png':'image/png' };
function localRequest(req) {
  const expected = `127.0.0.1:${server.address().port}`;
  return req.headers.host === expected && (!req.headers.origin || req.headers.origin === `http://${expected}`);
}
const server = http.createServer(async (req,res) => {
  res.setHeader('X-Content-Type-Options','nosniff');
  res.setHeader('X-Frame-Options','DENY');
  if (!localRequest(req)) return json(res, {error:'Use the printed 127.0.0.1 URL'},403);
  try {
    const url = new URL(req.url, 'http://127.0.0.1');
    if (url.pathname.startsWith('/api/')) return await api(req,res,url);
    if (req.method !== 'GET' && req.method !== 'HEAD') return json(res,{error:'Method not allowed'},405);
    if (url.pathname === '/favicon.ico') { res.writeHead(204); return res.end(); }
    const name = decodeURIComponent(url.pathname === '/' ? '/index.html' : url.pathname);
    const file = path.resolve(publicDir, '.' + name);
    if (!file.startsWith(publicDir + path.sep)) fail(403,'Forbidden');
    let data = await readFile(file);
    if (name === '/index.html') data = Buffer.from(data.toString().replace('</head>',
      '<style>.preview-notice{position:fixed;bottom:8px;left:50%;transform:translateX(-50%);z-index:1100;max-width:calc(100vw - 24px);padding:4px 12px;border:1px solid var(--border);border-radius:6px;background:var(--bg-card);color:var(--text-secondary);font:11px system-ui;pointer-events:none;text-align:center}</style></head>')
      .replace('<body>', '<body><div class="preview-notice" role="note">DEMO · demo / demo · Только память / In memory only</div>'));
    res.writeHead(200, { 'Content-Type': types[path.extname(file)] || 'application/octet-stream', 'Cache-Control':'no-store' });
    res.end(req.method === 'HEAD' ? undefined : data);
  } catch (e) { json(res, { error: e.code === 'ENOENT' ? 'Not found' : e.message }, e.status || (e.code === 'ENOENT' ? 404 : 500)); }
});
// Minimal RFC 6455 server for one-way demo metrics, using only Node built-ins.
function frame(data, opcode = 1) {
  const payload = Buffer.from(data);
  const header = payload.length < 126 ? Buffer.from([0x80|opcode, payload.length]) : Buffer.from([0x80|opcode,126,payload.length>>8,payload.length&255]);
  return Buffer.concat([header,payload]);
}
function closeSocket(socket) { if (!socket.destroyed) socket.end(frame('',8)); }
server.on('upgrade',(req,socket,head)=>{
  const token = session(req), key = req.headers['sec-websocket-key'];
  if (!localRequest(req) || req.url !== '/ws' || !token || !key || req.headers['sec-websocket-version'] !== '13') {
    socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n'); return;
  }
  const accept = createHash('sha1').update(key+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
  sockets.set(socket,token);
  const send = () => { if (!socket.destroyed && socket.writableLength < 65536) socket.write(frame(JSON.stringify(metrics()))); };
  send(); const interval = setInterval(send,3000);
  let pending = head;
  socket.on('data',chunk=>{
    pending = Buffer.concat([pending,chunk]);
    // Client messages are not used; consume masked frames and handle close/ping.
    while (pending.length >= 2) {
      const opcode = pending[0]&15, masked = pending[1]&128;
      let length = pending[1]&127, offset=2;
      if (!masked || length===127) return socket.destroy();
      if (length===126) { if(pending.length<4) return; length=pending.readUInt16BE(2); offset=4; }
      if (pending.length < offset+4+length) return;
      const mask=pending.subarray(offset,offset+4), payload=Buffer.from(pending.subarray(offset+4,offset+4+length));
      for(let i=0;i<payload.length;i++) payload[i]^=mask[i%4];
      pending=pending.subarray(offset+4+length);
      if(opcode===8) return closeSocket(socket);
      if(opcode===9) socket.write(frame(payload,10));
    }
  });
  const cleanup = () => { clearInterval(interval); sockets.delete(socket); };
  socket.on('close',cleanup); socket.on('error',cleanup); socket.on('end',()=>socket.end());
});
server.on('error', error => {
  console.error(`Preview could not start: ${error.message}`);
  process.exitCode = 1;
});
server.listen(0,'127.0.0.1',()=>{
  console.log(`VPN-Panel DEMO: http://127.0.0.1:${server.address().port}`);
  console.log('Login: demo / demo. All changes are in memory. No production backend, services or database.');
  console.log('Stop: Ctrl+C. Restart resets all demo data.');
});
for (const signal of ['SIGINT','SIGTERM']) process.on(signal,()=>{
  for(const socket of sockets.keys()) socket.destroy();
  server.close(()=>process.exit(0));
  server.closeAllConnections();
});
