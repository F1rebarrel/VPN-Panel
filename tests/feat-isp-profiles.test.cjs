'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const net = require('node:net');
const fs = require('node:fs');
const path = require('node:path');
const { once } = require('node:events');
const { spawn } = require('node:child_process');
const { controller, validate, publicProfile, naiveUrl, mieruEgress } = require('../panel/server/ispExit');
const { createBridge } = require('../panel/server/ispTunnel');
const { mitaUid, nftRules, firewall, probe, checkCaddyRoute } = require('../panel/server/ispRuntime');
const { render } = require('../panel/server/caddyTemplate');

function curl(args, input) {
  return new Promise((resolve, reject) => {
    const child = spawn('curl', args, { stdio: ['pipe', 'pipe', 'ignore'] });
    let output = '';
    child.stdout.on('data', chunk => { output += chunk; });
    child.stdin.on('error', reject);
    child.on('error', reject);
    child.on('close', code => { if (code === 0) resolve(output); else reject(new Error('curl failed')); });
    child.stdin.end(input);
  });
}
const input = { enabled: true, type: 'socks5', host: 'isp.example.test', port: 1080, username: 'user', password: 'fixture-key' };

test('validate all fields, preserve password and remove credentials explicitly', () => {
  const saved = validate(input);
  for (const [field, value, code] of [
    ['enabled', 'true', 'invalidSettings'], ['type', 'http', 'invalidSettings'],
    ['host', 'http://isp.example.test:1080', 'invalidHost'], ['host', 'host\nheader', 'invalidHost'],
    ['port', 0, 'invalidPort'], ['port', 65536, 'invalidPort'], ['port', '1080', 'invalidPort'],
    ['username', 'user:invalid', 'invalidAuth'], ['password', 'pass\r\n', 'invalidAuth']
  ]) assert.throws(() => validate({ ...input, [field]: value }), { code });
  assert.equal(validate({ ...input, password: '' }, saved).password, saved.password);
  assert.throws(() => validate({ ...input, username: '', password: '' }, saved), { code: 'invalidAuth' });
  const cleared = validate({ ...input, clearAuth: true, password: '' }, saved);
  assert.equal(cleared.username, '');
  assert.equal(cleared.password, '');
  assert.equal(publicProfile(saved).passwordSet, true);
  assert.equal(publicProfile(saved).password, undefined);
  assert.equal(publicProfile(saved).localToken, undefined);
});

test('profile transactions keep the other profile intact and roll back a rejected apply', () => {
  const state = { naive: validate({ ...input, enabled: false }), mieru: validate({ ...input, enabled: false }) };
  const events = [];
  const api = controller({
    read: name => state[name],
    write: (name, next) => { state[name] = next; },
    preflight: name => events.push('preflight:' + name),
    probe(profile) {
      if (profile.host === 'offline.example.test') throw Object.assign(new Error(), { code: 'probeFailed' });
      events.push('probe');
      return '198.51.100.20';
    },
    prepare(name, previous, next) {
      return {
        run() {
          events.push('apply:' + name);
          state[name] = next;
          if (next.host === 'broken.example.test') throw new Error('simulated system failure');
        },
        rollback() { events.push('rollback:' + name); state[name] = previous; }
      };
    },
    status: (_name, profile) => ({ state: profile.enabled ? 'ready' : 'disabled' })
  });
  api.save('naive', input);
  assert.deepEqual(events, ['preflight:naive', 'probe', 'apply:naive']);
  const naive = state.naive;
  api.save('mieru', { ...input, type: 'http-connect' });
  assert.equal(state.naive, naive);
  const mieru = state.mieru;
  assert.throws(() => api.save('mieru', { ...input, host: 'broken.example.test' }), { code: 'applyFailed' });
  assert.throws(() => api.save('naive', { ...input, host: 'offline.example.test' }), { code: 'probeFailed' });
  assert.equal(state.mieru, mieru);
  assert.equal(state.naive, naive);
  api.save('mieru', { ...input, enabled: false, clearAuth: true });
  assert.equal(state.mieru.enabled, false);
  assert.equal(state.naive, naive);
  assert.equal(api.status('naive').passwordSet, true);
  assert(!JSON.stringify(api.status('naive')).includes(input.password));
});

test('legacy Caddy cascade, scoped Naive upstream, and exact Mieru UID guard', () => {
  const profile = validate(input);
  const cfg = { domain: 'vpn.example.test', upstream: 'naive+http://cascade.example.test:443',
    fakeSiteUrl: 'https://cover.example.test' };
  const users = [{ username: 'test', password: 'client-key' }];
  const original = render(cfg, users);
  const changed = render({ ...cfg, ispNaiveToken: profile.localToken }, users);
  assert.match(original, /upstream https:\/\/cascade\.example\.test:443/);
  assert.equal(changed.replace(naiveUrl(profile), 'https://cascade.example.test:443'), original);
  assert.match(changed, /forward_proxy \{[\s\S]*?upstream http:\/\/isp:/);
  assert(!changed.includes(input.password));
  const adapted = upstream => JSON.stringify({ apps: { http: { servers: { server: {
    routes: [{ handle: [{ handler: 'forward_proxy', upstream }] }]
  } } } } });
  checkCaddyRoute('caddy', changed, profile, () => adapted(naiveUrl(profile)));
  assert.throws(() => checkCaddyRoute('caddy', changed, profile, () => adapted('')), { code: 'caddyUnsupported' });

  const run = (bin, args) => {
    if (bin === 'id') return '982';
    if (bin === 'getent') return 'root:x:0:0:root:/root:/bin/sh\nmita:x:982:982::/var/lib/mita:/usr/sbin/nologin';
    return { User: 'mita', DynamicUser: 'no', MainPID: '42', ControlGroup: '/system.slice/mita.service' }[args[3]];
  };
  const proc = file => file.endsWith('/status') ? 'Uid:\t982\t982\t982\t982\n'
    : file.includes('/42/') ? '0::/system.slice/mita.service\n' : '0::/system.slice/another.service\n';
  assert.equal(mitaUid(run, proc, () => ['42']), 982);
  assert.throws(() => mitaUid(run, proc, () => ['42','43']), { code: 'unsafeMitaUid' });
  assert.throws(() => mitaUid(run, () => 'Uid:\t0\t0\t0\t0\n'), { code: 'unsafeMitaUid' });
  assert.throws(() => mitaUid((bin, args) => args[3] === 'User' ? 'root' : run(bin, args)), { code: 'unsafeMitaUid' });
  assert.throws(() => nftRules(0, true), { code: 'unsafeMitaUid' });
  const rules = nftRules(982, true);
  assert.match(rules, /^delete table inet vpn_panel_isp_mieru\ntable inet vpn_panel_isp_mieru/);
  assert.match(rules, /skuid 982 ct direction reply accept/);
  assert.match(rules, /skuid 982 ip daddr 127\.0\.0\.1 tcp dport 12348 ct original ip daddr 127\.0\.0\.1 ct original proto-dst 12348 accept/);
  assert.match(rules, /skuid 982 reject/);
  assert.doesNotMatch(rules, /ct state established accept|flush ruleset/);
  assert.equal(mieruEgress(profile).rules[0].action, 'PROXY');
  assert(!JSON.stringify(mieruEgress(profile)).includes(input.password));
  assert.equal(probe(profile, (bin, args, opts) => {
    assert.equal(bin, 'curl');
    assert(!args.join(' ').includes(input.password));
    assert.match(opts.input, /proxy-user = "user:fixture-key"/);
    return '198.51.100.20';
  }), '198.51.100.20');
});

test('nft check and apply use a private regular file and clean it up even on failure', t => {
  const receiptDir = '/run/vpn-panel-isp';
  const mkdirSync = fs.mkdirSync;
  const writeFileSync = fs.writeFileSync;
  t.mock.method(fs, 'mkdirSync', (...args) => args[0] === receiptDir ? undefined : mkdirSync(...args));
  t.mock.method(fs, 'writeFileSync', (...args) => args[0] === path.join(receiptDir, 'mieru.json')
    ? undefined : writeFileSync(...args));

  for (const { check, fails } of [
    { check: true, fails: false }, { check: false, fails: false }, { check: false, fails: true }
  ]) {
    let file;
    let applied = false;
    const run = (bin, args, options) => {
      assert.equal(bin, 'nft');
      if (args[0] === 'list') return 'table inet xray\ntable inet vpn_panel_isp_mieru';
      if (args[0] === '-s') {
        assert.equal(fs.existsSync(file), false);
        return 'fixture rules';
      }
      file = args.at(-1);
      assert.deepEqual(args, [...(check ? ['-c'] : []), '-f', file]);
      assert.equal(options, undefined);
      const stat = fs.statSync(file);
      assert.ok(stat.isFile());
      assert.equal(stat.mode & 0o777, 0o600);
      assert.equal(fs.statSync(path.dirname(file)).mode & 0o777, 0o700);
      assert.equal(fs.readFileSync(file, 'utf8'), nftRules(982, true));
      if (fails) throw new Error('nft rejected the replacement');
      applied = !check;
    };
    if (fails) assert.throws(() => firewall(982, run, check), /nft rejected/);
    else firewall(982, run, check);
    assert.equal(applied, !check && !fails);
    assert.equal(fs.existsSync(path.dirname(file)), false);
  }
});

async function listen(server, t, port = 0) {
  const sockets = new Set();
  server.on('connection', socket => {
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));
  });
  server.listen(port, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => { sockets.forEach(socket => socket.destroy()); return new Promise(resolve => server.close(resolve)); });
  return server.address().port;
}

function testResponse(socket) {
  socket.once('data', () => socket.end('HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK'));
}

test('loopback bridges pass domains through both upstream proxy types and fail without them', { timeout: 15000 }, async t => {
  const httpProxy = http.createServer();
  httpProxy.on('connect', (req, socket) => {
    assert.equal(req.url, 'destination.example.test:80');
    assert.equal(req.headers['proxy-authorization'], 'Basic ' + Buffer.from('user:fixture-key').toString('base64'));
    socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    testResponse(socket);
  });
  const socksProxy = net.createServer(socket => {
    socket.once('data', greeting => {
      assert.deepEqual([...greeting], [5, 1, 2]);
      socket.write(Buffer.from([5, 2]));
      socket.once('data', auth => {
        assert.equal(auth.subarray(2, 6).toString(), 'user');
        assert.equal(auth.subarray(7).toString(), 'fixture-key');
        socket.write(Buffer.from([1, 0]));
        socket.once('data', connect => {
          assert.deepEqual([...connect.subarray(0, 4)], [5, 1, 0, 3]);
          assert.equal(connect.subarray(5, -2).toString(), 'destination.example.test');
          socket.write(Buffer.from([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]));
          testResponse(socket);
        });
      });
    });
  });
  const httpPort = await listen(httpProxy, t);
  const socksPort = await listen(socksProxy, t);
  const profiles = ['naive', 'mieru'].flatMap(name => [
    [name, validate({ ...input, host: '127.0.0.1', port: socksPort })],
    [name, validate({ ...input, type: 'http-connect', host: '127.0.0.1', port: httpPort })]
  ]);
  const clients = [];
  for (const [name, profile] of profiles) {
    const port = await listen(createBridge(name, profile), t);
    const url = `${name === 'naive' ? 'http' : 'socks5h'}://127.0.0.1:${port}`;
    const request = token => curl(['--disable', '--config', '-', '--silent', '--fail', '--max-time', '3',
      '--noproxy', '', '--proxy', url, '--proxytunnel', 'http://destination.example.test/'],
      'proxy-user = "isp:' + token + '"\n');
    assert.equal(await request(profile.localToken), 'OK');
    await assert.rejects(request('wrong'));
    clients.push(() => request(profile.localToken));
  }
  await Promise.all([httpProxy, socksProxy].map(server => new Promise(resolve => server.close(resolve))));
  await Promise.all(clients.map(request => assert.rejects(request())));
});

test('restarting the Mieru bridge interrupts its old tunnel and accepts fresh tunnels', { timeout: 10000 }, async t => {
  let requests = 0;
  const proxy = http.createServer();
  proxy.on('connect', (_req, socket) => {
    socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    if (++requests === 1) {
      socket.once('data', () => socket.write('HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nold'));
    } else {
      testResponse(socket);
    }
  });
  const proxyPort = await listen(proxy, t);
  const profile = validate({ ...input, type: 'http-connect', host: '127.0.0.1', port: proxyPort });
  const bridge = createBridge('mieru', profile);
  let accepted;
  bridge.on('connection', socket => { accepted = socket; });
  const port = await listen(bridge, t);
  const args = ['--disable', '--no-buffer', '--silent', '--fail', '--max-time', '3', '--config', '-',
    '--noproxy', '', '--proxy', 'socks5h://127.0.0.1:' + port, 'http://destination.example.test/'];
  const auth = 'proxy-user = "isp:' + profile.localToken + '"\n';
  const old = spawn('curl', args, { stdio: ['pipe', 'pipe', 'ignore'] });
  old.stdin.end(auth);
  const oldExit = once(old, 'exit');
  const [chunk] = await once(old.stdout, 'data');
  assert.equal(chunk.toString(), 'old');

  accepted.destroy();
  await new Promise(resolve => bridge.close(resolve));
  const [code] = await oldExit;
  assert.notEqual(code, 0, 'the old tunnel must not resume');
  await assert.rejects(curl(args, auth));

  await listen(createBridge('mieru', profile), t, port);
  assert.equal(await curl(args, auth), 'OK');
  assert.equal(requests, 2);
});
