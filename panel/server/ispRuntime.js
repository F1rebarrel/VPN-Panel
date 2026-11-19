'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');
const { createHash } = require('node:crypto');
const { execFileSync } = require('node:child_process');
const { ports, profileName, readProfile, writeProfile, naiveUrl, mieruEgress, IspError } = require('./ispExit');
const { createBridge } = require('./ispTunnel');
const { readMitaConfig } = require('./mitaLifecycle');

const services = { naive: 'caddy-naive.service', mieru: 'mita.service' };
const worker = name => `vpn-panel-isp@${name}.service`;
const table = 'vpn_panel_isp_mieru';
const receipts = '/run/vpn-panel-isp';
const digest = value => createHash('sha256').update(value).digest('hex');

function command(bin, args, { input, timeout = 5000 } = {}) {
  try {
    return execFileSync(bin, args, { input, timeout, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] }).trim();
  } catch (err) {
    if (err.code === 'ENOENT') throw new IspError(`missing_${path.basename(bin)}`);
    // Never attach subprocess output or the raw exception to a response/log.
    throw new IspError('systemError');
  }
}

function show(unit, property, run) {
  return run('systemctl', ['show', unit, '-p', property, '--value']);
}

function mitaUid(run, read = fs.readFileSync, list = fs.readdirSync) {
  const unit = services.mieru;
  try {
    if (show(unit, 'User', run) !== 'mita' || show(unit, 'DynamicUser', run) !== 'no') throw new Error();
    const uid = Number(run('id', ['-u', 'mita']));
    if (!Number.isInteger(uid) || uid <= 0 || uid >= 4294967295) throw new Error();
    const accounts = run('getent', ['passwd']).split('\n').filter(line => line.split(':')[2] === String(uid));
    if (accounts.length !== 1 || !accounts[0].startsWith('mita:')) throw new Error();
    const pid = show(unit, 'MainPID', run);
    if (!/^\d+$/.test(pid)) throw new Error();
    const uidOf = name => /^Uid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)$/m
      .exec(read(`/proc/${name}/status`, 'utf8'))?.slice(1).map(Number);
    if (pid !== '0' && !uidOf(pid)?.every(value => value === uid)) throw new Error();
    const group = show(unit, 'ControlGroup', run);
    for (const name of list('/proc')) {
      if (!/^\d+$/.test(name)) continue;
      try {
        if (!uidOf(name)?.includes(uid)) continue;
        const belongsToMita = group && read(`/proc/${name}/cgroup`, 'utf8').split('\n')
          .map(line => line.split(':', 3)[2])
          .some(value => value === group || value?.startsWith(group + '/'));
        if (!belongsToMita) throw new Error('UID is shared by a different service');
      } catch (err) {
        if (err.code !== 'ENOENT' && err.code !== 'ESRCH') throw err;
      }
    }
    return uid;
  } catch (err) {
    if (err.code?.startsWith('missing_')) throw err;
    throw new IspError('unsafeMitaUid');
  }
}

// No broad loopback or ESTABLISHED permit. Replies to incoming connections are
// distinct from already open outbound connections (ct direction original).
function nftRules(uid, exists) {
  if (!Number.isInteger(uid) || uid <= 0 || uid >= 4294967295) throw new IspError('unsafeMitaUid');
  return (exists ? `delete table inet ${table}\n` : '') + `table inet ${table} {
    chain output {
      type filter hook output priority -10; policy accept;
      meta skuid ${uid} ct direction reply accept
      meta skuid ${uid} ip daddr 127.0.0.1 tcp dport ${ports.mieru} ct original ip daddr 127.0.0.1 ct original proto-dst ${ports.mieru} accept
      meta skuid ${uid} reject with icmpx type admin-prohibited
    }
  }\n`;
}

function tableExists(run) {
  return run('nft', ['list', 'tables']).split('\n').includes('table inet ' + table);
}

function firewall(uid, run, check = false) {
  const rules = nftRules(uid, tableExists(run));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vpn-panel-nft-'));
  const file = path.join(dir, 'mieru.nft');
  try {
    fs.writeFileSync(file, rules, { mode: 0o600 });
    // nftables 1.0.9 rejects /dev/stdin when Node supplies a pipe. Keep the
    // delete and add in the same transaction so the old filter stays on error.
    run('nft', [...(check ? ['-c'] : []), '-f', file]);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  if (!check) writeReceipt('mieru', { uid, rules: firewallDigest(run) });
}

function firewallDigest(run) {
  return digest(run('nft', ['-s', 'list', 'table', 'inet', table]));
}

function readReceipt(name) {
  return JSON.parse(fs.readFileSync(path.join(receipts, name + '.json'), 'utf8'));
}

function hasMitaFirewall(uid, run) {
  const receipt = readReceipt('mieru');
  return receipt.uid === uid && receipt.rules === firewallDigest(run);
}

function writeReceipt(name, value) {
  fs.mkdirSync(receipts, { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(receipts, name + '.json'), JSON.stringify(value), { mode: 0o600 });
}

function probe(profile, run, localName) {
  const scheme = (localName ? localName === 'mieru' : profile.type === 'socks5') ? 'socks5h' : 'http';
  const host = localName ? '127.0.0.1' : profile.host;
  const port = localName ? ports[localName] : profile.port;
  const username = localName ? 'isp' : profile.username;
  const password = localName ? profile.localToken : profile.password;
  const url = `${scheme}://${net.isIPv6(host) ? '[' + host + ']' : host}:${port}`;
  const input = `proxy = ${JSON.stringify(url)}\nnoproxy = ""\n` +
    (username ? `proxy-user = ${JSON.stringify(username + ':' + password)}\n` : '');
  try {
    const ip = run('curl', ['--disable', '--config', '-', '--fail', '--silent', '--max-time', '8',
      ...(localName ? ['--retry', '2', '--retry-connrefused', '--retry-delay', '1'] : []),
      'https://api64.ipify.org'], { input, timeout: 14000 });
    if (net.isIP(ip)) return ip;
  } catch (err) {
    if (err.code === 'missing_curl') throw err;
  }
  throw new IspError('probeFailed');
}

function checkCaddyRoute(bin, content, profile, run) {
  const adapted = JSON.parse(run(bin, ['adapt', '--config', '-', '--adapter', 'caddyfile'], { input: content }));
  const handlers = [];
  function visit(value) {
    if (!value || typeof value !== 'object') return;
    if (value.handler === 'forward_proxy') handlers.push(value);
    Object.values(value).forEach(visit);
  }
  visit(adapted.apps?.http?.servers);
  if (!handlers.length || handlers.some(handler => handler.upstream !== naiveUrl(profile)))
    throw new IspError('caddyUnsupported');
}

function protectedRuntime(name, profile, options, run) {
  if (name === 'mieru') return hasMitaFirewall(mitaUid(run), run);
  const receipt = readReceipt(name);
  const invocation = show(services.naive, 'InvocationID', run);
  if (!invocation || receipt.invocation !== invocation || receipt.route !== digest(naiveUrl(profile))) return false;
  checkCaddyRoute(options.caddyBin, fs.readFileSync(options.caddyFile), profile, run);
  return true;
}

function verifyUnits(name, run) {
  if (show(worker(name), 'LoadState', run) !== 'loaded' ||
      !show(worker(name), 'ExecStart', run).includes(`${__filename} serve ${name}`) ||
      !show(services[name], 'ExecStartPre', run).includes(`${__filename} guard ${name}`) ||
      !show(services[name], 'Wants', run).split(/\s+/).includes(worker(name)) ||
      show(services[name], 'KillMode', run) !== 'control-group' ||
      (name === 'naive' && !show(services[name], 'ExecReload', run).includes(`${__filename} guard naive`)) ||
      (name === 'mieru' &&
        (!show(services[name], 'ExecStartPost', run).includes(`${__filename} reconcile mieru`) ||
         show(services[name], 'NoNewPrivileges', run) !== 'yes' ||
         show(services[name], 'PrivateNetwork', run) !== 'no')))
    throw new IspError('missingUnits');
}

function applyMitaEgress(config, egress, run) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vpn-panel-ispexit-'));
  const file = path.join(dir, 'mita-config.json');
  try {
    const next = { ...config };
    if (Object.keys(egress).length) next.egress = egress;
    else delete next.egress;
    fs.writeFileSync(file, JSON.stringify(next), { mode: 0o600 });
    run('mita', ['replace', 'config', file], { timeout: 12000 });
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}

function reconcileMita(profile, run) {
  if (!profile.enabled) return;
  let current;
  for (let attempt = 0; attempt < 15; attempt++) {
    try { current = readMitaConfig(run); break; }
    catch { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 200); }
  }
  if (!current) throw new IspError('mitaInactive');
  // An empty daemon has no traffic to reconcile. The next full apply writes
  // its bindings and ISP egress together, under the pre-start UID filter.
  if (!current.users?.length) return;
  const expected = mieruEgress(profile);
  const egress = current.egress || {};
  const [proxy] = egress.proxies || [];
  const [rule] = egress.rules || [];
  const endpointMatches = egress.proxies?.length === 1 && proxy.name === 'vpn-panel-isp' &&
    proxy.protocol === 'SOCKS5_PROXY_PROTOCOL' && proxy.host === '127.0.0.1' && proxy.port === ports.mieru &&
    proxy.socks5Authentication?.user === 'isp' && proxy.socks5Authentication?.password === profile.localToken;
  const ruleMatches = egress.rules?.length === 1 && rule.action === 'PROXY' &&
    rule.ipRanges?.join(',') === '*' && rule.domainNames?.join(',') === '*' &&
    rule.proxyNames?.join(',') === 'vpn-panel-isp';
  if (endpointMatches && ruleMatches) return;
  // A node may have lost power between saving the profile and applying the
  // egress patch. The pre-start filter already blocks the stale direct route.
  if (/\bRUNNING\b/.test(run('mita', ['status']))) run('mita', ['stop']);
  applyMitaEgress(current, expected, run);
  run('mita', ['start']);
}

function createRuntime(options, run = command) {
  const system = (verb, unit) => run('systemctl', [verb, unit], { timeout: 25000 });
  const active = unit => show(unit, 'ActiveState', run) === 'active';

  return {
    read: readProfile,
    write: writeProfile,
    probe: profile => probe(profile, run),
    preflight(name, candidate) {
      if (process.platform !== 'linux' || process.getuid() !== 0) throw new IspError('linuxRequired');
      // Verify deployment prerequisites before any traffic probe/application.
      if (name === 'mieru') {
        const uid = mitaUid(run);
        verifyUnits(name, run);
        firewall(uid, run, true);
      } else {
        verifyUnits(name, run);
        try {
          const startup = show(services.naive, 'ExecStart', run);
          if (!startup.includes('path=' + options.caddyBin + ' ;') ||
              !startup.includes('--config ' + options.caddyFile + ' ') || startup.includes('--resume'))
            throw new IspError('caddyUnsupported');
          const desired = options.renderCaddy(candidate);
          checkCaddyRoute(options.caddyBin, desired, candidate, run);
          run(options.caddyBin, ['validate', '--config', '-', '--adapter', 'caddyfile'],
            { input: desired, timeout: 15000 });
        } catch (err) {
          if (err.code?.startsWith('missing_')) throw err;
          throw new IspError('caddyUnsupported');
        }
      }
    },
    status(name, profile) {
      if (!profile.enabled) return { state: 'disabled', blocked: false };
      try {
        if (!protectedRuntime(name, profile, options, run)) throw new Error();
      } catch { return { state: 'unconfirmed', blocked: false }; }
      try {
        return { state: 'ready', blocked: true, ip: probe(profile, run, name) };
      } catch { return { state: 'unavailable', blocked: true }; }
    },
    prepare(name, previous, next) {
      const unit = services[name];
      if (previous.enabled && !next.enabled) {
        verifyUnits(name, run);
        if (name === 'mieru') mitaUid(run);
      }
      if (name === 'naive') {
        const before = fs.readFileSync(options.caddyFile, 'utf8');
        const after = options.renderCaddy(next);
        try {
          run(options.caddyBin, ['validate', '--config', '-', '--adapter', 'caddyfile'], { input: after, timeout: 15000 });
        } catch (err) {
          if (err.code?.startsWith('missing_')) throw err;
          throw new IspError('caddyUnsupported');
        }
        const wasActive = active(unit);
        if (previous.enabled && next.enabled && before === after) {
          return {
            run() { writeProfile(name, next); system('restart', worker(name)); probe(next, run, name); },
            rollback() { writeProfile(name, previous); system('restart', worker(name)); },
            contain() { system('stop', worker(name)); }
          };
        }
        return {
          run() {
            // Drain old forward_proxy sessions by stopping Caddy before publishing
            // the profile. A graceful reload could keep old direct tunnels alive.
            system('stop', unit);
            writeProfile(name, next);
            options.writeCaddy(after);
            system(next.enabled ? 'restart' : 'stop', worker(name));
            if (next.enabled) probe(next, run, name);
            if (wasActive) system('start', unit);
            if (wasActive && !active(unit)) throw new IspError('applyFailed');
          },
          rollback() {
            system('stop', unit);
            writeProfile(name, previous.localToken ? previous : { ...previous, localToken: next.localToken });
            options.writeCaddy(before);
            system(previous.enabled ? 'restart' : 'stop', worker(name));
            if (wasActive) system('start', unit);
          },
          contain() { system('stop', unit); }
        };
      }

      const uid = mitaUid(run);
      // The CLI applies configuration over the existing daemon's Unix socket.
      // Never start a daemon or switch it to a different UID from this endpoint.
      if (!active(unit)) throw new IspError('mitaInactive');
      if (previous.enabled && next.enabled) {
        return {
          run() {
            firewall(uid, run);
            writeProfile(name, next);
            system('restart', worker(name));
            probe(next, run, name);
          },
          rollback() {
            writeProfile(name, previous);
            if (!hasMitaFirewall(uid, run)) throw new IspError('rollbackFailed');
            system('restart', worker(name));
          },
          contain() { system('stop', unit); }
        };
      }

      const before = readMitaConfig(run);
      const after = next.enabled ? mieruEgress(next) : options.legacyMitaEgress();
      const removeFirewall = () => {
        if (tableExists(run)) run('nft', ['delete', 'table', 'inet', table]);
      };
      return {
        run() {
          // Install the UID filter first. Old direct sockets are blocked now,
          // even if applying the Mita configuration or restarting it fails.
          firewall(uid, run);
          if (next.enabled) {
            writeProfile(name, next);
            system('restart', worker(name));
            probe(next, run, name);
            applyMitaEgress(before, after, run);
          } else {
            // Clear the ISP route before committing the explicit disable.
            applyMitaEgress(before, after, run);
            writeProfile(name, next);
            system('stop', worker(name));
          }
          system('restart', unit);
          if (!active(unit) || mitaUid(run) !== uid) throw new IspError('unsafeMitaUid');
          if (!next.enabled) removeFirewall();
        },
        rollback() {
          // Keep the filter throughout rollback; only remove after the old
          // explicitly disabled state is fully restored.
          writeProfile(name, previous.localToken ? previous : { ...previous, localToken: next.localToken });
          if (previous.enabled && !hasMitaFirewall(uid, run)) throw new IspError('rollbackFailed');
          applyMitaEgress(before, before.egress || {}, run);
          system(previous.enabled ? 'restart' : 'stop', worker(name));
          system('restart', unit);
          if (!active(unit)) throw new IspError('applyFailed');
          if (!previous.enabled) removeFirewall();
        },
        contain() { system('stop', unit); }
      };
    }
  };
}

// The boot hook runs independently of the helper, so a helper failure cannot
// remove the filter or switch Caddy back to a direct handler.
function guard(name, profile) {
  if (name === 'mieru') {
    if (profile.enabled) firewall(mitaUid(command), command);
    return;
  }
  if (!profile.enabled) return;
  const cfg = JSON.parse(fs.readFileSync('/etc/rixxx-panel/config.json', 'utf8'));
  checkCaddyRoute(cfg.caddyBin || '/usr/local/bin/caddy-naive',
    fs.readFileSync(cfg.caddyFile || '/etc/caddy-naive/Caddyfile'), profile, command);
  writeReceipt(name, { invocation: process.env.INVOCATION_ID, route: digest(naiveUrl(profile)) });
}

if (require.main === module) {
  try {
    const [action, input] = process.argv.slice(2);
    const name = profileName(input);
    if (process.platform !== 'linux' || process.getuid() !== 0) throw new IspError('linuxRequired');
    const profile = readProfile(name);
    if (action === 'guard') guard(name, profile);
    else if (action === 'reconcile' && name === 'mieru') reconcileMita(profile, command);
    else if (action === 'serve') {
      if (profile.enabled) {
        const server = createBridge(name, profile);
        server.on('error', () => { console.error('ISP Exit: bridge could not listen'); process.exit(1); });
        server.listen(ports[name], '127.0.0.1');
      }
    } else throw new IspError('invalidSettings');
  } catch (err) {
    console.error('ISP Exit: ' + (err instanceof IspError ? err.code : 'systemError'));
    process.exitCode = 1;
  }
}

module.exports = { createRuntime, mitaUid, nftRules, firewall, probe, checkCaddyRoute };
