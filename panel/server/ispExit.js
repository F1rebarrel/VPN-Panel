'use strict';

const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const { randomBytes } = require('node:crypto');

const directory = '/etc/rixxx-panel/isp-profiles';
const ports = Object.freeze({ naive: 12347, mieru: 12348 });
const defaults = { enabled: false, type: 'socks5', host: '', port: 1080, username: '', password: '' };

class IspError extends Error {
  constructor(code) {
    super(code);
    this.code = code;
  }
}

function profileName(name) {
  if (!Object.hasOwn(ports, name)) throw new IspError('invalidProfile');
  return name;
}

function validHost(host) {
  if (typeof host !== 'string' || host.length > 253 || host.includes('%')) return false;
  return !!net.isIP(host) || host.replace(/\.$/, '').split('.').every(label =>
    /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label));
}

function validate(input, previous = defaults, requireEndpoint = false) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new IspError('invalidSettings');
  const { enabled, type, host, port, username, password = '', clearAuth = false } = input;
  if (typeof enabled !== 'boolean' || !['socks5', 'http-connect'].includes(type) || typeof clearAuth !== 'boolean')
    throw new IspError('invalidSettings');
  const address = typeof host === 'string' ? host.trim() : null;
  if (address === null || ((address || enabled || requireEndpoint) && !validHost(address)))
    throw new IspError('invalidHost');
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new IspError('invalidPort');
  const secret = clearAuth ? '' : password || previous.password;
  const user = clearAuth ? '' : username;
  const credential = value => typeof value === 'string' && Buffer.byteLength(value) <= 255 && !/[\x00-\x1f\x7f]/.test(value);
  if (!credential(password) || !credential(user) || !credential(secret) || user.includes(':') || (!!user !== !!secret))
    throw new IspError('invalidAuth');
  return {
    enabled, type, host: address, port, username: user, password: secret,
    localToken: previous.localToken || randomBytes(24).toString('hex')
  };
}

function readProfile(name, stateDir = directory) {
  try {
    const data = JSON.parse(fs.readFileSync(path.join(stateDir, profileName(name) + '.json'), 'utf8'));
    if (!/^[a-f0-9]{48}$/.test(data.localToken)) throw new IspError('storageError');
    return validate(data, data);
  } catch (err) {
    if (err.code === 'ENOENT') return { ...defaults };
    throw new IspError('storageError');
  }
}

function writeProfile(name, value, stateDir = directory) {
  const file = path.join(stateDir, profileName(name) + '.json');
  fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const stat = fs.lstatSync(stateDir);
  if (!stat.isDirectory() || (stat.mode & 0o077) || stat.uid !== process.getuid()) throw new IspError('storageError');
  const tmp = file + '.' + randomBytes(8).toString('hex') + '.tmp';
  try {
    fs.writeFileSync(tmp, JSON.stringify(value), { mode: 0o600, flag: 'wx', flush: true });
    fs.renameSync(tmp, file);
    const fd = fs.openSync(stateDir, 'r');
    try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  } finally {
    if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
  }
}

function publicProfile({ enabled, type, host, port, username, password }) {
  return { enabled, type, host, port, username, passwordSet: !!password };
}

function naiveUrl(profile) {
  return `http://isp:${profile.localToken}@127.0.0.1:${ports.naive}`;
}

function mieruEgress(profile) {
  return {
    proxies: [{ name: 'vpn-panel-isp', protocol: 'SOCKS5_PROXY_PROTOCOL', host: '127.0.0.1',
      port: ports.mieru, socks5Authentication: { user: 'isp', password: profile.localToken } }],
    rules: [{ ipRanges: ['*'], domainNames: ['*'], action: 'PROXY', proxyNames: ['vpn-panel-isp'] }]
  };
}

function legacyMitaEgress(cfg) {
  if (!cfg.cascadeEnabled || cfg.cascadeMieru?.host || !cfg.cascadeMieruEgress?.proxies?.length) return {};
  return {
    proxies: cfg.cascadeMieruEgress.proxies,
    rules: cfg.cascadeMieruEgress.rules || [{ ipRanges: ['*'], domainNames: ['*'], action: 'DIRECT' }]
  };
}

function configuredMitaEgress(cfg, profile = readProfile('mieru')) {
  return profile.enabled ? mieruEgress(profile) : legacyMitaEgress(cfg);
}

// The config files are independent of config.json and of the full panel backup.
function controller(runtime) {
  const locked = new Set();
  const exclusive = (name, action) => {
    profileName(name);
    if (locked.has(name)) throw new IspError('busy');
    locked.add(name);
    try { return action(); } finally { locked.delete(name); }
  };
  return {
    status(name) {
      const profile = runtime.read(profileName(name));
      const status = runtime.status(name, profile);
      return { ...publicProfile(profile), ...status };
    },
    check(name, input) {
      return exclusive(name, () => ({
        ip: runtime.probe(validate(input, runtime.read(name), true))
      }));
    },
    save(name, input) {
      return exclusive(name, () => {
        const previous = runtime.read(name);
        const next = validate(input, previous);
        if (next.enabled) {
          runtime.preflight(name, next);
          runtime.probe(next);
        }
        // With neither profile active, saving draft fields needs no system tools.
        if (!previous.enabled && !next.enabled) {
          runtime.write(name, next);
          return publicProfile(next);
        }

        const apply = runtime.prepare(name, previous, next);
        try {
          apply.run();
        } catch {
          try { apply.rollback(); }
          catch {
            try { apply.contain(); } catch { /* report unresolved protection */ }
            throw new IspError('rollbackFailed');
          }
          throw new IspError('applyFailed');
        }
        return publicProfile(next);
      });
    }
  };
}

module.exports = { ports, profileName, validHost, readProfile, writeProfile, validate, publicProfile,
  naiveUrl, mieruEgress, configuredMitaEgress, legacyMitaEgress, controller, IspError };
