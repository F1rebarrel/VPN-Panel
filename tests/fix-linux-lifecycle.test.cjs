'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { applyMitaState } = require('../panel/server/mitaLifecycle');
const { configuredMitaEgress, mieruEgress } = require('../panel/server/ispExit');

const panelDir = path.resolve(__dirname, '../panel');
const installer = fs.readFileSync(path.join(__dirname, '../install.sh'), 'utf8');

function scratch(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vpn-panel-lifecycle-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function shellFunction(name) {
  const start = installer.indexOf('\n' + name + '() {\n');
  assert.notEqual(start, -1, name);
  return installer.slice(start, installer.indexOf('\n}\n', start) + 2);
}

function bash(dir, script, env = {}) {
  const result = spawnSync('bash', ['-c', 'set -euo pipefail\n' + script], {
    encoding: 'utf8',
    timeout: 10000,
    env: { ...process.env, QA_DIR: dir, QA_NODE: process.execPath, PANEL_DIR: panelDir, ...env }
  });
  assert.equal(result.status, 0, result.error?.message || result.stdout + result.stderr);
  return result.stdout;
}

test('installer emits Caddy service settings without executing its comments', t => {
  const dir = scratch(t);
  const stubs = String.raw`
    t() { printf '%s' "$2"; }
    log_step() { :; }
    log_info() { :; }
    systemctl() { touch "$QA_DIR/unexpected"; printf 'UnexpectedProperty=output\n'; }
    CADDY_BIN=/usr/local/bin/fixture-caddy
    CADDY_FILE=/etc/fixture-caddy/Caddyfile
  `;
  bash(dir, stubs + shellFunction('write_caddy_service')
    .replaceAll('/etc/systemd/system/', '"$QA_DIR"/') + '\nwrite_caddy_service\n');
  assert.equal(fs.existsSync(path.join(dir, 'unexpected')), false);
  const unit = fs.readFileSync(path.join(dir, 'caddy-naive.service'), 'utf8');
  assert.match(unit, /^ExecStart=\/usr\/local\/bin\/fixture-caddy run --config \/etc\/fixture-caddy\/Caddyfile --adapter caddyfile$/m);
  assert.match(unit, /^ExecReload=\/bin\/kill -USR1 \$MAINPID$/m);
  assert.match(unit, /^IPAccounting=yes$/m);
  assert.doesNotMatch(unit, /UnexpectedProperty/);
});

test('installer gives both Caddy document roots traversable modes under a restrictive umask', t => {
  const dir = scratch(t);
  const stubs = String.raw`
    umask 077
    t() { printf '%s' "$2"; }
    log_step() { :; }
    log_info() { :; }
    FAKE_SITE_DIR="$QA_DIR/fake-site"
    PANEL_STUB_DIR="$QA_DIR/panel-stub"
    PANEL_STUB_PAGE="$PANEL_STUB_DIR/index.html"
  `;
  bash(dir, stubs + shellFunction('setup_fake_site') + '\n' + shellFunction('setup_panel_stub') +
    '\nsetup_fake_site\nsetup_panel_stub\n');
  for (const name of ['fake-site', 'panel-stub']) {
    assert.equal(fs.statSync(path.join(dir, name)).mode & 0o777, 0o755);
    assert.equal(fs.statSync(path.join(dir, name, 'index.html')).mode & 0o777, 0o644);
  }
});

test('Caddy smoke reports a stopped service and rejects the same port owned by 3x-ui', t => {
  const dir = scratch(t);
  const stubs = String.raw`
    t() { printf '%s' "$2"; }
    log_step() { :; }
    log_warn() { :; }
    sleep() { :; }
    timeout() { :; }
    runuser() { [[ "$*" == '-u caddy -- test -r '* ]]; }
    timedatectl() { printf 'System clock synchronized: yes\n'; }
    curl() { :; }
    systemctl() {
      case "$*" in
        'show caddy-naive -p MainPID --value') echo 42 ;;
        'is-active --quiet caddy-naive') return 3 ;;
        'is-enabled mita') return 0 ;;
        *) return 1 ;;
      esac
    }
    ss() {
      [[ "$*" == '-H -ltnp sport = :443' ]] || return 1
      printf 'LISTEN 0 128 0.0.0.0:443 *:* users:(("xray",pid=142,fd=3))\n'
      if [[ $CADDY_SOCKET == 1 ]]; then
        printf 'LISTEN 0 128 [::]:443 *:* users:(("caddy",pid=42,fd=4))\n'
      fi
    }
    NAIVE_PORT=443 MIERU_PORT_START=2012 CADDY_BIN=caddy-fixture CADDY_SOCKET=0
    CADDY_FILE="$QA_DIR/Caddyfile" CADDY_CONFIG_DIR="$QA_DIR" FAKE_SITE_DIR="$QA_DIR"
    PANEL_STUB_PAGE="$QA_DIR/index.html" PANEL_CONFIG="$QA_DIR/config.json"
    MITA_STATE_FILE="$QA_DIR/mita.json" VERSION_FILE="$QA_DIR/version"
    GREEN='' RED='' YELLOW='' NC=''
    touch "$CADDY_FILE" "$PANEL_CONFIG" "$MITA_STATE_FILE" "$VERSION_FILE" "$QA_DIR/probe_secret"
  `;
  const result = bash(dir, stubs + shellFunction('caddy_listens') + '\n' + shellFunction('smoke_test') + String.raw`
    unset ADMIN_PASS
    ! caddy_listens || exit 1
    CADDY_SOCKET=1 caddy_listens
    smoke_test
  `);
  assert.match(result, /✗ caddy-naive\.service active/);
  assert.match(result, /✗ caddy-naive TCP port :443 owned by the service/);
  assert.match(result, /Results: 12 passed  2 failed/);
});

test('Mita waits for the control socket and replaces live users and egress on every apply', t => {
  const file = path.join(scratch(t), 'mita state.json');
  const events = [];
  let daemon = false;
  let polls = 0;
  let saved = { users: [{ name: 'stale' }] };
  let live = [];
  const run = (bin, args) => {
    events.push([bin, ...args]);
    if (bin === 'systemctl') {
      switch (args[0]) {
        case 'is-active': if (!daemon) throw new Error('inactive'); return '';
        case 'reset-failed': return '';
        case 'start': daemon = true; polls = 0; return '';
        case 'restart': daemon = true; polls = 0; live = saved.users; return '';
        case 'stop': daemon = false; live = []; return '';
      }
    }
    if (bin === 'mita' && args[0] === 'status') {
      if (!daemon || ++polls === 1) throw new Error('socket not ready');
      return 'mita server status is "' + (live.length ? 'RUNNING' : 'IDLE') + '"';
    }
    if (bin === 'mita' && args[0] === 'describe') return JSON.stringify(saved);
    assert.deepEqual([bin, ...args], ['mita', 'replace', 'config', file]);
    assert.ok(daemon && polls > 1, 'daemon and RPC must be ready before replacement');
    saved = JSON.parse(fs.readFileSync(file, 'utf8'));
  };
  const profile = { enabled: true, localToken: 'fixture-token' };
  const legacy = { cascadeEnabled: true, cascadeMieruEgress: { proxies: [{ name: 'old-cascade' }] } };
  const update = (users, cfg = {}, isp = { enabled: false }) => {
    const egress = configuredMitaEgress(cfg, isp);
    fs.writeFileSync(file, JSON.stringify({
      users, portBindings: [{ port: 2012, protocol: 'TCP' }],
      ...(Object.keys(egress).length ? { egress } : {})
    }), { mode: 0o600 });
    applyMitaState(file, run, () => {});
    assert.deepEqual(live, users);
  };
  const first = { name: 'first', password: 'fixture-1' };
  const second = { name: 'second', password: 'fixture-2' };
  update([first], legacy, profile);
  assert.deepEqual(events.slice(0, 7).map(([bin, verb]) => [bin, verb]), [
    ['systemctl', 'is-active'], ['systemctl', 'reset-failed'], ['systemctl', 'start'],
    ['mita', 'status'], ['mita', 'status'], ['mita', 'describe'], ['mita', 'replace']
  ]);
  assert.deepEqual(saved.egress, mieruEgress(profile));
  update([first, second], legacy, profile);
  update([first, { ...second, password: 'fixture-rotated' }], legacy, profile);
  assert.deepEqual(saved.egress, mieruEgress(profile));
  update([first], legacy, profile);
  assert.deepEqual(saved.egress, mieruEgress(profile));
  update([], legacy, profile);
  assert.equal(daemon, false);
  assert.deepEqual(saved.users, []);
  assert.deepEqual(saved.egress, mieruEgress(profile));
  update([first]);
  assert.equal(daemon, true);
  assert.equal(saved.egress, undefined);
  update([first], legacy);
  assert.equal(saved.egress.proxies[0].name, 'old-cascade');
  update([]);
  assert.equal(daemon, false);
  assert.deepEqual(saved.users, []);
  assert.equal(saved.egress, undefined);
  update([second]);
  assert.equal(daemon, true);
  assert.equal(saved.egress, undefined);
});

test('Mita startup failure preserves the socket error and the empty state attempts to stop the service', t => {
  const file = path.join(scratch(t), 'mita.json');
  fs.writeFileSync(file, '{"users":[]}');
  const calls = [];
  const run = (_bin, args) => {
    calls.push(args[0]);
    if (args[0] === 'status') throw new Error('control socket unavailable');
  };
  assert.throws(() => applyMitaState(file, run, () => {}), /control socket unavailable/);
  assert.equal(calls.includes('replace'), false);
  assert.equal(calls.at(-1), 'stop');
});

test('Mita reports failure if the replaced state never becomes active', t => {
  const file = path.join(scratch(t), 'mita.json');
  fs.writeFileSync(file, '{"users":[{"name":"fixture"}]}');
  const run = (bin, args) => {
    if (bin !== 'mita') return '';
    if (args[0] === 'describe') return '{}';
    return 'mita server status is "IDLE"';
  };
  assert.throws(() => applyMitaState(file, run, () => {}), /did not reach RUNNING.*IDLE/);
});

test('installer smoke refuses to mark cleanup successful if the key remains in Mita', t => {
  const dir = scratch(t);
  const mita = path.join(dir, 'mita');
  fs.writeFileSync(mita, '#!/bin/sh\ncat "$QA_DIR/live-mita.json"\n', { mode: 0o700 });
  const stubs = String.raw`
    t() { printf '%s' "$2"; }
    log_step() { :; }
    sleep() { :; }
    node() { "$QA_NODE" "$@"; }
    openssl() { printf '1234567890123456\n'; }
    systemctl() { printf 'active\n'; }
    curl() {
      case "$*" in
        *'/api/apply-status')
          if [[ $APPLY_FAILED == 1 && -f "$QA_DIR/deleted" ]]; then
            echo '{"caddyOk":true,"mitaOk":false,"running":false,"at":"done"}'
          else
            echo '{"caddyOk":true,"mitaOk":true,"running":false,"at":"done"}'
          fi ;;
        *'/api/login'*) cat >/dev/null; echo '{"ok":true}' ;;
        *'-X POST http://127.0.0.1:3000/api/users '*) echo '{"id":"fixture"}' ;;
        *'-X DELETE'*) touch "$QA_DIR/deleted" ;;
        *'/config/naive?'*) echo '{"link":"naive+https://example.invalid"}' ;;
        *'/config/mieru?'*) echo '{"outbounds":[{"type":"mieru","server_port":2012}]}' ;;
        *) return 1 ;;
      esac
    }
    GREEN='' RED='' YELLOW='' NC='' ADMIN_PASS=fixture
    export PATH="$QA_DIR:$PATH"
  `;
  const body = stubs + '\n' + ['smoke_wait_for_apply', 'smoke_mita_key_revoked', 'smoke_test_configs']
    .map(shellFunction).join('\n') + '\nsmoke_test_configs\n';
  const fakeConfig = path.join(dir, 'live-mita.json');
  fs.writeFileSync(fakeConfig, '{"users":[{"name":"smoke_1234567890123456"}]}');
  let output = bash(dir, body, { APPLY_FAILED: '0' });
  assert.match(output, /key revocation not confirmed/);
  assert.doesNotMatch(output, /user cleaned up/);
  fs.rmSync(path.join(dir, 'deleted'));
  fs.writeFileSync(fakeConfig, '{"users":[{"name":"other-user"}]}');
  output = bash(dir, body, { APPLY_FAILED: '1' });
  assert.match(output, /key revocation not confirmed/);
  fs.rmSync(path.join(dir, 'deleted'));
  output = bash(dir, body, { APPLY_FAILED: '0' });
  assert.match(output, /user cleaned up, Mieru key revoked/);
});
