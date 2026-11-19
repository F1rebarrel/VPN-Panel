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

function bash(dir, script, env = {}, expectedStatus = 0) {
  const result = spawnSync('bash', ['-c', 'set -euo pipefail\n' + script], {
    encoding: 'utf8',
    timeout: 10000,
    env: { ...process.env, QA_DIR: dir, QA_NODE: process.execPath, PANEL_DIR: panelDir, ...env }
  });
  assert.equal(result.status, expectedStatus, result.error?.message || result.stdout + result.stderr);
  return result.stdout + result.stderr;
}

test('installer emits Caddy service settings without executing its comments', t => {
  const dir = scratch(t);
  const stubs = String.raw`
    t() { printf '%s' "$2"; }
    log_step() { :; }
    log_info() { :; }
    SYSTEMD_UNIT_DIR="$QA_DIR"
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
    die() { echo "$*" >&2; exit 1; }
    sleep() { :; }
    timeout() { :; }
    runuser() { [[ "$*" == '-u caddy -- test -r '* ]]; }
    timedatectl() { printf 'System clock synchronized: yes\n'; }
    curl() { [[ $SCENARIO != panel ]]; }
    systemctl() {
      case "$*" in
        'show caddy-naive -p MainPID --value') echo 42 ;;
        'is-active --quiet caddy-naive') [[ $SCENARIO != caddy ]] ;;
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
  const smoke = stubs + shellFunction('caddy_listens') + '\n' + shellFunction('smoke_test') + String.raw`
    unset ADMIN_PASS
    ! caddy_listens || exit 1
    CADDY_SOCKET=1 caddy_listens
    if [[ $SCENARIO == panel ]]; then CADDY_SOCKET=1; fi
    smoke_test
  `;
  const result = bash(dir, smoke, { SCENARIO: 'caddy' }, 1);
  assert.match(result, /✗ caddy-naive\.service active/);
  assert.match(result, /✗ caddy-naive TCP port :443 owned by the service/);
  assert.match(result, /Results: 12 passed  2 failed/);
  assert.match(result, /Required Caddy or web panel checks failed/);
  const panelDown = bash(dir, smoke, { SCENARIO: 'panel' }, 1);
  assert.match(panelDown, /✗ Panel responds :3000/);
  assert.match(panelDown, /Results: 13 passed  1 failed/);
});

function ispInstallFixture(t) {
  const dir = scratch(t);
  const panel = path.join(dir, 'installed');
  const unitDir = path.join(dir, 'systemd');
  const deploy = path.join(dir, 'source/deploy/isp-exit');
  fs.mkdirSync(deploy, { recursive: true });
  fs.mkdirSync(path.join(dir, 'source/server'), { recursive: true });
  fs.mkdirSync(unitDir);
  fs.writeFileSync(path.join(dir, 'source/server/ispRuntime.js'), "'use strict';\n");
  const units = ['vpn-panel-isp@.service', 'caddy-naive.conf', 'mita.conf'];
  for (const name of units) {
    const content = fs.readFileSync(path.join(panelDir, 'deploy/isp-exit', name), 'utf8')
      .replaceAll('/usr/bin/node', process.execPath).replaceAll('/opt/panel-naive-mieru', panel);
    fs.writeFileSync(path.join(deploy, name), content);
  }
  const stubs = String.raw`
    SYSTEMD_UNIT_DIR="$QA_DIR/systemd" SYSTEM_NODE="$QA_NODE"
    PANEL_DIR="$QA_DIR/installed"
    die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
    record() { printf '%s\n' "$*" >> "$QA_DIR/events"; }
    ln() { shift; command ln "$@"; }
    install() {
      record "install $(basename "$4")"
      [[ $FAIL_WRITE == 0 ]] && command install "$@"
    }
    install_panel() {
      record install_panel
      mkdir -p "$PANEL_DIR"
      cp -R "$QA_DIR/source/." "$PANEL_DIR/"
    }
    write_caddy_service() { record write_caddy_service; touch "$SYSTEMD_UNIT_DIR/caddy-naive.service"; }
    unpack_mieru() {
      record 'dpkg --unpack'
      printf '# package-owned base unit\n' > "$SYSTEMD_UNIT_DIR/mita.service"
    }
    start_services() { record start_services; }
    smoke_test() { record smoke_test; }
    print_banner() { record print_banner; }
    id() { return 1; }
    systemctl() {
      case "$*" in
        'daemon-reload')
          [[ -f "$SYSTEMD_UNIT_DIR/caddy-naive.service" && -f "$SYSTEMD_UNIT_DIR/mita.service" &&
             -f "$SYSTEMD_UNIT_DIR/vpn-panel-isp@.service" &&
             -f "$SYSTEMD_UNIT_DIR/caddy-naive.service.d/caddy-naive.conf" &&
             -f "$SYSTEMD_UNIT_DIR/mita.service.d/mita.conf" ]] || return 1
          record daemon-reload ;;
        'show mita.service -p User --value') echo "$MITA_USER" ;;
        'show mita.service -p DynamicUser --value'|'show mita.service -p PrivateNetwork --value') echo no ;;
        *) return 1 ;;
      esac
    }
    dpkg() {
      [[ "$*" == '--configure mita' ]] && grep -qx daemon-reload "$QA_DIR/events" || return 1
      record "dpkg $*"
      [[ $FAIL_CONFIGURE == 0 ]]
    }
    for step in parse_install_args select_language check_os detect_arch check_existing sync_time install_deps \
        prepare_install_source install_nodejs install_caddy_naive gather_config setup_fake_site setup_panel_stub \
        write_config_json write_mita_state write_caddyfile verify_caddy_isp_support write_version tune_network \
        ensure_ipv4_preference maybe_ufw smoke_test_outbound; do
      eval "$step() { :; }"
    done
  `;
  const body = stubs + ['write_mita_service', 'install_isp_unit', 'install_isp_dropin', 'install_isp_units',
    'verify_mita_unit', 'prepare_isp_services', 'main'].map(shellFunction).join('\n') + '\nmain\n';
  return {
    dir, unitDir, units, deploy,
    run: (env = {}, expectedStatus = 0) => bash(dir, body, {
      FAIL_WRITE: '0', FAIL_CONFIGURE: '0', MITA_USER: 'mita', ...env
    }, expectedStatus),
    events: () => fs.readFileSync(path.join(dir, 'events'), 'utf8').trim().split('\n')
  };
}

test('installer installs both ISP hooks before reloading systemd and configuring the Mita package', t => {
  const qa = ispInstallFixture(t);
  fs.mkdirSync(path.join(qa.unitDir, 'mita.service.d'));
  const custom = path.join(qa.unitDir, 'mita.service.d/30-site.conf');
  fs.writeFileSync(custom, '[Service]\nCPUWeight=50\n');
  qa.run();
  const events = qa.events();
  assert.deepEqual(events.filter(line => !line.startsWith('install ')), [
    'install_panel', 'write_caddy_service', 'dpkg --unpack', 'daemon-reload',
    'dpkg --configure mita', 'start_services', 'smoke_test', 'print_banner'
  ]);
  assert.equal(events.filter(line => line.startsWith('install ')).length, 3);
  assert.match(fs.readFileSync(path.join(qa.unitDir, 'mita.service'), 'utf8'), /package-owned/);
  for (const unit of qa.units) {
    const target = unit.endsWith('.service') ? unit : unit.replace(/\.conf$/, '.service.d/') + unit;
    assert.equal(fs.readFileSync(path.join(qa.unitDir, target), 'utf8'),
      fs.readFileSync(path.join(qa.deploy, unit), 'utf8'));
  }
  qa.run();
  assert.equal(qa.events().filter(line => line.startsWith('install ')).length, 3);
  assert.equal(fs.readFileSync(custom, 'utf8'), '[Service]\nCPUWeight=50\n');
});

test('installer fails before starting services on ISP file errors, conflicts or an unsafe Mita unit', t => {
  const writeFailure = ispInstallFixture(t);
  assert.match(writeFailure.run({ FAIL_WRITE: '1' }, 1), /Failed to install ISP systemd file: .*vpn-panel-isp@\.service/);
  assert.doesNotMatch(writeFailure.events().join('\n'), /daemon-reload|--configure|start_services|print_banner/);
  assert.equal(fs.readdirSync(writeFailure.unitDir).some(name => name.startsWith('.vpn-panel-isp.')), false);

  const conflict = ispInstallFixture(t);
  const dir = path.join(conflict.unitDir, 'caddy-naive.service.d');
  fs.mkdirSync(dir);
  fs.writeFileSync(path.join(dir, 'caddy-naive.conf'), '[Service]\nCPUWeight=99\n');
  assert.match(conflict.run({}, 1), /conflicts with ISP Exit: .*caddy-naive\.conf/);
  assert.equal(fs.readFileSync(path.join(dir, 'caddy-naive.conf'), 'utf8'), '[Service]\nCPUWeight=99\n');
  assert.doesNotMatch(conflict.events().join('\n'), /daemon-reload|start_services/);

  const unsafe = ispInstallFixture(t);
  assert.match(unsafe.run({ MITA_USER: 'root' }, 1), /must use static User=mita/);
  assert.doesNotMatch(unsafe.events().join('\n'), /--configure|start_services/);

  const badPackage = ispInstallFixture(t);
  assert.match(badPackage.run({ FAIL_CONFIGURE: '1' }, 1), /Failed to configure the Mita server package/);
  assert.doesNotMatch(badPackage.events().join('\n'), /start_services|print_banner/);
});

test('nftables is required in both apt attempts and a failed install exits', t => {
  const dir = scratch(t);
  const stubs = String.raw`
    t() { printf '%s' "$2"; }
    log_step() { :; }
    log_info() { :; }
    die() { echo "$*" >&2; exit 1; }
    nft() { [[ "$*" == --version ]]; }
    apt-get() {
      printf '%s\n' "$*"
      [[ "$1" == update ]] && return 0
      [[ "$*" != *' -qq '* && $FAIL_APT == 0 ]]
    }
  `;
  const body = stubs + shellFunction('install_deps') + '\ninstall_deps\n';
  for (const fail of ['0', '1']) {
    const result = bash(dir, body, { FAIL_APT: fail }, Number(fail));
    const calls = result.split('\n').filter(line => line.startsWith('install -y'));
    assert.equal(calls.length, 2);
    assert.ok(calls.every(line => line.includes(' nftables ')));
    assert.equal(result.includes('failed for required packages (including nftables)'), fail === '1');
  }
});

test('fallback Mita unit uses a static account and owns its config, socket and metrics directories', t => {
  const dir = scratch(t);
  const stubs = String.raw`
    die() { echo "$*" >&2; exit 1; }
    id() { return 1; }
    useradd() { echo "$*"; }
    SYSTEMD_UNIT_DIR="$QA_DIR"
  `;
  const write = shellFunction('write_mita_service')
    .replace(/\/(?:run|usr\/local\/lib|usr\/lib|lib)\/systemd\/system/g, '"$QA_DIR/absent"');
  const output = bash(dir, stubs + write + '\nwrite_mita_service\n');
  assert.match(output, /^--system --user-group .* \/var\/lib\/mita .* mita$/m);
  const unit = fs.readFileSync(path.join(dir, 'mita.service'), 'utf8');
  for (const key of ['User', 'Group', 'ConfigurationDirectory', 'RuntimeDirectory', 'StateDirectory']) {
    assert.ok(unit.split('\n').includes(key + '=mita'));
  }
});

test('installer renders clean direct routes and keeps saved ISP profiles on reinstall', t => {
  const dir = scratch(t);
  const server = path.join(dir, 'server');
  const profiles = path.join(dir, 'profiles');
  fs.mkdirSync(server);
  fs.copyFileSync(path.join(panelDir, 'server/caddyTemplate.js'), path.join(server, 'caddyTemplate.js'));
  const isp = fs.readFileSync(path.join(panelDir, 'server/ispExit.js'), 'utf8')
    .replace("'/etc/rixxx-panel/isp-profiles'", JSON.stringify(profiles));
  fs.writeFileSync(path.join(server, 'ispExit.js'), isp);
  const caddy = path.join(dir, 'fixture-caddy');
  fs.writeFileSync(caddy, '#!/bin/sh\nexit 0\n', { mode: 0o700 });
  const stubs = String.raw`
    t() { printf '%s' "$2"; }
    log_step() { :; }
    log_info() { :; }
    log_warn() { :; }
    die() { echo "$*" >&2; exit 1; }
    curl() { echo 192.0.2.10; }
    getent() { echo '192.0.2.10 vpn.example.test'; }
    id() { return 1; }
    PANEL_DIR="$QA_DIR" SYSTEM_NODE="$QA_NODE" INSTALL_LOG="$QA_DIR/install.log"
    CADDY_BIN="$QA_DIR/fixture-caddy" CADDY_CONFIG_DIR="$QA_DIR/caddy" CADDY_FILE="$QA_DIR/caddy/Caddyfile"
    DB_PATH="$QA_DIR/unused.db" MITA_STATE_FILE="$QA_DIR/mita-state.json"
    DOMAIN=vpn.example.test ADMIN_EMAIL=admin@example.test NAIVE_PORT=443 FAKE_SITE_DIR="$QA_DIR/site"
    PROBE_SECRET=fixture MIERU_PORT_START=2012 MIERU_PORT_END=2012
  `;
  const body = stubs + ['write_caddyfile', 'write_mita_state'].map(shellFunction).join('\n') +
    '\nwrite_caddyfile\nwrite_mita_state\n';
  const caddyState = () => fs.readFileSync(path.join(dir, 'caddy/Caddyfile'), 'utf8');
  const mitaState = () => JSON.parse(fs.readFileSync(path.join(dir, 'mita-state.json'), 'utf8'));
  bash(dir, body);
  assert.equal(fs.existsSync(profiles), false);
  assert.doesNotMatch(caddyState(), /upstream http:/);
  assert.equal(mitaState().egress, undefined);
  assert.deepEqual(mitaState().users, []);

  fs.mkdirSync(profiles, { mode: 0o700 });
  const saved = { enabled: true, type: 'socks5', host: 'proxy.example.test', port: 1080, username: '',
    password: '', localToken: 'a'.repeat(48) };
  for (const name of ['naive', 'mieru']) {
    fs.writeFileSync(path.join(profiles, name + '.json'), JSON.stringify(saved), { mode: 0o600 });
  }
  bash(dir, body);
  assert.match(caddyState(), /upstream http:\/\/isp:.*@127\.0\.0\.1:12347/);
  assert.deepEqual(mitaState().egress, mieruEgress(saved));
  for (const name of ['naive', 'mieru']) {
    assert.equal(fs.readFileSync(path.join(profiles, name + '.json'), 'utf8'), JSON.stringify(saved));
  }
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
  let output = bash(dir, body, { APPLY_FAILED: '0' }, 1);
  assert.match(output, /key revocation not confirmed/);
  assert.doesNotMatch(output, /user cleaned up/);
  fs.rmSync(path.join(dir, 'deleted'));
  fs.writeFileSync(fakeConfig, '{"users":[{"name":"other-user"}]}');
  output = bash(dir, body, { APPLY_FAILED: '1' }, 1);
  assert.match(output, /key revocation not confirmed/);
  fs.rmSync(path.join(dir, 'deleted'));
  output = bash(dir, body, { APPLY_FAILED: '0' });
  assert.match(output, /user cleaned up, Mieru key revoked/);
});
