'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');
const caddyTemplate = require('../panel/server/caddyTemplate');

const updateSource = fs.readFileSync(path.join(__dirname, '../update.sh'), 'utf8');
const renderer = updateSource.match(/^rebuild_caddyfile_direct\(\) \{\n[\s\S]*?<<'(\w+)'\n([\s\S]*?)^\1$/m);
assert.ok(renderer, 'update.sh contains the Caddy rebuild script');

function rebuildCaddyfile(t, config) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vpn-panel-caddy-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const env = {
    RB_DB_PATH: path.join(dir, 'db.sqlite'),
    RB_PANEL_CONFIG: path.join(dir, 'config.json'),
    RB_CADDY_STAGE: path.join(dir, 'Caddyfile'),
    RB_CADDY_CFGDIR: dir,
    RB_TEMPLATE_JS: 'caddyTemplate.js',
    RB_PROFILE_JS: 'ispExit.js',
    RB_FAKE_SITE: path.join(dir, 'fake-site')
  };
  fs.writeFileSync(env.RB_PANEL_CONFIG, JSON.stringify({
    domain: 'vpn.example.test',
    adminEmail: 'ops@example.test',
    panelPort: 3100,
    ...config
  }));

  class EmptyDatabase {
    prepare() { return { all: () => [] }; }
    close() {}
  }
  const render = t.mock.fn(caddyTemplate.render);
  const modules = new Map([
    ['fs', fs],
    ['better-sqlite3', EmptyDatabase],
    [env.RB_TEMPLATE_JS, { render }],
    [env.RB_PROFILE_JS, { readProfile: () => ({ enabled: false }) }]
  ]);
  vm.runInNewContext(renderer[2], {
    process: { env },
    require(id) {
      assert.ok(modules.has(id), 'unexpected module in Caddy renderer: ' + id);
      return modules.get(id);
    }
  }, { filename: 'update.sh (Caddy renderer)' });

  assert.equal(render.mock.callCount(), 1, 'updater calls the shared Caddy template');
  assert.equal(render.mock.calls[0].arguments[0].subBaseUrl, config.subBaseUrl || '');
  return fs.readFileSync(env.RB_CADDY_STAGE, 'utf8');
}

test('updater routes subscriptions and federation on the configured subscription domain', t => {
  const caddyfile = rebuildCaddyfile(t, { subBaseUrl: 'https://sub.example.test' });
  const site = caddyfile.match(/^sub\.example\.test \{\n([\s\S]*?)^\}/m);

  assert.ok(site, 'dedicated subscription site exists');
  assert.match(site[1], /^\s*handle \/sub\/\* \{\s*reverse_proxy 127\.0\.0\.1:3100$/m);
  assert.match(site[1], /^\s*handle \/api\/federation\/\* \{\s*reverse_proxy 127\.0\.0\.1:3100$/m);
  assert.match(caddyfile, /^\s*forward_proxy \{/m);
});

test('updater keeps Naive and omits the subscription site without a subscription domain', t => {
  const caddyfile = rebuildCaddyfile(t, {});

  assert.doesNotMatch(caddyfile, /^sub\.example\.test \{/m);
  assert.doesNotMatch(caddyfile, /^\s*handle (?:\/sub|\/api\/federation)\/\*/m);
  assert.match(caddyfile, /^\s*forward_proxy \{/m);
});
