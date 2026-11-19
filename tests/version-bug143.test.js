#!/usr/bin/env node
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');

const serverPath = path.join(__dirname, '../panel/server/index.js');
const serverSource = fs.readFileSync(serverPath, 'utf8');
const reader = serverSource.match(/^function readPanelVersion\(\) \{[\s\S]*?^\}/m);
assert.ok(reader, 'server defines readPanelVersion');

function versionFixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vpn-panel-version-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  // Installed and bundled files must stay distinct on case-insensitive volumes.
  const installedDir = path.join(dir, 'etc');
  fs.mkdirSync(installedDir);
  const installed = path.join(installedDir, 'version');
  const bundled = path.join(dir, 'VERSION');
  const cfg = { version: '1.4.2' };
  const fallback = '0.0.0-fixture';

  // Load the production reader without starting the server or touching /etc.
  const readPanelVersion = vm.runInNewContext(reader[0] + '\nreadPanelVersion', {
    fs,
    path,
    cfg,
    __dirname: path.join(dir, 'panel', 'server'),
    VERSION_FILE: installed,
    VERSION_FALLBACK: fallback
  }, { filename: serverPath });

  return { installed, bundled, cfg, fallback, readPanelVersion };
}

test('the installed version takes precedence over the bundled VERSION', t => {
  const { installed, bundled, readPanelVersion } = versionFixture(t);
  fs.writeFileSync(installed, 'panel_version=1.4.4\n');
  fs.writeFileSync(bundled, '9.9.9\n');

  assert.equal(readPanelVersion(), '1.4.4');
});

test('panel_version is parsed with spacing and comments', t => {
  const { installed, readPanelVersion } = versionFixture(t);
  fs.writeFileSync(installed, '# written by update.sh\npanel_version = 1.4.5  # release\n');

  assert.equal(readPanelVersion(), '1.4.5');
});

test('the same reader picks up a new installed version without a restart', t => {
  const { installed, bundled, readPanelVersion } = versionFixture(t);
  fs.writeFileSync(bundled, '1.4.2\n');
  fs.writeFileSync(installed, 'panel_version=1.4.3\n');
  assert.equal(readPanelVersion(), '1.4.3');

  fs.writeFileSync(installed, 'panel_version=1.4.4\n');
  assert.equal(readPanelVersion(), '1.4.4');
});

test('missing versions fall back to the bundle, then config, then the default', t => {
  const { bundled, cfg, fallback, readPanelVersion } = versionFixture(t);
  fs.writeFileSync(bundled, '1.4.6\n');
  assert.equal(readPanelVersion(), '1.4.6');

  fs.unlinkSync(bundled);
  assert.equal(readPanelVersion(), '1.4.2');

  delete cfg.version;
  assert.equal(readPanelVersion(), fallback);
});
