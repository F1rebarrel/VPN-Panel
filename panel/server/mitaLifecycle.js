'use strict';

const fs = require('node:fs');
const { execFileSync } = require('node:child_process');

function runCommand(bin, args, { timeout = 15000 } = {}) {
  try {
    return execFileSync(bin, args, { encoding: 'utf8', timeout, stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (err) {
    if (bin === 'mita' && args[0] === 'replace') {
      // Parser errors can quote the contents of the private configuration.
      throw new Error('mita replace config failed. Requires Mita 3.38.0 or newer. Check journalctl -u mita -n 50.');
    }
    const output = (err.stderr || err.stdout || '').trim();
    throw new Error(output || err.message);
  }
}

function readMitaConfig(run = runCommand, options) {
  const output = run('mita', ['describe', 'config'], options);
  try {
    return JSON.parse(output.slice(output.indexOf('{'), output.lastIndexOf('}') + 1));
  } catch {
    throw new Error('Could not read Mita configuration');
  }
}

function waitForStatus(run, accepted, pause, checkConfig = false) {
  let detail = '';
  for (let attempt = 0; attempt < 12; attempt++) {
    try {
      const output = run('mita', ['status'], { timeout: 600 }).trim();
      const status = /\b(IDLE|RUNNING|STARTING|STOPPING|STOPPED)\b/.exec(output)?.[1];
      if (accepted.includes(status)) {
        // On a fresh start the socket can answer before Mita creates its
        // initial config file. Wait for that write before replacing it.
        if (checkConfig) readMitaConfig(run, { timeout: 600 });
        return;
      }
      detail = output;
    } catch (err) { detail = err.message; }
    if (attempt < 11) pause();
  }
  throw new Error(`Mita did not reach ${accepted.join('/')} via its control socket. ${detail} Check journalctl -u mita -n 50.`);
}

function applyMitaState(file, run = runCommand,
  pause = () => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 250)) {
  const { users } = JSON.parse(fs.readFileSync(file, 'utf8'));
  const hasUsers = users.length > 0;
  try {
    try { run('systemctl', ['is-active', '--quiet', 'mita'], { timeout: 5000 }); }
    catch {
      // A unit that has never started may not have a failed state to clear.
      try { run('systemctl', ['reset-failed', 'mita'], { timeout: 5000 }); } catch {}
      run('systemctl', ['start', 'mita']);
    }
    waitForStatus(run, ['IDLE', 'RUNNING', 'STOPPED'], pause, true);
    run('mita', ['replace', 'config', file]);
    if (hasUsers) {
      // A full restart closes old sessions, takes the new egress settings and
      // runs the systemd ISP guard before the new process can serve traffic.
      run('systemctl', ['restart', 'mita']);
      waitForStatus(run, ['RUNNING'], pause);
    } else if (readMitaConfig(run).users?.length) {
      throw new Error('Mita still has saved users after replacing its configuration');
    }
  } catch (err) {
    if (!hasUsers) {
      try { run('systemctl', ['stop', 'mita']); }
      catch (stopError) { throw new Error(`${err.message} Could not stop Mita: ${stopError.message}`); }
    }
    throw err;
  }
  if (!hasUsers) run('systemctl', ['stop', 'mita']);
}

if (require.main === module) {
  try { applyMitaState(process.argv[2]); }
  catch (err) { console.error(err.message); process.exitCode = 1; }
}

module.exports = { applyMitaState, readMitaConfig };
