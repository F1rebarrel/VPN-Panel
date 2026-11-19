'use strict';
// Only the isolated preview is launched. No production tests or services.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const http = require('node:http');
const path = require('node:path');
const { readFileSync } = require('node:fs');
const projectVersion = readFileSync(path.join(__dirname, '../../VERSION'), 'utf8').trim();
async function launch() {
  const child = spawn(process.execPath, [path.join(__dirname,'server.cjs')], { stdio: ['ignore','pipe','pipe'] });
  const url = await new Promise((resolve,reject)=>{
    let output='';
    const timeout=setTimeout(()=>reject(new Error('Preview startup timeout')),5000);
    child.stdout.on('data',chunk=>{ output+=chunk; const m=output.match(/http:\/\/127\.0\.0\.1:\d+/); if(m){clearTimeout(timeout);resolve(m[0]);} });
    child.once('exit',code=>{clearTimeout(timeout);reject(new Error(`Preview exited: ${code}`));});
    child.once('error',reject);
  });
  return { url, async stop() { const exit=once(child,'exit'); child.kill('SIGTERM'); await exit; } };
}
test('preview: auth, static frontend, memory CRUD, demo actions, WebSocket and reset', async t=>{
  const app=await launch(); t.after(()=>app.stop());
  let cookie='';
  const request=async (route,method='GET',data,extra={})=>{
    const res=await fetch(app.url+route,{method,headers:{cookie,'Content-Type':'application/json',...extra},body:data===undefined?undefined:JSON.stringify(data)});
    const text=await res.text(); let body; try {body=JSON.parse(text);} catch {body=text;}
    return {res,body};
  };
  const page=await request('/');
  assert.match(page.body,/F1rebarrel Panel Naive \+ Mieru/);
  assert.match(page.body,/DEMO · demo \/ demo/);
  assert.doesNotMatch(page.body,/class="login-footer"/);
  assert.equal((await request('/api/users')).res.status,401);
  assert.equal((await request('/api/login','POST',{username:'demo',password:'wrong'})).res.status,401);
  const login=await request('/api/login','POST',{username:'demo',password:'demo'});
  assert.equal(login.res.status,200); cookie=login.res.headers.get('set-cookie').split(';')[0];
  assert.equal((await request('/api/me')).body.authenticated,true);
  assert.equal((await request('/api/status')).body.panel.version,projectVersion);
  assert.equal((await request('/api/status')).body.panel.userCount,4);
  assert.equal((await request('/api/config')).body.version,projectVersion);
  assert.equal((await request('/api/users','GET',undefined,{Origin:'https://foreign.example'})).res.status,403);
  assert.equal((await request('/api/not-implemented')).res.status,404);
  assert.equal((await request('/preview/server.cjs')).res.status,404);
  const input={username:'test_user',email:'test@example.test',password:'DemoPass123!',protocols:['naive'],quotaMB:1024,expiry:null};
  const created=await request('/api/users','POST',input); assert.equal(created.res.status,200);
  const id=created.body.id;
  assert.equal((await request('/api/users','POST',input)).res.status,409);
  assert.equal((await request(`/api/users/${id}`,'PUT',{...input,quotaMB:2048})).body.quotaMB,2048);
  assert.equal((await request('/api/users')).body.length,5);
  await request(`/api/users/${id}/bonus-links`,'PUT',{links:[{url:'vless://demo',enabled:true}]});
  assert.equal((await request(`/api/users/${id}/bonus-links`)).body.links.length,1);
  for(const name of ['naive','mieru-link','hy2']) assert.match((await request(`/api/users/${id}/config/${name}`)).body.link,/example\.test/);
  assert.equal((await request(`/api/users/${id}/config/mieru`)).body.demo,true);
  await request('/api/config','POST',{serverFlag:'Test',federationToken:'demo-token'});
  assert.equal((await request('/api/config')).body.serverFlag,'Test');
  await request('/api/settings/udp-toggle','POST',{enabled:false});
  assert.equal((await request('/api/config')).body.udpEnabled,false);
  const action=await request('/api/service/naive/stop','POST',{});
  assert.match(action.body.message,/simulated in memory/);
  assert.equal((await request('/api/status')).body.services.naive.active,false);
  await request('/api/service/naive/start','POST',{});
  assert.equal((await request('/api/status')).body.services.naive.active,true);
  assert.match((await request('/api/logs/panel')).body.logs,/simulated/);
  assert.equal((await request('/api/diagnostics')).body.naiveVersionOk,true);
  const naive = (await request('/api/settings/isp-exit/naive')).body;
  assert.equal(naive.passwordSet, true);
  assert.equal(naive.password, undefined);
  const egress = { enabled:true, type:'http-connect', host:'unstable.example.test', port:3128, username:'', password:'' };
  const mieruPath = '/api/settings/isp-exit/mieru';
  await request(mieruPath, 'PUT', egress);
  assert.equal((await request(mieruPath)).body.state, 'unavailable');
  assert.equal((await request(mieruPath)).body.blocked, true);
  const rejected = await request(mieruPath, 'PUT', {...egress, host:'rollback.example.test'});
  assert.equal(rejected.body.error, 'applyFailed');
  assert.equal((await request(mieruPath)).body.host, egress.host);
  await request(mieruPath, 'PUT', {...egress, enabled:false});
  assert.equal((await request(mieruPath)).body.state, 'disabled');
  assert.deepEqual((await request('/api/settings/isp-exit/naive')).body, naive);
  const backup=await request('/api/backup/export'); assert.equal(backup.body.demo,true);
  assert.equal((await request('/api/backup/import','POST',{backup:{format:'rixxx-panel-backup',users:[]}})).res.status,400);
  // A real HTTP upgrade validates the cookie and receives an actual WebSocket metrics frame.
  await new Promise((resolve,reject)=>{
    const upgrade=http.request(app.url+'/ws',{headers:{Cookie:cookie,Connection:'Upgrade',Upgrade:'websocket',
      'Sec-WebSocket-Key':'dGhlIHNhbXBsZSBub25jZQ==','Sec-WebSocket-Version':'13',Origin:app.url}});
    upgrade.setTimeout(3000,()=>upgrade.destroy(new Error('WebSocket timeout')));
    upgrade.on('error',reject);
    upgrade.on('upgrade',(res,socket,head)=>{
      assert.equal(res.statusCode,101);
      const inspect=bytes=>{
        try {
          assert.equal(bytes[0],0x81);
          const len=bytes[1]===126?bytes.readUInt16BE(2):bytes[1];
          const start=bytes[1]===126?4:2;
          if(bytes.length<start+len) return false;
          const message=JSON.parse(bytes.subarray(start,start+len));
          assert.equal(message.type,'metrics'); assert.equal(typeof message.cpu,'number');
          socket.destroy(); resolve(); return true;
        } catch(e){socket.destroy();reject(e);return true;}
      };
      if(!head.length || !inspect(head)) socket.once('data',inspect);
    });
    upgrade.on('response',()=>reject(new Error('WebSocket upgrade refused')));
    upgrade.end();
  });
  await request(`/api/users/${id}`,'DELETE'); assert.equal((await request('/api/users')).body.length,4);
  // A second independent process starts with original fixtures despite changes above.
  const clean=await launch();
  try {
    const r=await fetch(clean.url+'/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:'demo',password:'demo'})});
    const config=await (await fetch(clean.url+'/api/config',{headers:{cookie:r.headers.get('set-cookie').split(';')[0]}})).json();
    assert.equal(config.serverFlag,'🇳🇱 Demo'); assert.equal(config.udpEnabled,true);
  } finally {await clean.stop();}
  await request('/api/logout','POST',{});
  assert.equal((await request('/api/me')).body.authenticated,false);
  assert.equal((await request('/api/users')).res.status,401);
});
