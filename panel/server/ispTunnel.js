'use strict';

// Both bridge listeners are TCP-only. The only outbound socket they open goes
// to the configured ISP endpoint. Destination names go in the proxy handshake.
const http = require('node:http');
const net = require('node:net');
const { timingSafeEqual } = require('node:crypto');
const { validHost } = require('./ispExit');

const timeout = 8000;
const socksFailure = Buffer.from([5, 1, 0, 1, 0, 0, 0, 0, 0, 0]);
const socksSuccess = Buffer.from([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
const basic = (user, secret) => 'Basic ' + Buffer.from(user + ':' + secret).toString('base64');

function equal(value, expected) {
  const a = Buffer.from(value || '');
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

function authority(host, port) {
  return (net.isIPv6(host) ? '[' + host + ']' : host) + ':' + port;
}

function target(value) {
  const match = /^(?:\[([0-9a-f:.]+)\]|([^:[\]]+)):(\d{1,5})$/i.exec(value);
  if (!match) throw new Error('Invalid target');
  const host = match[1] || match[2];
  const port = Number(match[3]);
  if (!validHost(host) || !port || port > 65535) throw new Error('Invalid target');
  return { host, port };
}

function ip6Bytes(host) {
  const [left, right] = new URL('http://[' + host + ']').hostname.slice(1, -1).split('::');
  const first = left ? left.split(':') : [];
  const last = right ? right.split(':') : [];
  const groups = right === undefined ? first : [...first, ...Array(8 - first.length - last.length).fill('0'), ...last];
  const value = Buffer.alloc(16);
  groups.forEach((part, i) => value.writeUInt16BE(parseInt(part, 16), i * 2));
  return value;
}

function socksAddress({ host, port }) {
  let addr;
  if (net.isIPv4(host)) addr = Buffer.from([1, ...host.split('.').map(Number)]);
  else if (net.isIPv6(host)) addr = Buffer.concat([Buffer.from([4]), ip6Bytes(host)]);
  else addr = Buffer.concat([Buffer.from([3, Buffer.byteLength(host)]), Buffer.from(host)]);
  return Buffer.concat([addr, Buffer.from([port >>> 8, port & 255])]);
}

async function read(socket, count) {
  while (!socket.destroyed && !socket.readableEnded) {
    const chunk = socket.read(count);
    if (chunk !== null) return chunk;
    await new Promise(resolve => {
      const events = ['readable', 'end', 'close', 'error'];
      function wake() {
        for (const event of events) socket.off(event, wake);
        resolve();
      }
      for (const event of events) socket.once(event, wake);
    });
  }
  throw new Error('Proxy disconnected');
}

async function readSocksAddress(socket, kind) {
  let host;
  if (kind === 1) host = [...await read(socket, 4)].join('.');
  else if (kind === 3) {
    const size = (await read(socket, 1))[0];
    if (!size) throw new Error('Empty SOCKS host');
    host = (await read(socket, size)).toString('latin1');
  } else if (kind === 4) {
    const value = await read(socket, 16);
    host = Array.from({ length: 8 }, (_, i) => value.readUInt16BE(i * 2).toString(16)).join(':');
  } else throw new Error('Unsupported SOCKS address');
  const port = (await read(socket, 2)).readUInt16BE();
  return { host, port };
}

function deadline(socket) {
  const timer = setTimeout(() => socket.destroy(new Error('Proxy handshake timed out')), timeout);
  socket.once('close', () => clearTimeout(timer));
  return () => clearTimeout(timer);
}

async function socksConnect(profile, destination) {
  const socket = net.connect({ host: profile.host, port: profile.port });
  socket.on('error', () => {});
  const clear = deadline(socket);
  try {
    const method = profile.username ? 2 : 0;
    socket.write(Buffer.from([5, 1, method]));
    const reply = await read(socket, 2);
    if (reply[0] !== 5 || reply[1] !== method) throw new Error('SOCKS negotiation failed');
    if (method === 2) {
      const user = Buffer.from(profile.username);
      const pass = Buffer.from(profile.password);
      socket.write(Buffer.concat([Buffer.from([1, user.length]), user, Buffer.from([pass.length]), pass]));
      const auth = await read(socket, 2);
      if (auth[0] !== 1 || auth[1] !== 0) throw new Error('SOCKS authentication failed');
    }
    socket.write(Buffer.concat([Buffer.from([5, 1, 0]), socksAddress(destination)]));
    const header = await read(socket, 4);
    if (header[0] !== 5 || header[1] !== 0 || header[2] !== 0) throw new Error('SOCKS CONNECT failed');
    await readSocksAddress(socket, header[3]);
    return socket;
  } catch (err) {
    socket.destroy();
    throw err;
  } finally { clear(); }
}

function httpConnect(profile, { host, port }) {
  return new Promise((resolve, reject) => {
    const dest = authority(host, port);
    const headers = { Host: dest };
    if (profile.username) headers['Proxy-Authorization'] = basic(profile.username, profile.password);
    const req = http.request({ hostname: profile.host, port: profile.port, method: 'CONNECT',
      path: dest, headers, agent: false, maxHeaderSize: 8192 });
    const timer = setTimeout(() => req.destroy(new Error('CONNECT timed out')), timeout);
    req.on('error', err => { clearTimeout(timer); reject(err); });
    req.on('response', res => {
      clearTimeout(timer);
      res.destroy();
      reject(new Error('CONNECT rejected'));
    });
    req.on('connect', (res, socket, head) => {
      clearTimeout(timer);
      socket.on('error', () => {});
      if (res.statusCode !== 200) {
        socket.destroy();
        return reject(new Error('CONNECT rejected'));
      }
      if (head.length) socket.unshift(head);
      resolve(socket);
    });
    req.end();
  });
}

function relay(client, upstream) {
  if (client.destroyed) return upstream.destroy();
  upstream.setKeepAlive(true, 30000);
  client.on('error', () => upstream.destroy());
  upstream.on('error', () => client.destroy());
  client.once('close', () => upstream.destroy());
  upstream.once('close', () => client.destroy());
  upstream.pipe(client);
  client.pipe(upstream);
}

async function bridge(client, profile, destination, success, failure, head) {
  try {
    if (!validHost(destination.host) || !destination.port) throw new Error('Invalid destination');
    const upstream = await (profile.type === 'socks5' ? socksConnect(profile, destination) : httpConnect(profile, destination));
    if (client.destroyed) return upstream.destroy();
    client.write(success);
    if (head?.length) upstream.write(head);
    relay(client, upstream);
  } catch {
    client.end(failure);
  }
}

function createBridge(name, profile) {
  if (name === 'naive') {
    const server = http.createServer({ maxHeaderSize: 8192, headersTimeout: timeout, requestTimeout: timeout },
      (_req, res) => res.writeHead(405).end());
    server.on('connection', socket => socket.on('error', () => {}));
    server.on('connect', (req, socket, head) => {
      if (!equal(req.headers['proxy-authorization'], basic('isp', profile.localToken))) {
        socket.end('HTTP/1.1 407 Proxy Authentication Required\r\nConnection: close\r\n\r\n');
        return;
      }
      let destination;
      try { destination = target(req.url); }
      catch { return socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n'); }
      void bridge(socket, profile, destination, 'HTTP/1.1 200 Connection Established\r\n\r\n',
        'HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n', head);
    });
    return server;
  }

  return net.createServer(async socket => {
    socket.on('error', () => {});
    const clear = deadline(socket);
    try {
      const [version, count] = await read(socket, 2);
      if (version !== 5 || !count || !(await read(socket, count)).includes(2))
        return socket.end(Buffer.from([5, 255]));
      socket.write(Buffer.from([5, 2]));
      const [auth, size] = await read(socket, 2);
      if (auth !== 1 || !size) return socket.end(Buffer.from([1, 1]));
      const user = (await read(socket, size)).toString();
      const length = (await read(socket, 1))[0];
      if (!length) return socket.end(Buffer.from([1, 1]));
      const pass = (await read(socket, length)).toString();
      if (!equal(user, 'isp') || !equal(pass, profile.localToken)) return socket.end(Buffer.from([1, 1]));
      socket.write(Buffer.from([1, 0]));
      const [v, cmd, reserved, kind] = await read(socket, 4);
      if (v !== 5 || reserved !== 0) return socket.end(socksFailure);
      if (cmd !== 1) {
        const unsupported = Buffer.from(socksFailure);
        unsupported[1] = 7;
        return socket.end(unsupported);
      }
      const destination = await readSocksAddress(socket, kind);
      clear();
      await bridge(socket, profile, destination, socksSuccess, socksFailure);
    } catch { socket.destroy(); }
    finally { clear(); }
  });
}

module.exports = { createBridge };
