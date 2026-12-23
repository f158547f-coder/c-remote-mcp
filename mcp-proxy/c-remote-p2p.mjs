import crypto from 'node:crypto';
import dgram from 'node:dgram';
import dns from 'node:dns/promises';
import os from 'node:os';
import mqtt from 'mqtt';

const HEADER_SIZE = 13;
const PKT_PUNCH = 0x01;
const PKT_PUNCH_ACK = 0x02;
const PKT_MCP_REQUEST = 0x70;
const PKT_MCP_RESPONSE = 0x71;
const PKT_MCP_ACK = 0x72;
const PKT_MCP_PAIRING_OFFER = 0x73;
const PKT_MCP_PAIRING_RESULT = 0x74;
const PKT_BYE = 0xff;
const PKT_PING = 0x60;
const PKT_PONG = 0x61;
const PAIRING_MESSAGE_ID = 0x4d435031;
const CHUNK_SIZE = 1024;
const WINDOW_SIZE = 16;

const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const sha256 = (value) => crypto.createHash('sha256').update(value).digest('hex');

export function topicForPeer(peerId) {
  return `dm2p/${sha256(`deskmesh-p2p-v2:${String(peerId).replace(/\D/g, '')}`).slice(0, 24)}`;
}
export function topicForSession(sessionId) {
  return `dm2s/${sha256(`deskmesh-sess-v2:${sessionId}`).slice(0, 24)}`;
}
export function topicForRelay(sessionId, dir) {
  return `dm2r/${sha256(`deskmesh-rly-v2:${sessionId}`).slice(0, 24)}/${dir}`;
}
export function buildDatagram(type, messageId, index, total, payload = Buffer.alloc(0)) {
  const header = Buffer.alloc(HEADER_SIZE);
  header.write('DM2U', 0, 'ascii');
  header.writeUInt8(type, 4);
  header.writeUInt32BE(messageId & 0x7fffffff, 5);
  header.writeUInt16BE(index, 9);
  header.writeUInt16BE(total, 11);
  return Buffer.concat([header, payload]);
}
export function parseDatagram(packet) {
  if (!Buffer.isBuffer(packet) || packet.length < HEADER_SIZE || packet.subarray(0, 4).toString('ascii') !== 'DM2U') return null;
  return { type: packet[4], messageId: packet.readUInt32BE(5), index: packet.readUInt16BE(9), total: packet.readUInt16BE(11), payload: packet.subarray(HEADER_SIZE) };
}
export function protectPacket(plain, key) {
  if (!Buffer.isBuffer(key) || key.length !== 64) throw new Error('A 64-byte session key is required.');
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv('aes-256-cbc', key.subarray(0, 32), iv);
  const body = Buffer.concat([Buffer.from([0x43, 0x52, 0x45, 0x01]), iv, cipher.update(plain), cipher.final()]);
  return Buffer.concat([body, crypto.createHmac('sha256', key.subarray(32)).update(body).digest()]);
}
export function unprotectPacket(packet, key) {
  if (!Buffer.isBuffer(key) || key.length !== 64 || packet.length < 68 || packet.subarray(0, 4).toString('binary') !== 'CRE\x01') throw new Error('Invalid encrypted packet.');
  const body = packet.subarray(0, -32);
  const expected = crypto.createHmac('sha256', key.subarray(32)).update(body).digest();
  if (!crypto.timingSafeEqual(expected, packet.subarray(-32))) throw new Error('Packet authentication failed.');
  const decipher = crypto.createDecipheriv('aes-256-cbc', key.subarray(0, 32), packet.subarray(4, 20));
  return Buffer.concat([decipher.update(packet.subarray(20, -32)), decipher.final()]);
}
export function rendezvousSigningText({ sessionId, keyId, deviceId, externalIp, externalPort, stride, lanIp, lanPort, wrappedKey }) {
  return ['c-remote-mcp-p2p-v1', sessionId, keyId, deviceId, externalIp, String(externalPort), String(stride), lanIp, String(lanPort), wrappedKey].join('\n');
}
function devicePublicKey(value) {
  if (value.includes('BEGIN PUBLIC KEY')) return crypto.createPublicKey(value);
  const modulus = value.match(/<Modulus>([^<]+)<\/Modulus>/)?.[1];
  const exponent = value.match(/<Exponent>([^<]+)<\/Exponent>/)?.[1];
  if (!modulus || !exponent) throw new Error('Unsupported device public key format.');
  return crypto.createPublicKey({ key: { kty: 'RSA', n: Buffer.from(modulus, 'base64').toString('base64url'), e: Buffer.from(exponent, 'base64').toString('base64url') }, format: 'jwk' });
}
function safeB64(value) {
  return Buffer.from(String(value || ''), 'utf8').toString('base64url');
}
function localIpv4List() {
  const preferred = [];
  const fallback = [];
  for (const entries of Object.values(os.networkInterfaces())) {
    for (const item of entries || []) {
      if (item.family !== 'IPv4' || item.internal) continue;
      if (item.address.startsWith('169.254.')) fallback.push(item.address);
      else preferred.push(item.address);
    }
  }
  return [...preferred, ...fallback];
}
function localIpv4Candidates() {
  const list = localIpv4List();
  return list.length ? list.join(';') : '127.0.0.1';
}
function localIp() {
  return localIpv4List()[0] || '127.0.0.1';
}
export function detectVpnAndPhysicalIpv4(interfaces = os.networkInterfaces()) {
  const vpnAdapters = [];
  const physicalIps = [];
  for (const [name, entries] of Object.entries(interfaces || {})) {
    for (const item of entries || []) {
      if (!item || item.internal || item.family !== 'IPv4') continue;
      if (!item.address || item.address.startsWith('127.') || item.address.startsWith('169.254.')) continue;
      const mac = String(item.mac || '').toLowerCase();
      const isZeroMac = !mac || mac === '00:00:00:00:00:00';
      const isVpnName = /\b(tun|tap|wg|vpn|wintun|sing|amnezia|tailscale|zerotier|openvpn|wireguard|nordlynx|warp|utun|ppp)\b|solavpn|dyervpn|vanya|hiddify|clash|mihomo|nekoray|nekobox|v2ray|xray|outline|singbox|proton|mullvad|surfshark|expressvpn|kaspersky|adguard/i.test(name);
      const isVirtualNonVpn = /^00:15:5d:/i.test(mac)
        || /vethernet|hyper-v|wsl|docker|vmware|virtualbox|vbox|loopback|bluetooth|hamachi|radmin|npcap/i.test(name);
      if ((isZeroMac && !isVirtualNonVpn) || isVpnName) {
        vpnAdapters.push(`${name}:${item.address}`);
      } else if (!isZeroMac && !isVirtualNonVpn) {
        physicalIps.push(item.address);
      }
    }
  }
  return {
    hasVpn: vpnAdapters.length > 0,
    physicalIp: physicalIps[0] || '',
    vpnFingerprint: vpnAdapters.sort().join('|'),
  };
}
let vpnFallbackCache = { fingerprint: '', until: 0 };
function isVpnP2pFailure(error) {
  return /Direct UDP hole punching failed|UDP STUN is unavailable/i.test(error?.message || String(error || ''));
}
async function runAdaptiveVpnDirect(attempt) {
  const { hasVpn, physicalIp, vpnFingerprint } = detectVpnAndPhysicalIpv4();
  if (!hasVpn || !physicalIp) {
    return await attempt({ bindAddress: '0.0.0.0', punchTimeoutMs: 12000, allowRelay: true });
  }
  const useCachedDirect = vpnFallbackCache.fingerprint === vpnFingerprint && Date.now() < vpnFallbackCache.until;
  if (useCachedDirect) {
    try {
      return await attempt({ bindAddress: physicalIp, punchTimeoutMs: 10000, allowRelay: false });
    } catch (error) {
      if (!isVpnP2pFailure(error)) throw error;
      vpnFallbackCache = { fingerprint: '', until: 0 };
      return await attempt({ bindAddress: '0.0.0.0', punchTimeoutMs: 12000, allowRelay: true });
    }
  }
  try {
    const result = await attempt({ bindAddress: '0.0.0.0', punchTimeoutMs: 4500, allowRelay: false });
    vpnFallbackCache = { fingerprint: '', until: 0 };
    return result;
  } catch (error) {
    if (!isVpnP2pFailure(error)) throw error;
    const result = await attempt({ bindAddress: physicalIp, punchTimeoutMs: 12000, allowRelay: true });
    vpnFallbackCache = { fingerprint: vpnFingerprint, until: Date.now() + 120000 };
    return result;
  }
}
function send(socket, packet, port, address) {
  return new Promise((resolve, reject) => socket.send(packet, port, address, (error) => error ? reject(error) : resolve()));
}
async function queryStun(socket, host, port) {
  const { address } = await dns.lookup(host, { family: 4 });
  for (let attempt = 0; attempt < 3; attempt++) {
    const transaction = crypto.randomBytes(12);
    const request = Buffer.concat([Buffer.from([0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42]), transaction]);
    const responsePromise = new Promise((resolve) => {
      const timer = setTimeout(() => finish(null), 900);
      const onMessage = (message, remote) => {
        if (remote.address !== address || remote.port !== port || message.length < 20 || message.readUInt16BE(0) !== 0x0101
          || message.readUInt32BE(4) !== 0x2112a442 || !message.subarray(8, 20).equals(transaction)) return;
        let position = 20;
        while (position + 4 <= message.length) {
          const type = message.readUInt16BE(position);
          const length = message.readUInt16BE(position + 2);
          position += 4;
          if (position + length > message.length) break;
          if (type === 0x0020 && length >= 8 && message[position + 1] === 1) {
            const mappedPort = message.readUInt16BE(position + 2) ^ 0x2112;
            const raw = message.subarray(position + 4, position + 8);
            finish({ ip: `${raw[0] ^ 0x21}.${raw[1] ^ 0x12}.${raw[2] ^ 0xa4}.${raw[3] ^ 0x42}`, port: mappedPort });
            return;
          }
          if (type === 0x0001 && length >= 8 && message[position + 1] === 1) {
            finish({ ip: `${message[position + 4]}.${message[position + 5]}.${message[position + 6]}.${message[position + 7]}`, port: message.readUInt16BE(position + 2) });
            return;
          }
          position += (length + 3) & ~3;
        }
      };
      function finish(value) { clearTimeout(timer); socket.off('message', onMessage); resolve(value); }
      socket.on('message', onMessage);
    });
    await send(socket, request, port, address).catch(() => {});
    const result = await responsePromise;
    if (result) return result;
  }
  return null;
}
async function discoverNat(socket, servers, { checkCrossRegionVpn = false } = {}) {
  let first = null;
  let second = null;
  for (const server of servers) {
    const result = await queryStun(socket, server.host, server.port).catch(() => null);
    if (!result) continue;
    if (!first) { first = result; continue; }
    second = result;
    break;
  }
  // If VPN is hosted on the same IP as our primary STUN node (e.g. DyerVPN on c-remote.ru),
  // primary STUN bypasses the tunnel while peer UDP goes through the VPN. Probe our own
  // secondary regional STUN node so we advertise the true VPN external IP:port.
  if (first && checkCrossRegionVpn) {
    const primaryHost = String(servers?.[0]?.host || '').toLowerCase();
    const isGlobal = primaryHost.includes('c-remote.com');
    const altHost = isGlobal ? 'c-remote.ru' : 'c-remote.com';
    const altPort1 = isGlobal ? 3478 : 3479;
    const altPort2 = 3480;
    const alt1 = await queryStun(socket, altHost, altPort1).catch(() => null);
    if (alt1 && alt1.ip && alt1.ip !== first.ip) {
      const alt2 = await queryStun(socket, altHost, altPort2).catch(() => null);
      if (alt2 && alt2.ip) return { externalIp: alt2.ip, externalPort: alt2.port, stride: alt2.port - alt1.port };
      return { externalIp: alt1.ip, externalPort: alt1.port, stride: 0 };
    }
  }
  if (first && second) return { externalIp: second.ip, externalPort: second.port, stride: second.port - first.port };
  if (first) return { externalIp: first.ip, externalPort: first.port, stride: 0 };
  throw new Error('UDP STUN is unavailable; direct MCP P2P cannot be established.');
}
function punchTargets(parts) {
  const targets = [];
  const seen = new Set();
  const add = (ip, port) => {
    if (!ip || !Number.isInteger(port) || port <= 0 || port > 65535) return;
    const key = `${ip}:${port}`;
    if (!seen.has(key)) { seen.add(key); targets.push({ ip, port }); }
  };
  const lanPort = Number(parts[6]);
  for (const ip of String(parts[9] || parts[5] || '').split(/[;,]/).map((item) => item.trim()).filter(Boolean)) add(ip, lanPort);
  add(parts[5], lanPort);
  const externalIp = parts[2], externalPort = Number(parts[3]), stride = Number(parts[4]);
  add(externalIp, externalPort);
  if (stride && Math.abs(stride) <= 20) { add(externalIp, externalPort + stride); add(externalIp, externalPort + stride * 2); }
  add(externalIp, externalPort + 1); add(externalIp, externalPort + 2); add(externalIp, externalPort - 1);
  return targets;
}
async function punchUdpHole(socket, targets, sessionId, timeoutMs = 20000) {
  const session = Buffer.from(sessionId, 'utf8');
  const punch = buildDatagram(PKT_PUNCH, 1, 0, 1, session);
  const ack = buildDatagram(PKT_PUNCH_ACK, 2, 0, 1, session);
  const bound = socket.address();
  const localAddresses = new Set(['127.0.0.1', '::1', bound.address]);
  for (const entries of Object.values(os.networkInterfaces())) {
    for (const item of entries || []) localAddresses.add(item.address);
  }
  const isSelf = (remote) => remote.port === bound.port && localAddresses.has(remote.address);
  const candidates = targets.filter((target) => !isSelf({ address: target.ip, port: target.port }));
  return new Promise((resolve, reject) => {
    let locked = null;
    const interval = setInterval(async () => {
      for (const target of candidates) await send(socket, punch, target.port, target.ip).catch(() => {});
      if (locked) await send(socket, ack, locked.port, locked.address).catch(() => {});
    }, 80);
    const timer = setTimeout(() => finish(new Error('Direct UDP hole punching failed; no server relay fallback is allowed.')), timeoutMs);
    const onMessage = async (message, remote) => {
      // Port-prediction targets can include our own endpoint, especially when
      // both peers are on one computer. Never complete a P2P handshake with self.
      if (isSelf(remote)) return;
      const parsed = parseDatagram(message);
      if (!parsed || ![PKT_PUNCH, PKT_PUNCH_ACK].includes(parsed.type) || !parsed.payload.equals(session)) return;
      locked = remote;
      for (let index = 0; index < 4; index++) await send(socket, ack, remote.port, remote.address).catch(() => {});
      if (parsed.type === PKT_PUNCH_ACK) finish(null, remote);
    };
    function finish(error, peer) {
      clearTimeout(timer); clearInterval(interval); socket.off('message', onMessage);
      if (error) reject(error); else resolve(peer);
    }
    socket.on('message', onMessage);
    for (const target of candidates) send(socket, punch, target.port, target.ip).catch(() => {});
  });
}

export class DirectTransport {
  constructor(socket, peer, sessionKey) {
    this.socket = socket;
    this.peer = peer;
    this.sessionKey = sessionKey;
    this.queue = [];
    this.deferredFrames = [];
    this.waiters = [];
    this.closed = false;
    this.failure = null;
    this.onMessage = (encrypted, remote) => {
      if (this.closed || remote.address !== peer.address || remote.port !== peer.port) return;
      let packet;
      try { packet = unprotectPacket(encrypted, sessionKey); } catch { return; }
      const waiter = this.waiters.shift();
      if (waiter) { clearTimeout(waiter.timer); waiter.resolve(packet); }
      else if (this.queue.length < 512) this.queue.push(packet);
    };
    this.onError = (error) => {
      this.failure = error;
      for (const waiter of this.waiters.splice(0)) { clearTimeout(waiter.timer); waiter.resolve(null); }
    };
    socket.on('message', this.onMessage);
    socket.on('error', this.onError);
  }
  async sendPacket(raw) {
    if (this.failure) throw this.failure;
    if (this.closed) return;
    await send(this.socket, protectPacket(raw, this.sessionKey), this.peer.port, this.peer.address);
  }
  receivePacket(timeoutMs = 1000) {
    if (this.queue.length) return Promise.resolve(this.queue.shift());
    if (this.failure) return Promise.reject(this.failure);
    if (this.closed) return Promise.resolve(null);
    return new Promise((resolve) => {
      const waiter = { resolve, timer: null };
      waiter.timer = setTimeout(() => {
        const index = this.waiters.indexOf(waiter);
        if (index >= 0) this.waiters.splice(index, 1);
        resolve(null);
      }, timeoutMs);
      this.waiters.push(waiter);
    });
  }
  async sendFrame(type, messageId, data, timeoutMs = 130000) {
    const total = Math.max(1, Math.ceil(data.length / CHUNK_SIZE));
    if (total > 24576) throw new Error('MCP payload exceeds 25 MiB.');
    const acknowledged = new Set();
    let next = 0;
    const sendIndex = async (index) => {
      const offset = index * CHUNK_SIZE;
      const payload = total === 1 ? data : data.subarray(offset, Math.min(offset + CHUNK_SIZE, data.length));
      await this.sendPacket(buildDatagram(type, messageId, index, total, payload));
    };
    for (; next < Math.min(WINDOW_SIZE, total); next++) await sendIndex(next);
    const deadline = Date.now() + timeoutMs;
    let retryAt = Date.now() + 500;
    while (acknowledged.size < total && Date.now() < deadline) {
      const raw = await this.receivePacket(Math.min(350, Math.max(1, deadline - Date.now())));
      if (raw) {
        const packet = parseDatagram(raw);
        if (packet?.messageId === messageId && packet.type === PKT_MCP_ACK && packet.index < total) {
          acknowledged.add(packet.index);
          if (next < total) await sendIndex(next++);
        } else if (packet && [PKT_MCP_REQUEST, PKT_MCP_RESPONSE].includes(packet.type)) {
          await this.sendPacket(buildDatagram(PKT_MCP_ACK, packet.messageId, packet.index, packet.total));
          // UDP can deliver the response before its request ACK. Keep that data
          // for receiveFrame instead of consuming and dropping it in sendFrame.
          if (this.deferredFrames.length < 512) this.deferredFrames.push(raw);
        }
      }
      if (Date.now() >= retryAt) {
        for (let index = 0; index < next; index++) if (!acknowledged.has(index)) await sendIndex(index);
        retryAt = Date.now() + 500;
      }
    }
    if (acknowledged.size !== total) throw new Error('MCP P2P ACK timeout.');
  }
  async receiveFrame(expectedType, timeoutMs = 130000) {
    const frames = new Map();
    const deadline = Date.now() + timeoutMs;
    while (!this.closed && Date.now() < deadline) {
      const raw = this.deferredFrames.length
        ? this.deferredFrames.shift()
        : await this.receivePacket(Math.min(1000, Math.max(1, deadline - Date.now())));
      if (!raw) continue;
      const packet = parseDatagram(raw);
      if (!packet) continue;
      if (packet.type === PKT_BYE) return null;
      if (packet.type === PKT_PING) { await this.sendPacket(buildDatagram(PKT_PONG, packet.messageId, 0, 1)); continue; }
      if (packet.type !== expectedType || packet.total < 1 || packet.total > 24576 || packet.index >= packet.total) continue;
      await this.sendPacket(buildDatagram(PKT_MCP_ACK, packet.messageId, packet.index, packet.total));
      let frame = frames.get(packet.messageId);
      if (!frame) {
        if (frames.size >= 8) frames.delete(frames.keys().next().value);
        frame = { total: packet.total, chunks: new Array(packet.total), received: 0 };
        frames.set(packet.messageId, frame);
      }
      if (frame.total !== packet.total) continue;
      if (!frame.chunks[packet.index]) { frame.chunks[packet.index] = packet.payload; frame.received++; }
      if (frame.received === frame.total) {
        const data = Buffer.concat(frame.chunks);
        if (data.length > 25 * 1024 * 1024) throw new Error('MCP payload exceeds 25 MiB.');
        return { messageId: packet.messageId, data };
      }
    }
    if (this.failure) throw this.failure;
    throw new Error('MCP P2P response timeout.');
  }
  close() {
    if (this.closed) return;
    this.closed = true;
    this.deferredFrames.length = 0;
    this.socket.off('message', this.onMessage);
    this.socket.off('error', this.onError);
    this.socket.on('error', () => {});
    for (const waiter of this.waiters.splice(0)) { clearTimeout(waiter.timer); waiter.resolve(null); }
    try { this.socket.close(); } catch {}
  }
}

async function networkConfig(saved) {
  const response = await fetch(`${saved.serverUrl.replace(/\/+$/, '')}/api/health`, { signal: AbortSignal.timeout(15000) });
  if (!response.ok) throw new Error(`c-remote health returned HTTP ${response.status}.`);
  const health = await response.json();
  const stunHost = health.stun?.host || new URL(saved.serverUrl).hostname;
  const stunPort = Number(health.stun?.port || 3478);
  return {
    mqttHost: health.mqtt?.host || new URL(saved.serverUrl).hostname,
    mqttPort: Number(health.mqtt?.port || 8883),
    mqttTls: health.mqtt?.tls !== false,
    // Both NAT probes use our regional node. No device address or network
    // metadata is disclosed to third-party STUN providers.
    stun: [{ host: stunHost, port: stunPort },
      { host: stunHost, port: Number(health.stun?.secondaryPort || stunPort + 1) }],
  };
}
async function openSignal(saved, network, sessionTopic) {
  const client = mqtt.connect(`${network.mqttTls ? 'mqtts' : 'mqtt'}://${network.mqttHost}:${network.mqttPort}`, {
    username: `mcp:${saved.enrollmentId}`, password: saved.token, clientId: `mcp-${crypto.randomBytes(8).toString('hex')}`,
    reconnectPeriod: 0, connectTimeout: 10000, rejectUnauthorized: true,
  });
  try {
    await new Promise((resolve, reject) => { client.once('connect', resolve); client.once('error', reject); });
    const granted = await client.subscribeAsync(sessionTopic);
    if (granted.some((item) => item.qos === 128)) throw new Error('Scoped MQTT session subscription was rejected.');
    return client;
  } catch (cause) {
    await client.endAsync().catch(() => {});
    throw cause;
  }
}

export class RelayTransport {
  constructor(mqttClient, sendTopic, recvTopic, sessionKey) {
    this.isRelay = true;
    this.mqtt = mqttClient;
    this.sendTopic = sendTopic;
    this.recvTopic = recvTopic;
    this.sessionKey = sessionKey;
    this.chunkSize = 16384;
    this.windowSize = 8;
    this.queue = [];
    this.deferredFrames = [];
    this.waiters = [];
    this.closed = false;
    this.failure = null;
    if (this.mqtt.options) this.mqtt.options.reconnectPeriod = 1500;
    this.onConnect = () => {
      if (this.closed) return;
      this.failure = null;
      this.mqtt.subscribe(this.recvTopic, () => {});
    };
    this.onMessage = (topic, encrypted) => {
      if (this.closed || topic !== recvTopic) return;
      let packet;
      try { packet = unprotectPacket(encrypted, sessionKey); } catch { return; }
      const waiter = this.waiters.shift();
      if (waiter) { clearTimeout(waiter.timer); waiter.resolve(packet); }
      else if (this.queue.length < 1024) this.queue.push(packet);
    };
    this.onError = (error) => {
      const code = Number(error?.code || 0);
      if (code === 4 || code === 5 || /Not authorized|Bad username/i.test(String(error?.message || ''))) {
        this.failure = error;
        for (const waiter of this.waiters.splice(0)) { clearTimeout(waiter.timer); waiter.resolve(null); }
      }
    };
    mqttClient.on('connect', this.onConnect);
    mqttClient.on('message', this.onMessage);
    mqttClient.on('error', this.onError);
  }
  async sendPacket(raw) {
    if (this.failure) throw this.failure;
    if (this.closed) return;
    await this.mqtt.publishAsync(this.sendTopic, protectPacket(raw, this.sessionKey));
  }
  receivePacket(timeoutMs = 1500) {
    if (this.queue.length) return Promise.resolve(this.queue.shift());
    if (this.failure) return Promise.reject(this.failure);
    if (this.closed) return Promise.resolve(null);
    return new Promise((resolve) => {
      const waiter = { resolve, timer: null };
      waiter.timer = setTimeout(() => {
        const index = this.waiters.indexOf(waiter);
        if (index >= 0) this.waiters.splice(index, 1);
        resolve(null);
      }, timeoutMs);
      this.waiters.push(waiter);
    });
  }
  async sendFrame(type, messageId, data, timeoutMs = 130000) {
    const total = Math.max(1, Math.ceil(data.length / this.chunkSize));
    if (total > 24576) throw new Error('MCP payload exceeds 25 MiB.');
    const acknowledged = new Set();
    let next = 0;
    const sendIndex = async (index) => {
      const offset = index * this.chunkSize;
      const payload = total === 1 ? data : data.subarray(offset, Math.min(offset + this.chunkSize, data.length));
      await this.sendPacket(buildDatagram(type, messageId, index, total, payload));
    };
    for (; next < Math.min(this.windowSize, total); next++) await sendIndex(next);
    const deadline = Date.now() + timeoutMs;
    let retryAt = Date.now() + 1200;
    while (acknowledged.size < total && Date.now() < deadline) {
      const raw = await this.receivePacket(Math.min(500, Math.max(1, deadline - Date.now())));
      if (raw) {
        const packet = parseDatagram(raw);
        if (packet?.messageId === messageId && packet.type === PKT_MCP_ACK && packet.index < total) {
          acknowledged.add(packet.index);
          if (next < total) await sendIndex(next++);
        } else if (packet && [PKT_MCP_REQUEST, PKT_MCP_RESPONSE].includes(packet.type)) {
          await this.sendPacket(buildDatagram(PKT_MCP_ACK, packet.messageId, packet.index, packet.total));
          if (this.deferredFrames.length < 1024) this.deferredFrames.push(raw);
        }
      }
      if (Date.now() >= retryAt) {
        for (let index = 0; index < next; index++) if (!acknowledged.has(index)) await sendIndex(index);
        retryAt = Date.now() + 1200;
      }
    }
    if (acknowledged.size !== total) throw new Error('MCP E2E-relay ACK timeout.');
  }
  async receiveFrame(expectedType, timeoutMs = 130000) {
    const frames = new Map();
    const deadline = Date.now() + timeoutMs;
    while (!this.closed && Date.now() < deadline) {
      const raw = this.deferredFrames.length
        ? this.deferredFrames.shift()
        : await this.receivePacket(Math.min(1000, Math.max(1, deadline - Date.now())));
      if (!raw) continue;
      const packet = parseDatagram(raw);
      if (!packet) continue;
      if (packet.type === PKT_BYE) return null;
      if (packet.type === PKT_PING) { await this.sendPacket(buildDatagram(PKT_PONG, packet.messageId, 0, 1)); continue; }
      if (packet.type !== expectedType || packet.total < 1 || packet.total > 24576 || packet.index >= packet.total) continue;
      await this.sendPacket(buildDatagram(PKT_MCP_ACK, packet.messageId, packet.index, packet.total));
      let frame = frames.get(packet.messageId);
      if (!frame) {
        if (frames.size >= 8) frames.delete(frames.keys().next().value);
        frame = { total: packet.total, chunks: new Array(packet.total), received: 0 };
        frames.set(packet.messageId, frame);
      }
      if (frame.total !== packet.total) continue;
      if (!frame.chunks[packet.index]) { frame.chunks[packet.index] = packet.payload; frame.received++; }
      if (frame.received === frame.total) {
        const data = Buffer.concat(frame.chunks);
        if (data.length > 25 * 1024 * 1024) throw new Error('MCP payload exceeds 25 MiB.');
        return { messageId: packet.messageId, data };
      }
    }
    if (this.failure) throw this.failure;
    throw new Error('MCP E2E-relay response timeout.');
  }
  close() {
    if (this.closed) return;
    this.closed = true;
    this.deferredFrames.length = 0;
    if (this.mqtt.options) this.mqtt.options.reconnectPeriod = 0;
    this.mqtt.off('connect', this.onConnect);
    this.mqtt.off('message', this.onMessage);
    this.mqtt.off('error', this.onError);
    for (const waiter of this.waiters.splice(0)) { clearTimeout(waiter.timer); waiter.resolve(null); }
    this.mqtt.endAsync(true).catch(() => {});
  }
}

async function openLastResortRelay(signal, sessionTopic, sessionId, sessionKey, waitMs = 28000) {
  let ready = false;
  const onMsg = (topic, payload) => {
    if (topic === sessionTopic && payload.toString('utf8') === `RELAY_READY|${sessionId}`) ready = true;
  };
  signal.on('message', onMsg);
  try {
    const recvTopic = topicForRelay(sessionId, 'h2c');
    const sendTopic = topicForRelay(sessionId, 'c2h');
    const granted = await signal.subscribeAsync(recvTopic);
    if (granted.some((item) => item.qos === 128)) throw new Error('MCP E2E-relay subscription rejected by server.');
    const deadline = Date.now() + waitMs;
    let nextSend = 0;
    while (!ready && Date.now() < deadline) {
      if (Date.now() >= nextSend) {
        await signal.publishAsync(sessionTopic, `RELAY_START|${sessionId}`);
        nextSend = Date.now() + 1500;
      }
      await delay(80);
    }
    if (!ready) throw new Error('Direct P2P failed and last-resort E2E relay was not confirmed (update remote PC to v3.1.48).');
    return new RelayTransport(signal, sendTopic, recvTopic, sessionKey);
  } finally {
    signal.off('message', onMsg);
  }
}

async function connectDirectDeviceOnce(saved, device, privateKey, { bindAddress = '0.0.0.0', punchTimeoutMs = 12000, allowRelay = false } = {}) {
  const network = await networkConfig(saved);
  const socket = dgram.createSocket('udp4');
  await new Promise((resolve, reject) => {
    socket.once('error', reject);
    socket.bind(0, bindAddress, () => { socket.off('error', reject); resolve(); });
  });
  let signal = null;
  let transport = null;
  let relayOwnedSignal = false;
  try {
    const nat = await discoverNat(socket, network.stun, { checkCrossRegionVpn: (!bindAddress || bindAddress === '0.0.0.0') && detectVpnAndPhysicalIpv4().vpnActive });
    const sessionId = crypto.randomBytes(8).toString('hex');
    const sessionKey = crypto.randomBytes(64);
    const lanIp = bindAddress && bindAddress !== '0.0.0.0' ? bindAddress : localIp();
    const lanPort = socket.address().port;
    const wrappedKey = crypto.publicEncrypt({ key: devicePublicKey(device.publicKey), oaepHash: 'sha256' }, sessionKey).toString('base64');
    const rendezvous = { sessionId, keyId: saved.enrollmentId, deviceId: device.id, externalIp: nat.externalIp, externalPort: nat.externalPort,
      stride: nat.stride, lanIp, lanPort, wrappedKey };
    const signature = crypto.sign('sha256', Buffer.from(rendezvousSigningText(rendezvous), 'utf8'), privateKey).toString('base64');
    const knock = ['MCPKNOCK', sessionId, saved.enrollmentId, device.id, nat.externalIp, nat.externalPort, nat.stride, lanIp, lanPort, wrappedKey, signature].join('|');
    const sessionTopic = topicForSession(sessionId);
    signal = await openSignal(saved, network, sessionTopic);
    let accept;
    signal.on('message', (topic, payload) => {
      if (topic !== sessionTopic) return;
      const text = payload.toString('utf8');
      if (text.startsWith('ACCEPT|') || text.startsWith('REJECT|')) accept = text;
    });
    const replyDeadline = Date.now() + 30000;
    let lastKnock = 0;
    while (!accept && Date.now() < replyDeadline) {
      if (Date.now() - lastKnock > 5000) { await signal.publishAsync(topicForPeer(device.peerId), knock); lastKnock = Date.now(); }
      await delay(100);
    }
    if (!accept) throw new Error('MCP rendezvous timed out.');
    if (accept.startsWith('REJECT|')) throw new Error(accept.slice(7));
    const parts = accept.split('|');
    if (parts.length < 10) throw new Error('Invalid MCP ACCEPT response.');
    try {
      const peer = await punchUdpHole(socket, punchTargets(parts), sessionId, punchTimeoutMs);
      await signal.endAsync().catch(() => {}); signal = null;
      transport = new DirectTransport(socket, peer, sessionKey);
      return transport;
    } catch (punchError) {
      if (!allowRelay) throw punchError;
      transport = await openLastResortRelay(signal, sessionTopic, sessionId, sessionKey, 28000);
      relayOwnedSignal = true;
      try { socket.close(); } catch {}
      return transport;
    }
  } catch (cause) {
    if (signal && !relayOwnedSignal) await signal.endAsync().catch(() => {});
    if (!transport) try { socket.close(); } catch {}
    throw cause;
  }
}

export async function connectDirectDevice(saved, device, privateKey) {
  if (!device?.peerId || !device?.publicKey) throw new Error('The device lacks P2P addressing or an E2EE public key.');
  return await runAdaptiveVpnDirect((opts) => connectDirectDeviceOnce(saved, device, privateKey, opts));
}

async function pairDeviceDirectOnce(saved, device, pairing, pin = '', timeoutMs = 90000, { bindAddress = '0.0.0.0', punchTimeoutMs = 12000, allowRelay = false } = {}) {
  const network = await networkConfig(saved);
  const socket = dgram.createSocket('udp4');
  await new Promise((resolve, reject) => {
    socket.once('error', reject);
    socket.bind(0, bindAddress, () => { socket.off('error', reject); resolve(); });
  });
  let signal = null;
  let transport = null;
  let relayOwnedSignal = false;
  try {
    const nat = await discoverNat(socket, network.stun, { checkCrossRegionVpn: (!bindAddress || bindAddress === '0.0.0.0') && detectVpnAndPhysicalIpv4().vpnActive });
    const sessionId = crypto.randomBytes(8).toString('hex');
    const sessionKey = crypto.randomBytes(64);
    const lanIp = bindAddress && bindAddress !== '0.0.0.0' ? bindAddress : localIp();
    const lanPort = socket.address().port;
    const wrappedKey = crypto.publicEncrypt({ key: devicePublicKey(device.publicKey), oaepHash: 'sha256' }, sessionKey).toString('base64');
    const clientName = pairing.name || `MCP @ ${os.hostname()}`;
    const knock = [
      'KNOCK', sessionId, safeB64(clientName),
      pin ? sha256(String(pin)) : '',
      nat.externalIp, nat.externalPort, nat.stride, lanIp, lanPort,
      wrappedKey, '', '', localIpv4Candidates(), '', '', '',
      pairing.id, pairing.keyId, safeB64(pairing.publicKey), safeB64(clientName),
      pairing.allowControl ? '1' : '0',
    ].join('|');
    const sessionTopic = topicForSession(sessionId);
    signal = await openSignal(saved, network, sessionTopic);
    let accept;
    signal.on('message', (topic, payload) => {
      if (topic !== sessionTopic) return;
      const text = payload.toString('utf8');
      if (text.startsWith('ACCEPT|') || text.startsWith('REJECT|')) accept = text;
    });
    const peerTopic = topicForPeer(device.peerId);
    await signal.publishAsync(peerTopic, knock);
    const retryOffsetsMs = [3000, 14000, 34000, 59000];
    let retryIndex = 0;
    const startedAt = Date.now();
    const replyDeadline = startedAt + timeoutMs;
    while (!accept && Date.now() < replyDeadline) {
      const elapsed = Date.now() - startedAt;
      if (retryIndex < retryOffsetsMs.length && elapsed >= retryOffsetsMs[retryIndex]) {
        retryIndex += 1;
        await signal.publishAsync(peerTopic, knock);
      }
      await delay(150);
    }
    if (!accept) throw new Error('Device did not respond to direct pairing KNOCK.');
    if (accept.startsWith('REJECT|')) throw new Error(accept.slice(7));
    const parts = accept.split('|');
    if (parts.length < 7) throw new Error('Invalid pairing ACCEPT response.');
    try {
      const peer = await punchUdpHole(socket, punchTargets(parts), sessionId, punchTimeoutMs);
      await signal.endAsync().catch(() => {}); signal = null;
      transport = new DirectTransport(socket, peer, sessionKey);
    } catch (punchError) {
      if (!allowRelay) throw punchError;
      transport = await openLastResortRelay(signal, sessionTopic, sessionId, sessionKey, 28000);
      relayOwnedSignal = true;
      try { socket.close(); } catch {}
    }
    const offerBuf = Buffer.from(JSON.stringify({
      format: 'c-remote-mcp-direct-pairing-v1',
      id: pairing.id,
      keyId: pairing.keyId,
      publicKey: pairing.publicKey,
      name: pairing.name,
      allowControl: Boolean(pairing.allowControl),
    }), 'utf8');
    const offerPacket = buildDatagram(PKT_MCP_PAIRING_OFFER, PAIRING_MESSAGE_ID, 0, 1, offerBuf);
    const offerDeadline = Date.now() + 20000;
    while (Date.now() < offerDeadline) {
      await transport.sendPacket(offerPacket);
      const retryUntil = Date.now() + 600;
      while (Date.now() < retryUntil && Date.now() < offerDeadline) {
        const raw = await transport.receivePacket(150);
        if (!raw) continue;
        const parsed = parseDatagram(raw);
        if (!parsed) continue;
        if (parsed.type === PKT_PING) {
          await transport.sendPacket(buildDatagram(PKT_PONG, parsed.messageId, 0, 1));
          continue;
        }
        if (parsed.type === PKT_MCP_PAIRING_RESULT && parsed.messageId === PAIRING_MESSAGE_ID && parsed.payload.length === 1) {
          if (parsed.payload[0] === 1) return { ok: true };
          throw new Error('Remote computer rejected the MCP pairing offer.');
        }
      }
    }
    throw new Error('Remote computer did not confirm direct MCP pairing within 20 seconds.');
  } finally {
    if (signal && !relayOwnedSignal) await signal.endAsync().catch(() => {});
    if (transport) {
      await transport.sendPacket(buildDatagram(PKT_BYE, 0, 0, 1)).catch(() => {});
      transport.close();
    } else {
      try { socket.close(); } catch {}
    }
  }
}

export async function pairDeviceDirect(saved, device, pairing, pin = '', timeoutMs = 90000) {
  if (!device?.peerId || !device?.publicKey) throw new Error('The device lacks P2P addressing or an E2EE public key.');
  if (!pairing?.id || !pairing?.keyId || !pairing?.publicKey) throw new Error('Invalid pairing descriptor.');
  return await runAdaptiveVpnDirect((opts) => pairDeviceDirectOnce(saved, device, pairing, pin, timeoutMs, opts));
}

export async function executeDirect(saved, device, privateKey, envelope, timeoutMs = 130000, { signal = null } = {}) {
  if (signal?.aborted) throw new Error('Request aborted.');
  let transport;
  const retryDeadline = Date.now() + 40000;
  while (true) {
    if (signal?.aborted) throw new Error('Request aborted.');
    try {
      transport = await connectDirectDevice(saved, device, privateKey);
      break;
    } catch (cause) {
      if (signal?.aborted) throw new Error('Request aborted.');
      const msg = cause instanceof Error ? cause.message : String(cause);
      if (/MCP отключён политикой лицензии|MCP is disabled by license policy/i.test(msg) && Date.now() + 4000 < retryDeadline) {
        await delay(4000);
        continue;
      }
      throw cause;
    }
  }
  const onAbort = () => {
    try { transport?.close(); } catch {}
  };
  signal?.addEventListener?.('abort', onAbort, { once: true });
  try {
    if (signal?.aborted) throw new Error('Request aborted.');
    const messageId = crypto.randomBytes(4).readUInt32BE(0) & 0x7fffffff;
    await transport.sendFrame(PKT_MCP_REQUEST, messageId, Buffer.from(JSON.stringify(envelope), 'utf8'), timeoutMs);
    const response = await transport.receiveFrame(PKT_MCP_RESPONSE, timeoutMs);
    if (signal?.aborted) throw new Error('Request aborted.');
    if (!response || response.messageId !== messageId) throw new Error('MCP direct session closed before the result arrived.');
    return JSON.parse(response.data.toString('utf8'));
  } finally {
    signal?.removeEventListener?.('abort', onAbort);
    await transport.sendPacket(buildDatagram(PKT_BYE, 0, 0, 1)).catch(() => {});
    transport.close();
  }
}
