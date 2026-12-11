#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { executeDirect } from './c-remote-p2p.mjs';

const VERSION = '3.1.31';
const UPDATE_FILES = ['README.txt', 'mcp-proxy/c-remote-mcp.mjs', 'mcp-proxy/c-remote-p2p.mjs', 'package.json'];
const baseDir = process.env.C_REMOTE_MCP_HOME || path.join(os.homedir(), '.c-remote');
const privateKeyPath = path.join(baseDir, 'agent-private.pem');
const publicKeyPath = path.join(baseDir, 'agent-public.pem');
const configPath = path.join(baseDir, 'mcp-proxy.json');
const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function option(name, fallback = '') {
  const index = process.argv.indexOf(name);
  return index >= 0 ? process.argv[index + 1] || fallback : fallback;
}
function readJson(file, fallback = {}) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, '')); } catch { return fallback; }
}
function writePrivate(file, content) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  fs.writeFileSync(file, content, { mode: 0o600 });
  try { fs.chmodSync(file, 0o600); } catch { /* Windows ACL is handled by the user profile. */ }
}
function normalizedServer(value) {
  const server = new URL(value.replace(/\/+$/, ''));
  if (server.protocol !== 'https:' && !['localhost', '127.0.0.1'].includes(server.hostname)) throw new Error('Use HTTPS, except for a local test server.');
  return server.toString().replace(/\/+$/, '');
}
function newerVersion(candidate, current) {
  const parse = (value) => /^(\d+)\.(\d+)\.(\d+)$/.exec(String(value || ''))?.slice(1).map(Number);
  const next = parse(candidate), installed = parse(current);
  if (!next || !installed) return false;
  for (let index = 0; index < 3; index++) {
    if (next[index] !== installed[index]) return next[index] > installed[index];
  }
  return false;
}
async function updatePayload(serverUrl, descriptor) {
  if (!UPDATE_FILES.includes(descriptor?.path) || descriptor?.url !== `/downloads/mcp/${descriptor.path}`) throw new Error('MCP update manifest contains an unexpected file path.');
  const response = await fetch(serverUrl + descriptor.url, { redirect: 'error', signal: AbortSignal.timeout(10_000) });
  if (!response.ok) throw new Error(`MCP update download returned HTTP ${response.status}.`);
  const content = Buffer.from(await response.arrayBuffer());
  if (content.length > 2 * 1024 * 1024 || content.length !== descriptor.size || sha256(content) !== descriptor.sha256) throw new Error(`MCP update integrity check failed for ${descriptor.path}.`);
  return content;
}
async function maybeSelfUpdate(command) {
  if (!['setup', 'init', 'run', 'doctor'].includes(command) || process.env.C_REMOTE_MCP_DISABLE_UPDATE === '1' || process.env.C_REMOTE_MCP_UPDATED === '1') return null;
  const saved = readJson(configPath);
  const configured = option('--server', saved.serverUrl || '');
  if (!configured) return null;
  const serverUrl = normalizedServer(configured);
  const cachePath = path.join(baseDir, 'mcp-update-check.json');
  const cache = readJson(cachePath);
  if (cache.server === serverUrl && cache.version === VERSION && Date.now() - Number(cache.checkedAt || 0) < 6 * 60 * 60_000) return null;
  const manifest = await requestJson(serverUrl, '/downloads/c-remote-mcp.json', { timeout: 5000 });
  if (manifest?.product !== 'c-remote-local-mcp' || !Array.isArray(manifest.files) || manifest.files.length !== UPDATE_FILES.length) throw new Error('Invalid MCP update manifest.');
  if (!newerVersion(manifest.version, VERSION)) {
    writePrivate(cachePath, JSON.stringify({ server: serverUrl, version: VERSION, checkedAt: Date.now() }));
    return null;
  }
  const paths = manifest.files.map((item) => item?.path).sort();
  if (JSON.stringify(paths) !== JSON.stringify([...UPDATE_FILES].sort())) throw new Error('MCP update manifest does not contain the exact payload set.');
  const payloads = new Map();
  for (const descriptor of manifest.files) payloads.set(descriptor.path, await updatePayload(serverUrl, descriptor));
  const installDir = path.resolve(path.dirname(process.argv[1]), '..');
  const staging = path.join(installDir, `.c-remote-update-${process.pid}-${crypto.randomBytes(5).toString('hex')}`);
  const previous = new Map(), applied = [];
  try {
    for (const name of UPDATE_FILES) {
      const destination = path.join(staging, name);
      fs.mkdirSync(path.dirname(destination), { recursive: true });
      fs.writeFileSync(destination, payloads.get(name));
    }
    for (const name of UPDATE_FILES) {
      const destination = path.join(installDir, name);
      if (!fs.existsSync(destination)) throw new Error(`MCP installation is incomplete: ${name}`);
      previous.set(name, fs.readFileSync(destination));
    }
    // package.json is the commit marker and is deliberately replaced last.
    for (const name of UPDATE_FILES) {
      const destination = path.join(installDir, name);
      fs.copyFileSync(path.join(staging, name), destination);
      applied.push(name);
    }
  } catch (cause) {
    for (const name of applied.reverse()) {
      try { fs.writeFileSync(path.join(installDir, name), previous.get(name)); } catch { /* Preserve the original failure. */ }
    }
    throw cause;
  } finally {
    fs.rmSync(staging, { recursive: true, force: true });
  }
  console.error(`c-remote MCP updated from ${VERSION} to ${manifest.version}; restarting the requested command.`);
  const exitCode = await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [process.argv[1], ...process.argv.slice(2)], {
      env: { ...process.env, C_REMOTE_MCP_UPDATED: '1' }, stdio: 'inherit', windowsHide: false,
    });
    child.once('error', reject);
    child.once('close', (code, signal) => resolve(signal ? 1 : code ?? 1));
  });
  return exitCode;
}
const AGENT_INSTRUCTIONS = `You are the administrator of the computers available through c-remote. Work autonomously until the requested result is verified.
1. For a computer name such as "2monit", call list_devices and match name case-insensitively. Every tool's deviceId accepts the exact computer name, 9-digit peer ID, or UUID. Never ask the user to copy a UUID.
2. Use system_snapshot to identify the OS and current state. Use terminal_execute for installation, removal, files, networking, cleanup, Defender/package-manager operations and diagnostics. Terminal is faster and more reliable than GUI automation.
3. Every changing terminal command requires confirmed=true. Check exitCode, output and timeout. Then run a separate read-only command or system_snapshot to prove the file, package, service, network or Defender state actually changed. Never report success merely because a command was sent.
4. For a long scan, update, installation or cleanup, call terminal_execute with wait=false and a suitable timeoutSeconds. Save the returned jobId, poll terminal_status until done, then verify the outcome. Use terminal_stop only when the user requested cancellation or the operation must be stopped for safety.
5. Before network, security or destructive changes, capture current state and preserve a practical rollback. Never delete broad directories, disable protection or change routes blindly. Remove only identified junk and report exactly what was changed.
6. Use screengraph_snapshot and stable elementIds for GUI-only actions, never guessed coordinates. Use desktop_screenshot for visual verification. After a GUI action, take a new snapshot or screenshot.
7. After a timeout or disconnect, first determine whether the operation already completed. Do not blindly repeat irreversible actions. If access is denied, report the exact local permission or pairing state that is missing.`;
function ensureKeys() {
  fs.mkdirSync(baseDir, { recursive: true, mode: 0o700 });
  if (!fs.existsSync(privateKeyPath)) {
    const pair = crypto.generateKeyPairSync('rsa', { modulusLength: 3072, publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
    writePrivate(privateKeyPath, pair.privateKey);
    writePrivate(publicKeyPath, pair.publicKey);
  }
}
function config() {
  const saved = readJson(configPath);
  if (!saved.serverUrl || !saved.enrollmentId || !saved.token) throw new Error('Run setup --server URL first.');
  if (!fs.existsSync(privateKeyPath) || !fs.existsSync(publicKeyPath)) throw new Error('Run setup first: the local agent key pair is missing.');
  return saved;
}
function publicKey(value) {
  if (value.includes('BEGIN PUBLIC KEY')) return crypto.createPublicKey(value);
  const modulus = value.match(/<Modulus>([^<]+)<\/Modulus>/)?.[1];
  const exponent = value.match(/<Exponent>([^<]+)<\/Exponent>/)?.[1];
  if (!modulus || !exponent) throw new Error('Unsupported device public key format.');
  return crypto.createPublicKey({ key: { kty: 'RSA', n: Buffer.from(modulus, 'base64').toString('base64url'), e: Buffer.from(exponent, 'base64').toString('base64url') }, format: 'jwk' });
}
function sha256(value) { return crypto.createHash('sha256').update(value).digest('hex'); }
function hmac(key, iv, ciphertext) {
  return crypto.createHmac('sha256', key).update(Buffer.concat([iv, ciphertext])).digest('base64');
}
function fixedTimeEqual(a, b) {
  const left = Buffer.from(a, 'base64');
  const right = Buffer.from(b, 'base64');
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}
function encryptPayload(plain, recipient, responseKey = '') {
  const key = crypto.randomBytes(64);
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv('aes-256-cbc', key.subarray(0, 32), iv);
  const ciphertext = Buffer.concat([cipher.update(plain), cipher.final()]);
  return {
    key,
    fields: {
      wrappedKey: crypto.publicEncrypt({ key: recipient, oaepHash: 'sha256' }, key).toString('base64'),
      iv: iv.toString('base64'),
      ciphertext: ciphertext.toString('base64'),
      hmac: hmac(key.subarray(32), iv, ciphertext),
      responseKey,
    },
  };
}
function requestSigningText(envelope) {
  return [envelope.v, envelope.requestId, envelope.keyId, envelope.deviceId, envelope.type, envelope.createdAt,
    sha256(envelope.responseKey), envelope.wrappedKey, envelope.iv, envelope.ciphertext, envelope.hmac].join('\n');
}
function responseSigningText(envelope) {
  return [envelope.v, envelope.requestId, envelope.deviceId, envelope.wrappedKey, envelope.iv,
    envelope.ciphertext, envelope.hmac, envelope.failed ? 'failed' : 'ok'].join('\n');
}

export function createCommandEnvelope({ requestId = crypto.randomUUID(), keyId, deviceId, type, payload, devicePublicKey, responseKey, privateKey, createdAt = new Date().toISOString() }) {
  const encrypted = encryptPayload(Buffer.from(JSON.stringify(payload), 'utf8'), publicKey(devicePublicKey), responseKey);
  const envelope = { v: '1', requestId, keyId, deviceId, type, createdAt, ...encrypted.fields, signature: '' };
  envelope.signature = crypto.sign('sha256', Buffer.from(requestSigningText(envelope), 'utf8'), privateKey).toString('base64');
  return { envelope, key: encrypted.key };
}

export function openResultEnvelope({ envelope, key, privateKey, devicePublicKey }) {
  if (!crypto.verify('sha256', Buffer.from(responseSigningText(envelope), 'utf8'), publicKey(devicePublicKey), Buffer.from(envelope.signature, 'base64'))) {
    throw new Error('Device result signature verification failed.');
  }
  const iv = Buffer.from(envelope.iv, 'base64');
  const ciphertext = Buffer.from(envelope.ciphertext, 'base64');
  const unwrapped = crypto.privateDecrypt({ key: privateKey, oaepHash: 'sha256' }, Buffer.from(envelope.wrappedKey, 'base64'));
  if (unwrapped.length !== 64 || !fixedTimeEqual(unwrapped.subarray(0, 64), key)) throw new Error('Unexpected result key.');
  if (!fixedTimeEqual(hmac(unwrapped.subarray(32), iv, ciphertext), envelope.hmac)) throw new Error('Result authentication failed.');
  const decipher = crypto.createDecipheriv('aes-256-cbc', unwrapped.subarray(0, 32), iv);
  const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return JSON.parse(plain.toString('utf8'));
}

async function requestJson(serverUrl, route, options = {}, token = '') {
  const { timeout = 35_000, ...fetchOptions } = options;
  const response = await fetch(serverUrl.replace(/\/+$/, '') + route, {
    ...fetchOptions,
    headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(fetchOptions.body ? { 'Content-Type': 'application/json' } : {}), ...fetchOptions.headers },
    signal: AbortSignal.timeout(Number(timeout)),
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body?.error?.message || `c-remote server returned HTTP ${response.status}.`);
  return body;
}
async function api(saved, route, options = {}) {
  return requestJson(saved.serverUrl, route, options, saved.token);
}
async function deviceList(saved) {
  return (await api(saved, '/api/mcp/devices')).devices || [];
}

export async function resolveDevice(saved, reference) {
  const devices = await deviceList(saved);
  const needle = String(reference || '').trim();
  if (!needle && devices.length === 1) return devices[0];
  const normalized = needle.toLocaleLowerCase();
  const digits = needle.replace(/\s/g, '');
  let matches = devices.filter((item) => [item.id, item.peerId, item.name].some((value) => String(value || '').toLocaleLowerCase() === normalized)
    || (digits && String(item.peerId || '') === digits));
  if (!matches.length && needle.length >= 3) matches = devices.filter((item) => String(item.name || '').toLocaleLowerCase().includes(normalized));
  if (matches.length === 1) return matches[0];
  if (matches.length > 1) throw new Error(`Several computers match "${needle}": ${matches.map((item) => `${item.name} (${item.peerId})`).join(', ')}. Use the 9-digit ID from list_devices.`);
  throw new Error(`Computer "${needle || '(not specified)'}" is outside this enrollment. Call list_devices and use its exact name or 9-digit ID.`);
}

async function callDevice(saved, privateKey, responseKey, type, deviceReference, payload, timeoutMs = 55_000) {
  const device = await resolveDevice(saved, deviceReference);
  if (!device.locallyApproved) throw new Error(`Computer "${device.name}" has not completed its direct PIN-authenticated MCP pairing yet. Wait for setup to finish, then run list_devices again.`);
  if (!device.publicKey) throw new Error('The device has no E2EE public key. Upgrade and reactivate its native agent.');
  const requestId = crypto.randomUUID();
  const { envelope, key } = createCommandEnvelope({ requestId, keyId: saved.enrollmentId, deviceId: device.id, type, payload, devicePublicKey: device.publicKey, responseKey, privateKey });
  const resultEnvelope = await executeDirect(saved, device, privateKey, envelope, timeoutMs);
  const result = openResultEnvelope({ envelope: resultEnvelope, key, privateKey, devicePublicKey: device.publicKey });
  if (result?.error) throw new Error(String(result.error));
  return result;
}

function text(value, isError = false) { return { content: [{ type: 'text', text: typeof value === 'string' ? value : JSON.stringify(value, null, 2) }], isError }; }
async function guarded(callback) {
  try { return await callback(); } catch (cause) { return text(cause instanceof Error ? cause.message : String(cause), true); }
}

function loadRuntimeCredentials() {
  const saved = config();
  const privateKey = crypto.createPrivateKey(fs.readFileSync(privateKeyPath, 'utf8'));
  const responseKey = fs.readFileSync(publicKeyPath, 'utf8');
  return { saved, privateKey, responseKey };
}

async function run() {
  const server = new McpServer({ name: 'c-remote-screengraph', version: VERSION }, { instructions: AGENT_INSTRUCTIONS });
  const deviceId = z.string().min(1).max(160).describe('Exact computer name, 9-digit peer ID, or UUID from list_devices. Names are resolved locally; do not ask the user for a UUID.');
  server.registerTool('list_devices', {
    title: 'List c-remote devices', description: 'List computers available to this enrollment, including name, 9-digit peer ID, online and local-approval state. Call this first when the user gives a computer name.',
    inputSchema: {}, annotations: { readOnlyHint: true },
  }, () => guarded(async () => {
    const { saved } = loadRuntimeCredentials();
    return text({ devices: await deviceList(saved) });
  }));
  for (const [name, type, title, description] of [
    ['screengraph_snapshot', 'screengraph.snapshot', 'Read semantic ScreenGraph', 'Read windows, controls, roles, names, states and stable elementIds instead of guessing pixel coordinates.'],
    ['system_snapshot', 'system.snapshot', 'Read SystemGraph', 'Read OS, services, processes, CPU, memory, disks and network, including headless servers. Use before and after administration.'],
  ]) {
    server.registerTool(name, { title, description, inputSchema: { deviceId }, annotations: { readOnlyHint: true } },
      ({ deviceId: id }) => guarded(async () => {
        const { saved, privateKey, responseKey } = loadRuntimeCredentials();
        return text(await callDevice(saved, privateKey, responseKey, type, id, {}));
      }));
  }
  server.registerTool('desktop_screenshot', {
    title: 'Capture desktop', description: 'Capture a lossless PNG screenshot through the encrypted native-agent channel. Use for visual verification.',
    inputSchema: { deviceId }, annotations: { readOnlyHint: true },
  }, ({ deviceId: id }) => guarded(async () => {
    const { saved, privateKey, responseKey } = loadRuntimeCredentials();
    const value = await callDevice(saved, privateKey, responseKey, 'screen.capture', id, {});
    if (!value?.data) return text('The agent returned no screenshot.', true);
    return { content: [{ type: 'image', data: value.data, mimeType: value.mime || 'image/png' }] };
  }));
  server.registerTool('screengraph_action', {
    title: 'Invoke a ScreenGraph element', description: 'Click, type or send a key to a semantic elementId. Re-read ScreenGraph after the action to verify the result.',
    inputSchema: { deviceId, elementId: z.string().min(1).max(500), action: z.enum(['click', 'double_click', 'type', 'key']), text: z.string().max(10000).optional(), key: z.string().max(80).optional() },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false },
  }, (args) => guarded(async () => {
    const { saved, privateKey, responseKey } = loadRuntimeCredentials();
    const { deviceId: id, ...payload } = args;
    return text(await callDevice(saved, privateKey, responseKey, 'screengraph.action', id, payload));
  }));
  server.registerTool('terminal_execute', {
    title: 'Execute or start a remote terminal command',
    description: 'Run cmd.exe or shell and return real output. Use for installs, removal, networking, cleanup, scans and diagnostics. Set wait=false for long tasks; retain jobId and poll terminal_status. timeoutSeconds is 10..3600. On Windows prefer direct commands; for complex PowerShell use powershell -NoProfile -EncodedCommand with UTF-16LE base64.',
    inputSchema: { deviceId, command: z.string().min(1).max(16384), confirmed: z.literal(true), wait: z.boolean().optional().default(true), timeoutSeconds: z.number().int().min(10).max(3600).optional().default(600) },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false },
  }, (args) => guarded(async () => {
    const { saved, privateKey, responseKey } = loadRuntimeCredentials();
    const { deviceId: id, timeoutSeconds, ...rest } = args;
    const payload = { ...rest, timeoutSeconds };
    const wait = payload.wait !== false;
    return text(await callDevice(saved, privateKey, responseKey, 'system.shell', id, payload, wait ? timeoutSeconds * 1000 + 30_000 : 55_000));
  }));
  server.registerTool('terminal_status', {
    title: 'Read remote terminal job status', description: 'Read running/done state, exitCode, timeout and output for a jobId returned by terminal_execute with wait=false. Poll until done, then verify the resulting system state.',
    inputSchema: { deviceId, jobId: z.string().uuid() }, annotations: { readOnlyHint: true },
  }, (args) => guarded(async () => {
    const { saved, privateKey, responseKey } = loadRuntimeCredentials();
    const { deviceId: id, ...payload } = args;
    return text(await callDevice(saved, privateKey, responseKey, 'system.shell.status', id, payload));
  }));
  server.registerTool('terminal_stop', {
    title: 'Stop a remote terminal job', description: 'Stop a background terminal job and its child processes. Requires confirmed=true. Use only when cancellation is intended.',
    inputSchema: { deviceId, jobId: z.string().uuid(), confirmed: z.literal(true) }, annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true },
  }, (args) => guarded(async () => {
    const { saved, privateKey, responseKey } = loadRuntimeCredentials();
    const { deviceId: id, ...payload } = args;
    return text(await callDevice(saved, privateKey, responseKey, 'system.shell.stop', id, payload));
  }));
  server.registerTool('service_action', {
    title: 'Change a system service', description: 'Start, stop or restart a named service. Requires confirmed=true. Verify the resulting state with system_snapshot.',
    inputSchema: { deviceId, service: z.string().regex(/^[a-zA-Z0-9_.@-]{1,100}$/), action: z.enum(['start', 'stop', 'restart']), confirmed: z.literal(true) },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false },
  }, (args) => guarded(async () => {
    const { saved, privateKey, responseKey } = loadRuntimeCredentials();
    const { deviceId: id, ...payload } = args;
    return text(await callDevice(saved, privateKey, responseKey, 'system.service', id, payload));
  }));
  await server.connect(new StdioServerTransport());
  console.error('c-remote local signed MCP proxy ready. Plaintext never leaves this process for the c-remote server.');
}

function init() {
  ensureKeys();
  const serverUrl = option('--server');
  if (serverUrl) {
    const saved = readJson(configPath);
    writePrivate(configPath, JSON.stringify({ ...saved, serverUrl: normalizedServer(serverUrl) }, null, 2));
  }
  console.log(fs.readFileSync(publicKeyPath, 'utf8'));
  console.log(`Public key: ${publicKeyPath}`);
}
function configure() {
  const current = readJson(configPath);
  const next = {
    ...current,
    serverUrl: option('--server', current.serverUrl || '').replace(/\/+$/, ''),
    enrollmentId: option('--enrollment', current.enrollmentId || ''),
    token: option('--token', current.token || ''),
  };
  if (!next.serverUrl || !next.enrollmentId || !next.token) throw new Error('All --server, --enrollment and --token values are required.');
  writePrivate(configPath, JSON.stringify(next, null, 2));
  console.log('Local MCP proxy configured. Token and private key were not printed.');
}
function pairing() {
  const enrollmentId = option('--enrollment', readJson(configPath).enrollmentId || '');
  if (!enrollmentId) throw new Error('Use --enrollment ID.');
  const allowControl = process.argv.includes('--allow-control');
  const content = JSON.stringify({ format: 'c-remote-mcp-pairing-v1', keyId: enrollmentId, publicKey: fs.readFileSync(publicKeyPath, 'utf8'), allowControl }, null, 2);
  const output = option('--output');
  if (output) { writePrivate(path.resolve(output), content); console.log(`Pairing file written: ${path.resolve(output)}`); }
  else console.log(content);
}

export function resolveNodeExecutable({ execPath = process.execPath, platform = process.platform, env = process.env, fileExists = fs.existsSync } = {}) {
  const executableName = path.basename(execPath).toLowerCase();
  if (['node', 'node.exe', 'nodejs', 'nodejs.exe'].includes(executableName)) return execPath;
  const pathApi = platform === 'win32' ? path.win32 : path.posix;
  const binary = platform === 'win32' ? 'node.exe' : 'node';
  const candidates = [];
  if (env.C_REMOTE_MCP_NODE) candidates.push(env.C_REMOTE_MCP_NODE);
  for (const directory of String(env.PATH || '').split(platform === 'win32' ? ';' : ':')) {
    if (directory) candidates.push(pathApi.join(directory, binary));
  }
  if (platform === 'win32') {
    const systemDrive = env.SystemDrive || 'C:';
    const roots = [env.ProgramFiles, env['ProgramFiles(x86)'],
      `${systemDrive}\\Program Files`, `${systemDrive}\\Program Files (x86)`];
    for (const root of [...new Set(roots.filter(Boolean))]) candidates.push(pathApi.join(root, 'nodejs', binary));
    if (env.LOCALAPPDATA) candidates.push(pathApi.join(env.LOCALAPPDATA, 'Programs', 'nodejs', binary));
  } else candidates.push('/usr/local/bin/node', '/usr/bin/node', '/opt/homebrew/bin/node');
  return candidates.find((candidate) => fileExists(candidate)) || execPath;
}
export function mcpClientConfiguration(scriptPath = path.resolve(process.argv[1])) {
  const entry = { command: resolveNodeExecutable(), args: [scriptPath, 'run'] };
  if (path.resolve(entry.command) === path.resolve(process.execPath)
    && !['node', 'node.exe', 'nodejs', 'nodejs.exe'].includes(path.basename(entry.command).toLowerCase())
    && process.versions.electron) entry.env = { ELECTRON_RUN_AS_NODE: '1' };
  return entry;
}
function mergeClientConfig(file, entry) {
  const current = readJson(file);
  const next = { ...current, mcpServers: { ...(current.mcpServers || {}), 'c-remote': entry } };
  fs.mkdirSync(path.dirname(file), { recursive: true });
  if (fs.existsSync(file)) {
    try { fs.copyFileSync(file, `${file}.c-remote-backup`, fs.constants.COPYFILE_EXCL); } catch { /* Keep the first backup. */ }
  }
  fs.writeFileSync(file, `${JSON.stringify(next, null, 2)}\n`, { mode: 0o600 });
}
function commandExists(command, spawnProcess = spawnSync) {
  const result = spawnProcess(command, ['--version'], { encoding: 'utf8', timeout: 20_000, windowsHide: true });
  return !result.error && result.status === 0;
}
function runClientCommand(command, args, spawnProcess = spawnSync) {
  const result = spawnProcess(command, args, { encoding: 'utf8', timeout: 30_000, windowsHide: true, maxBuffer: 1024 * 1024 });
  if (result.error || result.status !== 0) throw new Error(String(result.stderr || result.error?.message || 'command failed').slice(0, 500));
}
export function cliCommandCandidates(command, platform = process.platform) {
  if (platform !== 'win32') return [command];
  // npm/Python installers commonly provide .cmd, while native and packaged
  // installations provide .exe. Some corporate wrappers still use .bat.
  return [`${command}.cmd`, `${command}.exe`, `${command}.bat`, command];
}
export function configureCli(name, command, addArgs, removeArgs, { platform = process.platform, spawnProcess = spawnSync } = {}) {
  const executable = cliCommandCandidates(command, platform).find((candidate) => commandExists(candidate, spawnProcess));
  if (!executable) return `${name}: CLI not found; use the saved universal JSON.`;
  const entry = mcpClientConfiguration();
  const args = [...addArgs, entry.command, ...entry.args];
  try { runClientCommand(executable, args, spawnProcess); }
  catch {
    runClientCommand(executable, removeArgs, spawnProcess);
    runClientCommand(executable, args, spawnProcess);
  }
  return `${name}: configured for the current user using ${executable}.`;
}
export function configureDetectedClients() {
  const entry = mcpClientConfiguration();
  const results = [];
  const antigravity = path.join(os.homedir(), '.gemini', 'config', 'mcp_config.json');
  if (fs.existsSync(antigravity) || fs.existsSync(path.dirname(path.dirname(antigravity)))) {
    mergeClientConfig(antigravity, entry);
    results.push(`Antigravity: ${antigravity}`);
  } else results.push('Antigravity: not detected; universal JSON saved.');
  results.push(configureCli('Claude Code', 'claude', ['mcp', 'add', '--scope', 'user', 'c-remote', '--'], ['mcp', 'remove', 'c-remote', '--scope', 'user']));
  results.push(configureCli('Codex', 'codex', ['mcp', 'add', 'c-remote', '--'], ['mcp', 'remove', 'c-remote']));
  return results;
}
function openBrowser(url) {
  if (process.argv.includes('--no-browser')) return;
  const [command, args] = process.platform === 'win32' ? ['rundll32.exe', ['url.dll,FileProtocolHandler', url]]
    : process.platform === 'darwin' ? ['open', [url]] : ['xdg-open', [url]];
  try { spawn(command, args, { detached: true, stdio: 'ignore', windowsHide: true }).unref(); } catch { /* The URL is printed below. */ }
}
async function waitForGrant(serverUrl, id, code) {
  const deadline = Date.now() + 15 * 60_000;
  while (Date.now() < deadline) {
    const state = await requestJson(serverUrl, `/api/mcp/setup/${id}?code=${encodeURIComponent(code)}`);
    if (state.enrollmentId && state.token) return state;
    await delay(2000);
  }
  throw new Error('Setup expired while waiting for account confirmation. Run setup again.');
}
async function waitForApprovals(serverUrl, id, code) {
  const deadline = Date.now() + 15 * 60_000;
  while (Date.now() < deadline) {
    const state = await requestJson(serverUrl, `/api/mcp/setup/${id}?code=${encodeURIComponent(code)}`);
    const pairings = state.pairings || [];
    if (pairings.length && pairings.every((item) => item.status !== 'pending')) {
      for (const item of pairings) console.log(`${item.deviceName}: ${item.status}`);
      if (pairings.some((item) => item.status !== 'approved')) throw new Error('At least one computer did not approve this agent. Check the list above.');
      return;
    }
    await delay(2000);
  }
  throw new Error(`Automatic authorization is still pending. Start the account computers and update c-remote to ${VERSION}, then run doctor. No pairing.json is required.`);
}
function localSetupDirectories() {
  if (process.env.C_REMOTE_MCP_TEST_SINGLE_HOME === '1') return [baseDir];
  return [...new Set([baseDir, path.join(os.homedir(), '.c-remote'), ...(process.platform === 'win32' ? ['C:\\c-remote-mcp'] : [])].map((item) => path.resolve(item)))];
}
async function tryLocalSetup(serverUrl) {
  if (process.argv.includes('--no-local')) return null;
  const id = crypto.randomUUID(), code = crypto.randomBytes(32).toString('base64url');
  const directories = localSetupDirectories();
  const requestPaths = directories.map((directory) => path.join(directory, 'local-setup-request.json'));
  const responsePaths = directories.map((directory) => path.join(directory, 'local-setup-response.json'));
  for (const responsePath of responsePaths) fs.rmSync(responsePath, { force: true });
  const request = { format: 'c-remote-local-agent-setup-v1', id, code, createdAt: new Date().toISOString(), name: option('--name', `MCP @ ${os.hostname()}`), publicKey: fs.readFileSync(publicKeyPath, 'utf8') };
  let written = false;
  for (const requestPath of requestPaths) {
    try {
      const temporary = `${requestPath}.tmp`;
      writePrivate(temporary, JSON.stringify(request));
      fs.rmSync(requestPath, { force: true });
      fs.renameSync(temporary, requestPath);
      written = true;
    } catch { /* Another shared location can still reach the desktop app. */ }
  }
  if (!written) throw new Error('Cannot write the local c-remote setup request.');
  console.log('Waiting for the open c-remote app. Setup is automatic: no website, key copying, configure or pairing.json.');
  const deadline = Date.now() + Number(option('--local-timeout', '15000'));
  while (Date.now() < deadline) {
    for (let index = 0; index < responsePaths.length; index++) {
      const response = readJson(responsePaths[index], null);
      if (response?.id !== id) continue;
      for (const file of [...requestPaths, ...responsePaths]) fs.rmSync(file, { force: true });
      if (response.error) throw new Error(response.error);
      if (!response.enrollmentId || !response.token || normalizedServer(response.server || '') !== serverUrl) throw new Error('The local c-remote app returned an invalid or different-region enrollment.');
      return { started: { id, code }, grant: response };
    }
    await delay(250);
  }
  for (const requestPath of requestPaths) fs.rmSync(requestPath, { force: true });
  return null;
}
async function setup() {
  ensureKeys();
  const current = readJson(configPath);
  const serverUrl = normalizedServer(option('--server', current.serverUrl || ''));
  if (!serverUrl) throw new Error('Use setup --server https://c-remote.ru (or your regional portal).');
  let started, grant;
  const local = await tryLocalSetup(serverUrl);
  if (local) {
    ({ started, grant } = local);
    console.log('The activated desktop app issued access for all licensed computers in its account.');
  } else {
    if (!process.argv.includes('--browser-fallback')) {
      throw new Error(`The activated c-remote desktop app did not respond. Open or update it to ${VERSION} on this computer, then rerun the same command. The browser is not required.`);
    }
    started = await requestJson(serverUrl, '/api/mcp/setup', {
      method: 'POST', body: JSON.stringify({ publicKey: fs.readFileSync(publicKeyPath, 'utf8') }),
    });
    const browserUrl = `${serverUrl}/?mcpSetup=${encodeURIComponent(started.id)}#account`;
    console.log(`Emergency browser setup requested explicitly:\n${browserUrl}`);
    openBrowser(browserUrl);
    grant = await waitForGrant(serverUrl, started.id, started.code);
  }
  writePrivate(configPath, JSON.stringify({ ...current, serverUrl, enrollmentId: grant.enrollmentId, token: grant.token }, null, 2));
  console.log('Credentials saved locally. Token and private key were not printed.');
  const universalPath = path.join(baseDir, 'mcp-client.json');
  writePrivate(universalPath, `${JSON.stringify({ mcpServers: { 'c-remote': mcpClientConfiguration() } }, null, 2)}\n`);
  if (!process.argv.includes('--no-clients')) for (const result of configureDetectedClients()) console.log(result);
  console.log(`Universal MCP configuration: ${universalPath}`);
  if (!process.argv.includes('--no-wait')) {
    console.log('The desktop app is distributing encrypted agent authorization to the account computers automatically.');
    await waitForApprovals(serverUrl, started.id, started.code);
  }
  await doctor();
  console.log('Setup complete. Restart the AI application and ask: "List my c-remote computers".');
}
async function doctor() {
  const saved = config();
  const devices = await deviceList(saved);
  console.log(JSON.stringify({ server: saved.serverUrl, enrollmentId: saved.enrollmentId, devices: devices.map(({ publicKey: _publicKey, ...device }) => device) }, null, 2));
}
async function main() {
  const command = process.argv[2] || 'run';
  try {
    const updatedExit = await maybeSelfUpdate(command);
    if (updatedExit !== null) { process.exitCode = updatedExit; return; }
  } catch (cause) {
    console.error(`MCP auto-update skipped: ${cause instanceof Error ? cause.message : String(cause)}`);
  }
  if (command === 'init' || command === 'setup') return setup();
  if (command === 'configure') return configure();
  if (command === 'pairing') return pairing();
  if (command === 'doctor') return doctor();
  if (command === 'run') return run();
  throw new Error('Commands: setup, init (automatic setup), configure, pairing, doctor, run.');
}

const invoked = process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;
if (invoked) main().catch((cause) => { console.error(cause instanceof Error ? cause.message : String(cause)); process.exitCode = 1; });
