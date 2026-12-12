const { createHash, createHmac, timingSafeEqual } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const MAX_BYTES = 10 * 1024 * 1024;
const MAX_ENTRIES = 512;
const MAX_DEPTH = 16;
const capabilityName = /^[a-z][a-z0-9_-]*:[a-z][a-z0-9_-]*(?![\s\S])/;
const extensionId = /^[A-Za-z0-9._-]{1,128}(?![\s\S])/;
const digestPattern = /^sha256:[a-f0-9]{64}(?![\s\S])/;

function requireCondition(condition) {
  if (!condition) throw new Error('Invalid inspection input');
}

function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function sha256(content) {
  return createHash('sha256').update(content).digest('hex');
}

function readFile(filename, limit = MAX_BYTES) {
  requireCondition(fs.lstatSync(filename).isFile());
  const fd = fs.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    const stat = fs.fstatSync(fd);
    requireCondition(stat.isFile() && stat.size <= limit);
    const buffer = Buffer.alloc(stat.size + 1);
    let length = 0;
    while (length < buffer.length) {
      const size = fs.readSync(fd, buffer, length, buffer.length - length, null);
      if (size === 0) break;
      length += size;
    }
    requireCondition(length === stat.size);
    return buffer.subarray(0, length);
  } finally {
    fs.closeSync(fd);
  }
}

function parseJson(content) {
  return JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(content));
}

function readCapabilities(values) {
  requireCondition(Array.isArray(values));
  for (const value of values) {
    requireCondition(typeof value === 'string' && value.length <= 128 && capabilityName.test(value));
  }
  const sorted = [...new Set(values)].sort();
  requireCondition(sorted.length === values.length);
  return sorted;
}

function manifestCapabilities(content) {
  const manifest = parseJson(content);
  requireCondition(isRecord(manifest) && Object.hasOwn(manifest, 'capabilities'));
  return readCapabilities(manifest.capabilities);
}

function scanSkill(root) {
  const files = new Map();
  let entryCount = 0;
  let remaining = MAX_BYTES;
  let capabilities = [];

  function visit(relative, depth) {
    requireCondition(depth <= MAX_DEPTH);
    const directory = fs.opendirSync(path.join(root, relative));
    try {
      for (let entry = directory.readSync(); entry !== null; entry = directory.readSync()) {
        entryCount += 1;
        requireCondition(entryCount <= MAX_ENTRIES && !entry.name.includes('\uFFFD'));
        const key = relative ? `${relative}/${entry.name}` : entry.name;
        if (entry.isDirectory()) {
          visit(key, depth + 1);
          continue;
        }
        requireCondition(entry.isFile());
        const content = readFile(path.join(root, key), remaining);
        remaining -= content.length;
        files.set(key, sha256(content));
        if (key === 'blackwall.json') capabilities = manifestCapabilities(content);
      }
    } finally {
      directory.closeSync();
    }
  }

  visit('', 0);
  requireCondition(files.has('SKILL.md'));
  return { files, capabilities };
}

function scanMcp(target, manifestPath) {
  const content = readFile(target);
  const config = parseJson(content);
  requireCondition(isRecord(config) && Object.hasOwn(config, 'mcpServers') !== Object.hasOwn(config, 'servers'));
  const servers = config.mcpServers ?? config.servers;
  requireCondition(isRecord(servers) && Object.keys(servers).length > 0);
  const capabilities = new Set();
  for (const server of Object.values(servers)) {
    requireCondition(isRecord(server) && Object.hasOwn(server, 'command') !== Object.hasOwn(server, 'url'));
    if (Object.hasOwn(server, 'command')) {
      requireCondition(typeof server.command === 'string' && server.command.trim().length > 0);
      capabilities.add('process:execute');
    } else {
      requireCondition(typeof server.url === 'string' && /^https?:\/\/[^/\s?#]+/i.test(server.url));
      capabilities.add('network:connect');
    }
  }
  const files = new Map([['mcp.json', sha256(content)]]);
  if (manifestPath !== undefined) {
    const manifest = readFile(manifestPath, MAX_BYTES - content.length);
    files.set('blackwall.json', sha256(manifest));
    for (const capability of manifestCapabilities(manifest)) capabilities.add(capability);
  }
  return { files, capabilities: [...capabilities].sort() };
}

function permissionFindings(capabilities, workspaceCapabilities) {
  const requested = new Set(capabilities);
  const available = new Set([...capabilities, ...workspaceCapabilities]);
  const findings = [];
  if ((requested.has('data:read') || requested.has('data:export') || requested.has('network:send'))
    && available.has('network:send') && (available.has('data:read') || available.has('data:export'))) {
    const data = available.has('data:export') ? 'data:export' : 'data:read';
    findings.push({
      code: 'data_with_external_send', capabilities: [data, 'network:send'],
      message: 'The extension and workspace permissions together allow data to be sent externally.',
    });
  }
  for (const [name, code, message] of [
    ['data:export', 'bulk_export', 'The extension requests bulk export access.'],
    ['process:execute', 'process_execution', 'The extension requests permission to start a local process.'],
    ['secrets:read', 'credential_access', 'The extension requests permission to read credentials or secrets.'],
  ]) {
    if (requested.has(name)) findings.push({ code, capabilities: [name], message });
  }
  return findings;
}

function validSettingsKey(key) {
  return typeof key === 'string' && Buffer.byteLength(key, 'utf8') >= 32;
}

function settingsSignature(key, reviewFingerprint, grantedCapabilities) {
  return createHmac('sha256', key)
    .update(JSON.stringify(['blackwall-settings-v1', reviewFingerprint, grantedCapabilities]))
    .digest('hex');
}

function inspectExtension(target, { policyPath, id, manifestPath, settingsKey, enforceScopedPermissions = false }) {
  requireCondition(typeof id === 'string' && extensionId.test(id));
  const policy = parseJson(readFile(policyPath));
  requireCondition(isRecord(policy) && policy.version === 1 && isRecord(policy.approvals));
  const allowedCapabilities = new Set(readCapabilities(policy.allowedCapabilities));
  const workspaceId = Object.hasOwn(policy, 'workspaceId') ? policy.workspaceId : 'default';
  requireCondition(typeof workspaceId === 'string' && extensionId.test(workspaceId));
  const workspaceCapabilities = readCapabilities(Object.hasOwn(policy, 'workspaceCapabilities') ? policy.workspaceCapabilities : []);
  const approvals = new Map();
  for (const [key, entry] of Object.entries(policy.approvals)) {
    requireCondition(extensionId.test(key) && isRecord(entry)
      && typeof entry.digest === 'string' && digestPattern.test(entry.digest));
    const capabilities = readCapabilities(entry.capabilities);
    const grant = Object.hasOwn(entry, 'grantedCapabilities') ? readCapabilities(entry.grantedCapabilities) : capabilities;
    const settingsApproval = entry.settingsApproval;
    requireCondition(settingsApproval === undefined || (typeof settingsApproval === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(settingsApproval)));
    requireCondition(grant.every((name) => capabilities.includes(name)));
    approvals.set(key, { digest: entry.digest, capabilities, grant, settingsApproval });
  }

  const stat = fs.lstatSync(target);
  const kind = stat.isDirectory() ? 'skill' : 'mcp';
  requireCondition(kind === 'skill' ? manifestPath === undefined : stat.isFile());
  const { files, capabilities } = kind === 'skill' ? scanSkill(target) : scanMcp(target, manifestPath);
  const fingerprint = createHash('sha256').update(kind + '\0');
  const keys = [...files.keys()].sort((left, right) => Buffer.compare(Buffer.from(left), Buffer.from(right)));
  for (const key of keys) fingerprint.update(`${files.get(key)} ${key}\0`);
  const digest = 'sha256:' + fingerprint.digest('hex');
  const approval = approvals.get(id);
  const approvedCapabilities = new Set(approval?.capabilities);
  const addedCapabilities = capabilities.filter((name) => !approvedCapabilities.has(name));
  const deniedCapabilities = capabilities.filter((name) => !allowedCapabilities.has(name));
  const findings = permissionFindings(capabilities, workspaceCapabilities);
  const serious = findings.length > 0;
  const reviewFingerprint = 'sha256:' + sha256(JSON.stringify([
    'blackwall-review-v1', workspaceId, id, digest, capabilities, workspaceCapabilities, deniedCapabilities,
  ]));
  let reason = 'approval_required';
  let grantedCapabilities = [];
  if (deniedCapabilities.length) {
    reason = 'capability_denied';
    findings.unshift({
      code: 'workspace_policy_denied', capabilities: deniedCapabilities,
      message: 'Workspace policy forbids these capabilities.',
    });
  } else if (approval?.digest === digest && addedCapabilities.length === 0
    && approvedCapabilities.size === capabilities.length) {
    const hasSettingsApproval = validSettingsKey(settingsKey) && approval.settingsApproval
      && timingSafeEqual(Buffer.from(approval.settingsApproval, 'hex'),
        Buffer.from(settingsSignature(settingsKey, reviewFingerprint, approval.grant), 'hex'));
    const scoped = approval.grant.length !== capabilities.length;
    if ((!serious && !scoped && !approval.settingsApproval) || hasSettingsApproval) {
      if (scoped && enforceScopedPermissions !== true) {
        reason = 'scope_enforcement_required';
        findings.push({
          code: 'scope_enforcement_required', capabilities: capabilities.filter((name) => !approval.grant.includes(name)),
          message: 'The host must enforce the reduced permissions before this extension can load.',
        });
      } else {
        reason = 'approved';
        grantedCapabilities = approval.grant;
      }
    }
  }
  const allowed = reason === 'approved';
  const approvalAction = allowed || reason === 'capability_denied' ? null
    : (serious || reason === 'scope_enforcement_required' ? 'settings' : 'review');
  return {
    allowed, reason, kind, id, digest, capabilities, addedCapabilities, deniedCapabilities, workspaceCapabilities,
    reviewFingerprint, grantedCapabilities, findings, approvalAction,
    severity: deniedCapabilities.length || serious || reason === 'scope_enforcement_required' ? 'serious' : 'routine',
  };
}

/** Call from the server-side Settings handler with a trusted authorization callback. */
async function approveExtensionInSettings(target, options, { reviewedFingerprint, grantedCapabilities, authorizeSettings }) {
  if (typeof authorizeSettings !== 'function' || await authorizeSettings() !== true) {
    throw new Error('settings_authorization_required');
  }
  if (!validSettingsKey(options.settingsKey)) throw new Error('settings_key_required');
  const report = inspectExtension(target, options);
  if (report.reviewFingerprint !== reviewedFingerprint) throw new Error('stale_review');
  if (report.deniedCapabilities.length) throw new Error('capability_denied');
  const grant = readCapabilities(grantedCapabilities);
  if (!grant.every((name) => report.capabilities.includes(name))) throw new Error('invalid_grant');
  if (grant.length !== report.capabilities.length && options.enforceScopedPermissions !== true) {
    throw new Error('scope_enforcement_required');
  }
  return {
    digest: report.digest, capabilities: report.capabilities, grantedCapabilities: grant,
    settingsApproval: settingsSignature(options.settingsKey, report.reviewFingerprint, grant),
  };
}

module.exports = { inspectExtension, approveExtensionInSettings };
