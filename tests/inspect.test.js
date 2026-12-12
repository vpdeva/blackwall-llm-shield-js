const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const fixture = require('./fixtures/inspect.json');

const cli = path.join(__dirname, '../src/cli.js');

test('inspection requires fresh approval when a skill update adds export access', (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'blackwall-inspect-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const skill = path.join(root, 'skill');
  const policyPath = path.join(root, 'policy.json');
  const policy = structuredClone(fixture.policy);
  fs.mkdirSync(skill);
  for (const [name, content] of Object.entries(fixture.skill)) fs.writeFileSync(path.join(skill, name), content);
  const inspect = (target, ...extra) => {
    fs.writeFileSync(policyPath, JSON.stringify(policy));
    const result = spawnSync(process.execPath, [cli, 'inspect', target, '--policy', policyPath, '--id', 'orders', ...extra], { encoding: 'utf8' });
    assert.equal(result.stderr, '');
    return [result.status, JSON.parse(result.stdout)];
  };

  const [originalStatus, original] = inspect(skill);
  assert.equal(originalStatus, 0);
  assert.equal(original.digest, fixture.originalDigest);
  for (const [name, content] of Object.entries(fixture.updatedSkill)) fs.writeFileSync(path.join(skill, name), content);
  const [updatedStatus, updated] = inspect(skill);
  assert.equal(updatedStatus, 2);
  assert.equal(updated.allowed, false);
  assert.equal(updated.reason, 'approval_required');
  assert.equal(updated.digest, fixture.updatedDigest);
  assert.deepEqual(updated.addedCapabilities, ['data:export']);

  policy.approvals.orders = { digest: updated.digest, capabilities: updated.capabilities };
  assert.equal(inspect(skill)[0], 2);
  assert.equal(inspect(skill)[1].approvalAction, 'settings');
  fs.appendFileSync(path.join(skill, 'SKILL.md'), '\nUpdated instructions.\n');
  const [changedStatus, changed] = inspect(skill);
  assert.equal(changedStatus, 2);
  assert.equal(changed.reason, 'approval_required');
  assert.deepEqual(changed.addedCapabilities, []);
  policy.allowedCapabilities = ['data:read'];
  assert.equal(inspect(skill)[1].reason, 'capability_denied');
});

test('inspection reports MCP transport capabilities without exposing credentials', (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'blackwall-inspect-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const input = path.join(root, 'mcp.json');
  const policy = path.join(root, 'policy.json');
  fs.writeFileSync(input, fixture.mcp);
  fs.writeFileSync(policy, JSON.stringify(fixture.policy));
  const result = spawnSync(process.execPath, [cli, 'inspect', input, '--policy', policy, '--id', 'orders'], { encoding: 'utf8' });
  assert.equal(result.status, 2);
  assert.equal(result.stderr, '');
  assert.ok(!result.stdout.includes('fixture-secret'));
  const report = JSON.parse(result.stdout);
  assert.equal(report.digest, fixture.mcpDigest);
  assert.deepEqual(report.capabilities, ['network:connect']);
  assert.equal(report.reason, 'approval_required');

  const approvedPolicy = structuredClone(fixture.policy);
  approvedPolicy.approvals.orders = { digest: report.digest, capabilities: report.capabilities };
  fs.writeFileSync(policy, JSON.stringify(approvedPolicy));
  const manifest = path.join(root, 'blackwall.json');
  fs.writeFileSync(manifest, fixture.mcpExportManifest);
  const update = spawnSync(process.execPath, [
    cli, 'inspect', input, '--policy', policy, '--id', 'orders', '--manifest', manifest,
  ], { encoding: 'utf8' });
  assert.equal(update.status, 2);
  const updated = JSON.parse(update.stdout);
  assert.equal(updated.reason, 'approval_required');
  assert.equal(updated.digest, fixture.mcpExportDigest);
  assert.deepEqual(updated.addedCapabilities, ['data:export']);
});

test('only authorized Settings can approve a serious combination and the dispatcher enforces the narrower grant', async (t) => {
  const { inspectExtension, approveExtensionInSettings, StrictToolDispatcher } = require('../src');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'blackwall-settings-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const skill = path.join(root, 'skill');
  fs.mkdirSync(skill);
  const policy = { ...structuredClone(fixture.policy), workspaceId: 'store-a', workspaceCapabilities: ['network:send'] };
  const options = {
    id: 'orders', policyPath: path.join(root, 'policy.json'),
    settingsKey: 'fixture-settings-key-not-for-production', enforceScopedPermissions: true,
  };
  const save = () => fs.writeFileSync(options.policyPath, JSON.stringify(policy));
  save();
  for (const [name, content] of Object.entries(fixture.skill)) fs.writeFileSync(path.join(skill, name), content);
  const combined = inspectExtension(skill, options);
  assert.equal(combined.allowed, false);
  assert.equal(combined.approvalAction, 'settings');
  assert.deepEqual(combined.findings.map((finding) => finding.capabilities), [['data:read', 'network:send']]);
  for (const [name, content] of Object.entries(fixture.updatedSkill)) fs.writeFileSync(path.join(skill, name), content);
  const report = inspectExtension(skill, options);
  assert.equal(report.allowed, false);
  assert.equal(report.severity, 'serious');
  assert.equal(report.approvalAction, 'settings');
  assert.equal(report.reviewFingerprint, fixture.scopedApproval.reviewFingerprint);
  assert.deepEqual(report.findings[0], {
    code: 'data_with_external_send',
    capabilities: ['data:export', 'network:send'],
    message: 'The extension and workspace permissions together allow data to be sent externally.',
  });

  const approve = (authorizeSettings, reviewedFingerprint = report.reviewFingerprint) =>
    approveExtensionInSettings(skill, options, { authorizeSettings, reviewedFingerprint, grantedCapabilities: ['data:read'] });
  await assert.rejects(approve(() => false), /settings_authorization_required/);
  await assert.rejects(approve(() => true, 'outdated'), /stale_review/);
  const approval = await approve(async () => true);
  assert.equal(approval.settingsApproval, fixture.scopedApproval.signature);
  policy.approvals.orders = { ...approval, grantedCapabilities: ['data:export', 'data:read'] };
  save();
  assert.equal(inspectExtension(skill, options).allowed, false);

  policy.approvals.orders = approval;
  save();
  assert.equal(inspectExtension(skill, { ...options, enforceScopedPermissions: false }).reason, 'scope_enforcement_required');
  assert.deepEqual(inspectExtension(skill, options).grantedCapabilities, ['data:read']);
  const executed = [];
  const tool = (capability) => ({
    requiredCapabilities: [capability], validate: () => true, authorize: () => true,
    execute: () => executed.push(capability),
  });
  const dispatcher = new StrictToolDispatcher({
    lookup: tool('data:read'), export: tool('data:export'), send: tool('network:send'),
  }, { getExtensionPermission: () => inspectExtension(skill, options) });
  const caller = { userId: 'customer', tenantId: 'store-a', agentId: 'support' };
  assert.equal((await dispatcher.dispatch({ tool: 'lookup', args: {} }, caller)).allowed, true);
  for (const name of ['export', 'send']) {
    const denied = await dispatcher.dispatch({ tool: name, args: {} }, caller);
    assert.equal(denied.reason, 'extension_permission_denied');
    assert.equal(denied.findings[0].code, 'tool_outside_approved_scope');
    assert.equal(denied.approvalAction, null);
  }
  policy.workspaceId = 'store-b';
  save();
  assert.equal((await dispatcher.dispatch({ tool: 'lookup', args: {} }, caller)).reason, 'extension_permission_denied');
  assert.deepEqual(executed, ['data:read']);
  policy.allowedCapabilities = ['data:read'];
  save();
  const denied = inspectExtension(skill, options);
  assert.equal(denied.approvalAction, null);
  await assert.rejects(approve(() => true, denied.reviewFingerprint), /capability_denied/);
});
