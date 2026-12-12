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
  assert.equal(inspect(skill)[0], 0);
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
