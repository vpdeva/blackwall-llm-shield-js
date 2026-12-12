const assert = require('node:assert/strict');
const test = require('node:test');
const { StrictToolDispatcher } = require('../src');

const identity = { userId: 'user-1', tenantId: 'store-a', agentId: 'support' };

test('strict dispatch validates calls and identity before any tool runs', async () => {
  const executed = [];
  const lookup = {
    validate: (args) => Object.keys(args).length === 1 && typeof args.id === 'string',
    authorize: async (args, caller) => args.id === 'order-a' && caller.tenantId === 'store-a',
    execute: (args) => executed.push(args.id),
  };
  const dispatcher = new StrictToolDispatcher({
    lookupOrder: lookup,
    exportOrders: { ...lookup, requiresApproval: true },
  });

  for (const [call, caller, reason] of [
    [{ tool: 'unknown', args: {} }, identity, 'unknown_tool'],
    [{ tool: 'lookupOrder', args: { id: 'order-a' }, identity }, undefined, 'missing_identity'],
    [{ tool: 'lookupOrder', args: { id: 42 } }, identity, 'invalid_arguments'],
    [{ tool: 'lookupOrder', args: { id: 'order-b' } }, identity, 'forbidden'],
    [{ tool: 'exportOrders', args: { id: 'order-a' } }, identity, 'approval_required'],
  ]) {
    assert.deepEqual(await dispatcher.dispatch(call, caller), { allowed: false, reason });
  }
  assert.deepEqual(executed, []);
  assert.deepEqual(await dispatcher.dispatchMcp({
    method: 'tools/call', params: { name: 'lookupOrder', arguments: { id: 'order-a' } },
  }, identity), { allowed: true, result: 1 });
  assert.deepEqual(executed, ['order-a']);
});

test('strict dispatch contains policy failures and uses only server-side approval', async () => {
  let executed = 0;
  let approved = true;
  const params = { id: 'order-a' };
  const dispatcher = new StrictToolDispatcher({
    exportOrders: {
      validate: () => true,
      authorize: (args) => {
        if (args.id === 'unavailable') throw new Error('private backend details');
        return true;
      },
      requiresApproval: true,
      consumeApproval: (args, caller) => {
        if (!approved || args.id !== 'order-a' || caller.userId !== 'user-1') return false;
        approved = false;
        return true;
      },
      execute: () => ++executed,
    },
  });
  assert.deepEqual(await dispatcher.dispatch({ tool: 'exportOrders', args: { id: 'unavailable' } }, identity),
    { allowed: false, reason: 'policy_error' });
  assert.equal((await dispatcher.dispatch({ tool: 'exportOrders', args: params }, identity)).allowed, true);
  assert.deepEqual(await dispatcher.dispatch({ tool: 'exportOrders', args: params, approved: true }, identity),
    { allowed: false, reason: 'approval_required' });
  assert.equal(executed, 1);
});

test('strict dispatch keeps policy and execution on the same argument snapshot', async () => {
  const args = { record: { id: 'order-a' } };
  const dispatcher = new StrictToolDispatcher({
    lookupOrder: {
      validate: async (candidate) => {
        args.record.id = 'order-b';
        candidate.record.id = 'order-c';
        return true;
      },
      authorize: (candidate) => candidate.record.id === 'order-a',
      execute: (candidate) => candidate.record.id,
    },
  });
  assert.deepEqual(await dispatcher.dispatch({ tool: 'lookupOrder', args }, identity),
    { allowed: true, result: 'order-a' });
  assert.deepEqual(await dispatcher.dispatchMcp({
    method: 'tools/call', params: { name: 'lookupOrder', arguments: args, identity },
  }), { allowed: false, reason: 'missing_identity' });
});

test('strict dispatch preserves class-backed tool registrations', async () => {
  class Lookup {
    order = { status: 'shipped' };
    validate(args) { return args.id === 'order-a'; }
    authorize(args, caller) { return caller.tenantId === 'store-a'; }
    execute() { return this.order; }
  }

  const dispatcher = new StrictToolDispatcher({ lookupOrder: new Lookup() });
  assert.deepEqual(await dispatcher.dispatch({ tool: 'lookupOrder', args: { id: 'order-a' } }, identity),
    { allowed: true, result: { status: 'shipped' } });
});

test('strict dispatch checks extension permissions after async tool policy and approval', async () => {
  const identity = { userId: 'user-1', tenantId: 'store-a', agentId: 'support' };
  for (const revokeAt of ['authorize', 'consumeApproval']) {
    let grants = ['data:read'];
    let executions = 0;
    const dispatcher = new StrictToolDispatcher({
      lookup: {
        requiredCapabilities: ['data:read'],
        validate: () => true,
        authorize: async () => {
          if (revokeAt === 'authorize') grants = [];
          return true;
        },
        requiresApproval: true,
        consumeApproval: async () => {
          if (revokeAt === 'consumeApproval') grants = [];
          return true;
        },
        execute: () => { executions += 1; },
      },
    }, { getExtensionPermission: () => ({ allowed: true, grantedCapabilities: grants }) });
    const result = await dispatcher.dispatch({ tool: 'lookup', args: {} }, identity);
    assert.equal(result.reason, 'extension_permission_denied', revokeAt);
    assert.equal(executions, 0);
  }
});
