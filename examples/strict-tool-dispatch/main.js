const { StrictToolDispatcher } = require('../../src');

const orders = new Map([
  ['order-a', { tenantId: 'store-a', userId: 'customer-a', status: 'shipped' }],
  ['order-b', { tenantId: 'store-b', userId: 'customer-b', status: 'processing' }],
]);

function visibleOrder(id, identity) {
  const order = orders.get(id);
  return order?.tenantId === identity.tenantId && order.userId === identity.userId ? order : null;
}

const dispatcher = new StrictToolDispatcher({
  lookup_order: {
    validate: (args) => Object.keys(args).length === 1 && typeof args.id === 'string',
    authorize: ({ id }, identity) => visibleOrder(id, identity) !== null,
    execute: ({ id }, identity) => ({ status: visibleOrder(id, identity).status }),
  },
});

async function main() {
  // In a service, build this from the authenticated session and the server's agent configuration.
  const identity = { userId: 'customer-a', tenantId: 'store-a', agentId: 'order-support' };

  // These are completed OpenAI Responses function calls. Their names and arguments are untrusted.
  const response = {
    output: [
      { type: 'function_call', name: 'lookup_order', arguments: '{"id":"order-a"}' },
      { type: 'function_call', name: 'lookup_order', arguments: '{"id":"order-b"}' },
      { type: 'function_call', name: 'export_orders', arguments: '{}' },
    ],
  };

  for (const item of response.output) {
    if (item.type !== 'function_call') continue;
    let args;
    try {
      args = JSON.parse(item.arguments);
    } catch {
      console.log({ allowed: false, reason: 'invalid_arguments' });
      continue;
    }
    console.log(await dispatcher.dispatch({ tool: item.name, args }, identity));
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
