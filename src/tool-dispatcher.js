function isRecord(value) {
  return value !== null && typeof value === 'object'
    && [Object.prototype, null].includes(Object.getPrototypeOf(value));
}

function deny(reason) {
  return { allowed: false, reason };
}

/** Executes registered tools using policy and identity supplied by the host application. */
class StrictToolDispatcher {
  #tools = new Map();

  constructor(tools = {}) {
    for (const [name, tool] of Object.entries(tools)) {
      if (!name.trim() || !['validate', 'authorize', 'execute'].every((key) => typeof tool?.[key] === 'function')) {
        throw new TypeError('Every registered tool requires validation, authorization, and execution callbacks');
      }
      if (tool.requiresApproval !== undefined && typeof tool.requiresApproval !== 'boolean') {
        throw new TypeError('requiresApproval must be a boolean');
      }
      this.#tools.set(name, {
        validate: tool.validate.bind(tool),
        authorize: tool.authorize.bind(tool),
        execute: tool.execute.bind(tool),
        requiresApproval: tool.requiresApproval,
        consumeApproval: typeof tool.consumeApproval === 'function' ? tool.consumeApproval.bind(tool) : null,
      });
    }
  }

  async dispatch(call, identity) {
    if (!isRecord(call) || typeof call.tool !== 'string') return deny('invalid_call');
    const tool = this.#tools.get(call.tool);
    if (!tool) return deny('unknown_tool');
    if (!isRecord(identity) || !['userId', 'tenantId', 'agentId'].every(
      (key) => Object.hasOwn(identity, key) && typeof identity[key] === 'string' && identity[key].trim(),
    )) return deny('missing_identity');
    if (!isRecord(call.args)) return deny('invalid_arguments');

    let args;
    let caller;
    try {
      args = structuredClone(call.args);
      caller = structuredClone(identity);

      // Each policy callback gets a copy so it cannot change the call being authorized.
      if (await tool.validate(structuredClone(args)) !== true) return deny('invalid_arguments');
      if (await tool.authorize(structuredClone(args), structuredClone(caller)) !== true) return deny('forbidden');
      if (tool.requiresApproval && (
        !tool.consumeApproval
        || await tool.consumeApproval(structuredClone(args), structuredClone(caller)) !== true
      )) return deny('approval_required');
    } catch {
      return deny('policy_error');
    }

    return { allowed: true, result: await tool.execute(args, caller) };
  }

  async dispatchMcp(message, identity) {
    if (!isRecord(message) || message.method !== 'tools/call' || !isRecord(message.params)) {
      return deny('invalid_call');
    }
    const { name, arguments: args = {} } = message.params;
    return this.dispatch({ tool: name, args }, identity);
  }
}

module.exports = { StrictToolDispatcher };
