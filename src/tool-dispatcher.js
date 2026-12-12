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
  #getExtensionPermission;

  constructor(tools = {}, { getExtensionPermission = null } = {}) {
    if (getExtensionPermission !== null && typeof getExtensionPermission !== 'function') {
      throw new TypeError('getExtensionPermission must be a function');
    }
    this.#getExtensionPermission = getExtensionPermission;
    for (const [name, tool] of Object.entries(tools)) {
      if (!name.trim() || !['validate', 'authorize', 'execute'].every((key) => typeof tool?.[key] === 'function')) {
        throw new TypeError('Every registered tool requires validation, authorization, and execution callbacks');
      }
      if (tool.requiresApproval !== undefined && typeof tool.requiresApproval !== 'boolean') {
        throw new TypeError('requiresApproval must be a boolean');
      }
      const required = tool.requiredCapabilities;
      if (getExtensionPermission && (!Array.isArray(required) || required.length === 0
        || !required.every((capability) => typeof capability === 'string' && capability.trim()))) {
        throw new TypeError('Every scoped tool must declare its required capabilities');
      }
      this.#tools.set(name, {
        validate: tool.validate.bind(tool),
        authorize: tool.authorize.bind(tool),
        execute: tool.execute.bind(tool),
        requiresApproval: tool.requiresApproval,
        consumeApproval: typeof tool.consumeApproval === 'function' ? tool.consumeApproval.bind(tool) : null,
        requiredCapabilities: getExtensionPermission ? [...required] : [],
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
      if (this.#getExtensionPermission) {
        const denied = await this.#checkExtensionPermission(tool, caller);
        if (denied) return denied;
      }
      if (tool.requiresApproval) {
        if (!tool.consumeApproval
          || await tool.consumeApproval(structuredClone(args), structuredClone(caller)) !== true) {
          return deny('approval_required');
        }
        if (this.#getExtensionPermission) {
          const denied = await this.#checkExtensionPermission(tool, caller);
          if (denied) return denied;
        }
      }
    } catch {
      return deny('policy_error');
    }

    return { allowed: true, result: await tool.execute(args, caller) };
  }

  async #checkExtensionPermission(tool, caller) {
    const report = await this.#getExtensionPermission(structuredClone(caller));
    if (report?.allowed !== true) {
      return {
        ...deny('extension_permission_denied'),
        findings: report?.findings || [],
        approvalAction: report?.approvalAction ?? null,
      };
    }
    const grants = Array.isArray(report.grantedCapabilities) ? report.grantedCapabilities : [];
    const missing = tool.requiredCapabilities.filter((name) => !grants.includes(name));
    if (missing.length > 0) {
      return {
        ...deny('extension_permission_denied'), approvalAction: null,
        findings: [{
          code: 'tool_outside_approved_scope', capabilities: missing,
          message: 'This tool requires permissions outside the approved scope.',
        }],
      };
    }
    return null;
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
