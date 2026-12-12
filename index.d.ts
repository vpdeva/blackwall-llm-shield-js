export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';

export interface MessagePart {
  type: string;
  text?: string;
  image_url?: string;
  file_id?: string;
  [key: string]: unknown;
}

export interface ShieldMessage {
  role: 'system' | 'user' | 'assistant';
  content: string | MessagePart[] | Record<string, unknown>;
  trusted?: boolean;
  contentParts?: MessagePart[];
}

export interface GuardResult {
  allowed: boolean;
  blocked: boolean;
  reason: string | null;
  messages: Array<ShieldMessage & { content: string; contentParts?: MessagePart[] }>;
  report: Record<string, unknown>;
  vault: Record<string, string>;
}

export interface ReviewResult {
  allowed: boolean;
  severity: RiskLevel;
  findings: Array<Record<string, unknown>>;
  report: Record<string, unknown>;
  [key: string]: unknown;
}

export interface JsonProtectionResult extends Record<string, unknown> {
  allowed: boolean;
  blocked: boolean;
  json?: {
    parsed: unknown;
    schemaValid: boolean;
    parseError?: string;
  };
}

export interface ProviderAdapter {
  provider: string;
  invoke(payload: { messages: ShieldMessage[]; metadata?: Record<string, unknown>; guard?: GuardResult }): Promise<unknown> | unknown;
  extractOutput?(response: unknown, request?: GuardResult): unknown;
}

export interface ShieldOptions {
  preset?: string | null;
  policyPack?: string | null;
  shadowMode?: boolean;
  enterprisePolicy?: Record<string, unknown> | null;
  enterprisePolicyPath?: string | null;
  routePolicies?: Array<{ route: string | RegExp | ((route: string, metadata: Record<string, unknown>) => boolean); options: Record<string, unknown> }>;
  customPromptDetectors?: Array<(payload: Record<string, unknown>) => Record<string, unknown> | Array<Record<string, unknown>> | null>;
  onTelemetry?: (event: Record<string, unknown>) => void | Promise<void>;
  telemetryExporters?: Array<{ send(events: Array<Record<string, unknown>>): unknown }>;
  identityResolver?: (metadata: Record<string, unknown>) => Record<string, unknown> | null;
  [key: string]: unknown;
}

export class BlackwallShield {
  constructor(options?: ShieldOptions);
  use(plugin: Record<string, unknown>): this;
  inspectText(text: unknown): Record<string, unknown>;
  guardModelRequest(input?: { messages?: ShieldMessage[]; metadata?: Record<string, unknown>; allowSystemMessages?: boolean; comparePolicyPacks?: string[] }): Promise<GuardResult>;
  reviewModelResponse(input?: { output: unknown; metadata?: Record<string, unknown>; outputFirewall?: OutputFirewall | null; firewallOptions?: Record<string, unknown> }): Promise<ReviewResult>;
  protectModelCall(input: Record<string, unknown>): Promise<Record<string, unknown>>;
  protectZeroTrustModelCall(input: Record<string, unknown>): Promise<Record<string, unknown>>;
  protectJsonModelCall(input: Record<string, unknown>): Promise<JsonProtectionResult>;
  protectWithAdapter(input: { adapter: ProviderAdapter; messages?: ShieldMessage[]; metadata?: Record<string, unknown>; allowSystemMessages?: boolean; comparePolicyPacks?: string[]; outputFirewall?: OutputFirewall | null; firewallOptions?: Record<string, unknown> }): Promise<Record<string, unknown>>;
  generateCoverageReport(options?: Record<string, unknown>): Record<string, unknown>;
}

export class OutputFirewall {
  constructor(options?: Record<string, unknown>);
  inspect(output: unknown, options?: Record<string, unknown>): ReviewResult;
}

export class ToolPermissionFirewall {
  constructor(options?: Record<string, unknown>);
  inspectCall(input: Record<string, unknown>): Record<string, unknown>;
  inspectCallAsync?(input: Record<string, unknown>): Promise<Record<string, unknown>>;
}

export interface ToolDispatchIdentity {
  userId: string;
  tenantId: string;
  agentId: string;
  [key: string]: unknown;
}

export interface StrictToolRegistration {
  validate(args: Record<string, unknown>): boolean | Promise<boolean>;
  authorize(args: Record<string, unknown>, identity: ToolDispatchIdentity): boolean | Promise<boolean>;
  execute(args: Record<string, unknown>, identity: ToolDispatchIdentity): unknown;
  requiredCapabilities?: string[];
  requiresApproval?: boolean;
  consumeApproval?(args: Record<string, unknown>, identity: ToolDispatchIdentity): boolean | Promise<boolean>;
}

export type ToolDispatchResult =
  | { allowed: true; result: unknown }
  | { allowed: false; reason: 'invalid_call' | 'unknown_tool' | 'missing_identity' | 'invalid_arguments' | 'forbidden' | 'approval_required' | 'policy_error' | 'extension_permission_denied'; findings?: ExtensionPermissionFinding[]; approvalAction?: ExtensionApprovalAction };

export class StrictToolDispatcher {
  constructor(tools?: Record<string, StrictToolRegistration>, options?: {
    getExtensionPermission?(identity: ToolDispatchIdentity): ExtensionInspectionReport | Promise<ExtensionInspectionReport>;
  });
  dispatch(call: unknown, identity?: ToolDispatchIdentity | null): Promise<ToolDispatchResult>;
  dispatchMcp(message: unknown, identity?: ToolDispatchIdentity | null): Promise<ToolDispatchResult>;
}

export interface ExtensionPermissionFinding {
  code: string;
  capabilities: string[];
  message: string;
}

export type ExtensionApprovalAction = 'review' | 'settings' | null;

export interface ExtensionInspectionOptions {
  id: string;
  policyPath: string;
  manifestPath?: string;
  settingsKey?: string;
  enforceScopedPermissions?: boolean;
}

export interface ExtensionInspectionReport {
  allowed: boolean;
  reason: 'approved' | 'approval_required' | 'capability_denied' | 'scope_enforcement_required';
  kind: 'skill' | 'mcp';
  id: string;
  digest: string;
  capabilities: string[];
  addedCapabilities: string[];
  deniedCapabilities: string[];
  workspaceCapabilities: string[];
  reviewFingerprint: string;
  grantedCapabilities: string[];
  findings: ExtensionPermissionFinding[];
  approvalAction: ExtensionApprovalAction;
  severity: 'routine' | 'serious';
}

export interface SettingsExtensionApproval {
  digest: string;
  capabilities: string[];
  grantedCapabilities: string[];
  settingsApproval: string;
}

export function inspectExtension(target: string, options: ExtensionInspectionOptions): ExtensionInspectionReport;
export function approveExtensionInSettings(target: string, options: ExtensionInspectionOptions, request: {
  reviewedFingerprint: string;
  grantedCapabilities: string[];
  authorizeSettings(): boolean | Promise<boolean>;
}): Promise<SettingsExtensionApproval>;

export class AgentIdentityRegistry {
  constructor(options?: Record<string, unknown>);
  register(agentId: string, profile?: Record<string, unknown>): Record<string, unknown>;
  get(agentId: string): Record<string, unknown> | null;
  issueEphemeralToken(agentId: string, options?: Record<string, unknown>): Record<string, unknown>;
  verifyEphemeralToken(token: string): Record<string, unknown>;
  recordSecurityEvent(agentId: string, event?: Record<string, unknown>): Record<string, unknown>;
  getTrustScore(agentId: string): number | null;
  issueSignedPassport(agentId: string, options?: Record<string, unknown>): Record<string, unknown>;
  verifySignedPassport(passport?: Record<string, unknown>): Record<string, unknown>;
  issuePassportToken(agentId: string, options?: Record<string, unknown>): string;
  verifyPassportToken(token: string): Record<string, unknown>;
  issueAgenticJwt(agentId: string, options?: Record<string, unknown>): string;
  verifyAgenticJwt(token: string): Record<string, unknown>;
  verifyTaskScope(passport?: Record<string, unknown>, action?: string | null): Record<string, unknown>;
}

export class AgenticCapabilityGater {
  constructor(options?: Record<string, unknown>);
  evaluate(agentId: string, capabilities?: Record<string, unknown>): Record<string, unknown>;
}

export class ValueAtRiskCircuitBreaker {
  constructor(options?: Record<string, unknown>);
  inspect(input?: Record<string, unknown>): Record<string, unknown>;
  revokeSession(sessionId: string, durationMs?: number): Record<string, unknown> | null;
}

export class ShadowConsensusAuditor {
  constructor(options?: Record<string, unknown>);
  inspect(input?: Record<string, unknown>): Record<string, unknown>;
}

export class CrossModelConsensusWrapper {
  constructor(options?: Record<string, unknown>);
  evaluate(input?: Record<string, unknown>): Promise<Record<string, unknown>> | Record<string, unknown>;
}

export class QuorumApprovalEngine {
  constructor(options?: Record<string, unknown>);
  evaluate(input?: Record<string, unknown>): Promise<Record<string, unknown>> | Record<string, unknown>;
}

export class ByzantineSwarmConsensus {
  constructor(options?: Record<string, unknown>);
  evaluate(input?: Record<string, unknown>): Record<string, unknown>;
}

export class AlignmentCreditLedger {
  constructor(options?: Record<string, unknown>);
  record(agentId: string, event?: Record<string, unknown>): Record<string, unknown>;
  snapshot(agentId: string): Record<string, unknown>;
}

export class ConversationThreatTracker {
  constructor(options?: Record<string, unknown>);
  record(sessionId: string, injection?: Record<string, unknown>): Record<string, unknown> | null;
  summarize(sessionId: string): Record<string, unknown>;
  clear(sessionId: string): void;
}

export class AdaptiveThreatMesh {
  constructor(options?: Record<string, unknown>);
  observe(injection?: Record<string, unknown>): Record<string, unknown>;
  apply(injection?: Record<string, unknown>): Record<string, unknown>;
  snapshot(): Record<string, unknown>;
  exportSignatoryAntigens(): Record<string, unknown>;
  importSignatoryAntigens(bundle?: Record<string, unknown>): Record<string, unknown>;
}

export class DigitalTwinOrchestrator {
  constructor(options?: Record<string, unknown>);
  generate(): Record<string, unknown>;
  static fromToolPermissionFirewall(firewall: unknown): DigitalTwinOrchestrator;
  simulateAttack(prompt?: string, metadata?: Record<string, unknown>): Record<string, unknown>;
}

export class AdversarialMutationEngine {
  mutate(prompt?: string): Array<Record<string, unknown>>;
  hardenCorpus(input?: Record<string, unknown>): Record<string, unknown>;
}

export class AutonomousAdversarialAuditor {
  constructor(options?: Record<string, unknown>);
  evaluate(input?: { shield?: BlackwallShield }): Promise<Record<string, unknown>>;
}

export class PromptProvenanceGraph {
  constructor();
  append(input?: Record<string, unknown>): Record<string, unknown>;
  summarize(): Record<string, unknown>;
}

export class DataClassificationGate {
  constructor(options?: Record<string, unknown>);
  classify(input?: Record<string, unknown>): string;
  inspect(input?: Record<string, unknown>): Record<string, unknown>;
}

export class ProviderRoutingPolicy {
  constructor(options?: Record<string, unknown>);
  choose(input?: Record<string, unknown>): Record<string, unknown>;
}

export class WorldviewPolicyRouter {
  constructor(options?: Record<string, unknown>);
  resolve(input?: Record<string, unknown>): Record<string, unknown>;
}

export class SovereignRoutingEngine {
  constructor(options?: Record<string, unknown>);
  route(input?: Record<string, unknown>): Record<string, unknown>;
}

export class ApprovalInboxModel {
  constructor(options?: Record<string, unknown>);
  createRequest(input?: Record<string, unknown>): Record<string, unknown>;
  approve(id: string, approver: string): Record<string, unknown> | null;
  summarize(): Record<string, unknown>;
}

export class RetrievalTrustScorer {
  score(documents?: Array<Record<string, unknown>>): Array<Record<string, unknown>>;
}

export class OutboundCommunicationGuard {
  constructor(options?: Record<string, unknown>);
  inspect(input?: Record<string, unknown>): Record<string, unknown>;
}

export class UploadQuarantineWorkflow {
  constructor(options?: Record<string, unknown>);
  inspectUpload(input?: Record<string, unknown>): Promise<Record<string, unknown>>;
}

export class PolicyLearningLoop {
  constructor();
  recordDecision(input?: Record<string, unknown>): Record<string, unknown> | null;
  suggestOverrides(): Array<Record<string, unknown>>;
  buildTransparencyReport(input?: Record<string, unknown>): Record<string, unknown>;
}

export class WorkflowStateGuard {
  constructor(options?: Record<string, unknown>);
  inspect(input?: Record<string, unknown>): Record<string, unknown>;
}

export class RetrievalSanitizer {
  constructor(options?: Record<string, unknown>);
  sanitizeDocuments(documents: Array<Record<string, unknown>>): Array<Record<string, unknown>>;
}

export class HoneyContextDeceptionPack {
  constructor(options?: Record<string, unknown>);
  generate(injection?: Record<string, unknown>, sessionId?: string | null): Record<string, unknown>;
}

export class AuditTrail {
  constructor(options?: Record<string, unknown>);
  record(event?: Record<string, unknown>): Record<string, unknown>;
  summarize(): Record<string, unknown>;
}

export class IntentSovereigntyEngine {
  constructor(options?: Record<string, unknown>);
  inspect(input?: {
    requestedIntent?: string;
    reasoning?: string;
    plannedTools?: string[];
    metadata?: Record<string, unknown>;
  }): Record<string, unknown>;
}

export class CrossModalConsistencyGuard {
  constructor(options?: Record<string, unknown>);
  inspect(input?: {
    image?: Record<string, unknown>;
    systemPrompt?: string;
  }): Record<string, unknown>;
}

export class BehavioralChaosEngineer {
  constructor(options?: Record<string, unknown>);
  evaluate(input?: { shield?: BlackwallShield }): Promise<Record<string, unknown>>;
}

export class TruthSovereignReflector {
  constructor(options?: Record<string, unknown>);
  reflect(input?: Record<string, unknown>): Record<string, unknown>;
}

export class PromptFingerprintEngine {
  inspect(text?: string, options?: Record<string, unknown>): Record<string, unknown>;
}

export class TemporalSandboxOrchestrator {
  constructor(options?: Record<string, unknown>);
  inspect(input?: Record<string, unknown>): Record<string, unknown>;
}

export class PolymorphicVault {
  constructor(vault?: Record<string, string>);
  resolve(maskedText?: string, rules?: Record<string, unknown>): string;
}

export const SHIELD_PRESETS: Record<string, Record<string, unknown>>;
export const CORE_INTERFACES: Record<string, string>;
export const POLICY_PACKS: Record<string, Record<string, unknown>>;

export function buildShieldOptions(options?: Record<string, unknown>): Record<string, unknown>;
export function summarizeOperationalTelemetry(events?: Array<Record<string, unknown>>): Record<string, unknown>;
export function parseJsonOutput(output: unknown): unknown;
export function normalizeIdentityMetadata(metadata?: Record<string, unknown>, resolver?: ((metadata: Record<string, unknown>) => Record<string, unknown> | null) | null): Record<string, unknown>;
export function buildEnterpriseTelemetryEvent(event?: Record<string, unknown>, resolver?: ((metadata: Record<string, unknown>) => Record<string, unknown> | null) | null): Record<string, unknown>;
export function buildPowerBIRecord(event?: Record<string, unknown>): Record<string, unknown>;
export function buildComplianceEventBundle(event?: Record<string, unknown>): Record<string, unknown>;
export function sanitizeAuditEvent(event?: Record<string, unknown>, options?: Record<string, unknown>): Record<string, unknown>;
export function detectOperationalDrift(previousSummary?: Record<string, unknown>, currentSummary?: Record<string, unknown>): Record<string, unknown>;
export function detectEnterpriseFindings(text: unknown, options?: Record<string, unknown>): Record<string, unknown>;
export function loadEnterprisePolicy(options?: Record<string, unknown>): Record<string, unknown>;
export function evaluateEnterprisePolicy(options?: Record<string, unknown>): Record<string, unknown>;
export function buildTransparencyReport(input?: Record<string, unknown>): Record<string, unknown>;
export function generateCoverageReport(options?: Record<string, unknown>): Record<string, unknown>;
export function suggestPolicyOverride(input?: Record<string, unknown>): Record<string, unknown> | null;
export function unvault(output?: unknown, vault?: Record<string, string>): string;
export class PowerBIExporter {
  constructor(options?: Record<string, unknown>);
  send(events?: Array<Record<string, unknown>> | Record<string, unknown>): Promise<Array<Record<string, unknown>>>;
}

export function createOpenAIAdapter(input: Record<string, unknown>): ProviderAdapter;
export function createAnthropicAdapter(input: Record<string, unknown>): ProviderAdapter;
export function createGeminiAdapter(input: Record<string, unknown>): ProviderAdapter;
export function createOpenRouterAdapter(input: Record<string, unknown>): ProviderAdapter;
