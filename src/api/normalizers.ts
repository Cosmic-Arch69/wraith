// v3.9.0: Data normalization layer
// Single source of truth for transforming pipeline data shapes
// into the frontend's expected format. Used by both REST endpoints and SSE handler.

import type { SSEEvent } from './types.js';

// ---- Graph normalization ----

interface FrontendGraphNode {
  id: string;
  label: string;
  type: string;        // 'host' | 'port' | 'service' | 'vulnerability' | 'cve' | 'finding' | 'mitre' | 'user' | 'share' | 'domain'
  ip: string;
  os?: string;
  accessLevel: string;
  services: string[];
  tags: string[];
  // v4.0: Rich fields (previously dropped)
  status?: string;
  vectorsOpen?: string[];
  vectorsBlocked?: string[];
  soarStatus?: string;
  pivotFrom?: string;
  // v4.0: Type-specific properties
  properties?: Record<string, unknown>;
}

interface FrontendGraphEdge {
  id: string;
  source: string;
  target: string;
  type: string;
  label: string;
}

interface FrontendGraphData {
  nodes: FrontendGraphNode[];
  edges: FrontendGraphEdge[];
  updatedAt: string;
}

// v4.0: Truncate edge labels to prevent graph clutter
// Full text available via edge properties for tooltip/hover
function truncateEdgeLabel(label: string): string {
  if (!label || label.length <= 30) return label;
  return label.substring(0, 27) + '...';
}

export function normalizeGraphData(raw: unknown): FrontendGraphData | null {
  if (!raw || typeof raw !== 'object') return null;
  const r = raw as Record<string, unknown>;

  // Pipeline stores nodes as { [ip]: AttackGraphNode }, frontend expects GraphNode[]
  let nodes: FrontendGraphNode[] = [];
  if (Array.isArray(r.nodes)) {
    // Already an array (from frontend or replay) -- normalize each node
    nodes = (r.nodes as Record<string, unknown>[]).map((n) => ({
      id: str(n.id) || str(n.ip) || 'unknown',
      label: str(n.label) || str(n.host) || str(n.ip) || str(n.id) || 'unknown',
      type: str(n.type) || 'host',
      ip: str(n.ip) || str(n.id) || '',
      os: str(n.os),
      accessLevel: str(n.accessLevel) || str(n.access_level) || 'none',
      services: toStringArray(n.services),
      tags: toStringArray(n.tags),
    }));
  } else if (r.nodes && typeof r.nodes === 'object') {
    // Pipeline format: Record<string, AttackGraphNode>
    nodes = Object.entries(r.nodes as Record<string, Record<string, unknown>>).map(
      ([ip, n]) => ({
        id: ip,
        label: str(n.host) || ip,
        type: 'host',
        ip,
        os: str(n.os),
        accessLevel: str(n.access_level) || 'none',
        services: toStringArray(n.services),
        tags: toStringArray(n.notes) || [],
        // v4.0: Pass through fields previously dropped
        status: str(n.status),
        vectorsOpen: toStringArray(n.vectors_open),
        vectorsBlocked: toStringArray(n.vectors_blocked),
        soarStatus: str(n.soar_status),
        pivotFrom: str(n.pivot_from),
      })
    );
  }

  // v4.0: Emit typed nodes from rich collections
  if (r.vulnerabilities && typeof r.vulnerabilities === 'object') {
    for (const v of Object.values(r.vulnerabilities as Record<string, Record<string, unknown>>)) {
      nodes.push({
        id: str(v.id) || '',
        label: str(v.name) || str(v.templateId) || 'vuln',
        type: 'vulnerability',
        ip: str(v.hostIp) || '',
        accessLevel: '',
        services: [],
        tags: toStringArray(v.tags),
        properties: { severity: v.severity, cvssScore: v.cvssScore, cveIds: v.cveIds, templateId: v.templateId, evidence: v.evidence, source: v.source },
      });
    }
  }

  if (r.findings && typeof r.findings === 'object') {
    for (const f of Object.values(r.findings as Record<string, Record<string, unknown>>)) {
      nodes.push({
        id: str(f.id) || '',
        label: str(f.title) || 'finding',
        type: 'finding',
        ip: str(f.hostIp) || '',
        accessLevel: '',
        services: [],
        tags: [],
        properties: { severity: f.severity, technique: f.technique, techniqueName: f.techniqueName, tool: f.tool, round: f.round, evidence: f.evidence },
      });
    }
  }

  if (r.mitre && typeof r.mitre === 'object') {
    for (const m of Object.values(r.mitre as Record<string, Record<string, unknown>>)) {
      nodes.push({
        id: str(m.id) || '',
        label: `${str(m.id)} ${str(m.name) || ''}`.trim(),
        type: 'mitre',
        ip: '',
        accessLevel: '',
        services: [],
        tags: [],
        properties: { tactic: m.tactic, attemptCount: m.attemptCount, successCount: m.successCount, lastUsed: m.lastUsed },
      });
    }
  }

  if (r.cves && typeof r.cves === 'object') {
    for (const c of Object.values(r.cves as Record<string, Record<string, unknown>>)) {
      nodes.push({
        id: str(c.id) || '',
        label: str(c.id) || 'CVE',
        type: 'cve',
        ip: '',
        accessLevel: '',
        services: [],
        tags: [],
        properties: { severity: c.severity, cvssScore: c.cvssScore, description: c.description },
      });
    }
  }

  // Normalize edges: pipeline uses from/to/via, frontend expects source/target
  const rawEdges = Array.isArray(r.edges) ? r.edges as Record<string, unknown>[] : [];
  const edges: FrontendGraphEdge[] = rawEdges.map((e, i) => ({
    id: str(e.id) || `e-${i}`,
    source: str(e.source) || str(e.from) || '',
    target: str(e.target) || str(e.to) || '',
    type: str(e.type) || 'network',
    label: truncateEdgeLabel(str(e.label) || str(e.via) || ''),
  }));

  return {
    nodes,
    edges,
    updatedAt: str(r.updatedAt) || str(r.updated_at) || new Date().toISOString(),
  };
}

// ---- Attack result normalization ----

interface FrontendAttackResult {
  id: string;
  roundId: number;
  agentId: string;
  target: string;
  tool: string;
  status: string;
  output?: string;
  credential?: string;
  timestamp: string;
  durationMs?: number;
  mitreId?: string;
  mitreTactic?: string;
}

export function normalizeAttackResult(
  raw: unknown,
  index?: number
): FrontendAttackResult | null {
  if (!raw || typeof raw !== 'object') return null;
  const a = raw as Record<string, unknown>;

  // target can be an object { ip, user, service } or a string
  let target = '';
  if (typeof a.target === 'string') {
    target = a.target;
  } else if (a.target && typeof a.target === 'object') {
    const t = a.target as Record<string, unknown>;
    target = str(t.ip) || '';
  }

  return {
    id: str(a.id) || `atk-${index ?? 0}`,
    roundId: num(a.roundId) ?? num(a.round_id) ?? num(a.round) ?? 0,
    agentId: str(a.agentId) || str(a.agent_id) || str(a.agent) || 'unknown',
    target,
    tool: str(a.tool) || '',
    status: str(a.status) || str(a.result) || 'unknown',
    output: str(a.output) || str(a.details),
    credential: str(a.credential),
    timestamp: str(a.timestamp) || new Date().toISOString(),
    durationMs: num(a.durationMs) ?? num(a.duration_ms),
    mitreId: str(a.mitreId) || str(a.mitre_id) || str(a.technique),
    mitreTactic: str(a.mitreTactic) || str(a.mitre_tactic) || str(a.phase),
  };
}

// ---- Round normalization ----

interface FrontendRound {
  id: number;
  startedAt: string;
  completedAt?: string;
  attackCount: number;
  successCount: number;
  failureCount: number;
  newCredentials: number;
  planSummary?: string;
  agents?: FrontendAgentSummary[];
}

interface FrontendAgentSummary {
  agentId: string;
  status: 'success' | 'failed' | 'timeout';
  summary: string;
  tool?: string;
  target?: string;
}

export function normalizeRound(raw: unknown): FrontendRound | null {
  if (!raw || typeof raw !== 'object') return null;
  const r = raw as Record<string, unknown>;

  // agent_results (pipeline) vs agents (frontend)
  const rawAgents = (
    Array.isArray(r.agents) ? r.agents
    : Array.isArray(r.agent_results) ? r.agent_results
    : []
  ) as Record<string, unknown>[];

  const agents: FrontendAgentSummary[] = rawAgents.map((a) => ({
    agentId: str(a.agentId) || str(a.agent_id) || str(a.agent) || 'unknown',
    status: a.success === true
      ? 'success' as const
      : a.success === false
        ? 'failed' as const
        : (str(a.status) as 'success' | 'failed' | 'timeout') || 'failed',
    summary: str(a.result_summary) || str(a.summary) || '',
    tool: str(a.tool),
    target: str(a.target),
  }));

  const successCount = num(r.successCount)
    ?? num(r.success_count)
    ?? agents.filter((a) => a.status === 'success').length;

  return {
    id: num(r.id) ?? num(r.round) ?? 0,
    startedAt: str(r.startedAt) || str(r.started_at) || '',
    completedAt: str(r.completedAt) || str(r.completed_at) || undefined,
    attackCount: num(r.attackCount) ?? num(r.attack_count) ?? agents.length,
    successCount,
    failureCount: num(r.failureCount) ?? num(r.failure_count) ?? (agents.length - successCount),
    newCredentials: num(r.newCredentials) ?? num(r.new_credentials) ?? 0,
    planSummary: str(r.planSummary) || str(r.plan_summary),
    agents,
  };
}

// ---- Credential normalization ----

interface FrontendCredential {
  id: string;
  username: string;
  domain?: string;
  hash?: string;
  plaintext?: string;
  type: string;
  source: string;
  foundAt: string;
  usedIn?: string[];
}

export function normalizeCredential(raw: unknown): FrontendCredential | null {
  if (!raw || typeof raw !== 'object') return null;
  const c = raw as Record<string, unknown>;

  return {
    id: str(c.id) || `cred-${str(c.username) || 'unknown'}`,
    username: str(c.username) || 'unknown',
    domain: str(c.domain),
    hash: str(c.hash),
    plaintext: str(c.plaintext) || str(c.password),
    type: str(c.type) || inferCredType(c),
    source: str(c.source) || 'unknown',
    foundAt: str(c.foundAt) || str(c.found_at) || str(c.discovered_at) || new Date().toISOString(),
    usedIn: toStringArray(c.usedIn) || toStringArray(c.used_in) || toStringArray(c.hosts_valid),
  };
}

function inferCredType(c: Record<string, unknown>): string {
  if (c.hash) return 'ntlm';
  if (c.plaintext || c.password) return 'cleartext';
  return 'unknown';
}

// ---- Engagement status normalization ----

interface FrontendEngagementStatus {
  engagementId?: string;
  phase: string;
  currentRound?: number;
  maxRounds?: number;
  startTime?: string;
  target?: string;
  domain?: string;
  agentsSpawned?: number;
}

// Map engine state names to frontend phase names
const PHASE_MAP: Record<string, string> = {
  'RECON': 'recon',
  'ATTACK_LOOP': 'attack',
  'REPORTING': 'reporting',
  'COMPLETE': 'complete',
  'IDLE': 'idle',
  'ERROR': 'error',
  // Also handle lowercase/mixed
  'recon': 'recon',
  'attack_loop': 'attack',
  'attack': 'attack',
  'reporting': 'reporting',
  'complete': 'complete',
  'idle': 'idle',
};

export function normalizeEngagementStatus(raw: unknown): FrontendEngagementStatus | null {
  if (!raw || typeof raw !== 'object') return null;
  const s = raw as Record<string, unknown>;

  const rawPhase = str(s.phase) || str(s.state) || 'idle';
  const phase = PHASE_MAP[rawPhase] || rawPhase.toLowerCase();

  return {
    engagementId: str(s.engagementId) || str(s.engagement_id),
    phase,
    currentRound: num(s.currentRound) ?? num(s.current_round),
    maxRounds: num(s.maxRounds) ?? num(s.max_rounds),
    startTime: str(s.startTime) || str(s.start_time) || str(s.startedAt) || str(s.started_at),
    target: str(s.target),
    domain: str(s.domain),
    agentsSpawned: num(s.agentsSpawned) ?? num(s.agents_spawned),
  };
}

// ---- Agent output normalization ----

interface FrontendAgentOutput {
  agentId: string;
  roundId: number;
  prompt?: string;
  response?: string;
  toolCalls?: Array<{
    tool: string;
    input: Record<string, unknown>;
    output?: string;
    durationMs?: number;
  }>;
  startedAt: string;
  completedAt?: string;
  tokenCount?: number;
}

export function normalizeAgentOutput(raw: unknown): FrontendAgentOutput | null {
  if (!raw || typeof raw !== 'object') return null;
  const a = raw as Record<string, unknown>;

  return {
    agentId: str(a.agentId) || str(a.agent_id) || str(a.agent) || 'unknown',
    roundId: num(a.roundId) ?? num(a.round_id) ?? num(a.round) ?? 0,
    prompt: str(a.prompt),
    response: str(a.response) || str(a.result_summary),
    toolCalls: Array.isArray(a.toolCalls) ? a.toolCalls
      : Array.isArray(a.tool_calls) ? a.tool_calls
      : undefined,
    startedAt: str(a.startedAt) || str(a.started_at) || '',
    completedAt: str(a.completedAt) || str(a.completed_at),
    tokenCount: num(a.tokenCount) ?? num(a.token_count),
  };
}

// ---- MITRE heatmap normalization ----

export function normalizeMitreHeatmap(raw: unknown): unknown {
  if (!raw || typeof raw !== 'object') return null;
  const h = raw as Record<string, unknown>;

  // Normalize technique fields: pipeline uses id/name, frontend expects techniqueId/techniqueName
  const rawTechniques = Array.isArray(h.techniques) ? h.techniques as Record<string, unknown>[] : [];
  const techniques = rawTechniques.map((t) => ({
    techniqueId: str(t.techniqueId) || str(t.id) || '',
    techniqueName: str(t.techniqueName) || str(t.name) || '',
    tactic: str(t.tactic) || '',
    count: num(t.count) ?? num(t.attempts) ?? 0,
    successCount: num(t.successCount) ?? num(t.successes) ?? 0,
    lastSeen: str(t.lastSeen) || str(t.last_seen),
  }));

  return {
    tactics: Array.isArray(h.tactics) ? h.tactics : [],
    techniques,
    generatedAt: str(h.generatedAt) || str(h.generated_at) || new Date().toISOString(),
  };
}

// ---- SSE Event normalization ----
// Maps backend event types to frontend event types and normalizes data

type FrontendSseEventType =
  | 'status'
  | 'graph_update'
  | 'attack_result'
  | 'round_complete'
  | 'credential_found'
  | 'agent_output'
  | 'mitre_update'
  | 'heartbeat'
  | 'error';

interface FrontendSseEvent {
  type: FrontendSseEventType;
  timestamp: string;
  data: unknown;
}

const EVENT_TYPE_MAP: Record<string, FrontendSseEventType> = {
  'pipeline:phase': 'status',
  'pipeline:complete': 'status',
  'graph:update': 'graph_update',
  'attack:logged': 'attack_result',
  'round:complete': 'round_complete',
  'round:start': 'status',
  'credential:discovered': 'credential_found',
  'agent:complete': 'agent_output',
  'agent:heartbeat': 'heartbeat',
  'agent:spawn': 'heartbeat',
  'soar:detected': 'heartbeat',
};

export function normalizeSseEvent(event: SSEEvent): FrontendSseEvent | null {
  const frontendType = EVENT_TYPE_MAP[event.type];
  if (!frontendType) return null;

  let data: unknown;

  switch (frontendType) {
    case 'graph_update':
      data = normalizeGraphData(event.data);
      break;
    case 'attack_result':
      data = normalizeAttackResult(event.data);
      break;
    case 'round_complete':
      data = normalizeRound(event.data);
      break;
    case 'credential_found':
      data = normalizeCredential(event.data);
      break;
    case 'agent_output':
      data = normalizeAgentOutput(event.data);
      break;
    case 'mitre_update':
      data = normalizeMitreHeatmap(event.data);
      break;
    case 'status':
      data = normalizeEngagementStatus(event.data);
      break;
    case 'heartbeat':
      data = event.data;
      break;
    default:
      data = event.data;
  }

  if (data === null) return null;

  return {
    type: frontendType,
    timestamp: event.timestamp,
    data,
  };
}

// ---- Utility helpers ----

function str(v: unknown): string | undefined {
  if (typeof v === 'string') return v || undefined;
  if (typeof v === 'number') return String(v);
  return undefined;
}

function num(v: unknown): number | undefined {
  if (typeof v === 'number' && !isNaN(v)) return v;
  if (typeof v === 'string') {
    const n = Number(v);
    if (!isNaN(n)) return n;
  }
  return undefined;
}

function toStringArray(v: unknown): string[] {
  if (Array.isArray(v)) return v.filter((x) => typeof x === 'string');
  return [];
}
