// v3.9.0: Client-side Zod schemas for SSE event validation
// Safety net -- validates + transforms data before it reaches Zustand stores.
// Server normalizes first; these catch anything that slips through.
// Built for Zod v4.

import { z } from 'zod'

// ---- Graph ----

export const GraphNodeSchema = z.looseObject({
  id: z.string().default('unknown'),
  label: z.string().default('unknown'),
  type: z.string().default('host'),
  ip: z.string().optional().default(''),
  os: z.string().optional(),
  accessLevel: z.string().default('none'),
  services: z.array(z.string()).optional().default([]),
  tags: z.array(z.string()).optional().default([]),
})

export const GraphEdgeSchema = z.looseObject({
  id: z.string().default('e-0'),
  source: z.string().default(''),
  target: z.string().default(''),
  type: z.string().default('network'),
  label: z.string().optional().default(''),
})

export const GraphDataSchema = z.object({
  nodes: z.array(GraphNodeSchema).default([]),
  edges: z.array(GraphEdgeSchema).default([]),
  updatedAt: z.string().default(''),
})

// ---- Attack Result ----

export const AttackResultSchema = z.looseObject({
  id: z.string().default(''),
  roundId: z.coerce.number().default(0),
  agentId: z.string().default('unknown'),
  target: z.string().default(''),
  tool: z.string().default(''),
  status: z.string().default('unknown'),
  output: z.string().optional(),
  credential: z.string().optional(),
  timestamp: z.string().default(''),
  durationMs: z.number().optional(),
  mitreId: z.string().optional(),
  mitreTactic: z.string().optional(),
})

// ---- Round ----

export const AgentSummarySchema = z.looseObject({
  agentId: z.string().default('unknown'),
  status: z.enum(['success', 'failed', 'timeout']).default('failed'),
  summary: z.string().default(''),
  tool: z.string().optional(),
  target: z.string().optional(),
})

export const RoundSchema = z.looseObject({
  id: z.coerce.number().default(0),
  startedAt: z.string().default(''),
  completedAt: z.string().optional(),
  attackCount: z.coerce.number().default(0),
  successCount: z.coerce.number().default(0),
  failureCount: z.coerce.number().default(0),
  newCredentials: z.coerce.number().default(0),
  planSummary: z.string().optional(),
  agents: z.array(AgentSummarySchema).optional(),
})

// ---- Credential ----

export const CredentialSchema = z.looseObject({
  id: z.string().default(''),
  username: z.string().default('unknown'),
  domain: z.string().optional(),
  hash: z.string().optional(),
  plaintext: z.string().optional(),
  type: z.string().default('unknown'),
  source: z.string().default('unknown'),
  foundAt: z.string().default(''),
  usedIn: z.array(z.string()).optional(),
})

// ---- Engagement Status ----

export const EngagementStatusSchema = z.looseObject({
  engagementId: z.string().optional(),
  phase: z.string().default('idle'),
  currentRound: z.coerce.number().optional(),
  maxRounds: z.coerce.number().optional(),
  startTime: z.string().optional(),
  target: z.string().optional(),
  domain: z.string().optional(),
})

// ---- Agent Output ----

export const AgentOutputSchema = z.looseObject({
  agentId: z.string().default('unknown'),
  roundId: z.coerce.number().default(0),
  prompt: z.string().optional(),
  response: z.string().optional(),
  toolCalls: z.array(z.object({
    tool: z.string(),
    input: z.record(z.string(), z.unknown()).default({}),
    output: z.string().optional(),
    durationMs: z.number().optional(),
  })).optional(),
  startedAt: z.string().default(''),
  completedAt: z.string().optional(),
  tokenCount: z.number().optional(),
})

// ---- MITRE Heatmap ----

export const MitreTechniqueHeatSchema = z.looseObject({
  techniqueId: z.string().default(''),
  techniqueName: z.string().default(''),
  tactic: z.string().default(''),
  count: z.coerce.number().default(0),
  successCount: z.coerce.number().default(0),
  lastSeen: z.string().optional(),
})

export const MitreHeatmapSchema = z.looseObject({
  tactics: z.array(z.string()).default([]),
  techniques: z.array(MitreTechniqueHeatSchema).default([]),
  generatedAt: z.string().default(''),
})

// ---- SSE Event Parser ----

const SseEventSchema = z.object({
  type: z.string(),
  data: z.unknown(),
  timestamp: z.string().default(''),
})

export type ValidatedGraphData = z.infer<typeof GraphDataSchema>
export type ValidatedAttackResult = z.infer<typeof AttackResultSchema>
export type ValidatedRound = z.infer<typeof RoundSchema>
export type ValidatedCredential = z.infer<typeof CredentialSchema>
export type ValidatedEngagementStatus = z.infer<typeof EngagementStatusSchema>
export type ValidatedAgentOutput = z.infer<typeof AgentOutputSchema>
export type ValidatedMitreHeatmap = z.infer<typeof MitreHeatmapSchema>

export type ParsedSseResult =
  | { type: 'status'; data: ValidatedEngagementStatus }
  | { type: 'graph_update'; data: ValidatedGraphData }
  | { type: 'attack_result'; data: ValidatedAttackResult }
  | { type: 'round_complete'; data: ValidatedRound }
  | { type: 'credential_found'; data: ValidatedCredential }
  | { type: 'agent_output'; data: ValidatedAgentOutput }
  | { type: 'mitre_update'; data: ValidatedMitreHeatmap }
  | { type: 'heartbeat'; data: unknown }

const SCHEMA_MAP: Record<string, z.ZodType> = {
  status: EngagementStatusSchema,
  graph_update: GraphDataSchema,
  attack_result: AttackResultSchema,
  round_complete: RoundSchema,
  credential_found: CredentialSchema,
  agent_output: AgentOutputSchema,
  mitre_update: MitreHeatmapSchema,
}

export function parseSseEvent(raw: unknown): ParsedSseResult | null {
  const envelope = SseEventSchema.safeParse(raw)
  if (!envelope.success) {
    console.warn('[SSE Schema] Invalid envelope:', envelope.error.issues)
    return null
  }

  const { type, data } = envelope.data

  if (type === 'heartbeat') {
    return { type: 'heartbeat', data }
  }

  if (type === 'error' || type === 'connected') {
    return null
  }

  const schema = SCHEMA_MAP[type]
  if (!schema) {
    console.info('[SSE Schema] Unknown event type:', type)
    return null
  }

  const result = schema.safeParse(data)
  if (!result.success) {
    console.warn(`[SSE Schema] Validation failed for ${type}:`, result.error.issues)
    return null
  }

  return { type, data: result.data } as ParsedSseResult
}
