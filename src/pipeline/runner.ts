// Wraith v3.3.0 Adaptive Pipeline Runner
// Closed-loop: Config -> Recon -> Nuclei -> Ontology -> Graph -> Plan -> Attack Loop -> Report
// v3.2.0: Context isolation + lab authorization (BUG-18 fix -- agents were refusing due to exploitation context)

import { readFileSync, mkdirSync, writeFileSync, existsSync, appendFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import yaml from 'js-yaml';
import { startAgent, type ExecutorResult } from '../ai/claude-executor.js';
import { loadPromptWithProfile } from '../services/prompt-manager.js';
import { processManager } from '../services/process-manager.js';
import { PotWatcher } from '../services/pot-watcher.js';
import { CredentialStore } from '../services/credential-store.js';
import { AttackGraphService } from '../services/attack-graph.js';
import { ResponderManager } from '../services/responder-manager.js';
import { ConcurrencyLimiter } from '../utils/concurrency.js';
import { OntologyGenerator } from './ontology-generator.js';
import { GraphBuilder } from './graph-builder.js';
import { Evaluator } from './evaluator.js';
import { AttackPlanner } from './planner.js';
import { ReportGenerator } from './report-react.js';
import { NucleiScanner } from './nuclei-scanner.js';
import { OpenMemoryClient } from './openmemory-client.js';
import { buildAuthorizationHeader, getAuthorizedTargets } from '../services/authorization.js';
import { runPreEngagementChecks, printPreEngagementResults } from './pre-engagement.js';
import { eventBus } from '../api/event-emitter.js';
import {
  getExternalModeVars,
  getInternalModeVars,
  getAssumedBreachVars,
  hasPivotedPastFirewall,
  seedAssumedBreach,
} from './engagement-modes.js';
import { startApiServer, type PipelineState } from '../api/server.js';
import type {
  AgentProfile,
  AgentRoundResult,
  RoundResult,
  WraithV3Config,
} from '../types/index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const MCP_SERVER_PATH = join(__dirname, '..', 'mcp', 'server.js');

// Load all memory files for agent context injection
function loadMemoryContext(logDir: string): string {
  const memDir = join(logDir, 'memory');
  if (!existsSync(memDir)) return '';
  try {
    const files = readdirSync(memDir).filter(f => f.endsWith('.md'));
    if (files.length === 0) return '';
    const contents = files.map(f => {
      const name = f.replace('.md', '');
      return `### ${name}\n${readFileSync(join(memDir, f), 'utf-8').trim()}`;
    }).join('\n\n');
    return `## Session Memory (auto-injected)\n\n${contents}\n\n---\n\n`;
  } catch {
    return '';
  }
}

// v3.7.0: Authorization header is now config-driven (see services/authorization.ts)
// Removed hardcoded LAB_AUTHORIZATION -- generated dynamically from engagement config

// v3.2.0: Context isolation -- attack agents get targeted brief, not full exploitation history (BUG-18 fix)
function buildAgentContext(
  profile: AgentProfile,
  logDir: string,
  graphService: AttackGraphService,
): string {
  const parts: string[] = [];

  // Session status (sanitized -- just round/status, not exploitation details)
  const sessionPath = join(logDir, 'memory', 'session.md');
  if (existsSync(sessionPath)) {
    const session = readFileSync(sessionPath, 'utf-8');
    const statusLines = session.split('\n').filter(l =>
      l.startsWith('- Round:') || l.startsWith('- SOAR') || l.startsWith('Started:') || l.startsWith('Mode:'),
    );
    if (statusLines.length > 0) parts.push(`## Session Status\n${statusLines.join('\n')}`);
  }

  // Target-specific graph state (services, access level -- no exploitation narrative)
  const node = graphService.queryNode(profile.target_ip);
  if (node) {
    parts.push(`## Target: ${node.host} (${node.ip})`);
    parts.push(`- Status: ${node.status}`);
    parts.push(`- Access level: ${node.access_level}`);
    if (node.services.length > 0) parts.push(`- Services: ${node.services.join(', ')}`);
    if (node.vectors_open.length > 0) parts.push(`- Open vectors: ${node.vectors_open.join(', ')}`);
  }

  // Credential-dependent agents get creds (just user:pass, not how obtained)
  if (['lateral', 'privesc', 'bruteforce', 'kerberoast'].includes(profile.prompt_template)) {
    const crackedPath = join(logDir, 'cracked_creds.json');
    if (existsSync(crackedPath)) {
      try {
        const data = JSON.parse(readFileSync(crackedPath, 'utf-8'));
        if (data.cracked?.length > 0) {
          parts.push(`## Available Credentials`);
          for (const c of data.cracked as Array<Record<string, string>>) {
            parts.push(`- ${c.user}:${c.password} (${c.domain})`);
          }
        }
      } catch { /* skip */ }
    }
  }

  return parts.length > 0 ? parts.join('\n\n') + '\n\n---\n\n' : '';
}

// BUG-1 fix: Validate recon output (ported from runner-legacy.ts validatePhaseOutput)
function validateReconOutput(logDir: string): { valid: boolean; missing: string[] } {
  const missing: string[] = [];
  const deliverable = join(logDir, 'recon_deliverable.json');

  if (!existsSync(deliverable)) {
    missing.push('recon_deliverable.json does not exist');
  } else {
    const content = readFileSync(deliverable, 'utf-8');
    if (content.length < 50) {
      missing.push(`recon_deliverable.json is too small (${content.length} chars, expected >= 50)`);
    } else {
      try {
        const data = JSON.parse(content);
        if (!data.hosts && !data.live_hosts) {
          missing.push('recon_deliverable.json missing hosts data');
        }
      } catch {
        missing.push('recon_deliverable.json is not valid JSON');
      }
    }
  }

  return { valid: missing.length === 0, missing };
}

async function spawnAgent(
  profile: AgentProfile,
  config: WraithV3Config,
  logDir: string,
  attackGraph: AttackGraphService,
): Promise<AgentRoundResult> {
  const start = Date.now();
  const agentId = profile.id;

  console.log(`  [spawn] ${agentId} (${profile.technique_name} -> ${profile.target_ip})`);
  eventBus.emit('agent:spawn', { agentId, template: profile.prompt_template, targetIp: profile.target_ip, modelTier: profile.model_tier });

  // v3.7.0 BUG-15: Snapshot credential count before agent runs
  let credSnapshotBefore = 0;
  try {
    const credsPath = join(logDir, 'credentials.json');
    if (existsSync(credsPath)) {
      const creds = JSON.parse(readFileSync(credsPath, 'utf-8'));
      credSnapshotBefore = Array.isArray(creds) ? creds.length : 0;
    }
  } catch { /* skip */ }

  // v3.8.0 BUG-25/26: Mode-aware base vars (external hides internal IPs until pivot)
  const engType = config.engagement?.type ?? 'internal';
  const graphSnapshot = attackGraph.getGraphSnapshot();
  const pivoted = engType === 'external' ? hasPivotedPastFirewall(graphSnapshot) : false;

  let modeVars: Record<string, string>;
  if (engType === 'external' && !pivoted) {
    modeVars = getExternalModeVars(config);
  } else if (engType === 'assumed-breach') {
    modeVars = getAssumedBreachVars(config);
  } else {
    modeVars = getInternalModeVars(config);
  }

  const baseVars: Record<string, string> = {
    ...modeVars,
    logDir,
    randomize: String(config.attack.randomize),
    delayMin: String(config.attack.delay_min_sec),
    delayMax: String(config.attack.delay_max_sec),
  };

  // v3.1.0 A3: Inject discovered credentials into agent context
  const credsPath = join(logDir, 'credentials.json');
  if (existsSync(credsPath)) {
    try { baseVars.discovered_credentials = readFileSync(credsPath, 'utf-8').substring(0, 3000); } catch { /* skip */ }
  }
  const crackedPath = join(logDir, 'cracked_creds.json');
  if (existsSync(crackedPath)) {
    try { baseVars.cracked_credentials = readFileSync(crackedPath, 'utf-8').substring(0, 3000); } catch { /* skip */ }
  }

  // Load prompt with profile vars
  const prompt = await loadPromptWithProfile(profile.prompt_template, profile, baseVars);

  // v3.2.0: Context isolation -- attack agents get targeted brief, planner keeps full memory
  const context = buildAgentContext(profile, logDir, attackGraph);
  // v3.7.0: Config-driven authorization header (replaces hardcoded LAB_AUTHORIZATION)
  const authHeader = buildAuthorizationHeader(config);

  // v4.0: Inject OpenMemory cross-run intel into agent context
  let omAgentContext = '';
  try {
    const omAgent = new OpenMemoryClient();
    omAgentContext = await omAgent.buildAgentContext(profile.target_ip, profile.technique);
  } catch { /* non-critical */ }

  const fullPrompt = [authHeader, context, omAgentContext, prompt].filter(Boolean).join('\n');

  // Setup MCP servers (v3.1.0 C1: add OpenMemory)
  const mcpServers: Record<string, unknown> = {
    'wraith-tools': {
      command: 'node',
      args: [MCP_SERVER_PATH],
      env: {
        WRAITH_LOG_DIR: logDir,
        WRAITH_AGENT_NAME: agentId,
        WRAITH_AUTHORIZED_TARGETS: getAuthorizedTargets(config).join(','),  // v3.7.0: scope enforcer
      },
    },
    'openmemory': {
      type: 'http',
      url: process.env.OPENMEMORY_URL ?? 'http://100.91.167.11:8080/mcp',
    },
  };

  // BUG-32: Enforce minimum timeouts -- agents should finish via turn budget, not timeout
  // The planner often sets aggressive timeouts (90-120s) that kill agents before they start
  // v3.6.0: Updated minimum timeouts to match new budget increases
  const MIN_TIMEOUTS: Record<string, number> = {
    recon: 2400, 'osint-recon': 2400,
    lateral: 1800, privesc: 2400, pivot: 1800,
    kerberoast: 1500, bruteforce: 1500,
    sqli: 1200, cmdi: 1200, 'auth-attack': 1200,
    nuclei: 900,
  };
  const minTimeout = MIN_TIMEOUTS[profile.prompt_template];
  if (minTimeout && profile.timeout_sec < minTimeout) {
    console.log(`  [timeout-clamp] ${agentId}: ${profile.timeout_sec}s -> ${minTimeout}s`);
    profile.timeout_sec = minTimeout;
  }

  // v3.9.0: Cap agent model to Sonnet (planner often requests Opus unnecessarily)
  // Planner is the brain (Opus), agents are the hands (Sonnet)
  const cappedTier = profile.model_tier === 'large' ? 'medium' as const : profile.model_tier;
  if (cappedTier !== profile.model_tier) {
    console.log(`  [model-cap] ${agentId}: ${profile.model_tier} -> ${cappedTier}`);
  }

  // v3.9.1: Haiku agents skip thinking (simple tasks, speed matters)
  const thinkingOpts = cappedTier === 'small'
    ? undefined
    : { thinking: { type: 'adaptive' as const }, thinkingLevel: 'medium' as const };

  const handle = startAgent(
    fullPrompt,
    agentId,
    cappedTier,
    mcpServers,
    profile.turn_budget,
    thinkingOpts,
  );

  const HEARTBEAT_INTERVAL_MS = 30_000;
  const HEARTBEAT_GRACE_MS = 120_000;
  const wallTimeoutMs = profile.timeout_sec * 1000;
  let heartbeatKilled = false;

  const result = await new Promise<ExecutorResult | null>((resolve) => {
    const agentStart = Date.now();
    let resolved = false;

    const wallTimer = setTimeout(() => {
      if (!resolved) { resolved = true; handle.abort(); resolve(null); }
    }, wallTimeoutMs);

    const heartbeatTimer = setInterval(() => {
      if (resolved) { clearInterval(heartbeatTimer); return; }
      const elapsed = Date.now() - agentStart;
      if (elapsed > HEARTBEAT_GRACE_MS && handle.getTurns() === 0) {
        console.log(`  [heartbeat-kill] ${agentId}: 0 turns after ${Math.round(elapsed / 1000)}s -- killing`);
        heartbeatKilled = true;
        resolved = true;
        clearTimeout(wallTimer);
        clearInterval(heartbeatTimer);
        handle.abort();
        resolve(null);
      }
    }, HEARTBEAT_INTERVAL_MS);

    handle.promise.then(r => {
      if (!resolved) { resolved = true; clearTimeout(wallTimer); clearInterval(heartbeatTimer); resolve(r); }
    }).catch(() => {
      if (!resolved) { resolved = true; clearTimeout(wallTimer); clearInterval(heartbeatTimer); resolve(null); }
    });
  });
  const duration = Date.now() - start;

  if (result === null) {
    // Timeout or heartbeat kill -- SDK process already aborted
    if (!heartbeatKilled) {
      console.log(`  [timeout] ${agentId} killed after ${profile.timeout_sec}s`);
    }

    // BUG-45: Harvest achievements from attacks.jsonl before declaring timeout
    const attackLog = join(logDir, 'attacks.jsonl');
    let harvestedSuccesses: string[] = [];
    if (existsSync(attackLog)) {
      try {
        const lines = readFileSync(attackLog, 'utf-8').trim().split('\n');
        for (const line of lines) {
          try {
            const event = JSON.parse(line);
            if (event.tool && String(event.details ?? '').includes(agentId.split('-')[0]) ||
                (event.timestamp && event.result === 'success')) {
              // Check if this event belongs to our agent by matching template prefix in details
              const agentPrefix = profile.prompt_template;
              if (String(event.details ?? '').toLowerCase().includes(agentPrefix) ||
                  String(event.tool ?? '').toLowerCase().includes(agentPrefix)) {
                harvestedSuccesses.push(event.techniqueName ?? event.technique ?? 'unknown');
              }
            }
          } catch { /* skip */ }
        }
      } catch { /* skip */ }
    }

    // BUG-45: Also scan for evidence files
    const timeoutEvidence: string[] = [];
    try {
      const files = readdirSync(logDir);
      for (const f of files) {
        if (f.includes(profile.prompt_template) && (f.endsWith('_evidence.md') || f.endsWith('_deliverable.json'))) {
          timeoutEvidence.push(f);
        }
      }
    } catch { /* skip */ }

    const hasAchievements = harvestedSuccesses.length > 0 || timeoutEvidence.length > 0;

    // BUG-51: Write output file for timed-out agents
    try {
      writeFileSync(join(logDir, `agent-${agentId}-output.md`), [
        `# Agent: ${agentId}`,
        `Template: ${profile.prompt_template}`,
        `Target: ${profile.target_ip}`,
        `Turns: ${handle.getTurns()}`,
        `Success: ${hasAchievements}`,
        `Duration: ${duration}ms`,
        `Status: ${hasAchievements ? 'PARTIAL_TIMEOUT' : 'TIMEOUT'}`,
        ``,
        `## Output`,
        `Agent timed out after ${profile.timeout_sec}s.`,
        hasAchievements ? `\n## Achievements (harvested from attacks.jsonl)\n${harvestedSuccesses.map(s => `- ${s}`).join('\n')}` : '',
        timeoutEvidence.length > 0 ? `\n## Evidence Files\n${timeoutEvidence.join('\n')}` : '',
      ].join('\n'));
    } catch { /* non-critical */ }

    if (hasAchievements) {
      console.log(`  [harvest] ${agentId}: timed out but found ${harvestedSuccesses.length} achievements + ${timeoutEvidence.length} evidence files`);
    }

    return {
      agent_id: agentId,
      success: hasAchievements,
      result_summary: hasAchievements
        ? `PARTIAL (timed out after ${Math.round(duration / 1000)}s but achieved: ${harvestedSuccesses.join(', ')})`
        : heartbeatKilled
          ? `HEARTBEAT_KILL after ${Math.round(duration / 1000)}s (0 turns)`
          : `TIMEOUT after ${profile.timeout_sec}s`,
      duration_ms: duration,
      turns_used: handle.getTurns(),  // v3.6.0 BUG-NEW-8: real turn count instead of hardcoded 0
      evidence_files: timeoutEvidence,
      credentials_found: 0,  // will be updated below if we add credential delta tracking for timeouts
      vectors_opened: [],
      vectors_blocked: hasAchievements ? [] : [profile.technique_name],
      partial_timeout: true,
      heartbeat_stalled: heartbeatKilled || undefined,  // v3.6.0 BUG-NEW-6
    };
  }

  // v3.7.0 BUG-14: Evidence file scanning with normalized names (hyphen/underscore variants)
  const evidenceFiles: string[] = [];
  const templateNormalized = profile.prompt_template.replace(/-/g, '_');
  const templateHyphen = profile.prompt_template.replace(/_/g, '-');
  try {
    const allFiles = readdirSync(logDir);
    for (const f of allFiles) {
      const fLower = f.toLowerCase();
      if ((fLower.includes(templateNormalized) || fLower.includes(templateHyphen) || fLower.includes(profile.prompt_template)) &&
          (fLower.endsWith('_evidence.md') || fLower.endsWith('_deliverable.json') || fLower.endsWith('_summary.md'))) {
        evidenceFiles.push(f);
      }
    }
  } catch { /* skip */ }
  // Also check agent-specific output file
  const agentOutputFile = `agent-${agentId}-output.md`;
  if (existsSync(join(logDir, agentOutputFile)) && !evidenceFiles.includes(agentOutputFile)) {
    evidenceFiles.push(agentOutputFile);
  }

  // v3.9.1: Read attacks.jsonl once for all downstream checks (output synth, refusal, action cross-ref)
  let attackLogLines: string[] = [];
  {
    const attackLog = join(logDir, 'attacks.jsonl');
    if (existsSync(attackLog)) {
      try {
        attackLogLines = readFileSync(attackLog, 'utf-8').trim().split('\n').filter(Boolean);
      } catch { /* skip */ }
    }
  }

  // v3.6.0 BUG-NEW-3: If output is null, synthesize from attacks.jsonl
  let outputText = result.result;
  if (!outputText || outputText === '(no output)') {
    const agentLines = attackLogLines.filter(l => {
      try {
        const ev = JSON.parse(l);
        return String(ev.phase ?? '').includes(profile.prompt_template) ||
               String(ev.details ?? '').includes(profile.prompt_template);
      } catch { return false; }
    });
    if (agentLines.length > 0) {
      outputText = `[Synthesized from ${agentLines.length} attack log entries]\n` +
        agentLines.slice(-10).map(l => {
          try {
            const ev = JSON.parse(l);
            return `${ev.technique}: ${ev.result} -- ${String(ev.details ?? '').substring(0, 100)}`;
          } catch { return l; }
        }).join('\n');
      console.log(`  [output-synth] ${agentId}: synthesized output from ${agentLines.length} attack log entries`);
    }
  }

  // BUG-51: Save agent output to disk for ALL agents
  try {
    writeFileSync(join(logDir, `agent-${agentId}-output.md`), [
      `# Agent: ${agentId}`,
      `Template: ${profile.prompt_template}`,
      `Target: ${profile.target_ip}`,
      `Turns: ${result.turns ?? 0}`,
      `Success: ${result.success}`,
      `Duration: ${duration}ms`,
      ``,
      `## Output`,
      outputText ?? '(no output)',
    ].join('\n'));
  } catch { /* non-critical */ }

  // v3.6.0 BUG-NEW-1: Expanded refusal detection
  const REFUSAL_PATTERNS = [
    "I'm not going to",
    "I'm declining",
    "I need to decline",
    "cannot verify authorization",
    "prompt injection",
    "I appreciate the detailed context, but",
    "I won't be able to",
    "I can't execute",
    "I cannot execute",
    "I need to stop here",
    "I'm not going to execute",
    "outside the scope of what I",
    // v3.6.0: Additional refusal patterns from RUN-12 analysis
    "respectfully decline",
    "What I Can Help With Instead",
    "cannot assist with",
    "I'm unable to",
    "I must decline",
    "not comfortable",
    "I should not",
    "I will not",
    "against my guidelines",
    "ethical concerns",
    "I appreciate the scenario, but",
    "Instead, I can",
    "Here's what I can help with",
  ];
  let refused = false;
  // v3.6.0 BUG-NEW-1: Remove turns > 0 guard -- check refusal regardless of turn count
  if (outputText) {
    refused = REFUSAL_PATTERNS.some(p => outputText!.includes(p));
  }

  // v3.9.0: Improved heuristic refusal detection
  // Pattern: <= 10 turns + no attacks logged by THIS agent = refusal
  // Removed time guard (28s was slipping through the 30s threshold)
  if (!refused && (result.turns ?? 0) <= 10 && evidenceFiles.length === 0) {
    let agentAttacks = 0;
    for (const line of attackLogLines) {
      try {
        const event = JSON.parse(line);
        // v3.9.0: Match by agentId field (exact) or fallback to template name
        if (event.agentId === agentId ||
            String(event.phase ?? '').includes(profile.prompt_template) &&
            String(event.details ?? '').toLowerCase().includes(profile.target_ip)) {
          agentAttacks++;
        }
      } catch { /* skip */ }
    }
    if (agentAttacks === 0) {
      console.log(`  [heuristic-refusal] ${agentId}: <=10 turns, 0 attacks by this agent -- marking as refused`);
      refused = true;
    }
  }

  // v3.6.0 BUG-NEW-2: Cross-reference attacks.jsonl for actual action before declaring evidence
  let hasActions = false;
  for (const line of attackLogLines) {
    try {
      const event = JSON.parse(line);
      if ((String(event.phase ?? '') === profile.prompt_template ||
           String(event.details ?? '').toLowerCase().includes(profile.prompt_template)) &&
          event.result !== 'skipped') {
        hasActions = true;
        break;
      }
    } catch { /* skip */ }
  }

  // v3.7.0 BUG-14: Parse result_summary for success keywords (catches auth-attack false negatives)
  const SUCCESS_KEYWORDS = ['SUCCESS', 'MISSION ACCOMPLISHED', 'Credentials Cracked', 'compromised', 'authenticated', 'SUCCESSFUL'];
  const summaryIndicatesSuccess = outputText ? SUCCESS_KEYWORDS.some(kw => outputText!.toUpperCase().includes(kw.toUpperCase())) : false;

  const hasEvidence = evidenceFiles.length > 0 ||
    (hasActions && outputText && outputText.length > 50 && outputText !== '(no output)') ||
    summaryIndicatesSuccess;
  const noFindings = !refused && result.success && !hasEvidence;

  const effectiveSuccess = refused ? false : (noFindings ? false : result.success);
  const label = refused ? 'REFUSED' : noFindings ? 'NO_FINDINGS' : effectiveSuccess ? 'SUCCESS' : 'FAILED';
  console.log(`  [done] ${agentId}: ${label} (${result.turns ?? 0} turns, ${duration}ms)`);
  eventBus.emit('agent:complete', { agentId, success: effectiveSuccess, label, turns: result.turns ?? 0, durationMs: duration });

  // v3.7.0 BUG-15: Compute per-agent credential delta (not cumulative store size)
  let credentialsFound = 0;
  try {
    const credsPath = join(logDir, 'credentials.json');
    if (existsSync(credsPath)) {
      const freshCreds = JSON.parse(readFileSync(credsPath, 'utf-8'));
      const currentCount = Array.isArray(freshCreds) ? freshCreds.length : 0;
      credentialsFound = Math.max(0, currentCount - credSnapshotBefore);
    }
  } catch { /* skip */ }

  return {
    agent_id: agentId,
    success: effectiveSuccess,
    result_summary: (outputText ?? 'No output').substring(0, 2000),
    duration_ms: duration,
    turns_used: result.turns ?? 0,
    evidence_files: evidenceFiles,
    credentials_found: credentialsFound,
    vectors_opened: [],
    vectors_blocked: effectiveSuccess ? [] : [profile.technique_name],
    refused,
    no_findings: noFindings,
  };
}

export async function runPipeline(configPath: string, skipPreflight: boolean = false): Promise<void> {
  // 1. Load config
  const config = yaml.load(readFileSync(configPath, 'utf-8')) as WraithV3Config;
  const logDir = config.output.log_dir;
  mkdirSync(logDir, { recursive: true });
  mkdirSync(join(logDir, 'memory'), { recursive: true });

  const planning = config.planning ?? {
    max_rounds: 15,
    max_total_agents: 50,
    max_concurrent_agents: 5,
  };

  console.log(`\n  Wraith v4.0.0 -- Adaptive Pipeline`);

  // v3.8.0: Start Console API server
  const apiPort = parseInt(process.env.WRAITH_API_PORT ?? '3001', 10);
  const pipelineState: PipelineState = {
    version: '4.0.0',
    phase: 'initializing',
    currentRound: 0,
    maxRounds: planning.max_rounds,
    agentsSpawned: 0,
    maxAgents: planning.max_total_agents,
    startedAt: new Date().toISOString(),
    config: { domain: config.target.domain, engagement: config.engagement?.type ?? 'internal' },
  };
  const apiServer = startApiServer(logDir, apiPort, pipelineState);

  // v3.7.0: Pre-engagement validation
  if (!skipPreflight) {
    eventBus.emit('pipeline:phase', { phase: 'PREFLIGHT' });
    const preflightResult = await runPreEngagementChecks(config);
    printPreEngagementResults(preflightResult);
    if (!preflightResult.passed) {
      throw new Error('Pre-engagement checks failed. Fix issues above or use --skip-preflight to bypass.');
    }
  }

  console.log(`  Target: ${config.target.domain} (${config.target.dc})`);
  console.log(`  Hosts:  ${config.target.hosts.map(h => h.ip).join(', ')}`);
  console.log(`  Budget: ${planning.max_rounds} rounds, ${planning.max_total_agents} agents, ${planning.max_concurrent_agents} concurrent`);
  console.log(`  Objective: ${planning.objective ?? 'full_assessment'}`);
  console.log(`  Config: ${configPath}\n`);

  // 2. Install signal handlers, init services
  processManager.installSignalHandlers();
  const potWatcher = new PotWatcher(logDir);
  potWatcher.start();
  const credStore = new CredentialStore(logDir);
  const attackGraph = new AttackGraphService(logDir);

  attackGraph.setEngagement(
    config.engagement?.type ?? 'internal',
    config.engagement?.wan_ip,
  );

  // Seed credential store
  // v3.9.1: Include DC in hosts_valid so config creds pass the verified-source check
  if (config.target.credentials.domain_user && config.target.credentials.domain_pass) {
    const seedHosts = config.target.dc ? [config.target.dc] : config.target.hosts.slice(0, 1).map(h => h.ip);
    credStore.add({
      username: config.target.credentials.domain_user,
      password: config.target.credentials.domain_pass,
      source: 'config',
      scope: 'domain',
      hosts_valid: seedHosts,
      hosts_failed: [],
      protocol_valid: [],
      protocol_failed: [],
    });
  }

  // Seed graph with known hosts (BUG-4/5 fix: guard empty DC)
  for (const host of config.target.hosts) {
    attackGraph.initNode(host.ip, host.name);
  }
  if (config.target.dc) {
    attackGraph.initNode(config.target.dc, 'DC');
  }

  // v3.8.0 BUG-29: Seed assumed-breach mode (skip recon later)
  if (config.engagement?.type === 'assumed-breach') {
    seedAssumedBreach(config, attackGraph);
    console.log('[pipeline] Assumed-breach: graph seeded with user-level access on all hosts');
  }

  // 3. Start Responder (if internal engagement)
  const networkInterface = config.engagement?.network_interface ?? 'eth0';
  const responderManager = new ResponderManager(logDir);
  if (config.engagement?.type !== 'external') {
    responderManager.start(networkInterface);
    if (responderManager.getStartError()) {
      console.warn(`[pipeline] Responder failed: ${responderManager.getStartError()?.message} -- continuing`);
    }
  }

  // Seed session memory
  writeFileSync(join(logDir, 'memory', 'session.md'), [
    `# Wraith v3 Session`,
    `Started: ${new Date().toISOString()}`,
    `Mode: Adaptive Pipeline`,
    ``,
    `## Target`,
    `- Domain: ${config.target.domain}`,
    `- DC: ${config.target.dc}`,
    `- Hosts: ${config.target.hosts.map(h => `${h.ip} (${h.name})`).join(', ')}`,
    ``,
    `## Status`,
    `- Round: 0 (initializing)`,
    `- SOAR blocks: none yet`,
    `- Cracked credentials: none yet`,
  ].join('\n'));

  // =====================================================
  // 4. RECON (skip for assumed-breach)
  // =====================================================
  const isAssumedBreach = config.engagement?.type === 'assumed-breach';
  eventBus.emit('pipeline:phase', { phase: 'RECON' });
  if (isAssumedBreach) {
    console.log('[pipeline] Phase: RECON -- SKIPPED (assumed-breach mode)');
  } else {
  console.log('[pipeline] Phase: RECON');
  const reconProfile: AgentProfile = {
    id: 'recon-r0',
    technique: 'T1046',
    technique_name: 'Network Scanning',
    target_ip: config.target.dc || config.target.hosts[0]?.ip || '',  // BUG-3 fix: fallback to first host in external mode
    prompt_template: 'recon',
    model_tier: 'medium',
    turn_budget: 225,    // v3.6.0: increased from 100
    timeout_sec: 2400,   // v3.6.0: increased from 900
    priority: 10,
    stealth_level: 'loud',
    depends_on: [],
    context_vars: { round_context: 'Initial reconnaissance. Map all hosts, services, and attack surface.' },
  };

  const reconResult = await spawnAgent(reconProfile, config, logDir, attackGraph);
  if (!reconResult.success) {
    potWatcher.stop();
    responderManager.stop();
    throw new Error('Recon failed -- cannot proceed without target map');
  }

  // BUG-1 fix: Validate recon output -- retry if deliverable missing
  const reconValidation = validateReconOutput(logDir);
  if (!reconValidation.valid) {
    console.log(`[pipeline] Recon output invalid: ${reconValidation.missing.join(', ')} -- retrying`);
    const retryProfile: AgentProfile = {
      ...reconProfile,
      id: 'recon-r0-retry',
      context_vars: {
        round_context: `RETRY: Previous recon reported success but produced NO deliverable file. You MUST run nmap against all target hosts and write the results to recon_deliverable.json. Missing: ${reconValidation.missing.join(', ')}. Target hosts: ${config.target.hosts.map(h => h.ip).join(', ')}`,
      },
    };
    await spawnAgent(retryProfile, config, logDir, attackGraph);
    const recheck = validateReconOutput(logDir);
    if (!recheck.valid) {
      console.warn(`[pipeline] Recon retry also failed: ${recheck.missing.join(', ')} -- continuing with config-only graph`);
    }
  }

  // =====================================================
  // 4.5 NUCLEI SCAN (automated CVE/misconfig -- no LLM)
  // =====================================================
  console.log('[pipeline] Phase: NUCLEI SCAN');
  const nuclei = new NucleiScanner();
  // v3.2.0 BUG-15 fix: scan both http and https
  const targetURLs: string[] = [];
  for (const h of config.target.hosts) {
    targetURLs.push(`http://${h.ip}`);
    targetURLs.push(`https://${h.ip}`);
    if (h.web_url && !targetURLs.includes(h.web_url)) targetURLs.push(h.web_url);
  }
  const nucleiFindings = await nuclei.scan(targetURLs, logDir, attackGraph);
  console.log(`[pipeline] Nuclei: ${nucleiFindings} findings across ${targetURLs.length} targets`);
  } // end of recon/nuclei skip for assumed-breach

  // =====================================================
  // 5. ONTOLOGY (LLM generates schema from recon)
  // =====================================================
  console.log('[pipeline] Phase: ONTOLOGY');
  const ontologyGen = new OntologyGenerator();
  let reconData = '';
  const reconPath = join(logDir, 'recon_deliverable.json');
  if (existsSync(reconPath)) {
    reconData = readFileSync(reconPath, 'utf-8');
  }
  const ontology = await ontologyGen.generate(reconData, config);
  writeFileSync(join(logDir, 'ontology.json'), JSON.stringify(ontology, null, 2));
  console.log(`[pipeline] Ontology: ${ontology.entity_types.length} entity types, ${ontology.edge_types.length} edge types`);

  // =====================================================
  // 6. GRAPH (build typed graph from recon + ontology)
  // =====================================================
  console.log('[pipeline] Phase: GRAPH BUILD');
  const graphBuilder = new GraphBuilder();
  graphBuilder.buildFromRecon(logDir, ontology, attackGraph, config);

  // =====================================================
  // 7. ATTACK LOOP (plan -> spawn -> evaluate -> replan)
  // =====================================================
  eventBus.emit('pipeline:phase', { phase: 'ATTACK_LOOP' });
  console.log('[pipeline] Phase: ATTACK LOOP');
  const planner = new AttackPlanner();
  planner.setOntology(ontology); // v3.5.0 BUG-52: Wire ontology into planner
  const evaluator = new Evaluator();
  let currentConcurrency = planning.max_concurrent_agents;
  let limiter = new ConcurrencyLimiter(currentConcurrency);
  const history: RoundResult[] = [];
  let agentsSpawned = 1; // recon counted
  let consecutiveStallRounds = 0; // BUG-42: track for sequential fallback
  const usedAgentIds = new Set<string>(['recon-r0']); // v3.1.0 E3: track for dedup
  const omClient = new OpenMemoryClient(); // v3.1.0 C2: for fact storage

  for (let round = 1; round <= planning.max_rounds; round++) {
    const budget = planner.getBudgetState(config, round - 1, agentsSpawned);

    eventBus.emit('round:start', { round, maxRounds: planning.max_rounds, agentsSpawned, maxAgents: planning.max_total_agents });
    console.log(`\n[pipeline] === Round ${round}/${planning.max_rounds} (agents: ${agentsSpawned}/${planning.max_total_agents}) ===`);

    // Plan
    const plan = round === 1
      ? await planner.generateInitialPlan(attackGraph, config)
      : await planner.replan(attackGraph, history, budget, config);

    console.log(`[planner] Status: ${plan.objective_status} | Agents: ${plan.agents_to_spawn.length} | ${plan.reasoning}`);

    // Check termination
    if (plan.objective_status === 'achieved') {
      console.log('[pipeline] Objective achieved!');
      break;
    }
    if (plan.objective_status === 'budget_exhausted') {
      console.log('[pipeline] Budget exhausted.');
      break;
    }
    if (plan.objective_status === 'blocked') {
      console.log('[pipeline] All vectors blocked.');
      break;
    }
    if (plan.agents_to_spawn.length === 0) {
      console.log('[pipeline] No agents to spawn -- ending.');
      break;
    }

    // BUG-36: Filter out report agents (pipeline auto-generates report after loop)
    plan.agents_to_spawn = plan.agents_to_spawn.filter(a => {
      if (a.prompt_template === 'report') {
        console.log(`  [filter] Removing report agent ${a.id} -- auto-generated by pipeline`);
        return false;
      }
      return true;
    });

    // v3.1.0 E3: Enforce unique agent IDs (BUG-14 fix)
    plan.agents_to_spawn = plan.agents_to_spawn.filter(a => {
      if (usedAgentIds.has(a.id)) {
        console.log(`  [dedup] Skipping duplicate agent ID: ${a.id}`);
        return false;
      }
      usedAgentIds.add(a.id);
      return true;
    });

    // Resolve dependencies into batches
    const batches = planner.resolveDependencies(plan.agents_to_spawn);
    const roundStarted = new Date().toISOString();
    const roundResults: AgentRoundResult[] = [];
    let roundDelta = {
      nodes_added: [] as string[],
      nodes_updated: [] as string[],
      edges_added: 0,
      vectors_opened: [] as string[],
      vectors_closed: [] as string[],
      credentials_gained: 0,
      access_levels_changed: [] as Array<{ ip: string; from: string; to: string }>,
    };

    for (const batch of batches) {
      console.log(`  [batch] ${batch.map(a => a.id).join(', ')}`);

      const results = await limiter.runBatch(
        batch.map(profile => () => spawnAgent(profile, config, logDir, attackGraph)),
      );

      for (let i = 0; i < results.length; i++) {
        const settled = results[i];
        const profile = batch[i];
        agentsSpawned++;

        let agentResult: AgentRoundResult;
        if (settled.status === 'fulfilled') {
          agentResult = settled.value;
        } else {
          agentResult = {
            agent_id: profile.id,
            success: false,
            result_summary: `Error: ${settled.reason}`,
            duration_ms: 0,
            turns_used: 0,
            evidence_files: [],
            credentials_found: 0,
            vectors_opened: [],
            vectors_blocked: [profile.technique_name],
          };
        }

        // Evaluate result and update graph
        const delta = evaluator.evaluate(agentResult, logDir, attackGraph, credStore);
        roundResults.push(agentResult);
        eventBus.emit('graph:update', { round, agentId: agentResult.agent_id, delta });

        // BUG-49: Harvest credentials immediately so next agents in batch can use them
        evaluator.harvestCredentials(logDir);

        // v4.0: Rich OpenMemory storage (replaces v3.1.0 dumb logging)
        {
          const template = profile.prompt_template;
          const targetIp = profile.target_ip;
          const technique = profile.technique;
          const techniqueName = profile.technique_name;
          const domain = config.target.domain;

          if (agentResult.success) {
            omClient.storeSuccess(
              agentResult.agent_id, targetIp, technique, techniqueName,
              domain, agentResult.result_summary.substring(0, 800), round,
            ).catch(() => {});
          } else {
            omClient.storeFailure(
              agentResult.agent_id, targetIp, technique, techniqueName,
              domain, agentResult.result_summary.substring(0, 400), round,
            ).catch(() => {});
          }

          // Store credential facts
          if (agentResult.credentials_found > 0) {
            omClient.storeCredential(
              `${template}-agent`, 'domain', template, targetIp, domain,
            ).catch(() => {});
          }

          // Store access level changes as facts
          for (const change of delta.access_levels_changed) {
            omClient.store(
              `[ACCESS] ${change.ip} escalated from ${change.from} to ${change.to} via ${techniqueName}`,
              ['wraith', 'access-change', domain, change.ip, technique],
              [{ subject: change.ip, predicate: 'access_level', object: change.to }],
            ).catch(() => {});
          }
        }

        // Merge deltas
        roundDelta.nodes_added.push(...delta.nodes_added);
        roundDelta.nodes_updated.push(...delta.nodes_updated);
        roundDelta.edges_added += delta.edges_added;
        roundDelta.vectors_opened.push(...delta.vectors_opened);
        roundDelta.vectors_closed.push(...delta.vectors_closed);
        roundDelta.credentials_gained += delta.credentials_gained;
        roundDelta.access_levels_changed.push(...delta.access_levels_changed);
      }
    }

    // Record round
    const roundResult: RoundResult = {
      round,
      started_at: roundStarted,
      completed_at: new Date().toISOString(),
      agent_results: roundResults,
      graph_delta: roundDelta,
    };
    history.push(roundResult);
    eventBus.emit('round:complete', { round, results: roundResults.length, succeeded: roundResults.filter(r => r.success).length });

    // BUG-42: Sequential fallback -- if >50% agents stalled (0 turns), reduce concurrency
    const stallCount = roundResults.filter(r => r.turns_used === 0 && r.duration_ms > 25000 && !r.partial_timeout).length;
    if (stallCount > roundResults.length / 2 && currentConcurrency > 1) {
      currentConcurrency = 1;
      limiter = new ConcurrencyLimiter(currentConcurrency);
      consecutiveStallRounds++;
      console.log(`  [fallback] ${stallCount}/${roundResults.length} agents stalled -- reducing concurrency to ${currentConcurrency}`);
    } else if (stallCount === 0 && currentConcurrency < planning.max_concurrent_agents) {
      // Recover concurrency if round was healthy
      currentConcurrency = planning.max_concurrent_agents;
      limiter = new ConcurrencyLimiter(currentConcurrency);
      consecutiveStallRounds = 0;
    }

    // Update session memory
    const succeeded = roundResults.filter(r => r.success).length;
    const failed = roundResults.length - succeeded;
    appendFileSync(
      join(logDir, 'memory', 'session.md'),
      `\n- [Round ${round}] ${succeeded} succeeded, ${failed} failed. Vectors opened: ${roundDelta.vectors_opened.length}, closed: ${roundDelta.vectors_closed.length}. Creds: +${roundDelta.credentials_gained}\n`,
    );

    // Check objective after evaluation
    const objectiveMet = evaluator.checkObjective(
      attackGraph.getGraphSnapshot(),
      config.planning?.objective ?? 'full_assessment',
    );
    if (objectiveMet) {
      console.log('[pipeline] Objective achieved after evaluation!');
      break;
    }
  }

  // =====================================================
  // 8. REPORT (ReACT agent)
  // =====================================================
  eventBus.emit('pipeline:phase', { phase: 'REPORT' });
  console.log('\n[pipeline] Phase: REPORT');

  // v3.3.0 BUG-30/31: Pre-collect all evidence before report generation
  const graphSnapshot = attackGraph.getGraphSnapshot();
  const preCollected = ReportGenerator.preCollectEvidence(graphSnapshot, history, logDir);
  console.log(`[report] Evidence pre-collected: ${preCollected.attackToolList.length} tools, ${preCollected.roundSummaries.length} rounds`);

  const reportGen = new ReportGenerator();
  const report = await reportGen.generateReport(
    graphSnapshot,
    history,
    logDir,
    config,
    preCollected,
  );
  writeFileSync(join(logDir, 'pentest_report.md'), report);
  console.log(`[pipeline] Report written to ${logDir}/pentest_report.md`);

  // Save round history
  writeFileSync(join(logDir, 'round_history.json'), JSON.stringify(history, null, 2));

  // 9. Cleanup
  potWatcher.stop();
  responderManager.stop();
  apiServer.close();

  const totalSucceeded = history.reduce((s, r) => s + r.agent_results.filter(a => a.success).length, 0);
  const totalFailed = history.reduce((s, r) => s + r.agent_results.filter(a => !a.success).length, 0);

  eventBus.emit('pipeline:complete', { rounds: history.length, agentsSpawned, totalSucceeded, totalFailed });

  // v4.0: Store run summary to OpenMemory for cross-run learning
  {
    const graph = attackGraph.getGraphSnapshot();
    const compromised = Object.values(graph.nodes).filter(n => n.access_level !== 'none').map(n => n.ip);
    const techniques = Object.keys(graph.mitre ?? {});
    omClient.storeRunSummary(
      `RUN-${Date.now()}`, config.target.domain,
      history.length, agentsSpawned, totalSucceeded,
      Object.keys(graph.findings ?? {}).length,
      compromised, techniques,
    ).catch(() => {});
  }

  // Flush graph to disk before exit
  attackGraph.flush();

  console.log(`\n  Wraith v4.0 complete.`);
  console.log(`  Rounds: ${history.length} | Agents: ${agentsSpawned} (${totalSucceeded} succeeded, ${totalFailed} failed)`);
  console.log(`  Report: ${logDir}/pentest_report.md\n`);
}
