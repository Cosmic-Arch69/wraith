// Prompt template loader with variable substitution
// v3: Added listTemplates() and loadPromptWithProfile()
// v4.0: Parameter intelligence system -- tool manual injection, parameter guidance, failure reflection

import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import type { AgentProfile } from '../types/index.js';
import { getToolGuidance } from './tool-knowledge.js';

const PROMPTS_DIR = process.env.WRAITH_PROMPTS_DIR ?? './prompts';
export async function loadPrompt(
  templateName: string,
  vars: Record<string, string>,
): Promise<string> {
  const filePath = join(PROMPTS_DIR, `${templateName}.md`);
  let content = readFileSync(filePath, 'utf-8');

  for (const [key, value] of Object.entries(vars)) {
    content = content.replaceAll(`{{${key}}}`, value);
  }

  return content;
}

// v3: List all available prompt template names
export function listTemplates(): string[] {
  return readdirSync(PROMPTS_DIR)
    .filter(f => f.endsWith('.md'))
    .map(f => f.replace('.md', ''));
}

// ============================================================================
// v4.0: Parameter Intelligence System
// ============================================================================

// Layer 1: Generate tool guidance from embedded knowledge base (replaces docs/tool-manual.md)
// Maps agent templates to their primary tools, then queries tool-knowledge.ts
const TEMPLATE_TOOL_MAP: Record<string, string[]> = {
  'recon': ['network_scan', 'web_discover', 'ad_enumerate', 'smb_enum'],
  'sqli': ['sql_inject'],
  'cmdi': ['web_discover'],
  'auth-attack': ['brute_force', 'web_discover'],
  'kerberoast': ['kerberos_attack', 'crack_hash'],
  'bruteforce': ['brute_force', 'smb_spray'],
  'lateral': ['lateral_exec', 'smb_spray', 'smb_enum', 'tunnel_proxy'],
  'privesc': ['domain_dump', 'lateral_exec', 'kerberos_attack'],
  'nuclei': ['vuln_scan'],
  'osint-recon': ['network_scan', 'web_discover'],
};

function buildToolGuidanceSection(template: string, profile: AgentProfile): string {
  const tools = TEMPLATE_TOOL_MAP[template];
  if (!tools) return '';

  const context = {
    stealthLevel: profile.stealth_level,
    targetType: inferTargetType(profile),
    priorFailures: extractPriorFailures(profile),
  };

  const sections = tools
    .map(tool => getToolGuidance(tool, context))
    .filter(s => s.length > 0);

  if (sections.length === 0) return '';
  return '\n' + sections.join('\n\n---\n\n') + '\n';
}

function inferTargetType(profile: AgentProfile): string | undefined {
  const ctx = profile.context_vars.round_context?.toLowerCase() ?? '';
  const ip = profile.target_ip;
  if (ctx.includes('dc') || ctx.includes('domain controller') || ip.endsWith('.5')) return 'domain_controller';
  if (ctx.includes('workstation') || ctx.includes('win10') || ctx.includes('win11')) return 'windows_workstation';
  if (ctx.includes('web') || ctx.includes('http') || ctx.includes('apache')) return 'linux_web';
  if (ctx.includes('file') || ctx.includes('smb')) return 'file_server';
  return undefined;
}

function extractPriorFailures(profile: AgentProfile): string[] {
  const ctx = profile.context_vars.round_context ?? '';
  const failures: string[] = [];
  if (ctx.includes('filtered')) failures.push('filtered ports');
  if (ctx.includes('timeout')) failures.push('timeout');
  if (ctx.includes('blocked')) failures.push('blocked');
  if (ctx.includes('locked')) failures.push('account locked out');
  if (ctx.includes('refused')) failures.push('connection refused');
  return failures;
}

// Layer 2: Format planner's parameter guidance for agent injection
function formatParameterGuidance(profile: AgentProfile): string {
  // Extract param_ prefixed context vars (planner-injected parameter overrides)
  const paramVars: Record<string, string> = {};
  let rationale = '';

  for (const [key, value] of Object.entries(profile.context_vars)) {
    if (key.startsWith('param_') && key !== 'param_rationale') {
      // param_network_scan_timing -> network_scan.timing = value
      const parts = key.replace('param_', '').split('_');
      const tool = parts.slice(0, 2).join('_'); // e.g., "network_scan"
      const param = parts.slice(2).join('_');    // e.g., "timing"
      paramVars[`${tool}.${param}`] = value;
    }
    if (key === 'param_rationale') {
      rationale = value;
    }
  }

  if (Object.keys(paramVars).length === 0) return '';

  const lines = [
    '\n## Planner Parameter Guidance',
    '',
    'The planner has analyzed the engagement state and recommends these parameter overrides:',
    '',
  ];

  for (const [param, value] of Object.entries(paramVars)) {
    lines.push(`- **${param}** = \`${value}\``);
  }

  if (rationale) {
    lines.push('', `**Rationale:** ${rationale}`);
  }

  lines.push('', 'Use these as your starting parameters. You may adapt further based on tool output, but START with these values.');

  return lines.join('\n');
}

// Layer 3: Failure reflection and adaptation rules
const FAILURE_REFLECTION_SECTION = `

## Failure Adaptation Protocol

When a tool call fails, returns empty results, or is blocked:

1. **DIAGNOSE**: What specific condition caused the failure?
   - "filtered" / no results → IDS/firewall blocking. Reduce timing, use targeted ports.
   - "timeout" → Tool ran too long. Reduce scope (fewer ports, smaller wordlist).
   - "blocked" / "SOAR" → Defensive system caught the attack. Change technique or parameters.
   - "refused" / "denied" → Authentication/permission issue. Check credentials.
   - "account locked" → Too aggressive brute force. Reduce threads, add jitter.

2. **ADAPT**: Change at least ONE parameter before retrying:
   - Timing: T4→T2 (or lower)
   - Ports: all→targeted (only known-open ports)
   - Threads/tasks: 16→4
   - Scan type: syn→tcp_connect
   - Method: psexec→wmiexec (stealthier)
   - Tool: hydra→medusa, john→hashcat

3. **RETRY**: Execute with modified parameters. Log what you changed and why.

NEVER retry with identical parameters. Each attempt MUST differ from the previous one.
`;

// Structured findings output format
const FINDINGS_SUMMARY_SECTION = `

## MANDATORY: Structured Findings Output

Before completing, you MUST call log_attack() for EVERY significant finding with structured details.
For each finding, include in the details field:
- PORTS: list discovered ports as "PORT/PROTO (SERVICE VERSION)" e.g. "445/tcp (smb 3.1.1)"
- USERS: list discovered users as "DOMAIN\\\\username" e.g. "YASHNET\\\\administrator"
- SHARES: list discovered shares as "\\\\\\\\IP\\\\SHARE (ACCESS)" e.g. "\\\\\\\\172.16.20.5\\\\SYSVOL (READ)"
- CREDS: list credentials as "USER:PASS (scope)" or "USER:HASH (ntlm)"
- VULNS: list vulnerabilities as "CVE-ID or template-id: description (severity)"
- ACCESS: state achieved access level as "ACCESS: none|user|admin|system on IP"

This structured format ensures findings survive to the next round's planner.
`;

// ============================================================================
// Main prompt builder
// ============================================================================

export async function loadPromptWithProfile(
  templateName: string,
  profile: AgentProfile,
  baseVars: Record<string, string>,
): Promise<string> {
  const vars: Record<string, string> = {
    ...baseVars,
    agent_id: profile.id,
    technique: profile.technique,
    technique_name: profile.technique_name,
    target_ip: profile.target_ip,
    target_service: profile.target_service ?? '',
    stealth_level: profile.stealth_level,
    round_context: profile.context_vars.round_context ?? '',
    ...profile.context_vars,
  };

  const prompt = await loadPrompt(templateName, vars);

  // Skip intelligence injection for non-attack agents
  const skipTemplates = ['planner', 'report', 'report-react', 'ontology'];
  if (skipTemplates.includes(templateName)) return prompt;

  // v4.0: Build the parameter intelligence sections
  const sections = [prompt];

  // Layer 1: Tool guidance from embedded knowledge base (context-aware)
  const toolGuidance = buildToolGuidanceSection(templateName, profile);
  if (toolGuidance) sections.push(toolGuidance);

  // Layer 2: Planner's parameter guidance (if provided)
  const paramGuidance = formatParameterGuidance(profile);
  if (paramGuidance) sections.push(paramGuidance);

  // Layer 3: Failure reflection rules
  sections.push(FAILURE_REFLECTION_SECTION);

  // Structured findings output format
  sections.push(FINDINGS_SUMMARY_SECTION);

  return sections.join('\n');
}
