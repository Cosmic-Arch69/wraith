// Prompt template loader with variable substitution
// v3: Added listTemplates() and loadPromptWithProfile()

import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import type { AgentProfile } from '../types/index.js';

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

// v3: Load a prompt and inject AgentProfile context_vars + agent metadata
// v4.0: Mandatory structured findings section appended to every agent prompt
// Forces agents to self-summarize findings, making evaluator extraction reliable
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
  // v4.0: Append structured findings requirement to all attack agent prompts
  // Skip for planner, report, ontology (they don't call log_attack)
  const skipTemplates = ['planner', 'report', 'report-react', 'ontology'];
  if (skipTemplates.includes(templateName)) return prompt;
  return prompt + FINDINGS_SUMMARY_SECTION;
}
