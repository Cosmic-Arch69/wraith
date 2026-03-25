// Wraith MCP tool definitions and handlers
// Provides pentest tools to Claude agents via MCP protocol

import { execSync, spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync, appendFileSync, existsSync, readdirSync, mkdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import type { AttackEvent } from '../types/index.js';
import { CRED_TOOLS, handleCredTool } from './cred-tools.js';
import { GRAPH_TOOLS, handleGraphTool } from './graph-tools.js';
import { ATTACK_TOOLS, handleAttackTool, ATTACK_TOOL_NAMES } from './attack-tools.js';
import { ScopeEnforcer, extractIpsFromCommand } from '../services/scope-enforcer.js';
import { eventBus } from '../api/event-emitter.js';

// v3.7.0: Scope enforcer for execute_command (best-effort IP extraction)
let scopeEnforcer: ScopeEnforcer | null = null;
function getScope(): ScopeEnforcer | null {
  if (!scopeEnforcer) scopeEnforcer = ScopeEnforcer.fromEnv();
  return scopeEnforcer;
}

const CORE_PENTEST_TOOLS = [
  {
    name: 'execute_command',
    description: 'Execute a shell command (Impacket, CrackMapExec, nmap, etc). Returns stdout+stderr.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        command: { type: 'string', description: 'The shell command to run' },
        timeout_sec: { type: 'number', description: 'Timeout in seconds (default 60)' },
      },
      required: ['command'],
    },
  },
  {
    name: 'log_attack',
    description: 'Log an attack event to the structured JSON attack log',
    inputSchema: {
      type: 'object' as const,
      properties: {
        phase: { type: 'string' },
        technique: { type: 'string', description: 'MITRE ATT&CK technique ID (e.g. T1558.003)' },
        techniqueName: { type: 'string' },
        targetIp: { type: 'string' },
        targetUser: { type: 'string' },
        targetService: { type: 'string' },
        targetUrl: { type: 'string' },
        tool: { type: 'string' },
        result: { type: 'string', enum: ['success', 'failed', 'blocked', 'skipped', 'pending'] },
        wazuhRuleExpected: { type: 'string' },
        details: { type: 'string' },
      },
      required: ['phase', 'technique', 'techniqueName', 'tool', 'result', 'wazuhRuleExpected', 'details'],
    },
  },
  {
    name: 'read_file',
    description: 'Read a file from the filesystem',
    inputSchema: {
      type: 'object' as const,
      properties: { path: { type: 'string' } },
      required: ['path'],
    },
  },
  {
    name: 'write_file',
    description: 'Write content to a file',
    inputSchema: {
      type: 'object' as const,
      properties: {
        path: { type: 'string' },
        content: { type: 'string' },
      },
      required: ['path', 'content'],
    },
  },
  {
    name: 'memory_read',
    description: 'Read session memory. No filename = returns ALL agent memory files (use on startup to recover context). With filename = reads that specific file.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        filename: { type: 'string', description: 'e.g. "recon", "kerberoast", "session". Omit to read all.' },
      },
      required: [],
    },
  },
  {
    name: 'memory_write',
    description: 'Write (overwrite) a memory file. Use to save your findings so they survive context compression.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        filename: { type: 'string', description: 'e.g. "recon", "kerberoast", "session"' },
        content: { type: 'string', description: 'Markdown content to write' },
      },
      required: ['filename', 'content'],
    },
  },
  {
    name: 'memory_append',
    description: 'Append content to a memory file without overwriting existing content.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        filename: { type: 'string' },
        content: { type: 'string' },
      },
      required: ['filename', 'content'],
    },
  },
  {
    name: 'check_connectivity',
    description: 'Check if a target IP/host is reachable (detect if SOAR blocked us)',
    inputSchema: {
      type: 'object' as const,
      properties: {
        host: { type: 'string' },
        port: { type: 'number' },
      },
      required: ['host'],
    },
  },
  {
    name: 'validate_file',
    description: 'Validate that a file exists and meets a minimum size threshold',
    inputSchema: {
      type: 'object' as const,
      properties: {
        path: { type: 'string', description: 'Path to the file to validate' },
        min_size_bytes: { type: 'number', description: 'Minimum file size in bytes (default 1024)' },
      },
      required: ['path'],
    },
  },
  {
    // I1: Repeated pre-attack hook -- check SOAR block + log intent in one call
    name: 'preflight_check',
    description: 'Run before any attack. Checks SOAR block status, logs attack intent, returns PROCEED or SKIP. Consolidates check_connectivity + graph_query + log_attack into one call.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        target_ip: { type: 'string', description: 'IP address of the target host' },
        phase: { type: 'string', description: 'Attack phase name (e.g. "web", "lateral")' },
        technique: { type: 'string', description: 'MITRE ATT&CK technique ID (e.g. "T1190")' },
        technique_name: { type: 'string', description: 'Human-readable technique name' },
        tool: { type: 'string', description: 'Tool about to be used' },
        wazuh_rule: { type: 'string', description: 'Expected Wazuh rule ID' },
      },
      required: ['target_ip', 'phase', 'technique', 'technique_name', 'tool', 'wazuh_rule'],
    },
  },
];

export const PENTEST_TOOLS = [
  ...CORE_PENTEST_TOOLS,
  ...CRED_TOOLS,
  ...GRAPH_TOOLS,
  ...ATTACK_TOOLS,
];

const LOG_DIR = process.env.WRAITH_LOG_DIR ?? './attack-logs';
const ATTACK_LOG = join(LOG_DIR, 'attacks.jsonl');
const SOURCE_IP_FILE = join(LOG_DIR, 'source_ip.txt');
const MEMORY_DIR = join(LOG_DIR, 'memory');

function memoryPath(filename: string): string {
  // Sanitize: strip path traversal, force .md extension
  const safe = filename.replace(/[^a-zA-Z0-9_-]/g, '');
  return join(MEMORY_DIR, `${safe}.md`);
}

function ensureMemoryDir() {
  mkdirSync(MEMORY_DIR, { recursive: true });
}

function getSourceIp(): string {
  if (existsSync(SOURCE_IP_FILE)) {
    return readFileSync(SOURCE_IP_FILE, 'utf-8').trim();
  }
  try {
    const result = spawnSync('curl', ['-s', 'https://api.ipify.org'], { timeout: 5000 });
    const ip = result.stdout?.toString().trim() ?? 'unknown';
    writeFileSync(SOURCE_IP_FILE, ip);
    return ip;
  } catch {
    return 'unknown';
  }
}

export function handleTool(name: string, input: Record<string, unknown>): string {
  switch (name) {

    case 'execute_command': {
      const cmd = input.command as string;
      let timeout = ((input.timeout_sec as number) ?? 60) * 1000;

      // v3.7.0: Best-effort scope check on execute_command
      const scope = getScope();
      if (scope) {
        const ips = extractIpsFromCommand(cmd);
        for (const ip of ips) {
          if (!scope.isInScope(ip)) {
            return `SCOPE VIOLATION: Command targets ${ip} which is not in authorized scope. Authorized: ${scope.getAuthorizedList().join(', ')}`;
          }
        }
      }

      // Bug 6: Cracking cap -- max 2 concurrent john/hashcat processes
      if (/\b(john|hashcat)\b/.test(cmd)) {
        try {
          const count = parseInt(
            execSync("pgrep -cf '(john|hashcat)'", { encoding: 'utf-8', timeout: 5000 }).trim(),
            10,
          );
          if (count >= 2) {
            return 'BLOCKED: Maximum 2 concurrent cracking processes. Wait for existing jobs to finish or kill them first.';
          }
        } catch {
          // pgrep returns exit 1 when no matches -- that means 0 running, safe to proceed
        }
      }

      // Bug 16: BloodHound timeout cap at 5 minutes
      if (/bloodhound/i.test(cmd)) {
        timeout = Math.min(timeout, 300000);
      }

      try {
        const output = execSync(cmd, {
          timeout,
          encoding: 'utf-8',
          stdio: ['pipe', 'pipe', 'pipe'],
        });
        return output || '(no output)';
      } catch (err: unknown) {
        const e = err as { stdout?: string; stderr?: string; message?: string };
        return `ERROR:\n${e.stdout ?? ''}\n${e.stderr ?? ''}\n${e.message ?? ''}`;
      }
    }

    case 'log_attack': {
      // v3.9.0: Extract round number from agent name (e.g., "recon-r1-10.0.0.183" -> 1)
      const agentName = process.env.WRAITH_AGENT_NAME || '';
      const roundMatch = agentName.match(/-r(\d+)/);
      const roundId = roundMatch ? parseInt(roundMatch[1], 10) : 0;

      const event = {
        timestamp: new Date().toISOString(),
        phase: input.phase as string,
        technique: input.technique as string,
        techniqueName: input.techniqueName as string,
        target: {
          ip: (input.targetIp as string) ?? '',
          user: input.targetUser as string | undefined,
          service: input.targetService as string | undefined,
          url: input.targetUrl as string | undefined,
        },
        sourceIp: getSourceIp(),
        tool: input.tool as string,
        result: input.result as AttackEvent['result'],
        wazuhRuleExpected: input.wazuhRuleExpected as string,
        details: input.details as string,
        roundId,
        agentId: agentName,
      };
      appendFileSync(ATTACK_LOG, JSON.stringify(event) + '\n');
      eventBus.emit('attack:logged', event);
      return `Logged: ${event.technique} -> ${event.result}`;
    }

    case 'read_file': {
      try {
        return readFileSync(input.path as string, 'utf-8');
      } catch (err) {
        return `Error reading file: ${err}`;
      }
    }

    case 'write_file': {
      try {
        writeFileSync(input.path as string, input.content as string, 'utf-8');
        return `Written: ${input.path}`;
      } catch (err) {
        return `Error writing file: ${err}`;
      }
    }

    case 'memory_read': {
      ensureMemoryDir();
      const filename = input.filename as string | undefined;
      if (filename) {
        const path = memoryPath(filename);
        if (!existsSync(path)) return `(no memory file: ${filename}.md)`;
        return readFileSync(path, 'utf-8');
      }
      // Read all memory files
      try {
        const files = readdirSync(MEMORY_DIR).filter(f => f.endsWith('.md'));
        if (files.length === 0) return '(memory is empty -- this is a fresh run)';
        return files.map(f => {
          const name = f.replace('.md', '');
          const content = readFileSync(join(MEMORY_DIR, f), 'utf-8');
          return `## ${name}\n\n${content}`;
        }).join('\n\n---\n\n');
      } catch {
        return '(memory is empty)';
      }
    }

    case 'memory_write': {
      ensureMemoryDir();
      const path = memoryPath(input.filename as string);
      writeFileSync(path, input.content as string, 'utf-8');
      return `Memory saved: ${input.filename}.md`;
    }

    case 'memory_append': {
      ensureMemoryDir();
      const path = memoryPath(input.filename as string);
      appendFileSync(path, '\n' + (input.content as string), 'utf-8');
      return `Memory updated: ${input.filename}.md`;
    }

    case 'check_connectivity': {
      const host = input.host as string;
      const port = input.port as number | undefined;
      try {
        const cmd = port
          ? `nc -zw3 ${host} ${port} 2>&1 && echo REACHABLE || echo BLOCKED`
          : `ping -c 1 -W 3 ${host} 2>&1 | tail -1`;
        const result = execSync(cmd, { timeout: 10000, encoding: 'utf-8' });
        return result.trim();
      } catch {
        return 'BLOCKED (command failed)';
      }
    }

    case 'validate_file': {
      const filePath = input.path as string;
      const minSize = (input.min_size_bytes as number) ?? 1024;
      try {
        const stat = statSync(filePath);
        if (stat.size < minSize) {
          return `FAILED: File ${filePath} is ${stat.size} bytes (minimum ${minSize} bytes required)`;
        }
        return `VALID: File ${filePath} is ${stat.size} bytes`;
      } catch (err: unknown) {
        const e = err as { code?: string };
        if (e.code === 'ENOENT') {
          return `FAILED: File ${filePath} does not exist`;
        }
        return `FAILED: Cannot stat ${filePath}: ${err}`;
      }
    }

    case 'preflight_check': {
      // I1: Consolidated pre-attack hook -- check block + log intent
      const targetIp = input.target_ip as string;
      const phase = input.phase as string;
      const technique = input.technique as string;
      const techniqueName = input.technique_name as string;
      const tool = input.tool as string;
      const wazuhRule = input.wazuh_rule as string;

      // 1. Check connectivity
      let reachable = true;
      try {
        const connectResult = execSync(`ping -c 1 -W 3 ${targetIp} 2>&1 | tail -1`, {
          timeout: 10000, encoding: 'utf-8',
        });
        if (connectResult.includes('100% packet loss') || connectResult.includes('Unreachable')) {
          reachable = false;
        }
      } catch {
        reachable = false;
      }

      if (!reachable) {
        // Log the skip event
        // v3.9.0: Include round + agent in all attack log entries
        const agentName2 = process.env.WRAITH_AGENT_NAME || '';
        const roundMatch2 = agentName2.match(/-r(\d+)/);
        const roundId2 = roundMatch2 ? parseInt(roundMatch2[1], 10) : 0;

        const skipEvent = {
          timestamp: new Date().toISOString(),
          phase,
          technique,
          techniqueName,
          target: { ip: targetIp },
          sourceIp: getSourceIp(),
          tool,
          result: 'blocked' as const,
          wazuhRuleExpected: wazuhRule,
          details: `SOAR block or host down detected via preflight_check -- skipping attack on ${targetIp}`,
          roundId: roundId2,
          agentId: agentName2,
        };
        appendFileSync(ATTACK_LOG, JSON.stringify(skipEvent) + '\n');
        return `SKIP: host ${targetIp} is not reachable (SOAR block or down)`;
      }

      // 2. Log intent (BEFORE log)
      const agentName3 = process.env.WRAITH_AGENT_NAME || '';
      const roundMatch3 = agentName3.match(/-r(\d+)/);
      const roundId3 = roundMatch3 ? parseInt(roundMatch3[1], 10) : 0;

      const intentEvent = {
        timestamp: new Date().toISOString(),
        phase,
        technique,
        techniqueName,
        target: { ip: targetIp },
        sourceIp: getSourceIp(),
        tool,
        result: 'pending' as const,
        wazuhRuleExpected: wazuhRule,
        details: `ATTEMPTING: ${techniqueName} against ${targetIp}`,
        roundId: roundId3,
        agentId: agentName3,
      };
      appendFileSync(ATTACK_LOG, JSON.stringify(intentEvent) + '\n');

      return `PROCEED: ${targetIp} is reachable. Intent logged. Execute your attack and call log_attack() with the actual result.`;
    }

    default: {
      if (['cred_add', 'cred_query', 'generate_mutations'].includes(name)) {
        return handleCredTool(name, input);
      }
      if (['graph_update', 'graph_query'].includes(name)) {
        return handleGraphTool(name, input);
      }
      if (ATTACK_TOOL_NAMES.includes(name)) {
        return handleAttackTool(name, input);
      }
      return `Unknown tool: ${name}`;
    }
  }
}
