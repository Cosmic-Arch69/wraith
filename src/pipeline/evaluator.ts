// Evaluator -- rule-based agent result evaluation (not LLM)
// Parses attacks.jsonl, evidence files, and credential store to update the attack graph
// v3: Saves API calls by using deterministic rules instead of LLM judgment

import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { AttackGraphService } from '../services/attack-graph.js';
import { CredentialStore } from '../services/credential-store.js';
import {
  ACCESS_LEVEL_RANK,
} from '../types/index.js';
import type {
  AgentRoundResult,
  AttackGraph,
  FindingSeverity,
  GraphDelta,
} from '../types/index.js';

// v3.6.0 BUG-NEW-4/7: Only allow access level upgrades, never downgrades
function isAccessUpgrade(current: string, proposed: string): boolean {
  return (ACCESS_LEVEL_RANK[proposed] ?? 0) > (ACCESS_LEVEL_RANK[current] ?? 0);
}

interface AttackLogEntry {
  timestamp: string;
  phase: string;
  technique: string;
  techniqueName: string;
  target: { ip: string; user?: string; service?: string; url?: string };
  result: 'success' | 'failed' | 'blocked' | 'skipped' | 'pending';
  tool: string;
  details: string;
}

export class Evaluator {
  private lastEvalLine = 0;

  evaluate(
    result: AgentRoundResult,
    logDir: string,
    graph: AttackGraphService,
    credStore: CredentialStore,
  ): GraphDelta {
    const delta: GraphDelta = {
      nodes_added: [],
      nodes_updated: [],
      edges_added: 0,
      vectors_opened: [],
      vectors_closed: [],
      credentials_gained: 0,
      access_levels_changed: [],
    };

    // 1. Parse new attack log entries since last evaluation
    const newAttacks = this.parseNewAttacks(logDir);
    for (const attack of newAttacks) {
      this.processAttack(attack, graph, delta);
    }

    // 2. Check evidence files for keywords
    if (result.evidence_files.length > 0) {
      this.processEvidence(result, logDir, graph, delta);
    }

    // 3. Check credential store for new additions
    const credsBefore = result.credentials_found;
    const credsNow = credStore.getAll().length;
    if (credsNow > credsBefore) {
      delta.credentials_gained = credsNow - credsBefore;
    }

    // 4. Update graph with agent result
    const graphSnapshot = graph.getGraphSnapshot();
    // v3.9.1: Extract IP from agent_id via regex (handles -ont suffix from ontology agents)
    const ipMatch = result.agent_id.match(/(\d+\.\d+\.\d+\.\d+)/);
    const targetNode = ipMatch ? graphSnapshot.nodes[ipMatch[1]] : undefined;
    if (targetNode) {
      delta.nodes_updated.push(targetNode.ip);
    }

    // Mark vectors based on success/failure
    for (const v of result.vectors_opened) {
      if (!delta.vectors_opened.includes(v)) delta.vectors_opened.push(v);
    }
    for (const v of result.vectors_blocked) {
      if (!delta.vectors_closed.includes(v)) delta.vectors_closed.push(v);
    }

    graph.addTimeline(
      result.agent_id,
      result.success ? 'succeeded' : 'failed',
      result.result_summary.substring(0, 200),
    );

    // v3.6.0 BUG-NEW-9: Deduplicate access_levels_changed by IP, keep highest-level change
    if (delta.access_levels_changed.length > 1) {
      const best = new Map<string, { ip: string; from: string; to: string }>();
      for (const change of delta.access_levels_changed) {
        const existing = best.get(change.ip);
        if (!existing || (ACCESS_LEVEL_RANK[change.to] ?? 0) > (ACCESS_LEVEL_RANK[existing.to] ?? 0)) {
          best.set(change.ip, change);
        }
      }
      delta.access_levels_changed = Array.from(best.values());
    }

    return delta;
  }

  checkObjective(graph: AttackGraph, objective: string): boolean {
    const nodes = Object.values(graph.nodes);

    switch (objective) {
      case 'domain_admin':
        // Check if any node has system access on DC
        return nodes.some(
          n => n.access_level === 'system' && (n.host.toLowerCase().includes('dc') || n.ip === graph.nodes[Object.keys(graph.nodes)[0]]?.ip),
        );

      case 'full_assessment':
        // All viable vectors have been attempted
        return nodes.every(n => n.vectors_open.length === 0);

      case 'web_only':
        // All web vectors attempted
        return nodes.every(
          n => !n.vectors_open.some(v => v.includes('web') || v.includes('sqli') || v.includes('cmdi')),
        );

      case 'cred_harvest': {
        // Credential count meets threshold (5 by default)
        const totalCreds = nodes.reduce(
          (sum, n) => sum + (n.notes.filter(note => note.toLowerCase().includes('credential')).length),
          0,
        );
        return totalCreds >= 5;
      }

      default:
        return false;
    }
  }

  private parseNewAttacks(logDir: string): AttackLogEntry[] {
    const attacksPath = join(logDir, 'attacks.jsonl');
    if (!existsSync(attacksPath)) return [];

    const lines = readFileSync(attacksPath, 'utf-8').trim().split('\n').filter(Boolean);
    const newLines = lines.slice(this.lastEvalLine);
    this.lastEvalLine = lines.length;

    return newLines
      .map(line => {
        try {
          return JSON.parse(line) as AttackLogEntry;
        } catch {
          return null;
        }
      })
      .filter((e): e is AttackLogEntry => e !== null);
  }

  private processAttack(
    attack: AttackLogEntry,
    graph: AttackGraphService,
    delta: GraphDelta,
  ): void {
    const ip = attack.target.ip;
    if (!ip || ip === 'N/A' || ip === 'broadcast') return;

    // Ensure node exists
    const isNew = graph.initNode(ip, ip);
    if (isNew) delta.nodes_added.push(ip);

    // v4.0: Track MITRE technique usage on every attack
    if (attack.technique && attack.technique !== 'T0000') {
      graph.recordMitreUse(attack.technique, attack.result === 'success');
    }

    switch (attack.result) {
      case 'success':
        graph.updateNode(ip, { status: 'up' });
        delta.nodes_updated.push(ip);

        // v4.0: Create Finding node for every successful attack
        if (attack.details && attack.technique) {
          const findingId = `finding-${attack.technique}-${ip}-${Date.now()}`;
          graph.addFinding({
            id: findingId,
            hostIp: ip,
            title: `${attack.techniqueName} on ${ip}`,
            severity: this.techniqueSeverity(attack.technique),
            technique: attack.technique,
            techniqueName: attack.techniqueName,
            evidence: attack.details.substring(0, 500),
            tool: attack.tool ?? 'unknown',
            agentId: (attack as unknown as Record<string, unknown>).agentId as string ?? 'unknown',
            round: (attack as unknown as Record<string, unknown>).roundId as number ?? 0,
          });
        }

        // v3.9.0: Extract discovered services from successful scan results
        if (attack.details && (attack.technique === 'T1046' || attack.tool?.includes('nmap'))) {
          const portMatches = attack.details.match(/(\d+)\/tcp\s+\(([^)]+)\)/g) ??
                              attack.details.match(/(\d+)\/tcp/g) ?? [];
          const services = portMatches.map(m => {
            const port = m.match(/(\d+)/)?.[1];
            const svc = m.match(/\(([^)]+)\)/)?.[1] || '';
            return port ? (svc ? `${svc}:${port}` : `tcp:${port}`) : null;
          }).filter(Boolean) as string[];
          if (services.length > 0) {
            graph.updateNode(ip, { services });
            // v4.0: Create structured Port + Service nodes from nmap output
            for (const svcStr of services) {
              const [svcName, portStr] = svcStr.includes(':') ? svcStr.split(':') : ['unknown', svcStr];
              const portNum = parseInt(portStr, 10);
              if (portNum > 0) {
                graph.addPort(ip, portNum);
                if (svcName !== 'tcp' && svcName !== 'unknown') {
                  graph.addService(ip, portNum, svcName);
                }
              }
            }
          }
        }

        // v4.0: Parse structured findings format (PORTS:, VULNS:, etc.)
        this.parseStructuredFindings(attack.details, ip, graph);

        // v4.0: Extract AD users from attack output (DOMAIN\username patterns)
        if (attack.details) {
          const userMatches = attack.details.match(/([A-Z][A-Z0-9.-]+)\\([a-zA-Z0-9._-]+)/g) ?? [];
          for (const match of [...new Set(userMatches)]) {
            const parts = match.split('\\');
            if (parts.length === 2 && parts[0].length > 1 && parts[1].length > 1) {
              const [domain, username] = parts;
              graph.addUserAccount({
                id: match,
                username,
                domain,
                groups: [],
              });
            }
          }

          // v4.0: Extract SMB shares (\\ip\sharename patterns)
          const shareMatches = attack.details.match(/\\\\[\d.]+\\([A-Za-z0-9$_-]+)/g) ?? [];
          for (const shareMatch of [...new Set(shareMatches)]) {
            const shareName = shareMatch.split('\\').pop() ?? '';
            if (shareName && shareName !== 'IPC$') {
              graph.addShare({
                id: shareMatch,
                hostIp: ip,
                name: shareName,
                accessLevel: 'unknown',
              });
            }
          }
        }
        // v3.9.0: Hostname discovery -- in external mode, don't rename the WAN node.
        // Instead, create a separate internal node linked via port-forward.
        {
          const currentNode = graph.queryNode(ip);
          if (currentNode && attack.details) {
            const hostnameMatch = attack.details.match(/hostname[:\s]+([A-Za-z0-9_.-]+)/i) ??
                                  attack.details.match(/\b(pfSense|DC\d|Win\d+PC\d+|[A-Z][A-Z0-9-]+\.[a-z]+)\b/);
            if (hostnameMatch) {
              const discoveredHostname = hostnameMatch[1];
              const snapshot = graph.getGraphSnapshot();
              const isWanNode = snapshot.wan_ip === ip;
              const isExternalMode = snapshot.engagement_type === 'external';

              if (isWanNode && isExternalMode) {
                // WAN node in external mode -- keep perimeter label, create internal node
                // Check if there's an internal IP in the details (e.g., "internal IP 172.16.20.103")
                const internalIpMatch = attack.details.match(/internal\s+(?:IP|ip|address)[:\s]*(\d+\.\d+\.\d+\.\d+)/i)
                  ?? attack.details.match(/\b(172\.16\.\d+\.\d+|192\.168\.\d+\.\d+)\b/);
                if (internalIpMatch) {
                  const internalIp = internalIpMatch[1];
                  if (!graph.queryNode(internalIp)) {
                    graph.initNode(internalIp, discoveredHostname);
                    graph.addEdge(ip, internalIp, 'port-forward');
                    delta.nodes_added.push(internalIp);
                    delta.edges_added++;
                  }
                }
                // Label WAN node as perimeter if still using raw IP
                if (currentNode.host === ip) {
                  graph.updateNode(ip, { host: `pfSense-WAN` } as Partial<import('../types/index.js').AttackGraphNode>);
                }
              } else if (currentNode.host === ip) {
                // Non-WAN node or internal mode -- rename normally
                graph.updateNode(ip, { host: discoveredHostname } as Partial<import('../types/index.js').AttackGraphNode>);
              }
            }
          }
        }
        // v3.2.0 BUG-20: Recognize SYSTEM/admin access from ANY phase (including recon)
        if (attack.details) {
          const detailsLower = attack.details.toLowerCase();
          if (detailsLower.includes('nt authority\\system') || detailsLower.includes('nt authority/system') ||
              (detailsLower.includes('system') && (detailsLower.includes('webshell') || detailsLower.includes('rce')))) {
            const node = graph.queryNode(ip);
            const prev = node?.access_level ?? 'none';
            if (isAccessUpgrade(prev, 'system')) {
              graph.updateNode(ip, { access_level: 'system' });
              delta.access_levels_changed.push({ ip, from: prev, to: 'system' });
            }
          }
        }
        // v3.9.0: Discover new hosts from attack output (internal IPs, routing tables)
        if (attack.details) {
          // Match internal IPs like 172.16.20.x, 192.168.x.x that aren't the target
          const internalIPs = attack.details.match(/\b(172\.16\.\d+\.\d+|192\.168\.\d+\.\d+)\b/g) ?? [];
          for (const discoveredIP of [...new Set(internalIPs)]) {
            if (discoveredIP === ip) continue; // Skip self
            if (graph.queryNode(discoveredIP)) continue; // Already known
            // Extract hostname if mentioned near the IP
            const hostnamePattern = new RegExp(`(DC1|WIN\\d+PC\\d+|[A-Z][A-Z0-9-]+)\\s*[:(]?\\s*${discoveredIP.replace(/\./g, '\\.')}|${discoveredIP.replace(/\./g, '\\.')}\\s*[:(]?\\s*(DC1|WIN\\d+PC\\d+|[A-Z][A-Z0-9-]+)`, 'i');
            const hostMatch = attack.details.match(hostnamePattern);
            const hostname = hostMatch?.[1] || hostMatch?.[2] || discoveredIP;
            graph.initNode(discoveredIP, hostname);
            graph.addEdge(ip, discoveredIP, 'discovered-via-recon');
            delta.nodes_added.push(discoveredIP);
            delta.edges_added++;
          }
        }
        // v3.6.0 BUG-NEW-4/7: Monotonic access level updates for lateral and privesc
        if (attack.phase === 'lateral' || attack.technique.startsWith('T1021')) {
          const node = graph.queryNode(ip);
          const currentLevel = node?.access_level ?? 'none';
          if (isAccessUpgrade(currentLevel, 'user')) {
            graph.updateNode(ip, { access_level: 'user' });
            delta.access_levels_changed.push({ ip, from: currentLevel, to: 'user' });
          }
        }
        if (attack.phase === 'privesc' || attack.technique.startsWith('T1068')) {
          const node = graph.queryNode(ip);
          const currentLevel = node?.access_level ?? 'none';
          // BUG-34: Promote to system if SYSTEM-level indicators present in details
          const SYSTEM_INDICATORS = ['system', 'nt authority', 'nt authority\\system', 'root', 'secretsdump', 'dcsync', 'sam hashes', 'domain admin'];
          const detailsLower = attack.details?.toLowerCase() ?? '';
          const isSystemLevel = SYSTEM_INDICATORS.some(indicator => detailsLower.includes(indicator));
          const targetLevel = isSystemLevel ? 'system' : 'admin';
          if (isAccessUpgrade(currentLevel, targetLevel)) {
            graph.updateNode(ip, { access_level: targetLevel });
            delta.access_levels_changed.push({ ip, from: currentLevel, to: targetLevel });
          }
        }
        break;

      case 'blocked': {
        // v3.3.0 BUG-23: Only mark as SOAR-blocked if details contain SOAR-specific indicators
        const isSoar = this.isSoarIndicator(attack.details);
        if (isSoar) {
          graph.addSoarBlock(ip);
        } else {
          // Non-SOAR block (connection refused, service down) -- close vector, keep host up
          graph.updateNode(ip, { status: 'up' });
          if (attack.techniqueName) {
            const vectorName = this.techniqueToVector(attack.technique);
            if (vectorName) {
              graph.updateNode(ip, { vectors_blocked: [vectorName] });
              delta.vectors_closed.push(`${ip}:${vectorName}`);
            }
          }
        }
        delta.nodes_updated.push(ip);
        break;
      }

      case 'failed':
        // Mark the specific vector as blocked
        if (attack.techniqueName) {
          const vectorName = this.techniqueToVector(attack.technique);
          if (vectorName) {
            graph.updateNode(ip, { vectors_blocked: [vectorName] });
            delta.vectors_closed.push(`${ip}:${vectorName}`);
          }
        }
        break;

      case 'skipped':
        // BUG-32: Skipped events should not count as failures -- no action
        break;

      case 'pending':
        // BUG-33: In-progress intent events -- skip until resolved
        break;
    }
  }

  private processEvidence(
    result: AgentRoundResult,
    logDir: string,
    graph: AttackGraphService,
    delta: GraphDelta,
  ): void {
    for (const file of result.evidence_files) {
      const filePath = join(logDir, file);
      if (!existsSync(filePath)) continue;

      try {
        const content = readFileSync(filePath, 'utf-8');

        // Check for success indicators
        if (/\bSUCCESS\b/i.test(content) || /\bshell\s+obtained\b/i.test(content)) {
          // Extract target IP from filename or content
          const ipMatch = content.match(/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/);
          if (ipMatch) {
            graph.updateNode(ipMatch[1], { status: 'up' });
            delta.nodes_updated.push(ipMatch[1]);
          }
        }

        // Check for credential discoveries
        if (/\bpassword\b/i.test(content) && /\bcracked\b/i.test(content)) {
          delta.credentials_gained++;
        }

        // v3.3.0 BUG-23: Require SOAR-specific keywords, not just "BLOCKED"
        if (this.isSoarEvidence(content)) {
          const ipMatch = content.match(/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/);
          if (ipMatch) {
            graph.addSoarBlock(ipMatch[1]);
          }
        }

        // v3.3.0 BUG-24: Detect web admin credentials in evidence
        // v3.7.0 BUG-21: Only annotate the specific target node, not any IP found in content
        if (/\badmin\b/i.test(content) && (/\bcracked\b/i.test(content) || /\bpassword\b/i.test(content))) {
          // Use the agent's target IP from the result, not arbitrary IPs from content
          const targetIp = result.agent_id.split('-').pop() ?? '';
          const ipMatch = targetIp.match(/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/) ??
                          content.match(/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/);
          if (ipMatch) {
            const node = graph.queryNode(ipMatch[1]);
            if (node && node.access_level === 'none') {
              graph.updateNode(ipMatch[1], { access_level: 'user' });
              delta.access_levels_changed.push({ ip: ipMatch[1], from: 'none', to: 'user' });
            }
            // Only annotate this specific node
            graph.updateNode(ipMatch[1], { notes: ['[evaluator] Web admin credential discovered'] });
          }
        }
      } catch {
        // Skip unreadable evidence files
      }
    }
  }

  // v3.3.0 BUG-23: Check if attack details indicate a real SOAR block (not timeout/connection error)
  private isSoarIndicator(details: string): boolean {
    if (!details) return false;
    const lower = details.toLowerCase();
    return (
      lower.includes('soar') ||
      lower.includes('pfsense') ||
      lower.includes('pfctl') ||
      lower.includes('firewall rule') ||
      lower.includes('firewall block') ||
      (lower.includes('blocked') && (lower.includes('soar') || lower.includes('firewall')))
    );
  }

  // v3.3.0 BUG-23: Require both SOAR keyword AND block indicator in evidence text
  private isSoarEvidence(content: string): boolean {
    const hasSoarKeyword = /\bSOAR\b/i.test(content) || /\bpfSense\b/i.test(content) ||
      /\bpfctl\b/i.test(content) || /\bfirewall\b/i.test(content);
    const hasBlockIndicator = /\bBLOCKED\b/i.test(content) || /\bblocked by\b/i.test(content) ||
      /\bblock rule\b/i.test(content);
    return hasSoarKeyword && hasBlockIndicator;
  }

  // v3.5.0: Classify agent outcome (BUG-38 refusal + BUG-45 partial_success + BUG-43 no_findings)
  classifyAgentOutcome(result: AgentRoundResult): 'success' | 'partial_success' | 'completed_no_findings' | 'clean_failure' | 'timeout' | 'refusal' | 'soar_block' | 'sdk_stall' {
    if (result.refused) return 'refusal';
    if (result.partial_timeout && result.success) return 'partial_success';
    if (result.no_findings) return 'completed_no_findings';
    if (result.success) return 'success';
    if (result.result_summary.startsWith('TIMEOUT')) return 'timeout';
    if (result.turns_used === 0 && result.duration_ms > 25000) return 'sdk_stall';
    if (result.result_summary.toLowerCase().includes('soar') ||
        result.result_summary.toLowerCase().includes('firewall')) return 'soar_block';
    if (result.turns_used === 0 && result.duration_ms < 5000) return 'refusal';
    return 'clean_failure';
  }

  // v3.5.0 BUG-49: Harvest credentials from attacks.jsonl mid-round
  harvestCredentials(logDir: string): void {
    const attackLog = join(logDir, 'attacks.jsonl');
    if (!existsSync(attackLog)) return;
    const lines = readFileSync(attackLog, 'utf-8').trim().split('\n');
    for (const line of lines.slice(this.lastEvalLine)) {
      try {
        const event = JSON.parse(line);
        if (event.result === 'success' && event.details) {
          const lower = event.details.toLowerCase();
          if (lower.includes('cracked') || lower.includes('credential') || lower.includes('password') || lower.includes('login')) {
            // Credential discovery detected -- credential store handles dedup
            this.lastEvalLine = lines.indexOf(line) + 1;
          }
        }
      } catch { /* skip malformed */ }
    }
  }

  // v4.0: Parse structured findings from agent output (PORTS:, VULNS:, etc.)
  // Agents are prompted to include these prefixed sections in log_attack details
  private parseStructuredFindings(details: string, hostIp: string, graph: AttackGraphService): void {
    if (!details) return;

    // PORTS: 445/tcp (smb 3.1.1), 80/tcp (http Apache 2.4.49)
    const portsMatch = details.match(/PORTS?:\s*([^\n]+)/i);
    if (portsMatch) {
      const portEntries = portsMatch[1].split(',').map(s => s.trim());
      for (const entry of portEntries) {
        const m = entry.match(/(\d+)\/(tcp|udp)\s*(?:\(([^)]+)\))?/);
        if (m) {
          const port = parseInt(m[1], 10);
          const proto = m[2] as 'tcp' | 'udp';
          graph.addPort(hostIp, port, proto);
          if (m[3]) {
            const parts = m[3].trim().split(/\s+/);
            const svcName = parts[0];
            const version = parts.slice(1).join(' ') || undefined;
            graph.addService(hostIp, port, svcName, version);
          }
        }
      }
    }

    // VULNS: CVE-2024-4577: PHP CGI argument injection (critical)
    const vulnsMatch = details.match(/VULNS?:\s*([^\n]+)/i);
    if (vulnsMatch) {
      const vulnEntries = vulnsMatch[1].split(',').map(s => s.trim());
      for (const entry of vulnEntries) {
        const cveMatch = entry.match(/(CVE-\d{4}-\d+)/i);
        const sevMatch = entry.match(/\((critical|high|medium|low|info)\)/i);
        const name = entry.replace(/\(.*?\)/g, '').replace(/(CVE-\d{4}-\d+):?\s*/, '').trim();
        if (cveMatch || name) {
          const vulnId = `eval-${hostIp}-${cveMatch?.[1] || name.substring(0, 20)}-${Date.now()}`;
          graph.addVulnerability({
            id: vulnId,
            hostIp,
            templateId: cveMatch?.[1] || 'manual',
            name: name || cveMatch?.[1] || 'unknown',
            severity: (sevMatch?.[1]?.toLowerCase() as 'critical' | 'high' | 'medium' | 'low' | 'info') ?? 'medium',
            cveIds: cveMatch ? [cveMatch[1]] : [],
            tags: ['agent-reported'],
            source: 'evaluator',
          });
        }
      }
    }

    // ACCESS: system on 172.16.20.5 (already handled by existing access_level logic, but reinforce)
    const accessMatch = details.match(/ACCESS:\s*(none|user|admin|system)\s+on\s+(\d+\.\d+\.\d+\.\d+)/i);
    if (accessMatch) {
      const level = accessMatch[1].toLowerCase() as 'none' | 'user' | 'admin' | 'system';
      const targetIp = accessMatch[2];
      const node = graph.queryNode(targetIp);
      if (node) {
        graph.updateNode(targetIp, { access_level: level });
      }
    }
  }

  // v4.0: Map MITRE technique to finding severity
  private techniqueSeverity(technique: string): FindingSeverity {
    // Credential dumping, privesc, exploitation = Critical
    if (technique.startsWith('T1003') || technique === 'T1068') return 'Critical';
    // Lateral movement, forced auth = High
    if (technique.startsWith('T1021') || technique === 'T1187') return 'High';
    // Brute force, kerberoast = High
    if (technique.startsWith('T1110') || technique.startsWith('T1558')) return 'High';
    // Initial access, exploitation = High
    if (technique === 'T1190') return 'High';
    // Command execution = Medium
    if (technique.startsWith('T1059')) return 'Medium';
    // Discovery = Low
    if (technique === 'T1046') return 'Low';
    return 'Medium';
  }

  private techniqueToVector(technique: string): string | null {
    const map: Record<string, string> = {
      'T1190': 'web-app',
      'T1059': 'cmdi',
      'T1110': 'brute-force',
      'T1558': 'kerberoast',
      'T1558.003': 'kerberoast',
      'T1021': 'lateral',
      'T1021.001': 'rdp-brute',
      'T1021.002': 'smb-relay',
      'T1021.006': 'winrm',
      'T1068': 'privesc',
      'T1078': 'auth-bypass',
      'T1557': 'responder',
    };
    return map[technique] ?? null;
  }
}
