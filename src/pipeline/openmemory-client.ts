// v4.0: Proper OpenMemory integration for Wraith
// Cross-run semantic memory + temporal fact graph
// Stores structured findings, queries targeted intel for planner + agents
//
// What changed from v3.1.0:
// - Stores rich structured content (not 200-char truncated summaries)
// - Stores temporal facts for ports, services, vulns, creds, techniques
// - Uses meaningful tags (domain, host IP, technique -- not run-${Date.now()})
// - Multiple targeted query methods for planner and agents
// - Reinforces high-value findings (credentials, compromises)

const DEFAULT_URL = 'http://10.0.0.21:8080/mcp';

interface FactTriple {
  subject: string;
  predicate: string;
  object: string;
  confidence?: number;
  valid_from?: string;
}

interface OMCallParams {
  name: string;
  arguments: Record<string, unknown>;
}

export class OpenMemoryClient {
  private url: string;

  constructor(url?: string) {
    this.url = url ?? process.env.OPENMEMORY_URL ?? DEFAULT_URL;
  }

  // ========================================================================
  // Low-level RPC
  // ========================================================================

  private async call(params: OMCallParams): Promise<unknown> {
    const response = await fetch(this.url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Accept': 'application/json, text/event-stream' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        method: 'tools/call',
        id: Date.now(),
        params,
      }),
    });
    const data = await response.json() as { result?: { content?: Array<{ text?: string }> } };
    return data.result?.content?.[0]?.text ?? null;
  }

  // ========================================================================
  // Store methods -- structured content with proper tags and facts
  // ========================================================================

  async store(content: string, tags: string[], facts?: FactTriple[]): Promise<void> {
    if (!content || content.trim().length < 5) return; // Skip empty/garbage
    try {
      await this.call({
        name: 'openmemory_store',
        arguments: {
          content,
          type: facts && facts.length > 0 ? 'both' : 'contextual',
          user_id: 'wraith',
          tags,
          ...(facts && facts.length > 0 ? { facts } : {}),
        },
      });
    } catch (err) {
      console.warn(`[openmemory] Store failed: ${err}`);
    }
  }

  // Store a successful attack finding with rich context
  async storeSuccess(
    agentId: string,
    hostIp: string,
    technique: string,
    techniqueName: string,
    domain: string,
    details: string,
    round: number,
  ): Promise<void> {
    const content = [
      `[SUCCESS] ${techniqueName} (${technique}) against ${hostIp}`,
      `Agent: ${agentId} | Round: ${round} | Domain: ${domain}`,
      `Details: ${details.substring(0, 800)}`,
    ].join('\n');

    const tags = ['wraith', 'success', domain, hostIp, technique, agentId.split('-')[0]];
    const facts: FactTriple[] = [
      { subject: hostIp, predicate: 'attacked_with', object: technique },
      { subject: technique, predicate: 'succeeded_on', object: hostIp },
    ];

    await this.store(content, tags, facts);
  }

  // Store a failed attack to avoid repeating it
  async storeFailure(
    agentId: string,
    hostIp: string,
    technique: string,
    techniqueName: string,
    domain: string,
    reason: string,
    round: number,
  ): Promise<void> {
    // Only store meaningful failures (not empty/timeout)
    if (!reason || reason === 'No output' || reason.startsWith('TIMEOUT')) return;

    const content = [
      `[FAILED] ${techniqueName} (${technique}) against ${hostIp}`,
      `Agent: ${agentId} | Round: ${round}`,
      `Reason: ${reason.substring(0, 400)}`,
    ].join('\n');

    const tags = ['wraith', 'failed', domain, hostIp, technique];
    const facts: FactTriple[] = [
      { subject: technique, predicate: 'failed_on', object: hostIp },
    ];

    await this.store(content, tags, facts);
  }

  // Store discovered infrastructure (ports, services)
  async storeDiscovery(
    hostIp: string,
    hostname: string,
    domain: string,
    ports: Array<{ port: number; service: string; version?: string }>,
    accessLevel: string,
  ): Promise<void> {
    if (ports.length === 0) return;

    const portList = ports.map(p => p.version ? `${p.port}/${p.service} (${p.version})` : `${p.port}/${p.service}`).join(', ');
    const content = [
      `[DISCOVERY] Host ${hostname} (${hostIp}) in ${domain}`,
      `Ports: ${portList}`,
      `Access: ${accessLevel}`,
    ].join('\n');

    const tags = ['wraith', 'discovery', domain, hostIp];
    const facts: FactTriple[] = [
      { subject: hostIp, predicate: 'hostname', object: hostname },
      { subject: hostIp, predicate: 'access_level', object: accessLevel },
      ...ports.map(p => ({ subject: hostIp, predicate: 'has_service', object: `${p.service}:${p.port}` })),
    ];

    await this.store(content, tags, facts);
  }

  // Store credential discovery (high value -- gets reinforced)
  async storeCredential(
    username: string,
    scope: string,
    source: string,
    hostIp: string,
    domain: string,
  ): Promise<void> {
    const content = [
      `[CREDENTIAL] ${username} (${scope}) discovered via ${source} on ${hostIp}`,
      `Domain: ${domain}`,
    ].join('\n');

    const tags = ['wraith', 'credential', domain, hostIp, source];
    const facts: FactTriple[] = [
      { subject: username, predicate: 'has_scope', object: scope },
      { subject: username, predicate: 'found_on', object: hostIp },
      { subject: username, predicate: 'found_via', object: source },
    ];

    await this.store(content, tags, facts);
  }

  // Store vulnerability finding
  async storeVulnerability(
    hostIp: string,
    vulnName: string,
    severity: string,
    cveId: string | null,
    domain: string,
  ): Promise<void> {
    const content = `[VULN] ${vulnName} (${severity}) on ${hostIp}${cveId ? ` -- ${cveId}` : ''}`;
    const tags = ['wraith', 'vulnerability', domain, hostIp, severity];
    const facts: FactTriple[] = [
      { subject: hostIp, predicate: 'has_vulnerability', object: vulnName },
    ];
    if (cveId) {
      facts.push({ subject: hostIp, predicate: 'has_cve', object: cveId });
    }

    await this.store(content, tags, facts);
  }

  // Store parameter effectiveness (Layer 4: cross-run learning)
  async storeParameterConfig(
    tool: string,
    params: Record<string, unknown>,
    targetContext: { os?: string; services?: string[]; network?: string },
    outcome: { success: boolean; findingsCount: number; soarDetected: boolean },
    domain: string,
  ): Promise<void> {
    const paramStr = Object.entries(params).map(([k, v]) => `${k}=${v}`).join(', ');
    const content = [
      `[PARAMS] ${tool}: ${paramStr}`,
      `Target: ${targetContext.os ?? 'unknown'} | ${targetContext.network ?? 'unknown'}`,
      `Outcome: ${outcome.success ? 'SUCCESS' : 'FAILED'} | findings=${outcome.findingsCount} | soar=${outcome.soarDetected}`,
    ].join('\n');

    const tags = ['wraith', 'parameter-config', domain, tool, outcome.success ? 'success' : 'failed'];
    const facts: FactTriple[] = [
      { subject: tool, predicate: outcome.success ? 'effective_with' : 'ineffective_with', object: paramStr },
    ];

    await this.store(content, tags, facts);
  }

  // Query parameter configs that worked for similar targets
  async queryParameterEffectiveness(tool: string, targetType: string): Promise<string> {
    return this.query(`wraith parameter-config ${tool} ${targetType} success effective`, 5);
  }

  // Store run summary at completion
  async storeRunSummary(
    runId: string,
    domain: string,
    rounds: number,
    agents: number,
    successes: number,
    credentials: number,
    hostsCompromised: string[],
    techniquesUsed: string[],
  ): Promise<void> {
    const content = [
      `[RUN SUMMARY] ${runId} against ${domain}`,
      `Rounds: ${rounds} | Agents: ${agents} | Successes: ${successes} | Credentials: ${credentials}`,
      `Compromised: ${hostsCompromised.join(', ') || 'none'}`,
      `Techniques: ${techniquesUsed.join(', ')}`,
    ].join('\n');

    const tags = ['wraith', 'run-summary', domain];

    await this.store(content, tags);
  }

  // Reinforce a high-value memory
  async reinforce(memoryId: string, boost: number = 0.2): Promise<void> {
    try {
      await this.call({
        name: 'openmemory_reinforce',
        arguments: { id: memoryId, boost },
      });
    } catch { /* non-critical */ }
  }

  // ========================================================================
  // Query methods -- targeted, not generic
  // ========================================================================

  async query(question: string, k: number = 5): Promise<string> {
    try {
      const result = await this.call({
        name: 'openmemory_query',
        arguments: {
          query: question,
          type: 'unified',
          user_id: 'wraith',
          k,
        },
      });
      return (result as string) ?? 'No results from OpenMemory.';
    } catch (err) {
      console.warn(`[openmemory] Query failed: ${err}`);
      return 'OpenMemory unavailable.';
    }
  }

  // Query what we know about a specific host from prior runs
  async queryHost(ip: string): Promise<string> {
    return this.query(`wraith findings vulnerabilities services credentials for host ${ip}`, 5);
  }

  // Query what techniques worked against this domain
  async queryDomainIntel(domain: string): Promise<string> {
    return this.query(`wraith successful attack techniques credentials compromised hosts for domain ${domain}`, 8);
  }

  // Query technique-specific history
  async queryTechniqueHistory(technique: string, targetIp: string): Promise<string> {
    return this.query(`wraith ${technique} results against ${targetIp} success or failure`, 3);
  }

  // Query known credentials for a domain
  async queryCredentials(domain: string): Promise<string> {
    return this.query(`wraith credential password hash discovered for ${domain}`, 5);
  }

  // Query facts about a host
  async queryHostFacts(ip: string): Promise<string> {
    try {
      const result = await this.call({
        name: 'openmemory_query',
        arguments: {
          query: `host ${ip}`,
          type: 'factual',
          user_id: 'wraith',
          fact_pattern: { subject: ip },
          k: 10,
        },
      });
      return (result as string) ?? '';
    } catch {
      return '';
    }
  }

  // Build planner context from multiple targeted queries
  async buildPlannerContext(domain: string, targetIps: string[]): Promise<string> {
    const parts: string[] = [];

    // 1. Domain-level intel
    try {
      const domainIntel = await this.queryDomainIntel(domain);
      if (domainIntel && domainIntel !== 'No results from OpenMemory.' && domainIntel !== 'OpenMemory unavailable.') {
        parts.push(`## Cross-Run Intel (${domain})\n${domainIntel}`);
      }
    } catch { /* skip */ }

    // 2. Per-host facts (only top 3 targets to save time)
    for (const ip of targetIps.slice(0, 3)) {
      try {
        const hostFacts = await this.queryHostFacts(ip);
        if (hostFacts && hostFacts.length > 10) {
          parts.push(`### ${ip} (prior knowledge)\n${hostFacts}`);
        }
      } catch { /* skip */ }
    }

    // 3. Known credentials
    try {
      const creds = await this.queryCredentials(domain);
      if (creds && creds !== 'No results from OpenMemory.' && creds.length > 20) {
        parts.push(`### Known Credentials\n${creds}`);
      }
    } catch { /* skip */ }

    return parts.length > 0 ? parts.join('\n\n') : '';
  }

  // Build agent context -- what do we know about this specific target?
  async buildAgentContext(hostIp: string, technique: string): Promise<string> {
    const parts: string[] = [];

    try {
      const hostIntel = await this.queryHost(hostIp);
      if (hostIntel && hostIntel !== 'No results from OpenMemory.' && hostIntel.length > 20) {
        parts.push(`## Prior Intel on ${hostIp}\n${hostIntel}`);
      }
    } catch { /* skip */ }

    try {
      const techHistory = await this.queryTechniqueHistory(technique, hostIp);
      if (techHistory && techHistory !== 'No results from OpenMemory.' && techHistory.length > 20) {
        parts.push(`## ${technique} History\n${techHistory}`);
      }
    } catch { /* skip */ }

    return parts.length > 0 ? parts.join('\n\n') : '';
  }
}
