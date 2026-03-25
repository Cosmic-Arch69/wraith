// Live attack graph tracking discovered hosts, blocked paths, and open vectors
// v2.1 Features: F3 (Attack Graph), F8 (SOAR Detection), F10 (DVWA tracking)
// v4.0: Rich property graph with typed node collections (adapted from RedAmon)

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  ACCESS_LEVEL_RANK,
  ATTACK_TECHNIQUE_LABELS,
  MITRE_TACTIC_MAP,
} from '../types/index.js';
import type {
  AttackGraph,
  AttackGraphNode,
  CVENode,
  DomainInfoNode,
  EdgeType,
  EngagementType,
  FindingNode,
  GraphEdge,
  MitreAttackNode,
  PortNode,
  ServiceNode,
  ShareNode,
  UserAccountNode,
  VulnerabilityNode,
} from '../types/index.js';

const RESPONSE_TIME_WINDOW = 5;
const BLOCK_DETECTION_WINDOW = 3;
const BLOCK_THRESHOLD_MS = 5000;
const PERSIST_DEBOUNCE_MS = 500;

let edgeCounter = 0;
function nextEdgeId(): string {
  return `e-${Date.now()}-${edgeCounter++}`;
}

export class AttackGraphService {
  private graph: AttackGraph;
  private graphPath: string;
  private persistTimer: ReturnType<typeof setTimeout> | null = null;
  private dirty = false;

  constructor(logDir: string) {
    if (!existsSync(logDir)) mkdirSync(logDir, { recursive: true });
    this.graphPath = join(logDir, 'attack-graph.json');

    if (existsSync(this.graphPath)) {
      const raw = JSON.parse(readFileSync(this.graphPath, 'utf-8'));
      this.graph = this.migrateIfNeeded(raw);
    } else {
      this.graph = this.emptyGraph();
    }

    // Flush on exit
    const flushOnExit = () => this.flush();
    process.on('beforeExit', flushOnExit);
    process.on('SIGINT', () => { this.flush(); process.exit(); });
    process.on('SIGTERM', () => { this.flush(); process.exit(); });
  }

  // ========================================================================
  // Migration: v1 (flat) -> v2 (rich property graph)
  // ========================================================================

  private emptyGraph(): AttackGraph {
    return {
      engagement_type: 'internal',
      nodes: {},
      edges: [],
      pivot_points: [],
      soar_blocked_ips: [],
      timeline: [],
      ports: {},
      services: {},
      vulnerabilities: {},
      cves: {},
      mitre: {},
      findings: {},
      user_accounts: {},
      shares: {},
      schema_version: 2,
    };
  }

  private migrateIfNeeded(raw: Record<string, unknown>): AttackGraph {
    if ((raw as unknown as AttackGraph).schema_version === 2) {
      return raw as unknown as AttackGraph;
    }

    // v1 -> v2 migration: add empty collections, migrate edges
    console.log('[graph] Migrating v1 graph to v2 (rich property graph)');
    const v1 = raw;

    const oldEdges = (v1.edges ?? []) as Array<{ from: string; to: string; via: string }>;
    const newEdges: GraphEdge[] = oldEdges.map(e => ({
      id: nextEdgeId(),
      source: e.from,
      target: e.to,
      type: (e.via === 'domain-member' ? 'DOMAIN_MEMBER' : 'DISCOVERED_VIA') as EdgeType,
      label: e.via,
      created_at: new Date().toISOString(),
    }));

    return {
      engagement_type: (v1.engagement_type as EngagementType) ?? 'internal',
      wan_ip: v1.wan_ip as string | undefined,
      nodes: (v1.nodes ?? {}) as Record<string, AttackGraphNode>,
      edges: newEdges,
      pivot_points: (v1.pivot_points ?? []) as string[],
      soar_blocked_ips: (v1.soar_blocked_ips ?? []) as string[],
      timeline: (v1.timeline ?? []) as AttackGraph['timeline'],
      ports: {},
      services: {},
      vulnerabilities: {},
      cves: {},
      mitre: {},
      findings: {},
      user_accounts: {},
      shares: {},
      schema_version: 2,
    };
  }

  // ========================================================================
  // Debounced persistence
  // ========================================================================

  private markDirty(): void {
    this.dirty = true;
    if (this.persistTimer) clearTimeout(this.persistTimer);
    this.persistTimer = setTimeout(() => this.flush(), PERSIST_DEBOUNCE_MS);
  }

  flush(): void {
    if (!this.dirty) return;
    writeFileSync(this.graphPath, JSON.stringify(this.graph, null, 2));
    this.dirty = false;
    if (this.persistTimer) {
      clearTimeout(this.persistTimer);
      this.persistTimer = null;
    }
  }

  // Legacy alias -- existing code calls persist()
  private persist(): void {
    this.markDirty();
  }

  // ========================================================================
  // Host node methods (UNCHANGED from v3.9)
  // ========================================================================

  setEngagement(type: EngagementType, wan_ip?: string): void {
    this.graph.engagement_type = type;
    if (wan_ip !== undefined) {
      this.graph.wan_ip = wan_ip;
    }
    this.persist();
  }

  initNode(ip: string, host: string): boolean {
    if (this.graph.nodes[ip]) return false;
    this.graph.nodes[ip] = {
      host,
      ip,
      status: 'unknown',
      services: [],
      access_level: 'none',
      vectors_open: [],
      vectors_blocked: [],
      response_times: [],
      last_seen: new Date().toISOString(),
      notes: [],
    };
    this.persist();
    return true;
  }

  updateNode(ip: string, updates: Partial<AttackGraphNode>): void {
    const existing = this.graph.nodes[ip];
    if (!existing) return;

    if (updates.host !== undefined) existing.host = updates.host;
    if (updates.status !== undefined) existing.status = updates.status;
    if (updates.access_level !== undefined) {
      const currentRank = ACCESS_LEVEL_RANK[existing.access_level] ?? 0;
      const proposedRank = ACCESS_LEVEL_RANK[updates.access_level] ?? 0;
      if (proposedRank > currentRank) {
        existing.access_level = updates.access_level;
      }
    }
    if (updates.pivot_from !== undefined) existing.pivot_from = updates.pivot_from;
    if (updates.dvwa_available !== undefined) existing.dvwa_available = updates.dvwa_available;

    if (updates.services) {
      for (const s of updates.services) {
        if (!existing.services.includes(s)) existing.services.push(s);
      }
    }
    if (updates.vectors_open) {
      for (const v of updates.vectors_open) {
        if (!existing.vectors_open.includes(v)) existing.vectors_open.push(v);
      }
    }
    if (updates.vectors_blocked) {
      for (const v of updates.vectors_blocked) {
        if (!existing.vectors_blocked.includes(v)) existing.vectors_blocked.push(v);
        const idx = existing.vectors_open.indexOf(v);
        if (idx !== -1) existing.vectors_open.splice(idx, 1);
      }
    }
    if (updates.response_times) {
      existing.response_times.push(...updates.response_times);
      existing.response_times = existing.response_times.slice(-RESPONSE_TIME_WINDOW);
    }
    if (updates.notes) {
      for (const n of updates.notes) {
        if (!existing.notes.includes(n)) existing.notes.push(n);
      }
    }

    existing.last_seen = new Date().toISOString();
    this.persist();
  }

  // v4.0: Typed edge (replaces legacy {from, to, via} for new edges)
  addTypedEdge(source: string, target: string, type: EdgeType, label: string, metadata?: Record<string, unknown>): void {
    const exists = this.graph.edges.some(
      e => e.source === source && e.target === target && e.type === type,
    );
    if (!exists) {
      this.graph.edges.push({
        id: nextEdgeId(),
        source,
        target,
        type,
        label,
        metadata,
        created_at: new Date().toISOString(),
      });
      this.persist();
    }
  }

  // Legacy addEdge -- creates typed edge internally
  addEdge(from: string, to: string, via: string): void {
    const type: EdgeType = via === 'domain-member' ? 'DOMAIN_MEMBER'
      : via === 'port-forward' ? 'PORT_FORWARD'
      : via === 'discovered-via-recon' ? 'DISCOVERED_VIA'
      : 'PIVOT_TO';
    this.addTypedEdge(from, to, type, via);
    if (!this.graph.pivot_points.includes(from)) {
      this.graph.pivot_points.push(from);
    }
  }

  addTimeline(agent: string, action: string, result: string): void {
    this.graph.timeline.push({
      timestamp: new Date().toISOString(),
      agent,
      action,
      result,
    });
    this.persist();
  }

  // ========================================================================
  // v4.0: Port nodes
  // ========================================================================

  addPort(hostIp: string, port: number, protocol: 'tcp' | 'udp' = 'tcp', state: PortNode['state'] = 'open'): PortNode {
    const id = `${hostIp}:${port}/${protocol}`;
    if (!this.graph.ports[id]) {
      this.graph.ports[id] = {
        id,
        hostIp,
        number: port,
        protocol,
        state,
        discovered_at: new Date().toISOString(),
      };
      this.addTypedEdge(hostIp, id, 'HAS_PORT', `port ${port}/${protocol}`);
      this.persist();
    }
    return this.graph.ports[id];
  }

  // ========================================================================
  // v4.0: Service nodes
  // ========================================================================

  addService(hostIp: string, port: number, name: string, version?: string, product?: string): ServiceNode {
    const portId = `${hostIp}:${port}/tcp`;
    const id = `${hostIp}:${port}:${name}`;
    if (!this.graph.services[id]) {
      // Ensure port exists
      this.addPort(hostIp, port);
      this.graph.services[id] = {
        id,
        portId,
        hostIp,
        name,
        version,
        product,
        discovered_at: new Date().toISOString(),
      };
      this.addTypedEdge(portId, id, 'RUNS_SERVICE', name);
      this.persist();
    } else if (version && !this.graph.services[id].version) {
      this.graph.services[id].version = version;
      this.persist();
    }
    return this.graph.services[id];
  }

  // ========================================================================
  // v4.0: Vulnerability nodes
  // ========================================================================

  addVulnerability(vuln: Omit<VulnerabilityNode, 'discovered_at'>): VulnerabilityNode {
    if (!this.graph.vulnerabilities[vuln.id]) {
      this.graph.vulnerabilities[vuln.id] = {
        ...vuln,
        discovered_at: new Date().toISOString(),
      };
      this.addTypedEdge(vuln.hostIp, vuln.id, 'HAS_VULN', vuln.name);
      // Link to CVEs
      for (const cveId of vuln.cveIds) {
        this.addCVE(cveId);
        this.addTypedEdge(vuln.id, cveId, 'REFERENCES_CVE', cveId);
      }
      this.persist();
    }
    return this.graph.vulnerabilities[vuln.id];
  }

  // ========================================================================
  // v4.0: CVE nodes (global, deduped)
  // ========================================================================

  addCVE(id: string, severity?: string, cvssScore?: number, description?: string): CVENode {
    if (!this.graph.cves[id]) {
      this.graph.cves[id] = {
        id,
        severity,
        cvssScore,
        description,
        references: [],
        cweIds: [],
      };
      this.persist();
    } else {
      // Merge new info
      const existing = this.graph.cves[id];
      if (severity && !existing.severity) existing.severity = severity;
      if (cvssScore && !existing.cvssScore) existing.cvssScore = cvssScore;
      if (description && !existing.description) existing.description = description;
    }
    return this.graph.cves[id];
  }

  // ========================================================================
  // v4.0: MITRE ATT&CK technique tracking
  // ========================================================================

  recordMitreUse(techniqueId: string, success: boolean): MitreAttackNode {
    if (!this.graph.mitre[techniqueId]) {
      this.graph.mitre[techniqueId] = {
        id: techniqueId,
        name: ATTACK_TECHNIQUE_LABELS[techniqueId] ?? techniqueId,
        tactic: MITRE_TACTIC_MAP[techniqueId],
        attemptCount: 0,
        successCount: 0,
      };
    }
    const node = this.graph.mitre[techniqueId];
    node.attemptCount++;
    if (success) node.successCount++;
    node.lastUsed = new Date().toISOString();
    this.persist();
    return node;
  }

  // ========================================================================
  // v4.0: Finding nodes (structured attack results)
  // ========================================================================

  addFinding(finding: Omit<FindingNode, 'discovered_at'>): FindingNode {
    if (!this.graph.findings[finding.id]) {
      this.graph.findings[finding.id] = {
        ...finding,
        discovered_at: new Date().toISOString(),
      };
      this.addTypedEdge(finding.hostIp, finding.id, 'HAS_FINDING', finding.title);
      if (finding.technique) {
        this.addTypedEdge(finding.id, finding.technique, 'USES_TECHNIQUE', finding.techniqueName);
      }
      this.persist();
    }
    return this.graph.findings[finding.id];
  }

  // ========================================================================
  // v4.0: Domain info (single AD domain)
  // ========================================================================

  setDomainInfo(info: DomainInfoNode): void {
    this.graph.domain_info = info;
    this.persist();
  }

  // ========================================================================
  // v4.0: User accounts (AD enumeration)
  // ========================================================================

  addUserAccount(user: Omit<UserAccountNode, 'discovered_at'>): UserAccountNode {
    if (!this.graph.user_accounts[user.id]) {
      this.graph.user_accounts[user.id] = {
        ...user,
        discovered_at: new Date().toISOString(),
      };
      if (this.graph.domain_info) {
        this.addTypedEdge(this.graph.domain_info.id, user.id, 'HAS_USER', user.username);
      }
      this.persist();
    }
    return this.graph.user_accounts[user.id];
  }

  // ========================================================================
  // v4.0: SMB shares
  // ========================================================================

  addShare(share: Omit<ShareNode, 'discovered_at'>): ShareNode {
    if (!this.graph.shares[share.id]) {
      this.graph.shares[share.id] = {
        ...share,
        discovered_at: new Date().toISOString(),
      };
      this.addTypedEdge(share.hostIp, share.id, 'HAS_SHARE', share.name);
      this.persist();
    }
    return this.graph.shares[share.id];
  }

  // ========================================================================
  // v4.0: Credential graph linkage (references CredentialStore by ID)
  // ========================================================================

  linkCredential(credId: string, hostIp: string): void {
    this.addTypedEdge(hostIp, `cred:${credId}`, 'HAS_CRED', 'credential');
  }

  // ========================================================================
  // Query methods (unchanged + new)
  // ========================================================================

  queryNode(ip: string): AttackGraphNode | undefined {
    return this.graph.nodes[ip];
  }

  queryAll(): AttackGraph {
    return this.graph;
  }

  queryOpenVectors(ip?: string): Array<{ host: string; vectors: string[] }> {
    if (ip !== undefined) {
      const node = this.graph.nodes[ip];
      if (!node) return [];
      return [{ host: node.host, vectors: node.vectors_open }];
    }
    return Object.values(this.graph.nodes)
      .filter((n) => n.vectors_open.length > 0)
      .map((n) => ({ host: n.host, vectors: n.vectors_open }));
  }

  getBlocked(): string[] {
    return Object.values(this.graph.nodes)
      .filter((n) => n.status === 'blocked')
      .map((n) => n.ip);
  }

  queryByEntityType(type: string): AttackGraphNode[] {
    return Object.values(this.graph.nodes).filter(
      (n) => (n as AttackGraphNode & { entity_type?: string }).entity_type === type,
    );
  }

  // v4.0: Query ports for a host
  getPortsForHost(ip: string): PortNode[] {
    return Object.values(this.graph.ports).filter(p => p.hostIp === ip);
  }

  // v4.0: Query services for a host
  getServicesForHost(ip: string): ServiceNode[] {
    return Object.values(this.graph.services).filter(s => s.hostIp === ip);
  }

  // v4.0: Query vulnerabilities for a host
  getVulnsForHost(ip: string): VulnerabilityNode[] {
    return Object.values(this.graph.vulnerabilities).filter(v => v.hostIp === ip);
  }

  // v4.0: Query findings for a host
  getFindingsForHost(ip: string): FindingNode[] {
    return Object.values(this.graph.findings).filter(f => f.hostIp === ip);
  }

  // v4.0: Graph stats for summary
  getGraphStats(): { hosts: number; ports: number; services: number; vulns: number; cves: number; findings: number; mitre: number; users: number; shares: number } {
    return {
      hosts: Object.keys(this.graph.nodes).length,
      ports: Object.keys(this.graph.ports).length,
      services: Object.keys(this.graph.services).length,
      vulns: Object.keys(this.graph.vulnerabilities).length,
      cves: Object.keys(this.graph.cves).length,
      findings: Object.keys(this.graph.findings).length,
      mitre: Object.keys(this.graph.mitre).length,
      users: Object.keys(this.graph.user_accounts).length,
      shares: Object.keys(this.graph.shares).length,
    };
  }

  recordResponseTime(ip: string, ms: number): void {
    const node = this.graph.nodes[ip];
    if (!node) return;
    node.response_times.push(ms);
    node.response_times = node.response_times.slice(-RESPONSE_TIME_WINDOW);
    this.persist();
  }

  detectBlock(ip: string): boolean {
    const node = this.graph.nodes[ip];
    if (!node) return false;
    const recent = node.response_times.slice(-BLOCK_DETECTION_WINDOW);
    if (recent.length < BLOCK_DETECTION_WINDOW) return false;
    const allBlocking = recent.every((t) => t === 0 || t >= BLOCK_THRESHOLD_MS);
    if (allBlocking) {
      node.status = 'blocked';
      this.persist();
      return true;
    }
    return false;
  }

  markDvwaUnavailable(ip: string): void {
    const node = this.graph.nodes[ip];
    if (!node) return;
    node.dvwa_available = false;
    if (!node.vectors_blocked.includes('dvwa')) {
      node.vectors_blocked.push('dvwa');
    }
    const idx = node.vectors_open.indexOf('dvwa');
    if (idx !== -1) node.vectors_open.splice(idx, 1);
    this.persist();
  }

  addSoarBlock(ip: string): void {
    if (!this.graph.soar_blocked_ips.includes(ip)) {
      this.graph.soar_blocked_ips.push(ip);
    }
    const node = this.graph.nodes[ip];
    if (node) {
      node.soar_status = 'blocked';
      if (node.access_level === 'none') {
        node.status = 'blocked';
      }
    }
    this.persist();
  }

  getGraphSnapshot(): AttackGraph {
    return JSON.parse(JSON.stringify(this.graph));
  }

  getSummary(): string {
    const nodes = Object.values(this.graph.nodes);
    const stats = this.getGraphStats();
    return [
      `## Attack Graph Summary`,
      `- **Engagement:** ${this.graph.engagement_type}${this.graph.wan_ip ? ` (WAN: ${this.graph.wan_ip})` : ''}`,
      `- **Hosts:** ${stats.hosts} | **Ports:** ${stats.ports} | **Services:** ${stats.services}`,
      `- **Vulnerabilities:** ${stats.vulns} | **CVEs:** ${stats.cves} | **Findings:** ${stats.findings}`,
      `- **MITRE techniques:** ${stats.mitre} | **Users:** ${stats.users} | **Shares:** ${stats.shares}`,
      `- **Blocked:** ${nodes.filter(n => n.status === 'blocked').length}`,
      `- **SOAR-blocked IPs:** ${this.graph.soar_blocked_ips.join(', ') || 'none'}`,
    ].join('\n');
  }

  getDetailedSummary(): string {
    const nodes = Object.values(this.graph.nodes);
    const stats = this.getGraphStats();
    const lines: string[] = [
      `# Attack Graph State`,
      ``,
      `## Overview`,
      `- Engagement: ${this.graph.engagement_type}`,
      `- Hosts: ${stats.hosts} | Ports: ${stats.ports} | Services: ${stats.services}`,
      `- Vulnerabilities: ${stats.vulns} | CVEs: ${stats.cves} | Findings: ${stats.findings}`,
      `- MITRE techniques used: ${stats.mitre} | AD users: ${stats.users} | Shares: ${stats.shares}`,
      `- Active hosts: ${nodes.filter(n => n.status === 'up').length}`,
      `- Blocked hosts: ${nodes.filter(n => n.status === 'blocked').length}`,
      `- Pivot points: ${this.graph.pivot_points.length}`,
      `- SOAR-blocked IPs: ${this.graph.soar_blocked_ips.join(', ') || 'none'}`,
      ``,
      `## Hosts`,
    ];

    for (const node of nodes) {
      lines.push(`### ${node.host} (${node.ip})`);
      lines.push(`- Status: ${node.status}`);
      lines.push(`- Access: ${node.access_level}`);
      const hostPorts = this.getPortsForHost(node.ip);
      const hostServices = this.getServicesForHost(node.ip);
      const hostVulns = this.getVulnsForHost(node.ip);
      if (hostPorts.length > 0) lines.push(`- Ports: ${hostPorts.map(p => `${p.number}/${p.protocol}`).join(', ')}`);
      if (hostServices.length > 0) lines.push(`- Services: ${hostServices.map(s => s.version ? `${s.name} (${s.version})` : s.name).join(', ')}`);
      if (hostVulns.length > 0) lines.push(`- Vulnerabilities: ${hostVulns.length} (${hostVulns.filter(v => v.severity === 'critical' || v.severity === 'high').length} critical/high)`);
      if (node.vectors_open.length > 0) lines.push(`- Open vectors: ${node.vectors_open.join(', ')}`);
      if (node.notes.length > 0) lines.push(`- Notes: ${node.notes.join('; ')}`);
      lines.push('');
    }

    // MITRE coverage
    const mitreNodes = Object.values(this.graph.mitre);
    if (mitreNodes.length > 0) {
      lines.push(`## MITRE ATT&CK Coverage`);
      for (const m of mitreNodes.sort((a, b) => b.attemptCount - a.attemptCount)) {
        lines.push(`- ${m.id} ${m.name}: ${m.successCount}/${m.attemptCount} success${m.tactic ? ` (${m.tactic})` : ''}`);
      }
      lines.push('');
    }

    if (this.graph.edges.length > 0) {
      lines.push(`## Edges (${this.graph.edges.length})`);
      for (const edge of this.graph.edges.filter(e => ['DOMAIN_MEMBER', 'PIVOT_TO', 'LATERAL_MOVE', 'DISCOVERED_VIA'].includes(e.type)).slice(-15)) {
        lines.push(`- ${edge.source} -> ${edge.target} [${edge.type}] ${edge.label}`);
      }
      lines.push('');
    }

    if (this.graph.timeline.length > 0) {
      lines.push(`## Recent Timeline (last 10)`);
      for (const entry of this.graph.timeline.slice(-10)) {
        lines.push(`- [${entry.timestamp}] ${entry.agent}: ${entry.action} -> ${entry.result}`);
      }
    }

    return lines.join('\n');
  }

  getViableVectors(): Array<{ host: string; ip: string; vectors: string[]; priority: number }> {
    return Object.values(this.graph.nodes)
      .filter(n => n.vectors_open.length > 0 && n.status !== 'blocked')
      .map(n => ({
        host: n.host,
        ip: n.ip,
        vectors: n.vectors_open,
        priority: this.computePriority(n),
      }))
      .sort((a, b) => b.priority - a.priority);
  }

  private computePriority(node: AttackGraphNode): number {
    let score = node.vectors_open.length;
    if (node.access_level === 'none') score += 2;
    if (node.access_level === 'user') score += 1;
    if (node.services.some(s => s.includes('445') || s.includes('5985'))) score += 2;
    if (node.dvwa_available) score += 1;
    // v4.0: Boost priority for hosts with critical/high vulns
    const critVulns = this.getVulnsForHost(node.ip).filter(v => v.severity === 'critical' || v.severity === 'high');
    score += critVulns.length * 2;
    return score;
  }

  toJSON(): string {
    return JSON.stringify(this.graph, null, 2);
  }
}
