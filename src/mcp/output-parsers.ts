// v4.0: Deterministic output parsers for attack tools
// Layer 1 of the preprocessing pipeline (CheckMate pattern -- 53% token savings)
//
// Each parser takes raw tool output and returns:
//   { summary: string, structured: object }
// - summary: compact text the agent sees (500-2000 chars)
// - structured: typed JSON for the graph/evaluator (stored as artifact)
//
// Raw output is saved to filesystem by the run() function (Layer 3).
// The agent only sees the summary (Layer 2: content/artifact split).

import { writeFileSync, mkdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';

const LOG_DIR = process.env.WRAITH_LOG_DIR ?? '/tmp';

// ============================================================================
// Shared types
// ============================================================================

export interface ParsedPort {
  port: number;
  protocol: string;
  state: string;
  service: string;
  version: string;
}

export interface ParsedVuln {
  templateId: string;
  name: string;
  severity: string;
  matchedAt: string;
  cveIds: string[];
  evidence: string;
}

export interface ParsedCredential {
  username: string;
  password?: string;
  hash?: string;
  host: string;
  service: string;
  source: string;
}

export interface ParsedShare {
  name: string;
  access: string;
  remark: string;
}

export interface ParsedUser {
  username: string;
  rid?: string;
  groups?: string[];
  description?: string;
}

export interface ParseResult {
  summary: string;       // What the agent sees (compact)
  structured: unknown;   // What the graph/evaluator gets (full typed data)
  artifactPath?: string; // Where structured data was saved
}

// ============================================================================
// 1. NMAP Parser (network_scan)
// ============================================================================

export function parseNmapOutput(raw: string, target: string): ParseResult {
  const ports: ParsedPort[] = [];
  const scripts: Array<{ port: number; script: string; output: string }> = [];
  let osGuess = '';
  let hostname = '';

  // Parse port lines: "PORT     STATE  SERVICE  VERSION"
  // Format: "22/tcp   open   ssh      OpenSSH 8.9p1 Ubuntu"
  const portRegex = /(\d+)\/(tcp|udp)\s+(open|filtered|closed)\s+(\S+)\s*(.*)/g;
  let match: RegExpExecArray | null;
  while ((match = portRegex.exec(raw)) !== null) {
    ports.push({
      port: parseInt(match[1], 10),
      protocol: match[2],
      state: match[3],
      service: match[4],
      version: match[5]?.trim() || '',
    });
  }

  // Parse NSE script output: "|_script-name: result" or "| script-name:"
  const scriptRegex = /\|[_ ]([a-z0-9-]+):\s*(.+)/g;
  while ((match = scriptRegex.exec(raw)) !== null) {
    // Find which port this script belongs to (look backwards for port header)
    const beforeScript = raw.substring(0, match.index);
    const lastPortMatch = beforeScript.match(/(\d+)\/(tcp|udp)/g);
    const lastPort = lastPortMatch ? parseInt(lastPortMatch[lastPortMatch.length - 1], 10) : 0;
    scripts.push({
      port: lastPort,
      script: match[1],
      output: match[2].trim().substring(0, 200),
    });
  }

  // Parse OS detection
  const osMatch = raw.match(/OS details?:\s*(.+)/i) ?? raw.match(/Running:\s*(.+)/i);
  if (osMatch) osGuess = osMatch[1].trim();

  // Parse hostname
  const hostMatch = raw.match(/Nmap scan report for\s+([^\s(]+)/);
  if (hostMatch && hostMatch[1] !== target) hostname = hostMatch[1];

  // Build summary (what agent sees)
  const openPorts = ports.filter(p => p.state === 'open');
  const summaryLines = [
    `## Scan Results: ${target}${hostname ? ` (${hostname})` : ''}`,
    `${openPorts.length} open ports found${osGuess ? ` | OS: ${osGuess}` : ''}`,
    '',
    '| Port | Service | Version |',
    '|------|---------|---------|',
    ...openPorts.map(p => `| ${p.port}/${p.protocol} | ${p.service} | ${p.version} |`),
  ];

  // Add notable script findings (SMB signing, anonymous access, etc.)
  const notableScripts = scripts.filter(s =>
    s.script.includes('smb-security') || s.script.includes('smb2-security') ||
    s.script.includes('vuln') || s.script.includes('anonymous') ||
    s.script.includes('ms-sql') || s.script.includes('http-title') ||
    s.output.toLowerCase().includes('disabled') || s.output.toLowerCase().includes('vulnerable')
  );
  if (notableScripts.length > 0) {
    summaryLines.push('', '**Notable Findings:**');
    for (const s of notableScripts.slice(0, 10)) {
      summaryLines.push(`- [${s.port}] ${s.script}: ${s.output.substring(0, 150)}`);
    }
  }

  const structured = { target, hostname, os: osGuess, ports: openPorts, scripts, scanTime: new Date().toISOString() };

  // Save structured data as artifact
  const artifactPath = saveArtifact('nmap', target, structured);

  return {
    summary: summaryLines.join('\n'),
    structured,
    artifactPath,
  };
}

// ============================================================================
// 2. NUCLEI Parser (vuln_scan with -json flag)
// ============================================================================

export function parseNucleiOutput(raw: string, target: string): ParseResult {
  const vulns: ParsedVuln[] = [];

  // Nuclei -json outputs one JSON object per line
  for (const line of raw.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed.startsWith('{')) continue;
    try {
      const finding = JSON.parse(trimmed);
      const info = finding.info ?? {};
      const cveIds: string[] = [];

      // Extract CVEs from classification or references
      const refs = info.reference ?? info.references ?? [];
      const refList = Array.isArray(refs) ? refs : [refs];
      for (const ref of refList) {
        const cveMatch = String(ref).match(/CVE-\d{4}-\d+/gi);
        if (cveMatch) cveIds.push(...cveMatch);
      }
      // Also check classification
      if (info.classification?.['cve-id']) {
        const cveField = info.classification['cve-id'];
        const ids = Array.isArray(cveField) ? cveField : [cveField];
        for (const id of ids) {
          if (id && !cveIds.includes(id)) cveIds.push(id);
        }
      }

      vulns.push({
        templateId: finding['template-id'] ?? finding.templateID ?? 'unknown',
        name: info.name ?? finding.name ?? 'unknown',
        severity: (info.severity ?? 'unknown').toLowerCase(),
        matchedAt: finding['matched-at'] ?? finding.host ?? target,
        cveIds: [...new Set(cveIds)],
        evidence: (finding.extracted_results ?? finding['matcher-name'] ?? '').substring(0, 300),
      });
    } catch { /* skip non-JSON lines */ }
  }

  // Also parse non-JSON nuclei output (plain text format)
  // Format: [template-id] [protocol] [severity] url
  if (vulns.length === 0) {
    const textRegex = /\[([^\]]+)\]\s*\[([^\]]+)\]\s*\[([^\]]+)\]\s*(\S+)/g;
    let match: RegExpExecArray | null;
    while ((match = textRegex.exec(raw)) !== null) {
      vulns.push({
        templateId: match[1],
        name: match[1],
        severity: match[3].toLowerCase(),
        matchedAt: match[4],
        cveIds: [],
        evidence: '',
      });
    }
  }

  // Sort by severity
  const sevOrder: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4, unknown: 5 };
  vulns.sort((a, b) => (sevOrder[a.severity] ?? 5) - (sevOrder[b.severity] ?? 5));

  const summaryLines = [
    `## Nuclei Scan: ${target}`,
    `${vulns.length} findings: ${vulns.filter(v => v.severity === 'critical').length} critical, ${vulns.filter(v => v.severity === 'high').length} high, ${vulns.filter(v => v.severity === 'medium').length} medium, ${vulns.filter(v => v.severity === 'low').length} low`,
    '',
    '| Severity | Template | Name | CVEs |',
    '|----------|----------|------|------|',
    ...vulns.slice(0, 20).map(v =>
      `| ${v.severity.toUpperCase()} | ${v.templateId} | ${v.name.substring(0, 40)} | ${v.cveIds.join(', ') || '-'} |`
    ),
  ];
  if (vulns.length > 20) summaryLines.push(`... and ${vulns.length - 20} more findings`);

  const structured = { target, findings: vulns, scanTime: new Date().toISOString() };
  const artifactPath = saveArtifact('nuclei', target, structured);

  return { summary: summaryLines.join('\n'), structured, artifactPath };
}

// ============================================================================
// 3. HYDRA Parser (brute_force)
// ============================================================================

export function parseHydraOutput(raw: string, target: string): ParseResult {
  const creds: ParsedCredential[] = [];
  const stats = { total: 0, found: 0, service: '' };

  // Success line: "[22][ssh] host: 172.16.20.5   login: admin   password: Password123"
  const credRegex = /\[(\d+)\]\[([^\]]+)\]\s*host:\s*(\S+)\s+login:\s*(\S+)\s+password:\s*(.+)/g;
  let match: RegExpExecArray | null;
  while ((match = credRegex.exec(raw)) !== null) {
    creds.push({
      username: match[4],
      password: match[5].trim(),
      host: match[3],
      service: match[2],
      source: 'hydra',
    });
    stats.service = match[2];
    stats.found++;
  }

  // Progress: "16 of 48 completed" or "[STATUS] attack finished"
  const progressMatch = raw.match(/(\d+)\s+of\s+(\d+)/);
  if (progressMatch) stats.total = parseInt(progressMatch[2], 10);

  // Also check for valid password lines: "[+] Success: 'user:pass'"
  const altCredRegex = /\[\+\].*?(?:Success|valid).*?['"]?(\S+?):(\S+?)['"]?\s/gi;
  while ((match = altCredRegex.exec(raw)) !== null) {
    if (!creds.some(c => c.username === match![1])) {
      creds.push({ username: match![1], password: match![2], host: target, service: stats.service || 'unknown', source: 'hydra' });
      stats.found++;
    }
  }

  const summaryLines = [
    `## Brute Force Results: ${target}`,
    creds.length > 0
      ? `**${creds.length} CREDENTIALS FOUND:**`
      : `No credentials found (${stats.total} combinations tested)`,
  ];
  for (const c of creds) {
    summaryLines.push(`- **${c.username}:${c.password}** (${c.service} on ${c.host})`);
  }

  const structured = { target, credentials: creds, stats, scanTime: new Date().toISOString() };
  const artifactPath = saveArtifact('hydra', target, structured);

  return { summary: summaryLines.join('\n'), structured, artifactPath };
}

// ============================================================================
// 4. NXC/CrackMapExec Parser (smb_spray)
// ============================================================================

export function parseNxcOutput(raw: string, target: string): ParseResult {
  const successes: ParsedCredential[] = [];
  const shares: ParsedShare[] = [];
  let adminFound = false;

  // Success: "SMB  172.16.20.5  445  DC1  [+] DOMAIN\user:password"
  // Admin:   "SMB  172.16.20.5  445  DC1  [+] DOMAIN\user:password (Pwn3d!)"
  const successRegex = /\[\+\]\s*(?:(\S+)\\)?(\S+?):((?:\S+)?)\s*(\(Pwn3d!\))?/g;
  let match: RegExpExecArray | null;
  while ((match = successRegex.exec(raw)) !== null) {
    const domain = match[1] || '';
    const user = match[2];
    const pass = match[3];
    const isAdmin = !!match[4];
    if (isAdmin) adminFound = true;
    successes.push({
      username: domain ? `${domain}\\${user}` : user,
      password: pass || undefined,
      host: target,
      service: 'smb',
      source: 'nxc',
    });
  }

  // Hash auth: "[+] DOMAIN\user H:NTHASH"
  const hashRegex = /\[\+\]\s*(?:(\S+)\\)?(\S+?)\s+H:(\S+)\s*(\(Pwn3d!\))?/g;
  while ((match = hashRegex.exec(raw)) !== null) {
    if (match[4]) adminFound = true;
    successes.push({
      username: match[1] ? `${match[1]}\\${match[2]}` : match[2],
      hash: match[3],
      host: target,
      service: 'smb',
      source: 'nxc',
    });
  }

  // Share enumeration: "SHARE_NAME  READ,WRITE  Some remark"
  const shareRegex = /^\s*(\S+)\s+(READ(?:,WRITE)?|WRITE|NO ACCESS)\s*(.*)/gm;
  while ((match = shareRegex.exec(raw)) !== null) {
    shares.push({ name: match[1], access: match[2], remark: match[3].trim() });
  }

  const summaryLines = [
    `## NXC/CME Results: ${target}`,
    successes.length > 0
      ? `**${successes.length} valid credentials found${adminFound ? ' (ADMIN ACCESS!)' : ''}:**`
      : 'No valid credentials found.',
  ];
  for (const c of successes) {
    const cred = c.password ? `${c.username}:${c.password}` : `${c.username}:${c.hash}`;
    summaryLines.push(`- **${cred}**${c.host ? ` on ${c.host}` : ''}`);
  }
  if (shares.length > 0) {
    summaryLines.push('', '**Shares:**');
    for (const s of shares) {
      summaryLines.push(`- ${s.name}: ${s.access}${s.remark ? ` -- ${s.remark}` : ''}`);
    }
  }

  const structured = { target, credentials: successes, shares, adminFound, scanTime: new Date().toISOString() };
  const artifactPath = saveArtifact('nxc', target, structured);

  return { summary: summaryLines.join('\n'), structured, artifactPath };
}

// ============================================================================
// 5. AD Enumerate Parser (enum4linux, rpcclient, ldapsearch)
// ============================================================================

export function parseAdEnumOutput(raw: string, target: string, method: string): ParseResult {
  const users: ParsedUser[] = [];
  const shares: ParsedShare[] = [];
  const groups: string[] = [];
  let domainName = '';
  let dnsName = '';
  let passwordPolicy = '';

  if (method === 'enum4linux' || !method) {
    // Users: "user:[username] rid:[0x1f4]"
    const userRegex = /user:\[([^\]]+)\]\s+rid:\[([^\]]+)\]/g;
    let match: RegExpExecArray | null;
    while ((match = userRegex.exec(raw)) !== null) {
      users.push({ username: match[1], rid: match[2] });
    }

    // Shares: "//target/SHARENAME  Mapping: OK  Listing: OK"
    const shareRegex = /\/\/[^/]+\/(\S+)\s+Mapping:\s*(\S+)\s+Listing:\s*(\S+)/g;
    while ((match = shareRegex.exec(raw)) !== null) {
      shares.push({ name: match[1], access: match[2] === 'OK' ? 'READ' : 'NO ACCESS', remark: `Listing: ${match[3]}` });
    }

    // Domain name
    const domainMatch = raw.match(/Domain Name:\s*(\S+)/i) ?? raw.match(/domain:\s*(\S+)/i);
    if (domainMatch) domainName = domainMatch[1];

    // Groups: "group:[groupname] rid:[0x200]"
    const groupRegex = /group:\[([^\]]+)\]/g;
    while ((match = groupRegex.exec(raw)) !== null) {
      groups.push(match[1]);
    }

    // Password policy
    const policyMatch = raw.match(/Minimum password length:\s*(\d+)/i);
    if (policyMatch) passwordPolicy = `Min length: ${policyMatch[1]}`;
  }

  if (method === 'ldapsearch') {
    // DN entries: "dn: CN=username,..."
    const dnRegex = /dn:\s*CN=([^,]+)/g;
    let match: RegExpExecArray | null;
    while ((match = dnRegex.exec(raw)) !== null) {
      users.push({ username: match[1] });
    }

    // sAMAccountName
    const samRegex = /sAMAccountName:\s*(\S+)/g;
    while ((match = samRegex.exec(raw)) !== null) {
      if (!users.some(u => u.username === match![1])) {
        users.push({ username: match![1] });
      }
    }

    // Domain from base DN
    const baseMatch = raw.match(/DC=([^,]+),DC=([^,\s]+)/i);
    if (baseMatch) dnsName = `${baseMatch[1]}.${baseMatch[2]}`;
  }

  if (method === 'rpcclient') {
    // enumdomusers: "user:[username] rid:[0x1f4]"
    const userRegex = /user:\[([^\]]+)\]\s+rid:\[([^\]]+)\]/g;
    let match: RegExpExecArray | null;
    while ((match = userRegex.exec(raw)) !== null) {
      users.push({ username: match[1], rid: match[2] });
    }

    // Domain info from rpcclient
    const domMatch = raw.match(/Domain Name:\s*(\S+)/i);
    if (domMatch) domainName = domMatch[1];
  }

  // Deduplicate users
  const seen = new Set<string>();
  const uniqueUsers = users.filter(u => {
    if (seen.has(u.username)) return false;
    seen.add(u.username);
    return true;
  });

  const summaryLines = [
    `## AD Enumeration: ${target} (${method || 'enum4linux'})`,
    domainName ? `Domain: ${domainName}` : '',
    dnsName ? `DNS: ${dnsName}` : '',
    `Users: ${uniqueUsers.length} | Groups: ${groups.length} | Shares: ${shares.length}`,
    passwordPolicy ? `Password Policy: ${passwordPolicy}` : '',
  ].filter(Boolean);

  if (uniqueUsers.length > 0) {
    summaryLines.push('', '**Users:**');
    for (const u of uniqueUsers.slice(0, 30)) {
      summaryLines.push(`- ${u.username}${u.rid ? ` (RID: ${u.rid})` : ''}`);
    }
    if (uniqueUsers.length > 30) summaryLines.push(`... and ${uniqueUsers.length - 30} more`);
  }
  if (shares.length > 0) {
    summaryLines.push('', '**Shares:**');
    for (const s of shares) summaryLines.push(`- ${s.name}: ${s.access}`);
  }
  if (groups.length > 0) {
    summaryLines.push('', '**Groups:**');
    for (const g of groups.slice(0, 15)) summaryLines.push(`- ${g}`);
  }

  const structured = { target, method, domain: domainName || dnsName, users: uniqueUsers, shares, groups, passwordPolicy, scanTime: new Date().toISOString() };
  const artifactPath = saveArtifact('ad-enum', target, structured);

  return { summary: summaryLines.join('\n'), structured, artifactPath };
}

// ============================================================================
// 6. Kerberos/Impacket Parser (kerberos_attack)
// ============================================================================

export function parseKerberosOutput(raw: string, target: string, mode: string): ParseResult {
  const hashes: Array<{ username: string; hash: string; type: string }> = [];
  const creds: ParsedCredential[] = [];

  if (mode === 'kerberoast' || mode === 'asreproast') {
    // Impacket hash format: "$krb5tgs$23$*username$DOMAIN$..."
    const hashRegex = /(\$krb5(?:tgs|asrep)\$\d+\$\*?([^$*]+)\$[^\n]+)/g;
    let match: RegExpExecArray | null;
    while ((match = hashRegex.exec(raw)) !== null) {
      hashes.push({
        username: match[2],
        hash: match[1].substring(0, 100) + '...',
        type: mode === 'kerberoast' ? 'krb5tgs' : 'krb5asrep',
      });
    }

    // GetUserSPNs format: "ServicePrincipalName  Name  MemberOf  PasswordLastSet  LastLogon"
    const spnRegex = /^(\S+\/\S+)\s+(\S+)\s+/gm;
    while ((match = spnRegex.exec(raw)) !== null) {
      if (match![2] !== 'Name' && !match![2].startsWith('-')) {
        if (!hashes.some(h => h.username === match![2])) {
          hashes.push({ username: match![2], hash: `SPN: ${match![1]}`, type: 'spn' });
        }
      }
    }
  }

  if (mode === 'secretsdump') {
    // NTLM hash: "DOMAIN\user:RID:LM:NT:::"
    const ntlmRegex = /([^\s:]+):(\d+):([a-f0-9]{32}):([a-f0-9]{32})/gi;
    let match: RegExpExecArray | null;
    while ((match = ntlmRegex.exec(raw)) !== null) {
      hashes.push({ username: match[1], hash: match[4], type: 'ntlm' });
    }
  }

  // Check for cracked passwords (john/hashcat show output)
  const crackedRegex = /(\S+):(.+?)(?:\s|$)/g;
  let crackedMatch: RegExpExecArray | null;
  while ((crackedMatch = crackedRegex.exec(raw)) !== null) {
    if (crackedMatch[1].includes('$krb5') || crackedMatch[1].includes('$NT$')) {
      // hash:password format
      const userMatch = crackedMatch[1].match(/\*?([^$*]+)\$/);
      if (userMatch) {
        creds.push({ username: userMatch[1], password: crackedMatch[2].trim(), host: target, service: 'kerberos', source: mode });
      }
    }
  }

  const summaryLines = [
    `## Kerberos Attack: ${target} (${mode})`,
    `${hashes.length} hashes captured | ${creds.length} passwords cracked`,
  ];
  if (hashes.length > 0) {
    summaryLines.push('', '**Hashes:**');
    for (const h of hashes.slice(0, 15)) {
      summaryLines.push(`- ${h.username} [${h.type}]: ${h.hash.substring(0, 60)}...`);
    }
  }
  if (creds.length > 0) {
    summaryLines.push('', '**Cracked Credentials:**');
    for (const c of creds) {
      summaryLines.push(`- **${c.username}:${c.password}**`);
    }
  }

  const structured = { target, mode, hashes, credentials: creds, scanTime: new Date().toISOString() };
  const artifactPath = saveArtifact('kerberos', target, structured);

  return { summary: summaryLines.join('\n'), structured, artifactPath };
}

// ============================================================================
// Dispatcher -- picks the right parser based on tool name
// ============================================================================

export function parseToolOutput(toolName: string, raw: string, target: string, meta?: Record<string, unknown>): ParseResult | null {
  try {
    switch (toolName) {
      case 'network_scan':
        return parseNmapOutput(raw, target);
      case 'vuln_scan':
        return parseNucleiOutput(raw, target);
      case 'brute_force':
        return parseHydraOutput(raw, target);
      case 'smb_spray':
        return parseNxcOutput(raw, target);
      case 'ad_enumerate':
        return parseAdEnumOutput(raw, target, (meta?.method as string) ?? '');
      case 'kerberos_attack':
        return parseKerberosOutput(raw, target, (meta?.mode as string) ?? 'kerberoast');
      default:
        return null; // No parser for this tool -- return raw output
    }
  } catch (err) {
    console.warn(`[parser] Failed to parse ${toolName} output: ${err}`);
    return null;
  }
}

// ============================================================================
// Artifact storage
// ============================================================================

function saveArtifact(toolName: string, target: string, data: unknown): string {
  const artifactDir = join(LOG_DIR, 'artifacts');
  if (!existsSync(artifactDir)) mkdirSync(artifactDir, { recursive: true });
  const filename = `${toolName}-${target.replace(/[^a-zA-Z0-9.-]/g, '_')}-${Date.now()}.json`;
  const path = join(artifactDir, filename);
  try {
    writeFileSync(path, JSON.stringify(data, null, 2));
  } catch { /* non-critical */ }
  return path;
}
