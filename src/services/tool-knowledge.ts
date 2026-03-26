// v4.0: Tool Intelligence Knowledge Base
// Replaces docs/tool-manual.md with structured TypeScript data
// Queried by prompt-manager at runtime for context-aware parameter guidance
//
// Each tool has: parameter options, stealth ladder, failure adaptation, target-type awareness
// The prompt-manager calls getToolGuidance(toolName, context) to get filtered guidance

// ============================================================================
// Types
// ============================================================================

export interface ParamOption {
  value: string;
  when: string;          // when to use this value
  risk: 'low' | 'medium' | 'high';  // IDS/detection risk
}

export interface StealthLevel {
  level: number;         // 1 = quietest, 6 = noisiest
  params: Record<string, string | number>;
  risk: string;
}

export interface FailureRule {
  symptom: string;       // what the agent sees
  diagnosis: string;     // what it means
  fix: string;           // what to change
}

export interface TargetProfile {
  type: string;          // "windows_workstation", "domain_controller", etc.
  params: Record<string, string | number>;
  notes: string;
}

export interface ToolKnowledge {
  name: string;
  underlyingTool: string;
  defaultTimeout: number;
  parameterGuide: Record<string, ParamOption[]>;
  stealthLadder: StealthLevel[];
  failureAdaptation: FailureRule[];
  targetProfiles: TargetProfile[];
  warnings: string[];    // critical gotchas
}

// ============================================================================
// Knowledge Base
// ============================================================================

const TOOL_KB: Record<string, ToolKnowledge> = {

  network_scan: {
    name: 'network_scan',
    underlyingTool: 'nmap',
    defaultTimeout: 300,
    parameterGuide: {
      timing: [
        { value: 'T1', when: 'Serious IDS evasion, target has active monitoring', risk: 'low' },
        { value: 'T2', when: 'Stealth mode, target may have IDS, or prior scan was blocked', risk: 'low' },
        { value: 'T3', when: 'Balanced, initial scan of unknown target', risk: 'medium' },
        { value: 'T4', when: 'Internal network, no IDS, or time-critical. DEFAULT', risk: 'medium' },
        { value: 'T5', when: 'Isolated lab only. May overwhelm slow networks', risk: 'high' },
      ],
      scan_type: [
        { value: 'tcp_connect', when: 'Default. Always works, no root needed. More detectable', risk: 'medium' },
        { value: 'syn', when: 'Stealthier half-open scan. Needs root/CAP_NET_RAW', risk: 'low' },
        { value: 'udp', when: 'DNS(53), SNMP(161), TFTP(69), NTP(123). Very slow', risk: 'medium' },
      ],
      ports: [
        { value: 'top100', when: 'Fast initial recon, get the picture quickly', risk: 'low' },
        { value: 'top1000', when: 'Standard coverage, 95% of real services. DEFAULT', risk: 'medium' },
        { value: 'all', when: 'Service on non-standard port suspected, or CTF-style targets', risk: 'high' },
      ],
      scripts: [
        { value: 'default', when: 'Standard service detection scripts. Safe', risk: 'low' },
        { value: 'vuln', when: 'Check for known vulnerabilities. More noisy', risk: 'medium' },
        { value: 'auth', when: 'Test default/anonymous credentials', risk: 'medium' },
        { value: 'discovery', when: 'Extended service enumeration', risk: 'medium' },
      ],
    },
    stealthLadder: [
      { level: 1, params: { scan_type: 'syn', timing: 'T1', ports: 'top100', scripts: 'default' }, risk: 'Very low -- hours per host' },
      { level: 2, params: { scan_type: 'syn', timing: 'T2', ports: 'top1000', scripts: 'default' }, risk: 'Low -- polite scanning' },
      { level: 3, params: { scan_type: 'tcp_connect', timing: 'T3', ports: 'top1000', scripts: 'default' }, risk: 'Medium -- balanced' },
      { level: 4, params: { scan_type: 'tcp_connect', timing: 'T4', ports: 'top1000', scripts: 'default' }, risk: 'Standard homelab' },
      { level: 5, params: { scan_type: 'tcp_connect', timing: 'T4', ports: 'all', scripts: 'vuln' }, risk: 'High -- broad + vuln scripts' },
      { level: 6, params: { scan_type: 'tcp_connect', timing: 'T5', ports: 'all', scripts: 'vuln,exploit' }, risk: 'Maximum noise' },
    ],
    failureAdaptation: [
      { symptom: 'No output or host down', diagnosis: 'Target may be ICMP-filtered', fix: 'Reduce to known open port (e.g. "445"), use tcp_connect' },
      { symptom: 'Script errors', diagnosis: 'NSE scripts failing on unusual services', fix: 'Change scripts to "default"' },
      { symptom: 'Timeout', diagnosis: 'Too many ports or slow network', fix: 'Increase timeout_sec or reduce port range. UDP needs 600+s' },
      { symptom: '0 hosts up', diagnosis: 'ICMP filtered, nmap thinks host is down', fix: 'Cannot add -Pn via this tool. Confirm via smb_enum or targeted probe first' },
      { symptom: 'Filtered ports (80%+)', diagnosis: 'Firewall/IDS blocking scan type', fix: 'Drop timing to T2, switch scan_type, use targeted ports only' },
    ],
    targetProfiles: [
      { type: 'windows_workstation', params: { ports: 'top1000', scripts: 'default' }, notes: 'Watch for 135,139,445,3389,5985' },
      { type: 'domain_controller', params: { ports: 'top1000', scripts: 'default' }, notes: 'Watch for 53,88,135,389,445,636,3268,3389' },
      { type: 'linux_web', params: { ports: 'top1000', scripts: 'http-enum,default' }, notes: 'Watch for 22,80,443,8080,8443' },
      { type: 'file_server', params: { ports: '135,139,445,2049', scripts: 'smb-vuln-ms17-010,smb-security-mode' }, notes: 'SMB-focused scan' },
      { type: 'network_device', params: { ports: '22,23,80,161,443,8080', timing: 'T2' }, notes: 'SNMP probes can crash firmware' },
      { type: 'cidr_range', params: { timing: 'T3', ports: 'top100' }, notes: 'Wide scans with top1000 are very slow' },
    ],
    warnings: ['-sV and -sC are always added by handler. Cannot suppress them.'],
  },

  vuln_scan: {
    name: 'vuln_scan',
    underlyingTool: 'nuclei/nikto/wapiti',
    defaultTimeout: 180,
    parameterGuide: {
      scanner: [
        { value: 'nuclei', when: 'Default. 8000+ templates, fast, JSON output. Best for CVE verification', risk: 'medium' },
        { value: 'nikto', when: 'Legacy web vuln scanner. Good for quick HTTP misconfiguration checks', risk: 'medium' },
        { value: 'wapiti', when: 'Active web app scanner with fuzzing. Slower but thorough', risk: 'high' },
      ],
      severity: [
        { value: 'critical', when: 'Only critical vulns -- fast, low noise', risk: 'low' },
        { value: 'high', when: 'Critical + high. DEFAULT. Good balance', risk: 'medium' },
        { value: 'medium', when: 'More coverage, more noise, longer scan', risk: 'medium' },
        { value: 'low', when: 'Everything including info. Very noisy', risk: 'high' },
      ],
    },
    stealthLadder: [
      { level: 1, params: { scanner: 'nuclei', severity: 'critical', templates: 'cves' }, risk: 'Low -- targeted CVE check' },
      { level: 2, params: { scanner: 'nuclei', severity: 'high' }, risk: 'Medium -- standard' },
      { level: 3, params: { scanner: 'nuclei', severity: 'medium' }, risk: 'Medium-high' },
      { level: 4, params: { scanner: 'nikto' }, risk: 'High -- comprehensive web scan' },
      { level: 5, params: { scanner: 'wapiti' }, risk: 'High -- active fuzzing' },
    ],
    failureAdaptation: [
      { symptom: '0 findings', diagnosis: 'Target may not be a web server, or templates missed it', fix: 'Try different severity or scanner. Add specific templates for discovered technologies' },
      { symptom: 'Timeout', diagnosis: 'Too many templates for large target', fix: 'Restrict to severity: critical or specific template category' },
      { symptom: 'Connection refused', diagnosis: 'Wrong port or HTTPS required', fix: 'Check if target uses HTTPS. Try https:// prefix' },
    ],
    targetProfiles: [
      { type: 'web_server', params: { scanner: 'nuclei', severity: 'high' }, notes: 'Standard web vuln scan' },
      { type: 'api_server', params: { scanner: 'nuclei', templates: 'exposures,misconfigurations' }, notes: 'Focus on exposed endpoints' },
    ],
    warnings: ['nuclei with -json flag is auto-added by handler for structured parsing'],
  },

  brute_force: {
    name: 'brute_force',
    underlyingTool: 'hydra/medusa',
    defaultTimeout: 120,
    parameterGuide: {
      tool: [
        { value: 'hydra', when: 'Default. Fastest. 50+ protocols', risk: 'high' },
        { value: 'medusa', when: 'Stealthier, less noisy. Modular', risk: 'medium' },
      ],
      tasks: [
        { value: '4', when: 'Stealth mode, or account lockout policy detected', risk: 'low' },
        { value: '8', when: 'Moderate pace', risk: 'medium' },
        { value: '16', when: 'Default. Fast but may trigger lockout', risk: 'high' },
      ],
      service: [
        { value: 'ssh', when: 'SSH service on port 22', risk: 'medium' },
        { value: 'rdp', when: 'RDP on 3389. Slow per attempt', risk: 'high' },
        { value: 'smb', when: 'SMB on 445. Prefer smb_spray instead for domain creds', risk: 'high' },
        { value: 'ftp', when: 'FTP on 21', risk: 'medium' },
        { value: 'http-form-post', when: 'Web login forms. Needs form params', risk: 'medium' },
      ],
    },
    stealthLadder: [
      { level: 1, params: { tool: 'medusa', tasks: 4 }, risk: 'Low -- slow and quiet' },
      { level: 2, params: { tool: 'hydra', tasks: 4 }, risk: 'Medium -- hydra but limited threads' },
      { level: 3, params: { tool: 'hydra', tasks: 8 }, risk: 'Medium' },
      { level: 4, params: { tool: 'hydra', tasks: 16 }, risk: 'High -- default, may trigger lockout' },
    ],
    failureAdaptation: [
      { symptom: 'Account locked out', diagnosis: 'Too many failed attempts. Lockout policy active', fix: 'Reduce tasks to 2-4. Add wait between attempts. Try smb_spray with jitter instead' },
      { symptom: 'Connection refused', diagnosis: 'Service not on expected port or firewall', fix: 'Verify port with network_scan first' },
      { symptom: 'All passwords failed', diagnosis: 'Wordlist too small or wrong service', fix: 'Try different wordlist or custom wordlist from wordlist_gen' },
      { symptom: 'http-form-post no results', diagnosis: 'Wrong failure string (F=)', fix: 'Check actual failure response text in the form' },
    ],
    targetProfiles: [
      { type: 'windows_workstation', params: { service: 'smb' }, notes: 'Prefer smb_spray over brute_force for domain creds' },
      { type: 'linux_server', params: { service: 'ssh', tasks: 8 }, notes: 'SSH brute. Watch for fail2ban' },
      { type: 'web_app', params: { service: 'http-form-post' }, notes: 'Need form action URL + param names + failure string' },
    ],
    warnings: ['Account lockout is a real risk. Always check lockout policy first via ad_enumerate'],
  },

  smb_spray: {
    name: 'smb_spray',
    underlyingTool: 'netexec (nxc)',
    defaultTimeout: 180,
    parameterGuide: {
      protocol: [
        { value: 'smb', when: 'Default. SMB on 445. Most common for AD', risk: 'medium' },
        { value: 'winrm', when: 'WinRM on 5985. Admin access if valid', risk: 'medium' },
        { value: 'rdp', when: 'RDP on 3389', risk: 'high' },
        { value: 'ldap', when: 'LDAP on 389. Domain enumeration', risk: 'low' },
        { value: 'mssql', when: 'MSSQL on 1433', risk: 'medium' },
      ],
      jitter: [
        { value: '0', when: 'Fast spray, no evasion', risk: 'high' },
        { value: '5', when: 'Default. Moderate evasion', risk: 'medium' },
        { value: '10', when: 'Stealth mode. Slow but harder to detect', risk: 'low' },
      ],
    },
    stealthLadder: [
      { level: 1, params: { protocol: 'smb', jitter: 10 }, risk: 'Low -- slow spray with jitter' },
      { level: 2, params: { protocol: 'smb', jitter: 5 }, risk: 'Medium -- standard' },
      { level: 3, params: { protocol: 'smb', jitter: 0 }, risk: 'High -- fast spray' },
    ],
    failureAdaptation: [
      { symptom: 'STATUS_ACCOUNT_LOCKED_OUT', diagnosis: 'Lockout triggered', fix: 'Stop immediately. Wait for lockout timeout. Reduce to single password per user' },
      { symptom: 'STATUS_LOGON_FAILURE for all', diagnosis: 'Wrong credentials or domain', fix: 'Verify domain name. Try without domain flag for local accounts' },
      { symptom: 'Connection timeout', diagnosis: 'Host unreachable or port filtered', fix: 'Check connectivity first. Try different protocol (winrm instead of smb)' },
    ],
    targetProfiles: [
      { type: 'domain_controller', params: { protocol: 'smb' }, notes: 'Spray domain creds. Watch for lockout policy' },
      { type: 'windows_workstation', params: { protocol: 'smb' }, notes: 'Spray local admin if domain creds unavailable' },
    ],
    warnings: ['smbclient tool does not support hash auth -- use impacket or smbmap for pass-the-hash'],
  },

  kerberos_attack: {
    name: 'kerberos_attack',
    underlyingTool: 'impacket',
    defaultTimeout: 120,
    parameterGuide: {
      mode: [
        { value: 'kerberoast', when: 'Have domain creds. Request TGS tickets for offline cracking', risk: 'low' },
        { value: 'asreproast', when: 'No creds needed. Find accounts without pre-auth', risk: 'low' },
        { value: 'get_tgt', when: 'Request TGT with known creds to verify they work', risk: 'low' },
        { value: 'get_st', when: 'Request service ticket for specific SPN', risk: 'low' },
      ],
    },
    stealthLadder: [
      { level: 1, params: { mode: 'asreproast' }, risk: 'Very low -- no creds needed, passive-ish' },
      { level: 2, params: { mode: 'kerberoast' }, risk: 'Low -- standard ticket request' },
      { level: 3, params: { mode: 'get_tgt' }, risk: 'Low -- single auth' },
    ],
    failureAdaptation: [
      { symptom: 'KDC_ERR_C_PRINCIPAL_UNKNOWN', diagnosis: 'Username does not exist in domain', fix: 'Verify user list. Run user_enumerate first' },
      { symptom: 'KDC_ERR_PREAUTH_REQUIRED', diagnosis: 'Pre-auth is enabled (expected for kerberoast, blocks asreproast)', fix: 'Use kerberoast with valid creds instead of asreproast' },
      { symptom: 'No SPN entries found', diagnosis: 'No service accounts registered with SPNs', fix: 'Try asreproast instead. Or enumerate users for SPN attributes via ldapsearch' },
      { symptom: 'Clock skew too great', diagnosis: 'Time difference between Kali and DC exceeds 5 minutes', fix: 'Sync time: ntpdate <dc_ip>' },
    ],
    targetProfiles: [
      { type: 'domain_controller', params: { mode: 'kerberoast' }, notes: 'Primary target. Needs domain creds' },
    ],
    warnings: ['Clock skew >5min breaks Kerberos. Always sync time first.'],
  },

  lateral_exec: {
    name: 'lateral_exec',
    underlyingTool: 'impacket (psexec/wmiexec/smbexec/atexec)',
    defaultTimeout: 120,
    parameterGuide: {
      method: [
        { value: 'wmiexec', when: 'Stealthiest. Uses WMI, fewer artifacts. Prefer this', risk: 'low' },
        { value: 'psexec', when: 'Creates a service on target. Reliable but leaves artifacts', risk: 'medium' },
        { value: 'atexec', when: 'Uses scheduled tasks. Good for running commands silently', risk: 'medium' },
        { value: 'smbexec', when: 'DO NOT USE -- handler does not forward command param, drops to interactive shell', risk: 'high' },
        { value: 'winrm', when: 'WinRM on 5985/5986. Needs winrm service enabled', risk: 'low' },
      ],
    },
    stealthLadder: [
      { level: 1, params: { method: 'wmiexec' }, risk: 'Low -- minimal artifacts' },
      { level: 2, params: { method: 'atexec' }, risk: 'Medium -- scheduled task, auto-cleans' },
      { level: 3, params: { method: 'winrm' }, risk: 'Medium -- logged but normal admin activity' },
      { level: 4, params: { method: 'psexec' }, risk: 'High -- creates and deletes a service' },
    ],
    failureAdaptation: [
      { symptom: 'Access denied', diagnosis: 'Creds not admin on target, or UAC filtering', fix: 'Try different host. Check if creds are local admin vs domain admin' },
      { symptom: 'Connection refused on 445', diagnosis: 'SMB not available', fix: 'Try winrm (5985) instead' },
      { symptom: 'Service creation failed (psexec)', diagnosis: 'AV or endpoint protection blocking service', fix: 'Switch to wmiexec or atexec' },
    ],
    targetProfiles: [
      { type: 'windows_workstation', params: { method: 'wmiexec' }, notes: 'Stealthiest. Use psexec only if wmi fails' },
      { type: 'domain_controller', params: { method: 'wmiexec' }, notes: 'Same. After domain admin, use for DCSync via domain_dump' },
    ],
    warnings: ['smbexec does NOT forward the command parameter. Handler drops to interactive shell that run() cannot interact with. Use wmiexec or psexec instead.'],
  },

  ad_enumerate: {
    name: 'ad_enumerate',
    underlyingTool: 'enum4linux/ldapsearch/rpcclient',
    defaultTimeout: 120,
    parameterGuide: {
      method: [
        { value: 'enum4linux', when: 'Default. Comprehensive SMB/NetBIOS enum. No creds needed', risk: 'medium' },
        { value: 'ldapsearch', when: 'LDAP queries. More targeted. Can query specific objects', risk: 'low' },
        { value: 'rpcclient', when: 'RPC enumeration. Users, groups, policies', risk: 'medium' },
      ],
    },
    stealthLadder: [
      { level: 1, params: { method: 'ldapsearch' }, risk: 'Low -- single LDAP query' },
      { level: 2, params: { method: 'rpcclient' }, risk: 'Medium -- RPC calls' },
      { level: 3, params: { method: 'enum4linux' }, risk: 'Medium-high -- comprehensive enum' },
    ],
    failureAdaptation: [
      { symptom: 'NT_STATUS_ACCESS_DENIED', diagnosis: 'Anonymous access blocked', fix: 'Need credentials. Try with discovered creds or ldapsearch with bind' },
      { symptom: 'No users returned', diagnosis: 'Null session disabled on target', fix: 'Switch to ldapsearch with creds. Or try rpcclient with creds' },
    ],
    targetProfiles: [
      { type: 'domain_controller', params: { method: 'enum4linux' }, notes: 'Full AD enumeration' },
      { type: 'windows_workstation', params: { method: 'rpcclient' }, notes: 'Local users and shares' },
    ],
    warnings: [],
  },

  crack_hash: {
    name: 'crack_hash',
    underlyingTool: 'john/hashcat',
    defaultTimeout: 300,
    parameterGuide: {
      tool: [
        { value: 'john', when: 'Default. Auto-detects format. Good for Kerberos hashes', risk: 'low' },
        { value: 'hashcat', when: 'GPU-accelerated. Faster for NTLM. Uses mode numbers', risk: 'low' },
      ],
      format: [
        { value: 'krb5tgs', when: 'Kerberoast TGS tickets', risk: 'low' },
        { value: 'krb5asrep', when: 'AS-REP roast hashes', risk: 'low' },
        { value: 'ntlm', when: 'Local NT hashes (from SAM/NTDS). NOT for NTLMv2 captures', risk: 'low' },
        { value: 'md5', when: 'MD5 web app hashes', risk: 'low' },
        { value: 'bcrypt', when: 'bcrypt web app hashes. Very slow to crack', risk: 'low' },
      ],
    },
    stealthLadder: [
      { level: 1, params: { tool: 'john', action: 'show' }, risk: 'None -- just checking already-cracked' },
      { level: 2, params: { tool: 'john', action: 'crack' }, risk: 'None -- offline, no network' },
    ],
    failureAdaptation: [
      { symptom: 'No hashes loaded', diagnosis: 'Wrong format specified', fix: 'Check hash prefix. $krb5tgs$ = krb5tgs, $krb5asrep$ = krb5asrep' },
      { symptom: '0 cracked after wordlist', diagnosis: 'Password not in wordlist', fix: 'Try rules: --rules=best64. Or generate custom wordlist with wordlist_gen (cewl)' },
    ],
    targetProfiles: [],
    warnings: ['No netntlmv2 format in handler. Responder NTLMv2 captures need format "netntlmv2" manually. Max 2 concurrent crack processes enforced.'],
  },

  domain_dump: {
    name: 'domain_dump',
    underlyingTool: 'impacket-secretsdump',
    defaultTimeout: 120,
    parameterGuide: {
      mode: [
        { value: 'dcsync', when: 'Domain admin creds. Extracts all hashes via replication (DRSUAPI)', risk: 'high' },
        { value: 'sam', when: 'Local admin on target. Dumps SAM database (local accounts only)', risk: 'medium' },
        { value: 'ntds', when: 'Access to NTDS.dit file (offline extraction)', risk: 'medium' },
        { value: 'lsass', when: 'Parse LSASS dump file for credentials', risk: 'low' },
      ],
    },
    stealthLadder: [
      { level: 1, params: { mode: 'sam' }, risk: 'Medium -- local hashes only' },
      { level: 2, params: { mode: 'lsass' }, risk: 'Low -- parsing existing dump' },
      { level: 3, params: { mode: 'dcsync' }, risk: 'High -- domain replication, detectable' },
    ],
    failureAdaptation: [
      { symptom: 'Access denied on dcsync', diagnosis: 'Creds not domain admin / no replication rights', fix: 'Need domain admin. Try sam mode on individual hosts first' },
    ],
    targetProfiles: [
      { type: 'domain_controller', params: { mode: 'dcsync' }, notes: 'Ultimate goal. Requires domain admin' },
      { type: 'windows_workstation', params: { mode: 'sam' }, notes: 'Dump local hashes. Needs local admin' },
    ],
    warnings: [],
  },

  sql_inject: {
    name: 'sql_inject',
    underlyingTool: 'sqlmap',
    defaultTimeout: 120,
    parameterGuide: {
      level: [
        { value: '1', when: 'Default. Basic tests. Fast', risk: 'low' },
        { value: '2', when: 'More payloads. Catches time-based blind', risk: 'medium' },
        { value: '3', when: 'Thorough. Catches blind SQLi on tricky params', risk: 'medium' },
      ],
      risk: [
        { value: '1', when: 'Default. Safe payloads only', risk: 'low' },
        { value: '2', when: 'Heavy time-based queries. May slow target', risk: 'medium' },
        { value: '3', when: 'OR-based payloads. May modify data', risk: 'high' },
      ],
      action: [
        { value: 'detect', when: 'First step -- find injectable params', risk: 'low' },
        { value: 'dump_dbs', when: 'List databases after injection confirmed', risk: 'medium' },
        { value: 'dump_tables', when: 'List tables in a database', risk: 'medium' },
        { value: 'dump_data', when: 'Extract actual data from tables', risk: 'medium' },
        { value: 'os_shell', when: 'Get OS shell via SQLi. Requires stacked queries support', risk: 'high' },
      ],
    },
    stealthLadder: [
      { level: 1, params: { level: 1, risk: 1, action: 'detect' }, risk: 'Low -- basic detection' },
      { level: 2, params: { level: 2, risk: 1, action: 'detect' }, risk: 'Medium -- more payloads' },
      { level: 3, params: { level: 3, risk: 2, action: 'detect' }, risk: 'High -- time-based heavy' },
    ],
    failureAdaptation: [
      { symptom: 'No injectable parameters', diagnosis: 'Level 1 missed it, or no SQL backend', fix: 'Try level 3 risk 2. Enable --forms. Check if target uses SQL at all' },
      { symptom: 'WAF/IPS detected', diagnosis: 'Web application firewall blocking payloads', fix: 'Try tamper scripts: --tamper=space2comment,between' },
    ],
    targetProfiles: [
      { type: 'web_app', params: { level: 1, risk: 1 }, notes: 'Start with detect, escalate if found' },
    ],
    warnings: [],
  },

  smb_enum: {
    name: 'smb_enum',
    underlyingTool: 'smbclient/smbmap/impacket',
    defaultTimeout: 60,
    parameterGuide: {
      action: [
        { value: 'list_shares', when: 'Enumerate available SMB shares', risk: 'low' },
        { value: 'enum_users', when: 'List users via SMB', risk: 'low' },
        { value: 'read_share', when: 'Read files from a specific share', risk: 'medium' },
      ],
      tool: [
        { value: 'smbclient', when: 'Default for listing. Simple', risk: 'low' },
        { value: 'smbmap', when: 'Better permission display. Supports hash auth', risk: 'low' },
        { value: 'impacket', when: 'Supports hash auth (pass-the-hash). Use for PTH scenarios', risk: 'low' },
      ],
    },
    stealthLadder: [
      { level: 1, params: { action: 'list_shares', tool: 'smbclient' }, risk: 'Low -- basic share listing' },
      { level: 2, params: { action: 'list_shares', tool: 'smbmap' }, risk: 'Low -- with permissions' },
      { level: 3, params: { action: 'read_share' }, risk: 'Medium -- accessing share contents' },
    ],
    failureAdaptation: [
      { symptom: 'Access denied with hash', diagnosis: 'smbclient does not support hash auth', fix: 'Switch to tool: impacket or tool: smbmap for pass-the-hash' },
    ],
    targetProfiles: [],
    warnings: ['smbclient silently ignores hash parameter. Use impacket or smbmap for pass-the-hash.'],
  },

  tunnel_proxy: {
    name: 'tunnel_proxy',
    underlyingTool: 'chisel/socat/proxychains',
    defaultTimeout: 120,
    parameterGuide: {
      mode: [
        { value: 'socks_listen', when: 'Start SOCKS proxy listener on Kali for pivoting', risk: 'low' },
        { value: 'port_forward', when: 'Forward specific port from target to Kali', risk: 'low' },
        { value: 'proxy_exec', when: 'Run command through established SOCKS proxy', risk: 'medium' },
      ],
    },
    stealthLadder: [
      { level: 1, params: { mode: 'port_forward' }, risk: 'Low -- single port tunnel' },
      { level: 2, params: { mode: 'socks_listen' }, risk: 'Medium -- full SOCKS proxy' },
    ],
    failureAdaptation: [
      { symptom: 'Connection refused', diagnosis: 'Proxy not established or port in use', fix: 'Check if listener is running. Try different port' },
    ],
    targetProfiles: [],
    warnings: [],
  },

  ntlm_capture: {
    name: 'ntlm_capture',
    underlyingTool: 'Responder',
    defaultTimeout: 300,
    parameterGuide: {
      mode: [
        { value: 'analyze', when: 'Passive -- only listen, no poisoning', risk: 'low' },
        { value: 'poison', when: 'Active -- respond to LLMNR/NBT-NS/mDNS queries', risk: 'high' },
      ],
    },
    stealthLadder: [
      { level: 1, params: { mode: 'analyze' }, risk: 'Very low -- passive listening only' },
      { level: 2, params: { mode: 'poison' }, risk: 'High -- active network poisoning' },
    ],
    failureAdaptation: [
      { symptom: 'No hashes captured', diagnosis: 'No LLMNR/NBT-NS traffic on network, or wrong interface', fix: 'Verify interface. Try triggering requests via smb_spray to force auth' },
    ],
    targetProfiles: [],
    warnings: ['Captured hashes are NTLMv2 -- use format netntlmv2 for cracking, NOT ntlm'],
  },

  web_discover: {
    name: 'web_discover',
    underlyingTool: 'gobuster/whatweb/wpscan/ffuf',
    defaultTimeout: 120,
    parameterGuide: {
      mode: [
        { value: 'dir', when: 'Default. Directory brute force with wordlist', risk: 'medium' },
        { value: 'tech', when: 'Technology fingerprinting (whatweb). Fast, low noise', risk: 'low' },
        { value: 'cms', when: 'WordPress scan (wpscan). Specific to WP sites', risk: 'medium' },
        { value: 'fuzz', when: 'Custom fuzzing with ffuf. Most flexible', risk: 'high' },
      ],
      threads: [
        { value: '5', when: 'Stealth mode. Slow but quiet', risk: 'low' },
        { value: '10', when: 'Moderate pace', risk: 'medium' },
        { value: '30', when: 'Default. Fast discovery', risk: 'high' },
      ],
    },
    stealthLadder: [
      { level: 1, params: { mode: 'tech' }, risk: 'Very low -- single request fingerprint' },
      { level: 2, params: { mode: 'dir', threads: 5, wordlist: '/usr/share/wordlists/dirb/common.txt' }, risk: 'Medium -- slow dir brute' },
      { level: 3, params: { mode: 'dir', threads: 30 }, risk: 'High -- fast dir brute' },
      { level: 4, params: { mode: 'fuzz', threads: 30 }, risk: 'High -- custom fuzzing' },
    ],
    failureAdaptation: [
      { symptom: 'All 403 responses', diagnosis: 'WAF or directory listing disabled', fix: 'Try different wordlist or extensions (.php, .asp, .txt)' },
      { symptom: 'Timeout', diagnosis: 'Too many threads or large wordlist', fix: 'Reduce threads to 5-10. Use smaller wordlist (common instead of medium)' },
    ],
    targetProfiles: [
      { type: 'linux_web', params: { mode: 'dir', extensions: 'php,html,txt' }, notes: 'PHP stack common on Linux' },
      { type: 'windows_web', params: { mode: 'dir', extensions: 'asp,aspx,html' }, notes: 'ASP stack on Windows/IIS' },
    ],
    warnings: [],
  },
};

// ============================================================================
// Query API
// ============================================================================

export interface ToolContext {
  stealthLevel: 'loud' | 'moderate' | 'quiet';
  targetType?: string;    // windows_workstation, domain_controller, linux_web, etc.
  priorFailures?: string[]; // symptoms from prior attempts
}

/**
 * Get context-aware tool guidance for an agent prompt.
 * Returns formatted text ready for injection into the system prompt.
 */
export function getToolGuidance(toolName: string, context: ToolContext): string {
  const kb = TOOL_KB[toolName];
  if (!kb) return '';

  const lines: string[] = [`## ${kb.name} Parameter Guide (${kb.underlyingTool})`];

  // Parameter options (always include)
  for (const [param, options] of Object.entries(kb.parameterGuide)) {
    lines.push(`\n**${param}:**`);
    for (const opt of options) {
      const marker = context.stealthLevel === 'quiet' && opt.risk === 'high' ? ' [AVOID in stealth]' : '';
      lines.push(`- \`${opt.value}\` -- ${opt.when}${marker}`);
    }
  }

  // Stealth ladder (filtered by context)
  const maxLevel = context.stealthLevel === 'quiet' ? 2
    : context.stealthLevel === 'moderate' ? 4
    : 6;
  const applicableLevels = kb.stealthLadder.filter(l => l.level <= maxLevel);
  if (applicableLevels.length > 0) {
    lines.push('\n**Recommended configs (quietest to noisiest):**');
    for (const level of applicableLevels) {
      const paramStr = Object.entries(level.params).map(([k, v]) => `${k}=${v}`).join(', ');
      lines.push(`${level.level}. ${paramStr} -- ${level.risk}`);
    }
  }

  // Target-type specific (if context provides target type)
  if (context.targetType) {
    const profile = kb.targetProfiles.find(p => p.type === context.targetType);
    if (profile) {
      const paramStr = Object.entries(profile.params).map(([k, v]) => `${k}=${v}`).join(', ');
      lines.push(`\n**For ${profile.type}:** ${paramStr} -- ${profile.notes}`);
    }
  }

  // Failure adaptation (if prior failures reported)
  if (context.priorFailures && context.priorFailures.length > 0) {
    const matchingRules = kb.failureAdaptation.filter(rule =>
      context.priorFailures!.some(f => f.toLowerCase().includes(rule.symptom.toLowerCase()))
    );
    if (matchingRules.length > 0) {
      lines.push('\n**Failure adaptation (based on prior results):**');
      for (const rule of matchingRules) {
        lines.push(`- ${rule.symptom} -> ${rule.fix}`);
      }
    }
  }

  // Warnings
  if (kb.warnings.length > 0) {
    lines.push('\n**Warnings:**');
    for (const w of kb.warnings) lines.push(`- ${w}`);
  }

  return lines.join('\n');
}

/**
 * Get the stealth ladder for a tool as structured data (for planner parameter reasoning).
 */
export function getStealthLadder(toolName: string): StealthLevel[] {
  return TOOL_KB[toolName]?.stealthLadder ?? [];
}

/**
 * Get failure adaptation rules (for evaluator post-processing).
 */
export function getFailureRules(toolName: string): FailureRule[] {
  return TOOL_KB[toolName]?.failureAdaptation ?? [];
}

/**
 * List all known tool names in the knowledge base.
 */
export function getKnownTools(): string[] {
  return Object.keys(TOOL_KB);
}
