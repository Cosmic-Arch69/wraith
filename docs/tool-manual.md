# Wraith Attack Tool Manual
# Parameter Reference and Decision Guide
# Generated from: src/mcp/attack-tools.ts

This document is the authoritative parameter reference for every tool in Wraith's arsenal.
It is designed to be injected into agent prompts as a decision-making guide -- not as
hardcoded examples, but as a reasoning framework for choosing parameters dynamically.

All tool invocations are structured params passed to the MCP handler. The handler builds
the shell command internally. Agents never compose shell strings.

Output is capped at 32KB. If a tool produces more, the full output is saved to
$WRAITH_LOG_DIR/tool-output-<timestamp>.txt and the agent receives a truncation notice
with the file path. Use read_file to access the remainder.

---

## GLOBAL RULES

- Scope enforcement is automatic. Any target not in the authorized scope returns a
  SCOPE VIOLATION error before any tool runs. Do not attempt to work around this.
- Maximum 2 concurrent crack_hash processes. The handler checks and blocks a third.
- All tools default timeout_sec to either 60, 120, 180, or 300 depending on the tool.
  Always increase timeout_sec for slow networks, large port ranges, or deep crawls.
- The `run()` wrapper always appends `2>&1`, so stderr is always captured.

---

## 1. network_scan

**Underlying tool:** nmap
**Default command shape:** `nmap <scan_flag> -sV -sC --script=<scripts> -<timing> <port_arg> <target> --open`
**Default timeout:** 300 seconds

### Parameters

| Parameter   | Type   | Default      | Description |
|-------------|--------|--------------|-------------|
| target      | string | required     | IP, hostname, or CIDR range |
| ports       | string | top1000      | Port specification (see below) |
| scripts     | string | default      | NSE script category or name |
| timing      | string | T4           | Timing template T1-T5 |
| scan_type   | string | tcp_connect  | Scan mechanism |
| output_file | string | none         | Save raw nmap output (-oN) |
| timeout_sec | number | 300          | Wall clock timeout |

### port specification

| Value      | nmap flag         | When to use |
|------------|-------------------|-------------|
| top100     | --top-ports 100   | Fast recon, get the picture quickly |
| top1000    | --top-ports 1000  | Default -- covers ~95% of real services |
| all        | -p-               | Thorough -- slow, high noise. Use when top1000 misses something unusual |
| custom     | -p <value>        | Pass specific ports: "80,443,445,3389" or "1-65535" or "T:80,U:53" |

When to use `all`: a service was referenced in credentials or documentation but did not
appear in top1000 results. Also use for CTF-style boxes where services are intentionally
on non-standard ports.

### scan_type selection

| Value       | nmap flag | Requires root | When to use |
|-------------|-----------|---------------|-------------|
| tcp_connect | -sT       | No            | Default. Completes the TCP handshake. More detectable but always works. |
| syn         | -sS       | Yes (sudo)    | Stealthier -- sends SYN, reads SYN-ACK, sends RST without completing handshake. Preferred for stealth. Requires Wraith to run as root or with CAP_NET_RAW. |
| udp         | -sU       | Yes (sudo)    | Required for DNS (53), SNMP (161), TFTP (69), NTP (123). Very slow -- combine with --top-ports 100 and T4. |

Note: The handler maps these to -sT/-sS/-sU. Scan types `ack`, `window`, and `maimon`
are not implemented in the handler -- if those are needed, use custom via the Bash tool
directly (outside Wraith scope).

-sV (service version detection) and -sC (default scripts) are always added by the handler.
You cannot suppress them. If you need a raw port-only scan, this tool is not the right choice.

### timing profiles

| Value | nmap name  | Approx speed | IDS/detection risk | When to use |
|-------|-----------|--------------|-------------------|-------------|
| T1    | Sneaky    | Very slow    | Very low           | Serious evasion -- think hours per host. Useful only on hypersensitive targets with IDS you need to evade. |
| T2    | Polite    | Slow         | Low                | Evasion-conscious but not paranoid. |
| T3    | Normal    | Moderate     | Medium             | nmap default. Rarely worth specifying. |
| T4    | Aggressive| Fast         | High               | Standard lab/pentest default. |
| T5    | Insane    | Very fast    | Very high          | CTF speed runs, single hosts on LAN. Unreliable on real networks -- drops packets. |

Default is T4. For the homelab (LAN targets, no real IDS on workstations), T4 is correct.
For stealthy assessment of a production-like target with Wazuh monitoring, drop to T2.

### NSE scripts

| Value       | What runs | When to use |
|-------------|-----------|-------------|
| default     | -sC scripts (safe, common) | Always -- baseline. Gets banners, HTTP titles, SSL certs, SMB info. |
| vuln        | Vulnerability checks | After initial recon. Noisy. Can crash fragile services. |
| auth        | Auth bypass and default creds checks | When targeting login services (FTP, HTTP, SNMP). |
| discovery   | Host and service discovery | Network mapping. Combine with CIDR targets. |
| safe        | All safe-category scripts | Broader than default, still non-destructive. |
| intrusive   | Invasive checks | Intentionally aggressive. Will trigger IDS and may crash services. Lab only. |
| exploit     | Active exploitation attempts | Rarely appropriate via this tool -- use sql_inject or lateral_exec instead. |
| smb-vuln*   | SMB vulnerability checks | Targeted: `--script=smb-vuln-ms17-010,smb-vuln-ms08-067`. Pass as the scripts value. |
| http-enum   | Web directory/page enumeration | Supplemental to web_discover for quick HTTP recon. |

Pass specific scripts by name: `scripts: "smb-vuln-ms17-010,smb-vuln-ms08-067"` or
`scripts: "http-enum,http-headers"`. The handler passes this directly to `--script=`.

### -sV vs -sC vs -A

The handler always runs -sV and -sC. You cannot run -A (which adds -O for OS detection
and --traceroute) through this tool because -A is not wired in. If OS fingerprinting is
needed, accept this limitation.

### When to use -Pn (firewall/host-down detection)

The handler does not add -Pn by default. If a host appears down (nmap says "Host seems
down. If it is really up, but blocking our ping probes, try -Pn") but you have reason to
believe it is up (you saw it in ARP, DNS resolved, SMB responded), the workaround is to
use tcp_connect scan type and target a specific known-open port first.

There is no -Pn parameter in this tool. If you need it, note this as a tool limitation.

### Stealth ladder (quietest to noisiest)

1. `scan_type: syn, timing: T1, ports: top100, scripts: default`
2. `scan_type: syn, timing: T2, ports: top1000, scripts: default`
3. `scan_type: tcp_connect, timing: T3, ports: top1000, scripts: default`
4. `scan_type: tcp_connect, timing: T4, ports: top1000, scripts: default` (standard)
5. `scan_type: tcp_connect, timing: T4, ports: all, scripts: vuln`
6. `scan_type: tcp_connect, timing: T5, ports: all, scripts: vuln,exploit`

### Failure adaptation

- No output / host down: Try reducing ports to known open port (e.g. "445") and tcp_connect.
- Script errors: Change scripts to "default" -- some scripts fail on unusual services.
- Timeout: Increase timeout_sec or reduce port range. UDP scans routinely need 600+ seconds for top1000.
- "0 hosts up": The target may be ICMP-filtered. This tool cannot add -Pn. Confirm via smb_enum or a targeted probe first.

### Target-type awareness

| Target type         | Recommended params |
|---------------------|--------------------|
| Windows workstation | ports: top1000, scripts: default -- watch for 135,139,445,3389,5985 |
| Domain Controller   | ports: top1000, scripts: default -- watch for 53,88,135,389,445,636,3268,3389 |
| Linux web server    | ports: top1000, scripts: "http-enum,default" -- watch for 22,80,443,8080,8443 |
| File server (SMB)   | ports: "135,139,445,2049", scripts: "smb-vuln-ms17-010,smb-security-mode" |
| Network device      | ports: "22,23,80,161,443,8080", timing: T2 -- SNMP probes can crash some firmware |
| CIDR range          | timing: T3 or T2, ports: top100 -- wide scans with top1000 are very slow |

---

## 2. web_discover

**Underlying tools:** gobuster (dir), whatweb (tech), wpscan (cms), ffuf (fuzz)
**Default timeout:** 120 seconds

### Parameters

| Parameter   | Type   | Default                                      | Description |
|-------------|--------|----------------------------------------------|-------------|
| target_url  | string | required                                     | Full URL including protocol |
| mode        | string | dir                                          | Discovery mode |
| wordlist    | string | /usr/share/wordlists/dirb/common.txt         | Wordlist path |
| extensions  | string | none                                         | Comma-separated extensions |
| threads     | number | 30                                           | Concurrent threads |
| timeout_sec | number | 120                                          | Wall clock timeout |

### mode selection

| Mode | Tool      | What it does | When to use |
|------|-----------|-------------|-------------|
| dir  | gobuster  | Brute-forces directories and files using wordlist | Default first step on any web target |
| tech | whatweb   | Fingerprints technology stack (server, CMS, frameworks, versions) | Always run before dir -- tells you what extensions to target |
| cms  | wpscan    | WordPress-specific enumeration (plugins, themes, users, vulnerabilities) | Only when tech mode reveals WordPress |
| fuzz | ffuf      | Custom fuzzing -- same as dir but with full ffuf flexibility | When gobuster fails or you need custom filters |

Decision tree:
1. Always start with `mode: tech` to identify the stack.
2. If WordPress detected, run `mode: cms` next.
3. Then run `mode: dir` with extensions tuned to the detected stack.
4. If gobuster returns too many false positives or needs filtering, switch to `mode: fuzz`.

### wordlist selection

| Wordlist path | Size | When to use |
|---------------|------|-------------|
| /usr/share/wordlists/dirb/common.txt | ~4k | Default -- fast, covers common paths. Start here. |
| /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt | ~220k | Thorough. Slow. Use when common.txt found nothing interesting. |
| /usr/share/seclists/Discovery/Web-Content/big.txt | ~20k | Middle ground -- good for general targets. |
| /usr/share/seclists/Discovery/Web-Content/raft-large-directories.txt | ~62k | Better coverage for modern apps. |
| custom path | varies | Pass any absolute path. Use wordlist_gen tool first to build target-specific list. |

Wordlist choice rule: start small (common.txt), iterate up if results are sparse.

### extension selection by tech stack

| Stack    | Extensions to use |
|----------|-------------------|
| PHP      | php,php7,php5,phtml,phar,inc |
| ASP.NET  | asp,aspx,ashx,asmx,config,cs |
| Java/JSP | jsp,jspx,do,action,class,jar |
| Python   | py,pyc,wsgi |
| Ruby     | rb,rhtml,erb |
| Generic  | html,htm,txt,xml,json,bak,old,sql,zip,tar.gz |
| Config files | conf,config,cfg,ini,env,.env,yaml,yml |

When to add extensions: always for targeted recon. The default wordlist has no extension
appended -- without extensions you miss admin.php, config.bak, etc.

### threads: stealth vs speed

| threads value | Use case |
|---------------|----------|
| 5-10          | Stealth -- slow but less likely to trigger rate limiting or WAF |
| 30            | Default -- balanced for most lab targets |
| 50-100        | Speed -- fast but noisy. May cause 429/503 responses on real targets. |

For homelab targets (Win10, Win11 workstations running simple HTTP services), 30 threads
is fine. For wapiti/nuclei targets that have WAF, drop to 10.

### fuzz mode details

`mode: fuzz` uses ffuf with `-mc all -fc 404`. This means:
- It shows all response codes except 404.
- You will see 200, 301, 302, 403, 500 results.
- 403 results are interesting -- they exist but are access-controlled.
- Add custom status code filtering via the options field if you need to suppress 500s.

ffuf also supports FUZZ in query parameters and headers, but this tool only fuzzes the path.
For parameter fuzzing, use sql_inject or input_validation_test.

### wpscan (cms mode) details

The handler runs: `wpscan --url <target> --enumerate ap,at,u`
- ap = all plugins
- at = all themes
- u = users

This is unauthenticated. wpscan also supports --api-token for vulnerability database
lookups. That flag is not wired into the handler -- if vuln data is needed, follow up
with vuln_scan using nuclei and wordpress templates.

### Failure adaptation

- gobuster returns 0 results: Try a larger wordlist. Try adding extensions. Check if the
  target requires authentication (check if requests return 302/401).
- whatweb shows unknown technology: The tech stack is custom or heavily obfuscated. Proceed
  with generic extensions (.html, .txt, .bak, .conf).
- wpscan fails: Target may not be WordPress or may have blocked the user-agent. Not recoverable via this tool.
- ffuf floods with false positives: The server returns dynamic content for all paths (catch-all).
  Look at response sizes -- ffuf shows them. Add `-fs <size>` in a manual run.

### Target-type awareness

| Target type       | Mode sequence | Key extensions |
|-------------------|---------------|----------------|
| Windows IIS server | tech -> dir  | asp,aspx,ashx,html,txt |
| Linux Apache/PHP  | tech -> dir  | php,html,txt,bak |
| WordPress         | tech -> cms -> dir | php,html |
| Tomcat/Java       | tech -> dir  | jsp,do,action,html |
| Unknown           | tech -> dir with generic | html,htm,txt,xml,json,bak,conf |

---

## 3. vuln_scan

**Underlying tools:** nuclei (default), nikto, wapiti
**Default timeout:** 180 seconds

### Parameters

| Parameter   | Type   | Default  | Description |
|-------------|--------|----------|-------------|
| target_url  | string | required | Target URL or host |
| scanner     | string | nuclei   | Scanner selection |
| severity    | string | high     | Minimum severity (nuclei only) |
| templates   | string | none     | Nuclei template category or path |
| output_file | string | none     | Save results |
| timeout_sec | number | 180      | Wall clock timeout |

### scanner selection

| Scanner | What it does | When to use |
|---------|-------------|-------------|
| nuclei  | Template-based scanning -- fast, precise, low false positives | Default. Best for CVE checks, exposed panels, default logins. |
| nikto   | Broad web server checks -- 6700+ checks, high noise | When you need a comprehensive baseline and false positives are acceptable. Good for initial assessment. |
| wapiti  | Active crawl-and-fuzz scanner | When you need automated crawling with injection testing (SQLi, XSS, LFI). More thorough than nikto but slower. |

Decision: Start with nuclei (speed + precision). If nuclei finds nothing, run nikto for
breadth. Run wapiti when you specifically need crawled injection testing.

### nuclei severity filtering

| Value    | Includes |
|----------|----------|
| critical | Only critical |
| high     | High + critical (default) |
| medium   | Medium + high + critical |
| low      | All findings |
| info     | Everything including informational |

Start with `high` (default). Move to `medium` if high returns nothing. Do not start at
`info` -- the noise is enormous.

### nuclei template categories

| templates value    | What it scans for |
|--------------------|--------------------|
| cves               | Known CVEs with public nuclei templates |
| default-logins     | Default credentials on admin panels (Tomcat, Jenkins, Kibana, routers) |
| exposures          | Exposed sensitive files (.env, .git, backup files, config exposure) |
| misconfigurations  | Server misconfigs (open redirects, CORS, path traversal, directory listing) |
| exposed-panels     | Admin panel discovery (phpMyAdmin, Adminer, Grafana, etc.) |
| takeovers          | Subdomain takeover checks |
| custom path        | Pass absolute path to a .yaml template or directory |

Template selection guidance:
- First run: `misconfigurations` + `exposures` -- catches low-hanging fruit.
- CVE targeting: `cves` -- requires knowing roughly what software version is running.
- After web_discover finds an admin panel: `default-logins`.
- No templates specified: nuclei uses its default template set (broad but slower).

### nikto behavior

nikto does not support severity or template filtering. It runs its full scan. The handler
does not pass any filtering flags. nikto output is verbose -- expect truncation to 32KB
for complex targets. Set output_file to capture the full run.

### wapiti behavior

wapiti crawls the target, discovers forms and links, then fuzzes injection points. The
handler runs with `-f txt` (text output format). wapiti is significantly slower than
nuclei or nikto. Set timeout_sec to 600+ for sites with many pages.

### Stealth ladder

1. `scanner: nuclei, severity: high, templates: exposures` -- passive-ish, reads files
2. `scanner: nuclei, severity: high, templates: misconfigurations` -- probes configs
3. `scanner: nuclei, severity: medium, templates: cves` -- active CVE probes
4. `scanner: nikto` -- broad, noisy
5. `scanner: wapiti` -- active crawl + fuzzing, highest noise

### Failure adaptation

- nuclei returns 0 findings at high: Drop to medium. Specify a different template category.
- nuclei timeout: The target may be slow or the template set is large. Increase timeout_sec
  or narrow with a specific template path.
- nikto hangs: Some targets have slow responses. Increase timeout_sec to 600+.
- wapiti finds nothing: Target may be static or require auth. Not recoverable without credentials.

### Target-type awareness

| Target | Recommended scan |
|--------|-----------------|
| Windows IIS | nuclei with cves (IIS CVEs are well-templated) |
| WordPress   | nuclei with cves -- many WP plugin CVEs in nuclei |
| Web admin panel | nuclei with default-logins + exposed-panels |
| Generic web app | nikto first, then nuclei with misconfigurations |
| File exposure check | nuclei with exposures |

---

## 4. sql_inject

**Underlying tool:** sqlmap
**Default timeout:** 120 seconds
**Default command:** `sqlmap -u '<url>' --batch --level=<level> --risk=<risk> --random-agent [--technique=<T>] [--dbs|--tables|--dump|--os-shell] [--forms --crawl=3]`

### Parameters

| Parameter   | Type    | Default  | Description |
|-------------|---------|----------|-------------|
| target_url  | string  | required | URL with injectable parameter (e.g. http://host/page?id=1) |
| technique   | string  | BEUSTQ   | SQLi technique string |
| level       | number  | 1        | Testing breadth (1-5) |
| risk        | number  | 1        | Aggressiveness (1-3) |
| action      | string  | detect   | What to do after finding injection |
| database    | string  | none     | Target database name (for dump_tables/dump_data) |
| table       | string  | none     | Target table name (for dump_data) |
| forms       | boolean | false    | Auto-detect and test HTML forms |
| timeout_sec | number  | 120      | Wall clock timeout |

### technique selection

Each letter enables a class of injection payloads. Default BEUSTQ uses all.

| Letter | Name         | When it works | When it fails |
|--------|--------------|---------------|---------------|
| B      | Boolean-based blind | Backend returns different response for true/false | No observable difference in responses |
| E      | Error-based  | DB error messages leak data | Error messages suppressed |
| U      | Union-based  | SELECT returns are displayed to user | Output not reflected in response |
| S      | Stacked queries | DB supports multiple statements (MSSQL, PostgreSQL) | MySQL often blocks stacking |
| T      | Time-based blind | Always works if injection exists but app is "quiet" -- slow | Very slow; use only when B/E/U all fail |
| Q      | Inline queries | Works in specific niche scenarios | Rarely effective |

Decision tree:
- Start with BEUSTQ (all). Let sqlmap find what works.
- If you know the backend (e.g. MySQL from web_discover): use BEUT -- skip S (stacking rare on MySQL) and Q.
- If the app returns no visible errors and responses look identical: use T alone. Be patient -- time-based is slow.
- If you have a reflected output point: lead with U (union) by using technique: "U".

### level and risk

**level** controls how many parameters and payloads sqlmap tests:
| Level | What it adds |
|-------|-------------|
| 1     | URL parameters only. Basic payloads. |
| 2     | Adds Cookie header testing. More payloads. |
| 3     | Adds User-Agent and Referer headers. Even more payloads. |
| 4     | Adds Host header and more unusual vectors. |
| 5     | Tests all possible injection points. Very slow. |

**risk** controls how destructive the payloads can be:
| Risk | What it adds |
|------|-------------|
| 1    | Safe payloads only. No data modification. |
| 2    | Adds heavy time-based payloads. Can be slow but non-destructive. |
| 3    | Adds OR-based payloads that can modify data. Use only when you accept write risk. |

Recommended combinations:
- `level: 1, risk: 1` -- Default. Start here.
- `level: 2, risk: 1` -- If the injection is in a cookie (common in CTFs).
- `level: 3, risk: 2` -- If standard params and cookies both come up clean. Adds header injection.
- `level: 5, risk: 3` -- Only for thorough assessment where you accept modification risk.

### action selection

| Action       | What sqlmap does | Requires |
|--------------|-----------------|----------|
| detect       | Confirms injection exists, identifies backend DB | Nothing beyond URL |
| dump_dbs     | Lists all databases | Confirmed injection |
| dump_tables  | Lists tables in a database | database param |
| dump_data    | Dumps table contents | database + table params, or database alone for all tables |
| os_shell     | Attempts OS command execution via sqlmap's --os-shell | Injection + file write privileges (rare) |

Workflow: detect -> dump_dbs -> dump_tables -> dump_data. Do not jump to dump_data without
first knowing the database and table names.

### forms flag

When `forms: true`, sqlmap adds `--forms --crawl=3`. This:
- Crawls up to 3 levels of links from the target URL.
- Auto-discovers HTML forms.
- Tests all form inputs for injection.

Use when: the injectable input is in a form (POST data), not a URL parameter.
Do not use when: you already have the specific parameter -- forms mode is slower and
may test many non-vulnerable inputs.

### --batch flag

Always added by the handler. This auto-answers all sqlmap prompts with the default answer.
sqlmap may ask "do you want to test other parameters?" -- --batch says yes automatically.
This is correct behavior for agent-driven execution.

### --random-agent

Always added. sqlmap uses a random browser User-Agent string to avoid trivial fingerprinting.

### os_shell notes

`action: os_shell` requires:
1. Confirmed SQL injection.
2. The DB user has FILE privileges (MySQL) or xp_cmdshell is enabled (MSSQL).
3. The web server can write files (FILE privilege writes a webshell first).

This frequently fails on hardened targets. When os_shell fails, pivot to lateral_exec
using credentials found via dump_data instead.

### WAF bypass

The handler does not expose a tamper script parameter, but `--random-agent` is always
present. If a WAF is detected (sqlmap returns "the target appears to be behind a WAF/IPS"):
- Try reducing level and risk to minimize payload fingerprinting.
- This tool cannot apply tamper scripts. Document the WAF and use manual testing.

### Stealth ladder

1. `technique: T, level: 1, risk: 1, action: detect` -- time-based, minimal payloads
2. `technique: BEUSTQ, level: 1, risk: 1, action: detect` -- standard, all techniques
3. `technique: BEUSTQ, level: 2, risk: 1, action: dump_dbs` -- adds cookie testing
4. `technique: BEUSTQ, level: 3, risk: 2, action: dump_data` -- header injection, heavy
5. `technique: BEUSTQ, level: 5, risk: 3, forms: true, action: os_shell` -- maximum

### Failure adaptation

- "No injectable parameters found": Try forms: true. Try increasing level to 2 (cookies).
  Verify the parameter is actually user-controlled by checking if modifying it changes the response.
- Injection found but dump fails: The DB user has limited privileges. dump_dbs may succeed
  where dump_data fails. Try dump_dbs first.
- os_shell fails: Expected -- fall back to credential dumping via dump_data on user tables.
- Very slow / timeout: Time-based technique is running. Increase timeout_sec significantly (600+).
  Or switch to technique: "BE" to avoid time-based payloads.

### Target-type awareness

| DB backend | Best technique | Notes |
|------------|---------------|-------|
| MySQL      | B, E, U       | Stacking rare. Union works well if output reflected. |
| MSSQL      | B, E, S       | Stacking supported. xp_cmdshell path for OS shell. |
| PostgreSQL | B, E, S       | Stacking supported. COPY TO for file write. |
| SQLite     | B, U, E       | No stacking. Limited privilege escalation. |
| Oracle     | B, E, U       | UNION requires matching column count precisely. |

---

## 5. brute_force

**Underlying tools:** hydra (default), medusa
**Default timeout:** 120 seconds

### Parameters

| Parameter         | Type   | Default | Description |
|-------------------|--------|---------|-------------|
| target            | string | required | Target IP or hostname |
| service           | string | required | Service to attack |
| username_or_list  | string | required | Single username or absolute path to file |
| password_or_list  | string | required | Single password or absolute path to file |
| http_form_params  | string | none    | Form format string (http-form-post only) |
| tool              | string | hydra   | hydra or medusa |
| tasks             | number | 16      | Parallel threads |
| timeout_sec       | number | 120     | Wall clock timeout |

### service selection

| Service value   | Protocol       | Port(s) | Notes |
|-----------------|---------------|---------|-------|
| ssh             | SSH           | 22      | Most common. Supports key auth detection. |
| rdp             | RDP           | 3389    | Hydra RDP support is limited -- prefer smb_spray for Windows |
| ftp             | FTP           | 21      | Plain text. Fast. |
| http-form-post  | HTTP POST     | 80/443  | Requires http_form_params |
| smb             | SMB           | 445     | Prefer smb_spray for domain accounts |
| winrm           | WinRM/HTTP    | 5985    | Windows remote management |
| mssql           | SQL Server    | 1433    | Database auth |
| mysql           | MySQL         | 3306    | Database auth |

### http_form_params format

Required when service is "http-form-post". Format:
`/login/path:username_field=^USER^&password_field=^PASS^:F=failure_string`

Components:
- `/login/path` -- the URL path of the login form (not the full URL, just the path)
- `username_field=^USER^` -- POST parameter name for username, ^USER^ is hydra's placeholder
- `password_field=^PASS^` -- POST parameter name for password, ^PASS^ is hydra's placeholder
- `F=failure_string` -- string that appears in the response on failure (e.g. "Invalid password")

Alternatively use `S=success_string` for success detection (e.g. "Welcome" or "Dashboard").
Using F= is more reliable -- pick a string that only appears on failed login.

Example values:
- WordPress: `/wp-login.php:log=^USER^&pwd=^PASS^&wp-submit=Log+In:F=Invalid`
- Generic: `/login:email=^USER^&password=^PASS^:F=Incorrect credentials`
- DVWA: `/dvwa/login.php:username=^USER^&password=^PASS^&Login=Login:F=Login failed`

### tool selection: hydra vs medusa

| hydra | medusa |
|-------|--------|
| More protocols | Faster for some services |
| Better maintained | Less common on Kali |
| http-form-post support | Module-based architecture |
| Default | Use when hydra fails or is unavailable |

The handler detects file vs single value by checking if the argument contains '/'.
A username like "admin" goes as -l admin (single). A path like "/tmp/users.txt" goes
as -L /tmp/users.txt (file).

### tasks: thread count guidance

| tasks value | Use case |
|-------------|----------|
| 4           | Very slow, almost no detection risk. Use against targets with rate limiting. |
| 16          | Default. Balanced. |
| 32          | Fast. Will trigger lockout policies if they exist. |
| 64          | Maximum speed. Will lock accounts. Use only on dummy/lab accounts with no lockout. |

Windows AD default lockout policy is 5 attempts. With multiple users in the spray,
keep tasks low (4-8). For SSH with no lockout (Linux), 16-32 is fine.

### -e nsr flag (hydra)

The handler does not expose -e nsr. This hydra flag tests:
- n = null password
- s = same as username
- r = reverse of username

These are not currently wired in. If you need null/same/reverse checks, pass them
via the http_form_params field creatively, or note the gap.

### Stealth ladder

1. `tasks: 4, tool: hydra` -- single-threaded equivalent, very slow
2. `tasks: 8` -- slow but safer against lockout
3. `tasks: 16` -- default, moderate noise
4. `tasks: 32` -- fast, will trigger lockouts on AD default policy
5. `tasks: 64` -- maximum, will lock every account immediately

### Failure adaptation

- All attempts return "Authentication failed": Credentials are wrong. Get better lists.
  Run wordlist_gen against the target domain. Use smb_spray for domain accounts instead.
- Lockout triggered: You exceeded threshold. Stop immediately. Wait for lockout duration.
  Reduce tasks. Switch to smb_spray which has built-in jitter and --continue-on-success.
- http-form-post returns no results: The F= string is wrong. Check the actual failure
  response manually. Look for unique text in the error message.
- RDP brute fails: Hydra RDP support is weak. Use smb_spray with rdp protocol instead.

### Target-type awareness

| Target type      | Service + params |
|------------------|-----------------|
| Linux SSH server | service: ssh, tasks: 16. Use /usr/share/seclists/Passwords/Common-Credentials/top-20-common-SSH-passwords.txt |
| Windows workstation admin | service: smb -- but prefer smb_spray |
| Web login form  | service: http-form-post with carefully crafted http_form_params |
| FTP server      | service: ftp, tasks: 16, common creds first |
| WinRM           | service: winrm -- check port 5985 is open first via network_scan |

---

## 6. smb_spray

**Underlying tool:** nxc (NetExec)
**Default timeout:** 180 seconds
**Default command:** `nxc <protocol> <target> <user_flag> <auth_flag> --continue-on-success --no-bruteforce --jitter <jitter> [-d domain] [options]`

### Parameters

| Parameter   | Type   | Default | Description |
|-------------|--------|---------|-------------|
| target      | string | required | IP, hostname, or CIDR |
| protocol    | string | smb     | Protocol to attack |
| user_source | string | required | Single username or path to file |
| password    | string | none    | Password to spray |
| hash        | string | none    | NTLM hash (LM:NT format) for pass-the-hash |
| domain      | string | none    | Domain for domain authentication |
| jitter      | number | 5       | Seconds between attempts |
| options     | string | none    | Extra nxc flags appended verbatim |
| timeout_sec | number | 180     | Wall clock timeout |

### protocol selection

| Protocol | Port(s) | When to use |
|----------|---------|-------------|
| smb      | 445     | Default. Windows authentication, share access, enumeration. |
| winrm    | 5985/5986 | When you need remote PS execution (requires WinRM enabled) |
| rdp      | 3389    | Auth test only -- nxc rdp does not give full session |
| ssh      | 22      | Linux/Unix targets. Less common for spray. |
| ldap     | 389/636 | Domain enumeration with credentials. Works on DCs. |
| mssql    | 1433    | SQL Server auth test |

### authentication: password vs hash

- Supply `password` for standard credential spray.
- Supply `hash` (LM:NT format, e.g. `aad3b435b51404eeaad3b435b51404ee:31d6...`) for pass-the-hash.
- If neither password nor hash is given, the handler sends `-p ''` (empty password). This
  is useful for null session enumeration.

Pass-the-hash with nxc works only on SMB and WinRM. For RDP PtH use rdp_connect.

### --continue-on-success

Always added by the handler. This means nxc does not stop after the first successful auth.
Essential for spraying multiple targets in a CIDR or multiple users -- you see all hits.

### --no-bruteforce

Always added. This tells nxc to spray one password against all users, rather than
trying all passwords per user. This is credential spraying, not brute force. Critical
for avoiding account lockout on AD.

### jitter

Default 5 seconds between attempts. For strict lockout policies (5 attempts / 30 min):
- With 5s jitter, 12 attempts per minute -- will lockout a single account quickly.
- For safety on live AD: increase jitter to 30+ seconds and keep the user list short.
- For lab/CTF: jitter: 0 is fine.

### options: extra nxc flags

The options field is appended verbatim after all other flags. Use this for enumeration
flags that are not dedicated parameters:

| Flag | What it discovers |
|------|-----------------|
| --shares | List accessible SMB shares |
| --users | Enumerate domain users via RPC |
| --pass-pol | Dump password policy (lockout threshold, duration) |
| --groups | List domain groups |
| --sessions | Active sessions on the target |
| --sam | Dump SAM database (requires local admin) |
| --lsa | Dump LSA secrets (requires local admin) |
| --rid-brute | Brute-force RIDs to find user accounts (anonymous) |
| --spider | Spider accessible shares for files |
| --spider-folder | Spider a specific share folder |

Combining spray and enumeration: you can spray credentials AND enumerate in the same call.
Example: `options: "--shares --pass-pol"` -- after successful auth, nxc will list shares
and dump the password policy.

### Pass-the-hash specifics

Hash format must be LM:NT. If you only have the NT hash (from secretsdump or crack_hash),
prepend the empty LM hash: `aad3b435b51404eeaad3b435b51404ee:<NT_hash>`.

PtH works when: NTLMv2 is accepted (SMB signing not enforced, or you have the full hash).
PtH fails when: the target enforces Kerberos-only auth, or Protected Users group is in use.

### Stealth ladder

1. `protocol: smb, jitter: 30, options: "--pass-pol"` -- check policy first, then spray slow
2. `protocol: smb, jitter: 10` -- moderate delay
3. `protocol: smb, jitter: 5` -- default
4. `protocol: smb, jitter: 0` -- no delay, maximum speed (lockout risk)
5. `protocol: smb, jitter: 0, options: "--sam --lsa"` -- aggressive extraction (local admin required)

### Failure adaptation

- "[+] 0 hit(s)": Wrong credentials or lockout triggered. Check --pass-pol first.
- "STATUS_LOGON_FAILURE": Expected for wrong credentials.
- "STATUS_ACCOUNT_LOCKED_OUT": Lockout triggered. Stop spray. Wait.
- "STATUS_PASSWORD_MUST_CHANGE": Valid credential but password expired. Note the username.
- SMB signing errors: smb_spray still works for auth, but PtH relay attacks won't work.
- LDAP protocol fails: Check if DC is accessible on 389. Some DCs require LDAPS (636).

### Target-type awareness

| Target | Best approach |
|--------|--------------|
| Domain Controller | protocol: ldap or smb with domain set. Check --pass-pol first. |
| Domain workstation | protocol: smb. Spray local admin if domain creds unavailable. |
| File server | protocol: smb with options: "--shares --spider" after auth. |
| Exchange / WinRM  | protocol: winrm. Requires port 5985 open. |
| MSSQL server | protocol: mssql. Check for sa account with weak password. |

---

## 7. crack_hash

**Underlying tools:** john (default), hashcat
**Default timeout:** 300 seconds
**Concurrency limit:** Maximum 2 concurrent crack processes (blocked by handler).

### Parameters

| Parameter   | Type   | Default                            | Description |
|-------------|--------|------------------------------------|-------------|
| hash_file   | string | required                           | Absolute path to file with hashes |
| format      | string | required                           | Hash format identifier |
| wordlist    | string | /usr/share/wordlists/rockyou.txt   | Wordlist path |
| pot_file    | string | none                               | Pot file to track cracked hashes |
| action      | string | crack                              | crack or show |
| tool        | string | john                               | john or hashcat |
| rules_file  | string | none                               | Rules file for mutation |
| timeout_sec | number | 300                                | Wall clock timeout |

### format selection

| format value | john format      | hashcat mode | Hash type |
|--------------|-----------------|--------------|-----------|
| krb5tgs      | krb5tgs         | 13100        | Kerberoast TGS hashes |
| krb5asrep    | krb5asrep       | 18200        | AS-REP Roast hashes |
| ntlm         | nt              | 1000         | Windows NTLM password hashes |
| md5          | raw-md5         | 0            | Raw MD5 |
| raw-md5      | raw-md5         | 0            | Raw MD5 (explicit alias) |
| bcrypt       | bcrypt          | 3200         | bcrypt (slow -- expect hours) |
| sha256       | raw-sha256      | 1400         | Raw SHA-256 |

### hashcat attack modes

The handler uses `-a 0` (dictionary attack) for all hashcat runs. Other modes (brute force
-a 3, hybrid -a 6) are not wired in. Dictionary + rules covers most real-world scenarios.

hashcat requires a GPU or will fall back to CPU. On Kali in a VM without GPU passthrough,
john is faster for many formats due to hashcat's CPU inefficiency.

### tool selection: john vs hashcat

| Factor | Use john | Use hashcat |
|--------|----------|-------------|
| GPU available | No | Yes |
| Kerberos hashes | Either (john is fine) | Either |
| NTLM hashes | Either | Faster with GPU |
| bcrypt | john (handles slow hashes well) | Either |
| Rules | john --rules= (built-in rule names) | hashcat -r (explicit .rule files) |

### rules for password mutation

Rules apply transformations to wordlist entries: append numbers, capitalize, leet substitution, etc.

| Rules file / name | Tool | When to use |
|-------------------|------|-------------|
| best64 (john built-in) | john | Fast, high-yield transformations. Start here. |
| d3ad0ne (john built-in) | john | More extensive than best64. |
| OneRuleToRuleThemAll.rule | hashcat | Extremely broad ruleset -- slow but highest coverage. |
| /usr/share/hashcat/rules/best64.rule | hashcat | hashcat equivalent of john's best64. |
| /usr/share/hashcat/rules/rockyou-30000.rule | hashcat | Tuned for rockyou-style passwords. |

For john: `rules_file: "best64"` (john built-in name, no path needed).
For hashcat: `rules_file: "/usr/share/hashcat/rules/best64.rule"` (full path required).

### action: show

`action: show` displays already-cracked hashes from the pot file without running again.
Use after a crack job completes or to check status mid-run.

With john: `john --show --format=<format> <hash_file>`
With hashcat: `hashcat -m <mode> <hash_file> --show`

### wordlist strategies

| Scenario | Wordlist |
|----------|---------|
| Default start | /usr/share/wordlists/rockyou.txt |
| Target-specific terms | Use wordlist_gen tool first, pass output_file path here |
| Company passwords (user+year pattern) | Combine cewl output with rules |
| Kerberoast hashes | rockyou.txt + best64 rules covers ~60-70% of weak service account passwords |
| NTLM hashes | rockyou.txt first, then larger lists if needed |
| bcrypt | Start with top-1000 password list -- bcrypt is intentionally slow |

### Stealth ladder

Cracking is offline -- no network noise. Stealth is not relevant here. The only concern
is CPU/GPU resource usage on the host. john and hashcat are CPU/GPU intensive processes.

### Failure adaptation

- "No password hashes loaded": The format string is wrong. Use john --list=formats to check.
  For Kerberoast, ensure the hash file starts with `$krb5tgs$`.
- "Session completed" but no passwords: Wordlist exhausted. Try rules. Try a larger wordlist.
- Max processes blocked: Wait for existing job to finish. Check with `pgrep -a john`.
- hashcat "No hashes loaded": The mode number is wrong, or the hash format does not match.
  Verify with `hashcat --identify <hash_file>`.

---

## 8. kerberos_attack

**Underlying tool:** impacket (GetUserSPNs, GetNPUsers, getTGT, getST)
**Default timeout:** 120 seconds

### Parameters

| Parameter   | Type   | Default | Description |
|-------------|--------|---------|-------------|
| mode        | string | required | Attack mode |
| domain      | string | required | Domain name (e.g. YASHnet.local) |
| dc_ip       | string | required | DC IP address |
| user        | string | none    | Username for authenticated operations |
| password    | string | none    | Password |
| hash        | string | none    | NTLM hash (alternative to password) |
| user_list   | string | none    | User list file (for asreproast) |
| output_file | string | none    | Save hashes/tickets to file |
| spn         | string | none    | Specific SPN (for get_st) |
| timeout_sec | number | 120     | Wall clock timeout |

### mode selection

| Mode        | Tool                | Requires | What it does |
|-------------|--------------------|---------|----|
| kerberoast  | GetUserSPNs        | Valid domain credentials (any user) | Requests TGS tickets for all SPN-enabled accounts. Hashes crackable offline. |
| asreproast  | GetNPUsers         | Nothing (anonymous) or user list | Requests AS-REP for accounts with "Do not require Kerberos preauthentication" set. No credentials needed. |
| get_tgt     | getTGT             | Valid credentials or hash | Obtains a TGT (Ticket Granting Ticket) and saves as ccache. |
| get_st      | getST              | TGT already obtained (KRB5CCNAME set) or credentials + SPN | Obtains a service ticket for a specific SPN. |

### kerberoast prerequisite

You must have at least one valid domain credential (username + password, or username + NT hash).
Any domain user can request TGS for SPN-enabled accounts -- does not require elevated privileges.

The attack produces `$krb5tgs$23$*` hashes (RC4) or `$krb5tgs$18$*` (AES). RC4 cracks faster.
The SPN accounts are typically service accounts. Service account passwords are often weak
and static (not rotated), making this high yield.

Output goes to file if output_file is specified. Then pass that file to crack_hash with
`format: krb5tgs`.

### asreproast prerequisite

No credentials required if you have a username list. The attack tests whether accounts
have pre-auth disabled. Accounts misconfigured this way let you request their encrypted
AS-REP without knowing their password.

The handler adds `-format john` so output is ready for john directly.
After collecting, pass to crack_hash with `format: krb5asrep`.

The handler defaults to all accounts in the domain if no user_list is provided and no
user is specified. With a user list, only those accounts are tested.

### get_tgt use case

Used when you have credentials and need a Kerberos ticket for downstream operations
(e.g. ldap_search with Kerberos auth, getST, or setting KRB5CCNAME for tool access).

The TGT is saved as `<username>.ccache` in the current directory. Set `KRB5CCNAME=<path>`
in subsequent commands to use it.

### get_st use case

Used to obtain a service ticket for a specific SPN. Primary use case: Silver Ticket
forging requires the service's NT hash. If you have that hash, get_st lets you request
a legitimate ST or prepare for impersonation attacks.

spn format: `cifs/dc1.yashnet.local` or `http/webserver.yashnet.local`

### MITRE ATT&CK tags

- kerberoast: T1558.003 -- Steal or Forge Kerberos Tickets: Kerberoasting
- asreproast: T1558.004 -- Steal or Forge Kerberos Tickets: AS-REP Roasting
- get_tgt: T1550.003 -- Use Alternate Authentication Material

### Failure adaptation

- "No entries found" (kerberoast): No SPN-enabled accounts. Check with ad_enumerate to confirm.
- "No users to roast" (asreproast): No accounts with pre-auth disabled. Common -- move on.
- "KDC_ERR_C_PRINCIPAL_UNKNOWN": Username does not exist. Verify with user_enumerate first.
- "KDC_ERR_PREAUTH_FAILED": Wrong password or hash.
- "Connection refused": DC IP wrong, or Kerberos port 88 blocked.

### Cracking pipeline

```
kerberoast -> output_file: /tmp/tgs_hashes.txt
           -> crack_hash: hash_file: /tmp/tgs_hashes.txt, format: krb5tgs

asreproast -> output_file: /tmp/asrep_hashes.txt
           -> crack_hash: hash_file: /tmp/asrep_hashes.txt, format: krb5asrep
```

---

## 9. ad_enumerate

**Underlying tools:** bloodhound-python, ldapsearch, rpcclient, smbclient, smbmap,
enum4linux, nbtscan, impacket (samrdump, rpcdump, findDelegation, GetADComputers)
**Default timeout:** 180 seconds (BloodHound capped at 300)

### Parameters

| Parameter          | Type   | Default | Description |
|--------------------|--------|---------|-------------|
| method             | string | required | Enumeration method |
| domain             | string | none    | Domain name |
| dc_ip              | string | required | DC or target IP |
| user               | string | none    | Username for authenticated queries |
| password           | string | none    | Password |
| hash               | string | none    | NTLM hash (reserved, not fully wired) |
| query              | string | none    | LDAP filter, RPC command, or SMB path |
| collection_method  | string | All     | BloodHound collection method |
| output_file        | string | none    | Save output |
| timeout_sec        | number | 180     | Wall clock timeout |

### method selection matrix

| Method         | Auth required | What it discovers |
|----------------|--------------|-------------------|
| bloodhound     | Yes          | Full AD attack graph: ACLs, sessions, group memberships, attack paths to DA |
| ldapsearch     | No (anon) / Yes | Users, groups, OUs, policies, any LDAP object |
| rpcclient      | No (null) / Yes | Domain users, groups, shares, LSA info via RPC |
| smbclient      | No / Yes     | Share names on a host |
| smbmap         | No / Yes     | Shares + read/write permissions |
| enum4linux     | No (null session) | Comprehensive: users, groups, shares, policies, OS info |
| nbtscan        | No           | NetBIOS hostnames and workgroup names on a subnet |
| samrdump       | No (null) / Yes | SAM users via SAMR RPC protocol |
| rpcdump        | No           | All RPC endpoints and interfaces on the target |
| find_delegation | Yes         | Unconstrained and constrained delegation configurations |
| get_computers  | Yes          | All computer accounts in the domain |

### anonymous vs authenticated enumeration

Anonymous (null session) methods work when the target has weak SMB configuration:
- rpcclient with empty creds: `query: "enumdomusers"` without user/password
- enum4linux: always tries null session first
- samrdump: tries anonymous first
- nbtscan: always unauthenticated (NetBIOS query)
- ldapsearch with `-x`: anonymous LDAP bind (works on many older DCs)

If anonymous fails, supply user + password. Domain accounts (not just local admin) are
sufficient for most ldapsearch and bloodhound operations.

### bloodhound collection methods

| collection_method | What it collects |
|-------------------|-----------------|
| All               | Everything. Run this unless time is critical. |
| Group             | Group memberships only. Fast. |
| ACL               | DACL/SACL entries. Critical for privilege escalation paths. |
| Session           | Active sessions (who is logged into what). Time-sensitive. |
| Trusts            | Domain trust relationships. |
| ObjectProps       | Object properties (UAC flags, descriptions, etc.) |
| Default           | Group + Session + Trusts. Faster than All. |

Recommendation: Start with `All` in lab environments. In a real pentest, `Default` first
for speed, then `ACL` specifically for escalation paths.

BloodHound output is a zip of JSON files. Import into BloodHound CE (or the standalone
bloodhound app) to visualize attack paths.

### LDAP query syntax

The `query` parameter passes directly to ldapsearch as the filter string.

| Goal | LDAP filter |
|------|------------|
| All users | (objectClass=user) |
| All computers | (objectClass=computer) |
| All groups | (objectClass=group) |
| Domain admins | (memberOf=CN=Domain Admins,CN=Users,DC=domain,DC=local) |
| Accounts with SPN | (servicePrincipalName=*) |
| Pre-auth disabled | (userAccountControl:1.2.840.113556.1.4.803:=4194304) |
| Disabled accounts | (userAccountControl:1.2.840.113556.1.4.803:=2) |
| Password never expires | (userAccountControl:1.2.840.113556.1.4.803:=65536) |
| Admin accounts | (adminCount=1) |
| Unconstrained delegation | (userAccountControl:1.2.840.113556.1.4.803:=524288) |

The handler appends `| head -200` to ldapsearch output to prevent context overflow.
For full results, use output_file.

### rpcclient commands

The `query` parameter for rpcclient passes the -c command string:

| Command | What it returns |
|---------|----------------|
| enumdomusers | All domain user accounts |
| enumdomgroups | All domain groups |
| querydominfo | Domain info (lockout policy, number of users) |
| enumalsgroups domain | Alias (local) groups |
| querydispinfo | User display info |
| enumprinters | Shared printers |
| lsaenumsid | All SIDs |

### Stealth ladder

1. `method: nbtscan` -- passive-ish NetBIOS scan
2. `method: rpcdump` -- lists RPC endpoints, no auth needed, low noise
3. `method: ldapsearch` (anonymous) -- anonymous LDAP bind
4. `method: enum4linux` -- comprehensive null-session enumeration
5. `method: ldapsearch` (authenticated) -- full LDAP access
6. `method: bloodhound, collection_method: Default` -- logs Kerberos/LDAP queries on DC
7. `method: bloodhound, collection_method: All` -- most comprehensive, most visible

### Target-type awareness

| Target | Best methods |
|--------|-------------|
| Domain Controller | bloodhound, ldapsearch, find_delegation |
| Any Windows host | smbmap, rpcclient, samrdump |
| Subnet discovery | nbtscan for NetBIOS, then network_scan for details |
| Escalation path research | bloodhound with ACL collection |
| Quick user list | rpcclient with enumdomusers |

---

## 10. lateral_exec

**Underlying tools:** impacket (psexec, wmiexec, smbexec, atexec, dcomexec), evil-winrm
**Default timeout:** 60 seconds
**Default command:** `whoami`

### Parameters

| Parameter   | Type   | Default    | Description |
|-------------|--------|------------|-------------|
| method      | string | required   | Execution method |
| target      | string | required   | Target IP or hostname |
| domain      | string | . (local)  | Domain name |
| user        | string | required   | Username |
| password    | string | none       | Password |
| hash        | string | none       | NTLM hash for pass-the-hash |
| command     | string | whoami     | Command to execute |
| timeout_sec | number | 60         | Wall clock timeout |

### method selection

| Method   | Tool              | Privileges needed | Artifacts left | Stealth | Notes |
|----------|-----------------|------------------|----------------|---------|-------|
| wmiexec  | impacket-wmiexec | Local admin      | Minimal -- WMI logs | Medium | Executes via WMI. No service installation. No interactive shell. Best default. |
| psexec   | impacket-psexec  | Local admin + writable ADMIN$ | Service installed + removed | Low | Installs a service (PSEXESVC or random). Visible in event logs. Reliable. |
| smbexec  | impacket-smbexec | Local admin      | Service + share | Low | Similar to psexec but uses a different mechanism. Noisier than wmiexec. |
| atexec   | impacket-atexec  | Local admin      | Scheduled task logs | Medium | Executes via Task Scheduler. Non-interactive. |
| dcomexec | impacket-dcomexec | Local admin     | DCOM activation logs | Medium | DCOM-based execution. Requires specific DCOM endpoints. |
| winrm    | evil-winrm       | WinRM users group or admin | PowerShell + WinRM logs | Medium | Requires WinRM enabled (port 5985). Clean interface. Supports `-c` command flag. |

Decision tree:
1. WinRM open (port 5985 confirmed via network_scan)? Use `winrm` -- cleanest interface.
2. Need reliability over stealth? Use `psexec` -- most reliable.
3. Stealth matters? Use `wmiexec` -- leaves the least footprint.
4. psexec blocked (ADMIN$ not writable)? Try `wmiexec` then `dcomexec`.
5. Scheduled task context acceptable? Use `atexec`.

### pass-the-hash (PtH)

Supply `hash` instead of `password`. NTLM hash format: NT hash only or LM:NT.
The handler builds `-hashes :${hash}` for impacket tools.

PtH works with: psexec, wmiexec, smbexec, atexec, dcomexec, winrm (evil-winrm -H flag).
PtH does not work when: target enforces Kerberos-only, or Protected Users group applies.

### command execution notes

All methods return command output. None provide an interactive shell through this tool --
the handler runs a single command and returns output. For multi-step operations, chain
multiple lateral_exec calls.

The default command is `whoami`. Always verify execution works with whoami before running
destructive or complex commands.

For smbexec: the handler does not pass a command argument (the impacket-smbexec command
syntax is different -- it drops into a pseudo-shell). Output will show the shell prompt
rather than command output. Use wmiexec for reliable command output.

### MITRE ATT&CK tags

- psexec: T1569.002 -- System Services: Service Execution
- wmiexec: T1047 -- Windows Management Instrumentation
- atexec: T1053.005 -- Scheduled Task/Job: Scheduled Task
- winrm: T1021.006 -- Remote Services: Windows Remote Management
- dcomexec: T1021.003 -- Remote Services: Distributed Component Object Model

### Stealth ladder

1. `method: atexec` -- scheduled task, less monitored
2. `method: dcomexec` -- DCOM activation, less flagged
3. `method: wmiexec` -- WMI, moderate logs
4. `method: winrm` -- WinRM, clear PS remoting logs
5. `method: smbexec` -- SMB service, visible
6. `method: psexec` -- service install, noisiest

### Failure adaptation

- "SMB SessionError: STATUS_LOGON_FAILURE": Wrong credentials or PtH failed.
- "SMB SessionError: STATUS_ACCESS_DENIED": User lacks admin rights. Need higher-priv account.
- "ADMIN$ not accessible": psexec requires writable ADMIN$ share. Try wmiexec.
- "Connection refused" on 5985: WinRM not enabled. Fall back to SMB-based methods.
- Command hangs: Increase timeout_sec. Complex commands (net use, etc.) can be slow.

### Target-type awareness

| Target type | Preferred method |
|-------------|-----------------|
| DC (high stealth) | wmiexec -- least disruptive on a DC |
| Workstation | psexec or wmiexec |
| WinRM-enabled server | winrm -- cleanest |
| PtH with NT hash only | wmiexec (most reliable with hash-only auth) |

---

## 11. domain_dump

**Underlying tools:** impacket-secretsdump (dcsync/sam/ntds), pypykatz (lsass_parse)
**Default timeout:** 120 seconds

### Parameters

| Parameter   | Type   | Default | Description |
|-------------|--------|---------|-------------|
| method      | string | dcsync  | Dump method |
| target      | string | none    | Target IP (for dcsync/sam/ntds) |
| domain      | string | none    | Domain name |
| user        | string | none    | Username |
| password    | string | none    | Password |
| hash        | string | none    | NTLM hash |
| output_file | string | none    | Save output file prefix |
| dump_file   | string | none    | LSASS dump file path (for lsass_parse) |
| just_dc_user | string | none   | Extract only this specific user |
| timeout_sec | number | 120     | Wall clock timeout |

### method selection

| Method      | Requires | What it dumps | Notes |
|-------------|----------|--------------|-------|
| dcsync      | Domain Admin or DCSync rights (GetChangesAll) | All domain hashes via MS-DRSR replication protocol | Cleanest -- no service installation. Requires high privilege. |
| sam         | Local admin on target | Local SAM accounts (machine local accounts) | Limited -- no domain hashes unless run on DC |
| ntds        | Local admin on DC (SYSTEM) | Full NTDS.dit -- all domain hashes | More destructive than dcsync. Requires DC-level access and disk operations. |
| lsass_parse | A pre-captured LSASS minidump file | Plaintext passwords, hashes, Kerberos tickets from memory | Offline analysis of a dump. No network required. |

### dcsync details

The handler adds `-just-dc` to secretsdump for dcsync. This tells secretsdump to use
the DCSync (MS-DRSR) replication mechanism rather than connecting to ADMIN$ and extracting.

`-just-dc` dumps all user hashes in NTDS format:
`domain\username:RID:LM_hash:NT_hash:::`

`just_dc_user` adds `-just-dc-user <username>` for targeted extraction. Use when:
- You only need the Administrator hash.
- You want to minimize the size and noise of the dump.
- Targeted dump avoids dumping thousands of hashes that are unnecessary.

### dcsync privilege requirement

The user must have the following AD rights on the domain object:
- Replicating Directory Changes (DS-Replication-Get-Changes)
- Replicating Directory Changes All (DS-Replication-Get-Changes-All)

Domain Admins and Enterprise Admins have these by default. Exchange servers often have
these rights too (Exchange Windows Permissions group).

If you have DCSync rights but not DA, domain_dump dcsync will still work.

### sam method details

Targets any Windows host (not just DC). Extracts local accounts from the SAM hive via
impacket-secretsdump connecting to the ADMIN$ share and pulling registry hives remotely.

Useful for: extracting the local Administrator hash on a workstation, which may match
other machines if the same local admin password is reused (common without LAPS).

### ntds method details

The handler does not differentiate sam vs ntds in flags -- secretsdump handles this by
detecting whether the target is a DC and accessing NTDS.dit vs SAM accordingly.

### lsass_parse details

Requires a LSASS minidump file already on Kali (transferred from the target via smb_enum
download or other means). pypykatz parses it to extract:
- NT hashes
- Plaintext passwords (if WDIGEST caching was enabled -- rare on modern systems)
- Kerberos tickets (ccache format)
- DPAPI masterkeys

This is fully offline -- no network connection to the target needed.

### Output format

secretsdump output format for domain hashes:
`domain\username:RID:LM_hash:NT_hash:::`

The NT hash (last field before `:::`) is what you pass to crack_hash or PtH attacks.
LM hash `aad3b435b51404eeaad3b435b51404ee` means empty LM hash (LM auth disabled).

### MITRE ATT&CK tags

- dcsync: T1003.006 -- OS Credential Dumping: DCSync
- sam: T1003.002 -- OS Credential Dumping: Security Account Manager
- ntds: T1003.003 -- OS Credential Dumping: NTDS
- lsass_parse: T1003.001 -- OS Credential Dumping: LSASS Memory

### Failure adaptation

- "Access denied": User lacks replication rights for dcsync, or local admin for sam.
  Check user group memberships via ad_enumerate first.
- "Cannot connect to ADMIN$": SMB access blocked. Try from a different lateral_exec-confirmed host.
- "Connection timeout": Target unreachable or DC IP wrong.
- lsass_parse finds no hashes: WDigest is disabled (expected on modern systems). NTLM hashes
  should still be present. Check pypykatz output for kerb tickets as alternative.

---

## 12. smb_enum

**Underlying tools:** smbclient (default), smbmap, impacket-smbclient
**Default timeout:** 30 seconds

### Parameters

| Parameter  | Type   | Default      | Description |
|------------|--------|--------------|-------------|
| target     | string | required     | Target IP or hostname |
| user       | string | empty string | Username (empty = anonymous) |
| password   | string | empty string | Password (empty = anonymous) |
| hash       | string | none         | NTLM hash |
| domain     | string | none         | Domain name |
| action     | string | list_shares  | What to do |
| share      | string | none         | Share name for file operations |
| path       | string | none         | Remote path within share |
| local_file | string | none         | Local path for download/upload |
| tool       | string | smbclient    | smbclient, smbmap, or impacket |
| timeout_sec | number | 30          | Wall clock timeout |

### action selection

| Action      | Requires       | What it does |
|-------------|---------------|-------------|
| list_shares | None           | Lists all SMB shares on target |
| list_files  | share name     | Lists files in share (or path within share) |
| download    | share + path   | Downloads a file from the share |
| upload      | share + local_file | Uploads a local file to the share |
| enum_perms  | None           | Shows share access permissions (read/write/none) |

### tool selection

| Tool       | Best for |
|------------|---------|
| smbclient  | Interactive operations: list, download, upload. Default. |
| smbmap     | Permission enumeration -- shows read/write access to all shares. Add -R for recursive file listing. |
| impacket   | Hash-based auth. More reliable for PtH. |

For anonymous access: `user: "", password: ""` -- empty strings trigger anonymous bind.
For hash-based access: use `tool: impacket` or `tool: smbmap` -- smbclient does not support hash auth.

### share path conventions

SMB paths within the tool use forward slashes or backslashes:
- list_files path: `/subfolder` or empty for root of share
- download path: `/path/to/file.txt` -- gets the file at that path

The handler builds: `smbclient //<target>/<share> -U 'user%pass' -c 'get <path> <local>'`

### Authenticated vs anonymous enumeration

Anonymous (null session) enumeration works on older Windows or misconfigured systems.
Modern Windows defaults require authentication. Check if anonymous works:
`user: "", password: ""` -- if list_shares returns results, null session is allowed.

### Failure adaptation

- "NT_STATUS_ACCESS_DENIED": Anonymous access blocked. Supply credentials.
- "NT_STATUS_LOGON_FAILURE": Wrong credentials.
- "NT_STATUS_BAD_NETWORK_NAME": Share name wrong or does not exist.
- smbmap shows no shares: Host may require a domain account. Try with domain set.

---

## 13. tunnel_proxy

**Underlying tool:** socat, proxychains4
**Default timeout:** 60 seconds (5 seconds for socks_listen/port_forward -- they run in background)

### Parameters

| Parameter     | Type   | Default | Description |
|---------------|--------|---------|-------------|
| mode          | string | required | Tunnel mode |
| listen_port   | number | none    | Local listening port |
| target_host   | string | none    | Remote host to forward to |
| target_port   | number | none    | Remote port to forward to |
| proxy_command | string | none    | Command to wrap in proxychains4 |
| timeout_sec   | number | 60      | Wall clock timeout |

### mode selection

| Mode        | What it does | When to use |
|-------------|-------------|-------------|
| socks_listen | Starts a SOCKS proxy listener on Kali | Pivot through Kali to reach internal network hosts. Other tools then proxy through Kali. |
| port_forward | TCP port forward via socat | Expose a specific internal port on a local port. Simple and reliable. |
| proxy_exec   | Run any command through proxychains4 | When you already have a SOCKS proxy running and need to route a tool through it. |

### socks_listen details

The handler starts socat in background (`&`) with a 5-second timeout, so it detaches.
The actual SOCKS listener runs persistently until killed.

Default port: 1080. Choose a custom port via listen_port.

After starting, configure proxychains4 (`/etc/proxychains4.conf` or `~/.proxychains/proxychains4.conf`):
```
socks5 127.0.0.1 <listen_port>
```

Then use `mode: proxy_exec` to run tools through it.

### port_forward details

Opens a local TCP port that forwards to `target_host:target_port`. Example:
- listen_port: 4445, target_host: 172.16.20.5, target_port: 445
- Local port 4445 now forwards SMB traffic to DC1.

Useful when you need to reach an internal host's specific service from Kali without
routing all traffic through a SOCKS proxy.

### proxy_exec details

Wraps `proxy_command` with `proxychains4 -q`. The command is run through whatever
SOCKS proxy proxychains4 is configured to use.

Example: `proxy_command: "nmap -sT -Pn 172.16.20.5 -p 445"` -- runs nmap through the proxy.

Note: proxychains4 does not support UDP. Only TCP tools work.

### Pivoting workflow

1. Gain code execution on a pivot host (via lateral_exec).
2. Upload a SOCKS proxy binary to the pivot host (not directly supported by this tool).
3. Use `mode: socks_listen` to set up the local listener.
4. Configure proxychains4.
5. Use `mode: proxy_exec` to run attack tools through the pivot.

For complex multi-hop pivoting (Kali -> pivot1 -> pivot2 -> target), additional tooling
(chisel, ligolo-ng) is needed beyond what this tool provides.

---

## 14. ntlm_capture

**Underlying tool:** Responder
**Default timeout:** 300 seconds (5 minutes of listening)

### Parameters

| Parameter   | Type   | Default     | Description |
|-------------|--------|-------------|-------------|
| interface   | string | required    | Network interface (e.g. eth0) |
| options     | string | -wrf --lm   | Responder flags |
| output_dir  | string | none        | Directory for captured hashes |
| timeout_sec | number | 300         | How long to listen |

### interface selection

Must match the actual interface on the Kali host. Common values:
- `eth0` -- wired Ethernet (most common in homelab VMs)
- `eth1` -- second NIC (for multi-homed hosts)
- `tun0` -- VPN tunnel interface

Use `ip link` (via infra-ssh) to confirm the correct interface name.

### options: Responder flags

Default `-wrf --lm`:
- `-w` -- Enable WPAD rogue proxy server (captures browser auth)
- `-r` -- Enable answers for netbios wredir suffix queries
- `-f` -- Enable fingerprinting of OS and version
- `--lm` -- Force LM hashing downgrade (captures LM+NTLM instead of just NTLMv2)

Additional useful flags:

| Flag | Effect | When to use |
|------|--------|-------------|
| -A   | Analyze mode -- logs but does NOT poison | When you want to see what's happening without actively poisoning. Stealth recon. |
| -P   | Force NTLM auth on HTTP | Useful for HTTP NTLM capture |
| -v   | Verbose output | Debugging |
| --disable-ess | Disable ESS (Extended Session Security) | Forces older auth, may improve capture success |
| --lm | Downgrade to LM | Captures NTLMv1 which cracks faster than NTLMv2 |

### protocols Responder poisons

Responder by default answers:
- LLMNR (Link-Local Multicast Name Resolution) -- triggered by failed DNS lookups
- NBT-NS (NetBIOS Name Service) -- legacy Windows name resolution
- mDNS (Multicast DNS) -- Apple/Linux name resolution

When a Windows host tries to resolve a name that fails DNS (e.g. `\\FILESERVER` when no
FILESERVER exists), it falls back to LLMNR/NBT-NS. Responder intercepts that, sends a
poisoned response claiming to be FILESERVER, and captures the auth attempt.

### analyze mode vs active mode

| Mode | Flag | Risk | When to use |
|------|------|------|-------------|
| Active (default) | no flag | Actively poisons -- disruptive to legitimate traffic | Lab environments, authorized pentests |
| Analyze | -A   | Passive -- logs only | When you want to understand traffic before committing to poisoning |

Always start with `-A` analyze mode in a new network to understand what name resolution
failures are occurring. Then switch to active mode.

### captured hash format

Responder captures NTLMv2 hashes in the format:
`username::domain:challenge:response:blob`

These are written to `/usr/share/responder/logs/` by default (or output_dir if specified).
Pass the capture file to `crack_hash` with:
- For NTLMv2: there is no direct format parameter mapped -- john format is `netntlmv2`,
  hashcat mode is `5600`. Specify these via the format and tool parameters.
- For NTLMv1 (with --lm): john format `netntlm`, hashcat mode `5500`.

Note: crack_hash format mapping does not include netntlmv2/netntlm explicitly.
Use `format: ntlm` as the closest -- but be aware the handler maps `ntlm` to john's `nt`
format (for local NT hashes), not netntlmv2. For NTLMv2 from Responder, you may need
to specify the tool manually or edit the hash_file to include john's --format=netntlmv2.

### MITRE ATT&CK tags

- T1557.001 -- Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay
- T1187 -- Forced Authentication

### Stealth ladder

1. `options: "-A"` -- passive analyze mode, zero network impact
2. `options: "-wf"` -- WPAD + fingerprint, no LM downgrade
3. `options: "-wrf --lm"` -- default, active poisoning with LM downgrade
4. `options: "-wrf --lm -P"` -- adds HTTP NTLM forced auth

### Failure adaptation

- No hashes captured after 5 minutes: No LLMNR/NBT-NS failures occurring on the network.
  Trigger name resolution failures manually (e.g. use lateral_exec to map a non-existent share
  from a victim host).
- Hashes captured but NTLMv2 not cracking: NTLMv2 is harder to crack than NTLMv1. Use `--lm`
  flag to attempt downgrade to NTLMv1. Alternatively, relay instead of crack (SMB relay --
  not supported by this tool directly).
- Responder conflicts: Another Responder instance is running. Kill it before starting.
- "Address already in use": Port conflict. Another service is on 80/443/445. Stop conflicting services.

---

## TOOL INTERACTION CHAINS

These are common multi-tool workflows for attack scenarios:

### Chain 1: Domain compromise from zero knowledge

```
network_scan          -- discover hosts, identify DC by ports 88+389+445
ad_enumerate (nbtscan) -- confirm hostnames, domain name
ad_enumerate (enum4linux) -- null session enumeration
user_enumerate (kerbrute) -- enumerate valid usernames
kerberos_attack (asreproast) -- roast pre-auth disabled accounts (no creds)
crack_hash           -- crack asrep hashes
smb_spray            -- spray cracked password across all hosts
ad_enumerate (bloodhound) -- map attack paths with valid creds
kerberos_attack (kerberoast) -- roast SPN accounts with valid creds
crack_hash           -- crack TGS hashes
lateral_exec         -- move to high-value host
domain_dump (dcsync)  -- dump all domain hashes
```

### Chain 2: Web application to internal pivot

```
network_scan          -- find web server
web_discover (tech)   -- identify stack
web_discover (dir)    -- find attack surface
vuln_scan (nuclei)    -- find vulnerabilities
sql_inject            -- exploit SQLi
sql_inject (dump_data) -- extract credentials from DB
smb_spray            -- try DB credentials on SMB/WinRM
lateral_exec         -- execute on Windows host
domain_dump (sam)     -- extract local hashes
smb_spray (hash)     -- PtH with local admin hash
```

### Chain 3: Kerberoast to DA

```
kerberos_attack (kerberoast) -- with any valid domain user
crack_hash           -- crack TGS hashes
smb_spray            -- verify cracked credentials
ad_enumerate (bloodhound) -- check if account has path to DA
ad_attack (dacledit)  -- if ACL abuse path exists
domain_dump (dcsync)  -- with DA equivalent rights
ticket_forge (golden) -- with krbtgt hash, forge golden ticket
```

---

## TOOL LIMITATIONS

These are gaps in the current implementation that agents should know about:

| Gap | Affected tool | Workaround |
|-----|--------------|-----------|
| No -Pn flag | network_scan | Confirm host is up via smb_enum or lateral_exec first |
| No tamper scripts | sql_inject | Cannot bypass WAFs with tamper. Document WAF, use manual testing. |
| No -e nsr | brute_force | Cannot test null/same/reverse passwords via this tool |
| No GPU configuration | crack_hash | hashcat uses CPU only in VM. john is often faster in this context. |
| smbexec does not pass command | lateral_exec | Use wmiexec or psexec for reliable command output |
| hash param not fully wired in ad_enumerate | ad_enumerate | Supply password instead of hash for most methods |
| No netntlmv2 format in crack_hash | ntlm_capture | john format is netntlmv2 but handler maps ntlm to john's nt. Pass format carefully. |
| No SMB relay | ntlm_capture | Responder only captures; relay attacks require ntlmrelayx (not in arsenal) |
| No multi-hop pivot support | tunnel_proxy | Only single-hop SOCKS via socat. Complex pivoting needs chisel/ligolo-ng. |
| wpscan no API token | web_discover | cms mode does not lookup vuln DB. Follow with vuln_scan. |
| ffuf only path fuzzing | web_discover | Cannot fuzz query parameters or headers via fuzz mode |
