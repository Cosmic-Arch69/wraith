# Wraith

**Reference implementation. Feature work stopped in March 2026.** The work continued in the
Python port at [Cosmic-Arch69/wraith-py](https://github.com/Cosmic-Arch69/wraith-py), which is
itself unfinished and whose tests are not green.

An autonomous penetration-testing agent, written in TypeScript. Claude agents plan and run attacks
on an Active Directory and web lab through a fixed set of MCP tools, then write a report.

Run it only against systems you own or have explicit written authorization to test. It ran only
against lab ranges I own.

## Where it stands (December 2026)

67 of the 68 commits are dated 2026-03-07 to 2026-03-25. The last one, on 2026-09-20, changes
wording and documentation only.

- No tests and no CI.
- 13 tags, the newest `v3.7.0`. Later feature commits are untagged, and the version strings in
  the code disagree with each other.
- The `Dockerfile` entrypoint is `dist/temporal/worker.js`, a file that no longer exists. Docker
  is not a way to run this.

## What it does

The default run is an adaptive pipeline (`src/pipeline/runner.ts`). In order:

1. Preflight: clock sync, a ping to each target, the required tools, disk space.
2. Recon: one agent maps hosts and services.
3. Nuclei scan. No LLM.
4. Ontology: an LLM reads the recon output and writes a schema of entity and edge types.
5. Graph build: a typed attack graph from the recon output and that schema.
6. Attack loop. A planner, an LLM reading the graph, picks the next agents. They run as a
   concurrent batch. An evaluator then reads the attack log and updates the graph. The evaluator
   is plain rules, no LLM. The bundled profiles cap the loop at 15 rounds, 50 agents and 5 at once.
7. Report: `pentest_report.md` and `mitre-heatmap.json` in the log folder.

`--legacy` runs the older fixed pipeline instead (`src/runner-legacy.ts`): recon; then `sqli`,
`cmdi` and `auth-attack` together; then `kerberoast` and `bruteforce` together; then `lateral`,
`privesc` and `report`, one at a time. The external profile puts `osint-recon` in front.

The rest:

- **Tools.** An MCP stdio server with 35 tools (`src/mcp/`). 20 are typed attack handlers that
  build the shell command themselves. One, `execute_command`, runs a raw command.
- **Attack log.** Every event is appended to `attacks.jsonl` with the technique, the tool, the
  result and the Wazuh rule ID I expected to fire.
- **HTTP API.** Each default run starts an Express server on port 3001 (`src/api/server.ts`): run
  state, graph, attacks, credentials found, the report, and an event stream.
- **Desktop app.** `wraith-desktop/` is an Electron and React app that reads that event stream and
  draws the attack graph. It has its own `package.json`; the commands below do not build it, and
  its own README is still the framework's template.

## Security

There are no safe defaults for strangers. Keep it on an isolated lab network.

- **Scope check.** In the default run a tool refuses a target that is not in the profile's target
  list (`src/services/scope-enforcer.ts`). For `execute_command` it is best effort: it only looks
  for IPv4 addresses in the command text. The legacy runner does not turn the check on.
- **The API is open.** It has no authentication and listens on every interface.
- **Permission prompts are off.** Agents run through the Claude Agent SDK with permission prompts
  turned off (`src/ai/claude-executor.ts`).
- **Dependencies.** `npm ci` reported 14 dependency vulnerabilities, 2 of them critical, on
  2026-12-15. Nothing here is being patched.

## Run the part you can

Node.js 20 or newer.

```bash
git clone https://github.com/Cosmic-Arch69/wraith
cd wraith
npm ci
npm run build
node dist/index.js run --dry-run --config configs/yashnet-lab.yaml
```

`npm ci` and `npm run build` both passed on 2026-12-15 with Node 26.13.0.

`--dry-run` is the safe way to look. It loads the profile, fills the ten prompt templates of the
legacy agent list and prints OK or WARN for each. It starts no agent, sends nothing to any host,
and exits 0. Lines from a run on 2026-12-15:

```text
  [dry-run] Validating prompts...
  [osint-recon] OK
  [sqli] WARN (unresolved: {{target_ip}})
  [report] OK

  [dry-run] All prompts validated. Run without --dry-run to execute.
```

Expect WARN on most of them: placeholders such as the target address are filled in per agent
during a real run. This shows the profile loads and the templates fill. It shows nothing else.

Two more commands exist. `node dist/index.js status` counts the events in
`attack-logs/attacks.jsonl` by result, and `node dist/index.js logs --follow` prints them. Without
a run there is no log, and both say so.

## What a real run needs

A real run is the same command without `--dry-run`. It needs things you do not have:

- **A signed-in agent CLI.** The agent SDK needs a signed-in Claude Code CLI on the same machine.
  The token can also be set as `CLAUDE_CODE_OAUTH_TOKEN` in `.env`. Default models are in
  `src/ai/models.ts`.
- **The attack tooling.** Preflight fails unless `nmap`, `sqlmap`, `hydra`, `john`, `nuclei` and
  `nxc` are on the PATH.
- **A target.** Both profiles in `configs/` point at private addresses in my lab. That lab is
  gone. Preflight pings each target and stops if one does not answer.

To use it on a range of your own, write a profile for it.

## The lab

The lab this ran against was my own: a Proxmox cluster with a synthetic Active Directory domain
seeded with 2,501 fake users, and a Wazuh stack with 21 custom rules watching it. The main host's
disk failed in May 2026 and I tore the lab down that October.

The Wazuh rules and the response automation were part of that lab. They are not in this repo.
The agent prompts in `prompts/` name 15 Wazuh rule IDs. They are what an agent was told to
expect, not a record of what fired.

## What this does not claim

- No results. Run logs are gitignored (`attack-logs/`), so the repo holds no evidence of any run
  and this README quotes no success rate.
- No detection coverage. Nothing here measures which rules fired.
- No clean external test. The external profile exists. Numbers from internal runs are not
  external numbers.

## License

`package.json` says MIT. There is no LICENSE file in the repo.

Built by Jaswanth Gorantla.
