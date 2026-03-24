// Replay server -- serves RUN-15 mock data on port 3001
// Usage: node replay-server.mjs [path-to-attack-logs-dir]

import http from 'node:http'
import { readFileSync, existsSync, readdirSync } from 'node:fs'
import { join, extname } from 'node:path'

const DATA_DIR = process.argv[2] || join(
  process.env.HOME,
  'Documents/projects/Mocks/wraith/run-15/attack-logs-external'
)
const PORT = 3001

if (!existsSync(DATA_DIR)) {
  console.error(`Data directory not found: ${DATA_DIR}`)
  process.exit(1)
}

function readJson(filename) {
  const p = join(DATA_DIR, filename)
  if (!existsSync(p)) return null
  try { return JSON.parse(readFileSync(p, 'utf-8')) } catch { return null }
}

function readJsonl(filename) {
  const p = join(DATA_DIR, filename)
  if (!existsSync(p)) return []
  try {
    return readFileSync(p, 'utf-8').trim().split('\n').filter(Boolean).map(l => JSON.parse(l))
  } catch { return [] }
}

// Import normalizers inline (simplified versions for replay)
function normalizeGraphNodes(raw) {
  if (!raw?.nodes) return { nodes: [], edges: [], updatedAt: new Date().toISOString() }
  let nodes = []
  if (Array.isArray(raw.nodes)) {
    nodes = raw.nodes
  } else if (typeof raw.nodes === 'object') {
    nodes = Object.entries(raw.nodes).map(([ip, n]) => ({
      id: ip, label: n.host || ip, type: 'host', ip,
      accessLevel: n.access_level || 'none',
      services: Array.isArray(n.services) ? n.services : [],
      tags: Array.isArray(n.notes) ? n.notes : [],
    }))
  }
  const edges = (raw.edges || []).map((e, i) => ({
    id: e.id || `e-${i}`,
    source: e.source || e.from || '',
    target: e.target || e.to || '',
    type: e.type || 'network',
    label: e.label || e.via || '',
  }))
  return { nodes, edges, updatedAt: new Date().toISOString() }
}

function normalizeAttack(a, i) {
  let target = ''
  if (typeof a.target === 'string') target = a.target
  else if (a.target?.ip) target = a.target.ip
  return {
    id: a.id || `atk-${i}`, roundId: a.roundId ?? a.round_id ?? a.round ?? 0,
    agentId: a.agentId || a.agent_id || a.agent || 'unknown',
    target, tool: a.tool || '', status: a.status || a.result || 'unknown',
    output: a.output || a.details || '', timestamp: a.timestamp || '',
    mitreId: a.mitreId || a.mitre_id || a.technique || '',
    mitreTactic: a.mitreTactic || a.mitre_tactic || a.phase || '',
  }
}

function normalizeRound(r) {
  const agents = (r.agent_results || r.agents || []).map(a => ({
    agentId: a.agentId || a.agent_id || a.agent || 'unknown',
    status: a.success === true ? 'success' : a.success === false ? 'failed' : (a.status || 'failed'),
    summary: a.result_summary || a.summary || '',
    tool: a.tool, target: a.target,
  }))
  return {
    id: r.id ?? r.round ?? 0, startedAt: r.startedAt || r.started_at || '',
    completedAt: r.completedAt || r.completed_at || undefined,
    attackCount: r.attackCount ?? agents.length,
    successCount: r.successCount ?? agents.filter(a => a.status === 'success').length,
    failureCount: r.failureCount ?? agents.filter(a => a.status !== 'success').length,
    newCredentials: r.newCredentials ?? 0, agents,
  }
}

const server = http.createServer((req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*')
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type')
  res.setHeader('Content-Type', 'application/json')

  const url = new URL(req.url, `http://localhost:${PORT}`)
  const path = url.pathname

  // Health
  if (path === '/api/health') {
    return res.end(JSON.stringify({ status: 'ok', mode: 'replay', dataDir: DATA_DIR }))
  }

  // Engagement status
  if (path === '/api/engagement' || path === '/api/status') {
    return res.end(JSON.stringify({
      version: 'v3.8.0-replay', state: 'complete',
      currentRound: 13, maxRounds: 13, agentsSpawned: 50, maxAgents: 50,
      startedAt: '2026-03-24T08:29:00.000Z', elapsedMs: 0,
    }))
  }

  // Graph
  if (path === '/api/graph') {
    const raw = readJson('attack-graph.json')
    if (!raw) return res.writeHead(404).end('{"error":"No graph data"}')
    return res.end(JSON.stringify(normalizeGraphNodes(raw)))
  }

  // Attacks
  if (path === '/api/attacks') {
    const raw = readJsonl('attacks.jsonl')
    return res.end(JSON.stringify(raw.map((a, i) => normalizeAttack(a, i))))
  }

  // Attack stats
  if (path === '/api/attacks/stats') {
    const attacks = readJsonl('attacks.jsonl')
    const stats = { totalAttempted: 0, totalSucceeded: 0, totalFailed: 0, totalBlocked: 0,
      totalSkipped: 0, soarDetectionRate: 0, byTechnique: {}, byPhase: {} }
    for (const a of attacks) {
      if (a.result === 'skipped' || a.result === 'pending') { stats.totalSkipped++; continue }
      stats.totalAttempted++
      if (a.result === 'success') stats.totalSucceeded++
      else if (a.result === 'failed') stats.totalFailed++
      else if (a.result === 'blocked') stats.totalBlocked++
      const tech = a.technique || 'unknown'
      if (!stats.byTechnique[tech]) stats.byTechnique[tech] = { attempts: 0, successes: 0, blocks: 0 }
      stats.byTechnique[tech].attempts++
      if (a.result === 'success') stats.byTechnique[tech].successes++
      if (a.result === 'blocked') stats.byTechnique[tech].blocks++
    }
    stats.soarDetectionRate = stats.totalAttempted > 0 ? stats.totalBlocked / stats.totalAttempted : 0
    return res.end(JSON.stringify(stats))
  }

  // Rounds -- enrich agent_results with metadata from output files
  if (path === '/api/rounds') {
    const rounds = readJson('round_history.json')
    if (!rounds) return res.end('[]')
    const arr = Array.isArray(rounds) ? rounds : []

    // Build a lookup of agent metadata from output files
    const agentMeta = {}
    try {
      const files = readdirSync(DATA_DIR).filter(f => f.startsWith('agent-') && f.endsWith('-output.md'))
      for (const f of files) {
        const id = f.replace(/^agent-/, '').replace(/-output\.md$/, '')
        const content = readFileSync(join(DATA_DIR, f), 'utf-8')
        const lines = content.split('\n')
        const get = (key) => { const l = lines.find(x => x.startsWith(key + ':')); return l ? l.substring(key.length + 1).trim() : '' }
        const durationStr = get('Duration')
        let durationMs = 0
        if (durationStr) {
          const msMatch = durationStr.match(/(\d+)ms/)
          if (msMatch) durationMs = parseInt(msMatch[1], 10)
          else { const s = durationStr.match(/([\d.]+)s/); if (s) durationMs = Math.round(parseFloat(s[1]) * 1000) }
        }
        agentMeta[id] = { turns: parseInt(get('Turns') || '0', 10), durationMs, template: get('Template') || 'other', target: get('Target') || '' }
      }
    } catch {}

    const normalized = arr.map(r => {
      const base = normalizeRound(r)
      // Enrich agents with metadata from output files
      if (base.agents) {
        base.agents = base.agents.map(a => {
          const meta = agentMeta[a.agentId]
          if (meta) {
            return { ...a, turns: meta.turns, durationMs: meta.durationMs, template: meta.template, target: meta.target || a.target }
          }
          return a
        })
      }
      return base
    })
    return res.end(JSON.stringify(normalized))
  }

  // Credentials -- extract from multiple sources
  if (path === '/api/credentials') {
    const creds = []
    // Source 1: cracked_creds.json (kerberoast results)
    const crackedFile = readJson('cracked_creds.json')
    if (crackedFile) {
      // File is an object with a 'cracked' array, not an array itself
      const crackedArr = Array.isArray(crackedFile) ? crackedFile
        : Array.isArray(crackedFile.cracked) ? crackedFile.cracked
        : []
      for (const c of crackedArr) {
        creds.push({
          id: c.id || `cred-${c.username || creds.length}`,
          username: c.username || 'unknown', password: c.password,
          hash: c.hash, source: 'kerberoast', scope: 'domain',
          hosts_valid: c.hosts_valid || [], hosts_failed: c.hosts_failed || [],
          discovered_at: c.discovered_at || crackedFile.timestamp || '',
        })
      }
    }
    // Source 2: scan credential-related successful attacks for discovered creds
    const attacks = readJsonl('attacks.jsonl')
    for (const a of attacks) {
      if (a.result !== 'success') continue
      const d = (a.details || '').toLowerCase()
      if (d.includes('default credentials') || d.includes('password')) {
        const ipTarget = typeof a.target === 'object' ? a.target.ip : a.target
        // Extract "admin/password" pattern from details
        const credMatch = (a.details || '').match(/credentials?\s*[:(]\s*(\S+)\s*[/]\s*(\S+)/i)
        if (credMatch) {
          const [, user, pass] = credMatch
          const id = `atk-cred-${user}-${ipTarget}`
          if (!creds.find(c => c.id === id)) {
            creds.push({
              id, username: user, password: pass.replace(/[).,]+$/, ''),
              source: a.tool || 'recon', scope: 'web',
              hosts_valid: [ipTarget], hosts_failed: [],
              discovered_at: a.timestamp || '',
            })
          }
        }
      }
    }
    return res.end(JSON.stringify(creds))
  }

  // MITRE heatmap
  if (path === '/api/mitre-heatmap') {
    const heatmap = readJson('mitre-heatmap.json')
    if (!heatmap) return res.writeHead(404).end('{"error":"No heatmap"}')
    // Normalize technique fields: id->techniqueId, name->techniqueName
    const h = heatmap
    if (h.techniques && Array.isArray(h.techniques)) {
      h.techniques = h.techniques.map(t => ({
        ...t,
        techniqueId: t.techniqueId || t.id || '',
        techniqueName: t.techniqueName || t.name || '',
        tactic: t.tactic || '',
        count: t.count ?? t.attempts ?? 0,
        successCount: t.successCount ?? t.successes ?? 0,
      }))
    }
    if (!h.generatedAt) h.generatedAt = h.generated_at || new Date().toISOString()
    if (!h.tactics) h.tactics = []
    return res.end(JSON.stringify(h))
  }

  // Ontology
  if (path === '/api/ontology') {
    const ontology = readJson('ontology.json')
    if (!ontology) return res.writeHead(404).end('{"error":"No ontology"}')
    return res.end(JSON.stringify(ontology))
  }

  // Agent output (markdown files)
  if (path.startsWith('/api/agents/') && path.endsWith('/output')) {
    const agentId = decodeURIComponent(path.split('/')[3])
    // Try multiple filename patterns -- pipeline uses "agent-{id}-output.md"
    const candidates = [
      `agent-${agentId}-output.md`,
      `${agentId}-output.md`,
      `agent-${agentId}.md`,
    ]
    for (const filename of candidates) {
      const p = join(DATA_DIR, filename)
      if (existsSync(p)) {
        res.setHeader('Content-Type', 'text/markdown')
        return res.end(readFileSync(p, 'utf-8'))
      }
    }
    return res.writeHead(404).end(`{"error":"Not found","tried":${JSON.stringify(candidates)}}`)
  }

  // Agent list -- parse metadata from markdown headers
  if (path === '/api/agents') {
    try {
      const files = readdirSync(DATA_DIR).filter(f => f.startsWith('agent-') && f.endsWith('-output.md'))
      const agents = files.map(f => {
        // Strip "agent-" prefix and "-output.md" suffix to get the agentId
        const id = f.replace(/^agent-/, '').replace(/-output\.md$/, '')
        const content = readFileSync(join(DATA_DIR, f), 'utf-8')
        const lines = content.split('\n')
        const get = (key) => {
          const line = lines.find(l => l.startsWith(key + ':'))
          return line ? line.substring(key.length + 1).trim() : ''
        }
        const durationStr = get('Duration')
        let durationMs = 0
        if (durationStr) {
          const msMatch = durationStr.match(/(\d+)ms/)
          if (msMatch) durationMs = parseInt(msMatch[1], 10)
          else {
            const secMatch = durationStr.match(/([\d.]+)s/)
            if (secMatch) durationMs = Math.round(parseFloat(secMatch[1]) * 1000)
          }
        }
        return {
          id, agentId: id,
          template: get('Template') || 'other',
          target: get('Target') || '',
          turns: parseInt(get('Turns') || '0', 10),
          success: get('Success') === 'true',
          duration: durationStr || '0ms',
          durationMs,
        }
      })
      return res.end(JSON.stringify(agents))
    } catch { return res.end('[]') }
  }

  // Report
  if (path === '/api/report') {
    const p = join(DATA_DIR, 'pentest_report.md')
    if (!existsSync(p)) return res.writeHead(404).end('{"error":"No report"}')
    res.setHeader('Content-Type', 'text/markdown')
    return res.end(readFileSync(p, 'utf-8'))
  }

  // Findings
  if (path === '/api/findings') {
    const heatmap = readJson('mitre-heatmap.json')
    if (!heatmap?.techniques) return res.end('[]')
    const findings = heatmap.techniques.filter(t => t.successes > 0).map((t, i) => ({
      id: `F-${String(i + 1).padStart(3, '0')}`, title: `${t.name} (${t.id})`,
      severity: t.severity, technique: t.id, techniqueName: t.name,
      attempts: t.attempts, successes: t.successes, remediation: t.remediation,
    }))
    return res.end(JSON.stringify(findings))
  }

  // SSE endpoint (replay mode -- sends all events then keeps alive)
  if (path === '/api/events') {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache',
      Connection: 'keep-alive', 'Access-Control-Allow-Origin': '*',
    })
    res.write(`data: ${JSON.stringify({ type: 'status', timestamp: new Date().toISOString(), data: { phase: 'complete', currentRound: 13, maxRounds: 13 } })}\n\n`)

    // Keep alive
    const interval = setInterval(() => {
      res.write(`data: ${JSON.stringify({ type: 'heartbeat', timestamp: new Date().toISOString(), data: {} })}\n\n`)
    }, 15000)

    req.on('close', () => clearInterval(interval))
    return
  }

  res.writeHead(404).end('{"error":"Not found"}')
})

server.listen(PORT, () => {
  console.log(`  [replay] Serving RUN-15 data on http://localhost:${PORT}`)
  console.log(`  [replay] Data dir: ${DATA_DIR}`)
  console.log(`  [replay] ${readdirSync(DATA_DIR).length} files available`)
})
