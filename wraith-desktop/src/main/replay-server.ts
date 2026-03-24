// Embedded replay server -- runs in Electron main process
// Serves static run data from a log directory on the API port
// No external process needed -- the app is self-contained

import http from 'node:http'
import { readFileSync, existsSync, readdirSync } from 'node:fs'
import { join } from 'node:path'

const DEFAULT_PORT = 3001

let activeServer: http.Server | null = null

export function stopReplayServer(): void {
  if (activeServer) {
    activeServer.close()
    activeServer = null
  }
}

export function startReplayServer(dataDir: string, port = DEFAULT_PORT): Promise<number> {
  return new Promise((resolve, reject) => {
    stopReplayServer()

    function readJson(filename: string): unknown {
      const p = join(dataDir, filename)
      if (!existsSync(p)) return null
      try { return JSON.parse(readFileSync(p, 'utf-8')) } catch { return null }
    }

    function readJsonl(filename: string): unknown[] {
      const p = join(dataDir, filename)
      if (!existsSync(p)) return []
      try {
        return readFileSync(p, 'utf-8').trim().split('\n').filter(Boolean).map(l => JSON.parse(l))
      } catch { return [] }
    }

    // Build agent metadata lookup from output files
    function buildAgentMeta(): Record<string, { turns: number; durationMs: number; template: string; target: string }> {
      const meta: Record<string, { turns: number; durationMs: number; template: string; target: string }> = {}
      try {
        const files = readdirSync(dataDir).filter(f => f.startsWith('agent-') && f.endsWith('-output.md'))
        for (const f of files) {
          const id = f.replace(/^agent-/, '').replace(/-output\.md$/, '')
          const content = readFileSync(join(dataDir, f), 'utf-8')
          const lines = content.split('\n')
          const get = (key: string): string => {
            const l = lines.find(x => x.startsWith(key + ':'))
            return l ? l.substring(key.length + 1).trim() : ''
          }
          const durationStr = get('Duration')
          let durationMs = 0
          const msMatch = durationStr.match(/(\d+)ms/)
          if (msMatch) durationMs = parseInt(msMatch[1], 10)
          else {
            const sMatch = durationStr.match(/([\d.]+)s/)
            if (sMatch) durationMs = Math.round(parseFloat(sMatch[1]) * 1000)
          }
          meta[id] = { turns: parseInt(get('Turns') || '0', 10), durationMs, template: get('Template') || 'other', target: get('Target') || '' }
        }
      } catch { /* noop */ }
      return meta
    }

    // Normalize functions (simplified for replay)
    function normalizeNodes(raw: Record<string, unknown>): unknown {
      let nodes: unknown[] = []
      if (Array.isArray(raw.nodes)) nodes = raw.nodes
      else if (raw.nodes && typeof raw.nodes === 'object') {
        nodes = Object.entries(raw.nodes as Record<string, Record<string, unknown>>).map(([ip, n]) => ({
          id: ip, label: (n.host as string) || ip, type: 'host', ip,
          accessLevel: (n.access_level as string) || 'none',
          services: Array.isArray(n.services) ? n.services : [],
          tags: Array.isArray(n.notes) ? n.notes : [],
        }))
      }
      const edges = (Array.isArray(raw.edges) ? raw.edges : []).map((e: Record<string, unknown>, i: number) => ({
        id: (e.id as string) || `e-${i}`,
        source: (e.source as string) || (e.from as string) || '',
        target: (e.target as string) || (e.to as string) || '',
        type: (e.type as string) || 'network',
        label: (e.label as string) || (e.via as string) || '',
      }))
      return { nodes, edges, updatedAt: new Date().toISOString() }
    }

    function normalizeAttack(a: Record<string, unknown>, i: number): unknown {
      let target = ''
      if (typeof a.target === 'string') target = a.target
      else if (a.target && typeof a.target === 'object') target = ((a.target as Record<string, unknown>).ip as string) || ''
      return {
        id: a.id || `atk-${i}`, roundId: a.roundId ?? a.round_id ?? a.round ?? 0,
        agentId: a.agentId || a.agent_id || a.agent || 'unknown',
        target, tool: a.tool || '', status: a.status || a.result || 'unknown',
        output: a.output || a.details || '', timestamp: a.timestamp || '',
        mitreId: a.mitreId || a.mitre_id || a.technique || '',
        mitreTactic: a.mitreTactic || a.mitre_tactic || a.phase || '',
      }
    }

    function normalizeRound(r: Record<string, unknown>, agentMeta: Record<string, { turns: number; durationMs: number; template: string; target: string }>): unknown {
      const agents = ((r.agent_results || r.agents || []) as Record<string, unknown>[]).map(a => {
        const agentId = (a.agentId as string) || (a.agent_id as string) || (a.agent as string) || 'unknown'
        const base = {
          agentId,
          status: a.success === true ? 'success' : a.success === false ? 'failed' : ((a.status as string) || 'failed'),
          summary: (a.result_summary as string) || (a.summary as string) || '',
          tool: a.tool as string, target: a.target as string,
        }
        const meta = agentMeta[agentId]
        return meta ? { ...base, turns: meta.turns, durationMs: meta.durationMs, template: meta.template, target: meta.target || base.target } : base
      })
      const successCount = agents.filter(a => a.status === 'success').length
      return {
        id: (r.id as number) ?? (r.round as number) ?? 0,
        startedAt: (r.startedAt as string) || (r.started_at as string) || '',
        completedAt: (r.completedAt as string) || (r.completed_at as string) || undefined,
        attackCount: agents.length, successCount, failureCount: agents.length - successCount,
        newCredentials: 0, agents,
      }
    }

    const agentMeta = buildAgentMeta()

    const server = http.createServer((req, res) => {
      res.setHeader('Access-Control-Allow-Origin', '*')
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type')
      res.setHeader('Content-Type', 'application/json')

      const path = new URL(req.url || '/', `http://localhost:${port}`).pathname

      if (path === '/api/health') return res.end(JSON.stringify({ status: 'ok', mode: 'replay', dataDir }))

      if (path === '/api/engagement' || path === '/api/status') {
        const rounds = readJson('round_history.json') as unknown[] | null
        const roundCount = Array.isArray(rounds) ? rounds.length : 0
        return res.end(JSON.stringify({ version: 'v3.9.0-replay', state: 'complete', currentRound: roundCount, maxRounds: roundCount, agentsSpawned: 0, maxAgents: 0, startedAt: '', elapsedMs: 0 }))
      }

      if (path === '/api/graph') {
        const raw = readJson('attack-graph.json') as Record<string, unknown> | null
        if (!raw) return res.writeHead(404).end('{"error":"No graph data"}')
        return res.end(JSON.stringify(normalizeNodes(raw)))
      }

      if (path === '/api/attacks') {
        const raw = readJsonl('attacks.jsonl') as Record<string, unknown>[]
        return res.end(JSON.stringify(raw.map((a, i) => normalizeAttack(a, i))))
      }

      if (path === '/api/rounds') {
        const rounds = readJson('round_history.json') as Record<string, unknown>[] | null
        if (!rounds) return res.end('[]')
        return res.end(JSON.stringify((Array.isArray(rounds) ? rounds : []).map(r => normalizeRound(r, agentMeta))))
      }

      if (path === '/api/credentials') {
        const creds: unknown[] = []
        const crackedFile = readJson('cracked_creds.json') as Record<string, unknown> | null
        if (crackedFile) {
          const arr = Array.isArray(crackedFile) ? crackedFile : Array.isArray(crackedFile.cracked) ? crackedFile.cracked as unknown[] : []
          creds.push(...arr)
        }
        // Extract from attacks
        const attacks = readJsonl('attacks.jsonl') as Record<string, unknown>[]
        for (const a of attacks) {
          if (a.result !== 'success') continue
          const d = ((a.details as string) || '').toLowerCase()
          if (d.includes('default credentials') || d.includes('password')) {
            const ipTarget = typeof a.target === 'object' ? ((a.target as Record<string, unknown>).ip as string) : (a.target as string)
            const credMatch = ((a.details as string) || '').match(/credentials?\s*[:(]\s*(\S+)\s*[/]\s*(\S+)/i)
            if (credMatch) {
              const [, user, pass] = credMatch
              creds.push({ id: `atk-cred-${user}-${ipTarget}`, username: user, password: pass.replace(/[).,]+$/, ''), source: a.tool || 'recon', scope: 'web', hosts_valid: [ipTarget], hosts_failed: [], discovered_at: a.timestamp || '' })
            }
          }
        }
        return res.end(JSON.stringify(creds))
      }

      if (path === '/api/mitre-heatmap') { const d = readJson('mitre-heatmap.json'); return d ? res.end(JSON.stringify(d)) : res.writeHead(404).end('{"error":"none"}') }
      if (path === '/api/ontology') { const d = readJson('ontology.json'); return d ? res.end(JSON.stringify(d)) : res.writeHead(404).end('{"error":"none"}') }

      if (path.startsWith('/api/agents/') && path.endsWith('/output')) {
        const agentId = decodeURIComponent(path.split('/')[3])
        for (const prefix of ['agent-', '']) {
          const p = join(dataDir, `${prefix}${agentId}-output.md`)
          if (existsSync(p)) { res.setHeader('Content-Type', 'text/markdown'); return res.end(readFileSync(p, 'utf-8')) }
        }
        return res.writeHead(404).end('{"error":"Not found"}')
      }

      if (path === '/api/agents') {
        try {
          const files = readdirSync(dataDir).filter(f => f.startsWith('agent-') && f.endsWith('-output.md'))
          const agents = files.map(f => {
            const id = f.replace(/^agent-/, '').replace(/-output\.md$/, '')
            const m = agentMeta[id]
            return { id, agentId: id, template: m?.template || 'other', target: m?.target || '', turns: m?.turns || 0, success: true, durationMs: m?.durationMs || 0 }
          })
          return res.end(JSON.stringify(agents))
        } catch { return res.end('[]') }
      }

      if (path === '/api/report') {
        const p = join(dataDir, 'pentest_report.md')
        if (!existsSync(p)) return res.writeHead(404).end('{"error":"No report"}')
        res.setHeader('Content-Type', 'text/markdown')
        return res.end(readFileSync(p, 'utf-8'))
      }

      if (path === '/api/findings') {
        const heatmap = readJson('mitre-heatmap.json') as { techniques?: Array<Record<string, unknown>> } | null
        if (!heatmap?.techniques) return res.end('[]')
        const findings = heatmap.techniques.filter(t => (t.successes as number) > 0).map((t, i) => ({
          id: `F-${String(i + 1).padStart(3, '0')}`, title: `${t.name} (${t.id})`,
          severity: t.severity, technique: t.id, techniqueName: t.name,
          attempts: t.attempts, successes: t.successes, remediation: t.remediation,
        }))
        return res.end(JSON.stringify(findings))
      }

      if (path === '/api/events') {
        res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive', 'Access-Control-Allow-Origin': '*' })
        const rounds = readJson('round_history.json') as unknown[] | null
        const roundCount = Array.isArray(rounds) ? rounds.length : 0
        res.write(`data: ${JSON.stringify({ type: 'status', timestamp: new Date().toISOString(), data: { phase: 'complete', currentRound: roundCount, maxRounds: roundCount } })}\n\n`)
        const interval = setInterval(() => { res.write(`data: ${JSON.stringify({ type: 'heartbeat', timestamp: new Date().toISOString(), data: {} })}\n\n`) }, 15000)
        req.on('close', () => clearInterval(interval))
        return
      }

      res.writeHead(404).end('{"error":"Not found"}')
    })

    server.on('error', (err: NodeJS.ErrnoException) => {
      if (err.code === 'EADDRINUSE') {
        // Try next port
        server.listen(port + 1, '127.0.0.1', () => {
          activeServer = server
          resolve(port + 1)
        })
      } else {
        reject(err)
      }
    })

    server.listen(port, '127.0.0.1', () => {
      activeServer = server
      resolve(port)
    })
  })
}
