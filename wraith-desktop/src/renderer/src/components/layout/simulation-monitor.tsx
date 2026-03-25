// Simulation Monitor -- engine terminal output
// Shows pipeline lifecycle events: agent spawn/complete, SDK messages, errors
// NOT attack results (those are in Dashboard Live Feed + Timeline page)

import { useEffect, useRef, useState } from 'react'
import { usePipelineStore } from '@/stores/pipeline-store'
import { ChevronUp, ChevronDown } from 'lucide-react'

interface MonitorEntry {
  time: string
  msg: string
  type: 'info' | 'success' | 'error' | 'warn' | 'phase'
}

export function SimulationMonitor(): React.JSX.Element {
  const pipelineLogs = usePipelineStore((s) => s.logs)
  const runState = usePipelineStore((s) => s.runState)
  const logEndRef = useRef<HTMLDivElement>(null)
  const [collapsed, setCollapsed] = useState(false)
  const [entries, setEntries] = useState<MonitorEntry[]>([])

  // Convert pipeline logs to monitor entries
  const prevLen = useRef(0)
  useEffect(() => {
    if (pipelineLogs.length <= prevLen.current) return
    const newLogs = pipelineLogs.slice(prevLen.current)
    prevLen.current = pipelineLogs.length

    const newEntries: MonitorEntry[] = newLogs.map((line) => {
      let type: MonitorEntry['type'] = 'info'
      if (line.includes('[stderr]') || line.includes('ERROR') || line.includes('Error:')) type = 'error'
      else if (line.includes('[done]') || line.includes('SUCCESS') || line.includes('success')) type = 'success'
      else if (line.includes('[pipeline]') || line.includes('[api]') || line.includes('[spawn]')) type = 'phase'
      else if (line.includes('WARN') || line.includes('[timeout]') || line.includes('[hard-block]')) type = 'warn'

      const now = new Date()
      return {
        time: `${String(now.getHours()).padStart(2, '0')}:${String(now.getMinutes()).padStart(2, '0')}:${String(now.getSeconds()).padStart(2, '0')}`,
        msg: line,
        type,
      }
    })

    setEntries((prev) => [...prev, ...newEntries].slice(-300))
  }, [pipelineLogs])

  // Auto-scroll
  useEffect(() => {
    if (logEndRef.current && !collapsed) {
      logEndRef.current.scrollIntoView({ behavior: 'smooth' })
    }
  }, [entries.length, collapsed])

  const msgColors: Record<MonitorEntry['type'], string> = {
    info: '#64748b',
    success: '#4ade80',
    error: '#f87171',
    warn: '#fbbf24',
    phase: '#60a5fa',
  }

  const isActive = runState === 'running' || runState === 'starting'
  const label = isActive ? 'RUNNING' : runState === 'complete' ? 'COMPLETE' : runState === 'error' ? 'ERROR' : 'IDLE'

  return (
    <div className="shrink-0 border-t border-border bg-[#0a0d14]">
      {/* Header bar -- always visible */}
      <button
        type="button"
        onClick={() => setCollapsed((c) => !c)}
        className="w-full flex items-center justify-between px-4 py-1.5 text-left hover:bg-zinc-900/50 transition-colors"
      >
        <div className="flex items-center gap-2">
          <span className="text-[10px] font-semibold tracking-widest uppercase text-muted-foreground">
            Engine Output
          </span>
          {isActive && (
            <span className="flex items-center gap-1.5">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse" />
              <span className="text-[10px] text-emerald-500">LIVE</span>
            </span>
          )}
          <span className="text-[10px] text-zinc-600 tabular-nums">{entries.length} events</span>
        </div>
        <div className="flex items-center gap-2">
          <span className="text-[10px] text-zinc-600 uppercase tracking-wider">{label}</span>
          {collapsed ? (
            <ChevronUp className="w-3 h-3 text-muted-foreground" />
          ) : (
            <ChevronDown className="w-3 h-3 text-muted-foreground" />
          )}
        </div>
      </button>

      {/* Log content */}
      {!collapsed && (
        <div className="h-32 overflow-y-auto scrollbar-thin font-mono text-[11px] leading-relaxed px-1">
          {entries.length === 0 ? (
            <div className="flex items-center justify-center h-full text-zinc-700 text-xs">
              {isActive ? 'Waiting for engine output...' : 'No engine output.'}
            </div>
          ) : (
            entries.map((entry, i) => (
              <div
                key={i}
                className="flex items-start gap-2 px-3 py-0.5 hover:bg-zinc-900/30"
              >
                <span className="text-zinc-700 tabular-nums shrink-0">{entry.time}</span>
                <span style={{ color: msgColors[entry.type] }}>{entry.msg}</span>
              </div>
            ))
          )}
          <div ref={logEndRef} />
        </div>
      )}
    </div>
  )
}
