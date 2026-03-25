import { useState, useEffect } from 'react'
import { Link } from 'react-router-dom'
import { useEngagementStore } from '@/stores/engagement-store'
import { usePipelineStore } from '@/stores/pipeline-store'
import { Button } from '@/components/ui/button'
import { Separator } from '@/components/ui/separator'
import { cn } from '@/lib/utils'
import { Play, Square, Loader2, CheckCircle2, AlertCircle } from 'lucide-react'

// Ticking elapsed clock -- re-renders every second
function ElapsedTime({ startTime }: { startTime: string | null }): React.JSX.Element {
  const [, setTick] = useState(0)

  useEffect(() => {
    if (!startTime) return
    const interval = setInterval(() => setTick((t) => t + 1), 1000)
    return () => clearInterval(interval)
  }, [startTime])

  if (!startTime) return <span className="text-muted-foreground tabular-nums">--:--:--</span>

  const elapsed = Math.floor((Date.now() - new Date(startTime).getTime()) / 1000)
  const h = String(Math.floor(elapsed / 3600)).padStart(2, '0')
  const m = String(Math.floor((elapsed % 3600) / 60)).padStart(2, '0')
  const s = String(elapsed % 60).padStart(2, '0')

  return (
    <span className="font-mono text-sm tabular-nums text-foreground">
      {h}:{m}:{s}
    </span>
  )
}

const runStateConfig: Record<string, { icon: React.ReactNode; label: string; color: string }> = {
  idle: { icon: null, label: 'No active engagement', color: 'text-zinc-400' },
  starting: { icon: <Loader2 className="w-3 h-3 animate-spin" />, label: 'Starting...', color: 'text-amber-600' },
  running: { icon: <div className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse" />, label: 'Running', color: 'text-emerald-600' },
  stopping: { icon: <Loader2 className="w-3 h-3 animate-spin" />, label: 'Stopping...', color: 'text-amber-600' },
  complete: { icon: <CheckCircle2 className="w-3 h-3" />, label: 'Complete', color: 'text-emerald-600' },
  error: { icon: <AlertCircle className="w-3 h-3" />, label: 'Error', color: 'text-red-600' },
}

export function Header(): React.JSX.Element {
  const sseConnected = useEngagementStore((s) => s.sseConnected)
  const runState = usePipelineStore((s) => s.runState)
  const startedAt = usePipelineStore((s) => s.startedAt)

  const stateConfig = runStateConfig[runState] ?? runStateConfig.idle

  const handleStop = async (): Promise<void> => {
    // Try IPC first (engine started via Electron)
    try {
      await window.wraithAPI.stop()
    } catch { /* IPC not available */ }

    // Also try API shutdown (engine started externally via tmux)
    try {
      await fetch('http://localhost:3001/api/shutdown', { method: 'POST' })
    } catch { /* API not available */ }

    // Update UI state regardless
    usePipelineStore.getState().setRunState('idle')
  }

  return (
    <header className="h-12 shrink-0 flex items-center gap-4 px-6 border-b border-border bg-background">
      {/* Title */}
      <span className="text-sm font-semibold tracking-wider uppercase text-foreground">
        Wraith
      </span>

      <Separator orientation="vertical" className="h-5" />

      {/* Pipeline state */}
      <div className={cn('flex items-center gap-2 text-xs', stateConfig.color)}>
        {stateConfig.icon}
        <span>{stateConfig.label}</span>
      </div>

      {/* Stop button (only when running) */}
      {(runState === 'running' || runState === 'starting') && (
        <Button
          variant="outline"
          size="sm"
          onClick={handleStop}
          className="h-6 px-2 text-xs text-red-600 border-red-200 hover:bg-red-50"
        >
          <Square className="w-3 h-3 mr-1" />
          Stop
        </Button>
      )}

      {/* New engagement button (when idle/complete/error) */}
      {(runState === 'idle' || runState === 'complete' || runState === 'error') && (
        <Link to="/launch">
          <Button variant="outline" size="sm" className="h-6 px-2 text-xs">
            <Play className="w-3 h-3 mr-1" />
            New
          </Button>
        </Link>
      )}

      <Separator orientation="vertical" className="h-5" />

      {/* SSE connection -- persistent across all pages */}
      <div className="flex items-center gap-1.5">
        <div
          className={cn(
            'w-1.5 h-1.5 rounded-full',
            sseConnected ? 'bg-emerald-500' : 'bg-zinc-500'
          )}
        />
        <span className={cn("text-[10px]", sseConnected ? "text-emerald-500" : "text-muted-foreground")}>
          {sseConnected ? 'data feed' : 'offline'}
        </span>
      </div>

      {/* Elapsed time (right side) -- ticks every second */}
      <div className="ml-auto flex items-center gap-2">
        <span className="text-[10px] text-muted-foreground">elapsed</span>
        <ElapsedTime startTime={startedAt} />
      </div>
    </header>
  )
}
