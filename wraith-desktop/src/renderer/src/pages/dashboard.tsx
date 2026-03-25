
import { useEffect, useCallback, useRef } from "react";
import { Link } from "react-router-dom";
import { ExternalLink, Shield, Skull, Lock } from "lucide-react";
import { useEngagementStore } from "@/stores/engagement-store";
// SSE managed by SseBridge in App.tsx
import {
  getGraph,
  getRounds,
  getCredentials,
  getAttacks,
  getEngagementStatus,
} from "@/lib/api";
import { cn } from "@/lib/utils";
import type { AttackResult, GraphNode } from "@/lib/types";

// -----------------------------------------------------------------------
// Kill chain phases mapped from MITRE technique IDs
// -----------------------------------------------------------------------

const KILL_CHAIN = [
  { id: "recon", label: "Recon", techniques: ["T1046", "T1018", "T1082", "T1016", "T1049", "T1087", "T1069"] },
  { id: "initial_access", label: "Initial Access", techniques: ["T1190", "T1078", "T1133"] },
  { id: "execution", label: "Execution", techniques: ["T1059", "T1059.001", "T1059.003", "T1059.004"] },
  { id: "privesc", label: "Privilege Esc", techniques: ["T1068", "T1574", "T1548"] },
  { id: "cred_access", label: "Credential Access", techniques: ["T1003", "T1003.001", "T1003.002", "T1003.003", "T1003.006", "T1110", "T1110.001", "T1110.002", "T1558", "T1558.003", "T1558.004", "T1187"] },
  { id: "lateral", label: "Lateral Movement", techniques: ["T1021", "T1021.001", "T1021.002", "T1021.003", "T1021.004", "T1021.006", "T1557"] },
  { id: "domain", label: "Domain Compromise", techniques: ["T1003.006"] },
] as const;

function computeKillChain(attacks: AttackResult[]) {
  return KILL_CHAIN.map((phase) => {
    const matching = attacks.filter((a) => (phase.techniques as readonly string[]).includes(a.mitreId || ""));
    const total = matching.length;
    const success = matching.filter((a) => a.status === "success").length;
    const blocked = matching.filter((a) => (a.status as string) === "blocked").length;
    const failed = matching.filter((a) => (a.status as string) === "failed" || a.status === "failure").length;
    return { ...phase, total, success, blocked, failed, pct: total > 0 ? Math.round((success / total) * 100) : 0 };
  });
}

// -----------------------------------------------------------------------
// Feed event styles
// -----------------------------------------------------------------------

const eventStyles: Record<string, { bg: string; text: string; label: string }> = {
  status: { bg: "bg-blue-900/40", text: "text-blue-300", label: "STATUS" },
  graph_update: { bg: "bg-violet-900/40", text: "text-violet-300", label: "GRAPH" },
  attack_result: { bg: "bg-red-900/40", text: "text-red-300", label: "ATTACK" },
  round_complete: { bg: "bg-amber-900/40", text: "text-amber-300", label: "ROUND" },
  credential_found: { bg: "bg-emerald-900/40", text: "text-emerald-300", label: "CRED" },
  agent_output: { bg: "bg-zinc-800", text: "text-zinc-300", label: "AGENT" },
  error: { bg: "bg-red-900/60", text: "text-red-300", label: "ERR" },
  heartbeat: { bg: "bg-zinc-800", text: "text-zinc-500", label: "HB" },
  mitre_update: { bg: "bg-purple-900/40", text: "text-purple-300", label: "MITRE" },
  default: { bg: "bg-zinc-800", text: "text-zinc-400", label: "EVT" },
};

// FeedEvent type now lives in engagement-store (persists across page switches)

// -----------------------------------------------------------------------
// Dashboard
// -----------------------------------------------------------------------

export default function DashboardPage() {
  // SSE is managed by SseBridge in App.tsx -- no need to double-mount here

  const engagementStatus = useEngagementStore((s) => s.engagementStatus);
  const graph = useEngagementStore((s) => s.graph);
  const rounds = useEngagementStore((s) => s.rounds);
  const credentials = useEngagementStore((s) => s.credentials);
  const recentAttacks = useEngagementStore((s) => s.recentAttacks);
  const attackStats = useEngagementStore((s) => s.attackStats);
  const setGraph = useEngagementStore((s) => s.setGraph);
  const setRounds = useEngagementStore((s) => s.setRounds);
  const setCredentials = useEngagementStore((s) => s.setCredentials);
  const setRecentAttacks = useEngagementStore((s) => s.setRecentAttacks);
  const setEngagementStatus = useEngagementStore((s) => s.setEngagementStatus);

  const feedEvents = useEngagementStore((s) => s.feedEvents);
  const feedRef = useRef<HTMLDivElement>(null);

  // ---- Initial data fetch ----
  const fetchAll = useCallback(async () => {
    await Promise.allSettled([
      getGraph().then(setGraph).catch(() => {}),
      getRounds().then(setRounds).catch(() => {}),
      getCredentials().then(setCredentials).catch(() => {}),
      getAttacks().then(setRecentAttacks).catch(() => {}),
      getEngagementStatus().then(setEngagementStatus).catch(() => {}),
    ]);
  }, [setGraph, setRounds, setCredentials, setRecentAttacks, setEngagementStatus]);

  useEffect(() => {
    fetchAll();
    const interval = setInterval(fetchAll, 10000);
    return () => clearInterval(interval);
  }, [fetchAll]);

  // ---- SSE listener for live feed ----
  useEffect(() => {
    let prevAttackLen = useEngagementStore.getState().recentAttacks.length;
    let prevCredLen = useEngagementStore.getState().credentials.length;
    let prevRoundLen = useEngagementStore.getState().rounds.length;

    const unsub = useEngagementStore.subscribe((state) => {
      const attacks = state.recentAttacks;
      const creds = state.credentials;
      const rnds = state.rounds;

      if (attacks.length > prevAttackLen) {
        const newAttacks = attacks.slice(prevAttackLen);
        prevAttackLen = attacks.length;
        for (const a of newAttacks) {
          // Skip pending intents -- only show resolved attacks
          const st = a.status as string;
          if (st === 'pending' || st === 'skipped') continue;
          useEngagementStore.getState().appendFeedEvent({
            type: "attack_result",
            description: `${a.tool || "?"} on ${a.target || "?"}${a.mitreId ? ` (${a.mitreId})` : ""}`,
            timestamp: a.timestamp,
            status: st,
          });
        }
      }

      if (creds.length > prevCredLen) {
        const newCreds = creds.slice(prevCredLen);
        prevCredLen = creds.length;
        for (const c of newCreds) {
          useEngagementStore.getState().appendFeedEvent({
            type: "credential_found",
            description: `${c.username}${c.domain ? `@${c.domain}` : ""} [${(c as any).type || (c as any).source || "unknown"}]`,
            timestamp: c.foundAt || (c as any).discovered_at || new Date().toISOString(),
          });
        }
      }

      if (rnds.length > prevRoundLen) {
        const latest = rnds[rnds.length - 1];
        prevRoundLen = rnds.length;
        if (latest) {
          useEngagementStore.getState().appendFeedEvent({
            type: "round_complete",
            description: `Round ${latest.id} -- ${latest.successCount} success, ${latest.failureCount} fail`,
            timestamp: latest.completedAt ?? latest.startedAt,
          });
        }
      }
    });
    return unsub;
  }, []);

  useEffect(() => {
    if (feedRef.current) feedRef.current.scrollTop = feedRef.current.scrollHeight;
  }, [feedEvents]);

  // ---- Derived ----
  const phase = engagementStatus?.phase ?? "idle";
  const currentRound = engagementStatus?.currentRound ?? rounds.length;
  const maxRounds = engagementStatus?.maxRounds ?? currentRound;
  const killChain = computeKillChain(recentAttacks);
  // Use agentsSpawned from live engagement status (works during round), fallback to rounds sum (post-run)
  const totalAgents = engagementStatus?.agentsSpawned ?? rounds.reduce((sum, r) => sum + r.attackCount, 0);

  // SOAR detection rate
  const blockedCount = recentAttacks.filter((a) => (a.status as string) === "blocked").length;
  const soarRate = attackStats.total > 0 ? Math.round((blockedCount / attackStats.total) * 100) : 0;

  // Network state from graph nodes
  const nodes: GraphNode[] = graph?.nodes ?? [];

  // -----------------------------------------------------------------------
  // Render
  // -----------------------------------------------------------------------

  return (
    <div className="flex flex-col -m-6 h-[calc(100vh-48px)] overflow-hidden">
      {/* ── Stat Bar ── */}
      <div className="flex items-stretch border-b border-border bg-card/40 shrink-0">
        <StatCell label="Phase" value={phase === "idle" ? "Idle" : phase.charAt(0).toUpperCase() + phase.slice(1)} />
        <StatCell label="Round" value={`${currentRound}/${maxRounds || "?"}`} />
        <StatCell label="Agents" value={totalAgents} />
        <StatCell label="Attacks" value={attackStats.total} accent />
        <StatCell label="Success" value={attackStats.success} color="text-emerald-400" />
        <StatCell label="Blocked" value={blockedCount} color="text-red-400" />
        <div className="flex flex-col items-center justify-center px-4 py-1.5 border-r border-border/50 min-w-[80px] bg-red-500/5">
          <span className="stat-label flex items-center gap-1"><Shield className="w-2.5 h-2.5" /> SOAR</span>
          <span className={cn("text-lg font-bold tabular-nums leading-tight", soarRate > 50 ? "text-red-400" : "text-amber-400")}>
            {soarRate}%
          </span>
        </div>
        <StatCell label="Creds" value={credentials.length} color="text-amber-400" />
        <StatCell label="Rate" value={`${attackStats.successRate}%`} color={attackStats.successRate > 20 ? "text-emerald-400" : "text-zinc-500"} />
      </div>

      {/* ── Main content: Kill Chain + Network State ── */}
      <div className="flex flex-1 min-h-0 overflow-hidden">
        {/* Left column: Kill Chain + Feed */}
        <div className="flex flex-col flex-1 min-w-0 border-r border-border">
          {/* Kill Chain Progress */}
          <div className="shrink-0 border-b border-border">
            <div className="px-3 py-1.5 bg-card/30">
              <span className="stat-label">Kill Chain Progress</span>
            </div>
            <div className="px-3 py-2 space-y-1.5">
              {killChain.map((phase) => (
                <div key={phase.id} className="flex items-center gap-2">
                  <span className="text-[10px] text-muted-foreground w-[100px] truncate text-right">{phase.label}</span>
                  <div className="flex-1 h-3 bg-zinc-900 rounded-sm overflow-hidden flex">
                    {/* Success portion (green) */}
                    {phase.success > 0 && (
                      <div
                        className="h-full bg-emerald-600 transition-all duration-500"
                        style={{ width: `${phase.total > 0 ? (phase.success / phase.total) * 100 : 0}%` }}
                      />
                    )}
                    {/* Blocked portion (red) */}
                    {phase.blocked > 0 && (
                      <div
                        className="h-full bg-red-700 transition-all duration-500"
                        style={{ width: `${phase.total > 0 ? (phase.blocked / phase.total) * 100 : 0}%` }}
                      />
                    )}
                    {/* Failed portion (dark) */}
                    {phase.failed > 0 && (
                      <div
                        className="h-full bg-zinc-700 transition-all duration-500"
                        style={{ width: `${phase.total > 0 ? (phase.failed / phase.total) * 100 : 0}%` }}
                      />
                    )}
                  </div>
                  <span className="text-[10px] tabular-nums text-muted-foreground w-[36px]">
                    {phase.total > 0 ? `${phase.pct}%` : "--"}
                  </span>
                  <span className="text-[9px] tabular-nums text-zinc-600 w-[30px]">
                    {phase.total > 0 ? phase.total : ""}
                  </span>
                </div>
              ))}
              <div className="flex items-center gap-3 pt-1 text-[9px] text-zinc-600">
                <span className="flex items-center gap-1"><span className="w-2 h-2 bg-emerald-600 inline-block" /> Success</span>
                <span className="flex items-center gap-1"><span className="w-2 h-2 bg-red-700 inline-block" /> SOAR Blocked</span>
                <span className="flex items-center gap-1"><span className="w-2 h-2 bg-zinc-700 inline-block" /> Failed</span>
              </div>
            </div>
          </div>

          {/* Live Feed */}
          <div className="flex-1 flex flex-col min-h-0">
            <div className="flex items-center justify-between px-3 py-1.5 border-b border-border/50 bg-card/30 shrink-0">
              <span className="stat-label">Live Attack Feed</span>
              <span className="text-[10px] text-zinc-600 tabular-nums">{feedEvents.length}</span>
            </div>
            <div ref={feedRef} className="flex-1 overflow-y-auto scrollbar-thin text-[11px]">
              {feedEvents.length === 0 ? (
                <div className="flex items-center justify-center h-full text-zinc-600 text-[11px]">
                  Waiting for events...
                </div>
              ) : (
                <div>
                  {feedEvents.map((evt) => {
                    const style = eventStyles[evt.type] ?? eventStyles.default;
                    // Color the entire row by outcome
                    const rowBg = evt.status === "success" ? "bg-emerald-950/20"
                      : evt.status === "blocked" ? "bg-red-950/30"
                      : evt.status === "failed" || evt.status === "failure" ? "bg-zinc-900/30"
                      : "";
                    return (
                      <div key={evt.id} className={cn("flex items-start gap-2 px-3 py-1 border-b border-border/20", rowBg)}>
                        <span className="text-zinc-600 tabular-nums shrink-0 text-[10px]">
                          {new Date(evt.timestamp).toLocaleTimeString("en-US", { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" })}
                        </span>
                        {evt.status && (
                          <span className={cn("shrink-0 px-1 text-[9px] tracking-wider font-semibold",
                            evt.status === "success" ? "text-emerald-400"
                            : evt.status === "blocked" ? "text-red-400"
                            : evt.status === "failed" || evt.status === "failure" ? "text-zinc-500"
                            : evt.status === "pending" ? "text-amber-500"
                            : evt.status === "skipped" ? "text-zinc-600"
                            : "text-zinc-400"
                          )}>
                            [{evt.status.toUpperCase()}]
                          </span>
                        )}
                        {!evt.status && (
                          <span className={cn("shrink-0 px-1 text-[9px] tracking-wider", style.bg, style.text)}>
                            {style.label}
                          </span>
                        )}
                        <span className="text-zinc-300 break-all">{evt.description}</span>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>
        </div>

        {/* Right column: Network State + Credential Summary */}
        <div className="w-[320px] flex flex-col shrink-0">
          {/* Network State */}
          <div className="flex-1 flex flex-col border-b border-border min-h-0">
            <div className="flex items-center justify-between px-3 py-1.5 bg-card/30 border-b border-border/50 shrink-0">
              <span className="stat-label">Network State</span>
              <Link to="/graph" className="flex items-center gap-1 text-[10px] text-zinc-500 hover:text-zinc-300">
                Graph <ExternalLink className="w-2.5 h-2.5" />
              </Link>
            </div>
            <div className="flex-1 overflow-y-auto px-3 py-2 space-y-1">
              {nodes.length === 0 ? (
                <div className="text-[11px] text-zinc-600 py-4 text-center">No hosts discovered</div>
              ) : (
                nodes.map((node) => {
                  const accessColor = node.accessLevel === "system" ? "text-red-400"
                    : node.accessLevel === "admin" ? "text-amber-400"
                    : node.accessLevel === "user" ? "text-blue-400"
                    : "text-zinc-600";
                  const accessBg = node.accessLevel === "system" ? "bg-red-500/10 border-red-500/20"
                    : node.accessLevel === "admin" ? "bg-amber-500/10 border-amber-500/20"
                    : node.accessLevel === "user" ? "bg-blue-500/10 border-blue-500/20"
                    : "bg-zinc-800/50 border-zinc-700/30";
                  return (
                    <div key={node.id} className={cn("flex items-center gap-2 px-2 py-1.5 border rounded-sm", accessBg)}>
                      <Skull className={cn("w-3 h-3 shrink-0", accessColor)} />
                      <div className="flex-1 min-w-0">
                        <div className="text-[11px] font-semibold text-foreground truncate">{node.label || node.ip || node.id}</div>
                        <div className="text-[10px] text-muted-foreground font-mono">{node.ip}</div>
                      </div>
                      <span className={cn("text-[9px] font-semibold uppercase tracking-wider", accessColor)}>
                        {node.accessLevel || "none"}
                      </span>
                    </div>
                  );
                })
              )}
            </div>
          </div>

          {/* Credential Summary */}
          <div className="shrink-0 border-b border-border">
            <div className="px-3 py-1.5 bg-card/30 border-b border-border/50">
              <span className="stat-label flex items-center gap-1"><Lock className="w-2.5 h-2.5" /> Credentials</span>
            </div>
            <div className="px-3 py-2">
              {credentials.length === 0 ? (
                <div className="text-[11px] text-zinc-600">No credentials harvested</div>
              ) : (
                <div className="space-y-1">
                  {credentials.slice(0, 8).map((c) => (
                    <div key={c.id} className="flex items-center gap-2 text-[11px]">
                      <span className="text-emerald-400 font-semibold truncate">{c.username}</span>
                      {c.domain && <span className="text-zinc-600">@{c.domain}</span>}
                      <span className="ml-auto text-[9px] text-zinc-600 uppercase">{c.type || c.source}</span>
                    </div>
                  ))}
                  {credentials.length > 8 && (
                    <Link to="/credentials" className="text-[10px] text-primary hover:underline">
                      +{credentials.length - 8} more
                    </Link>
                  )}
                </div>
              )}
            </div>
          </div>

          {/* SOAR Detection Summary */}
          <div className="shrink-0">
            <div className="px-3 py-1.5 bg-card/30 border-b border-border/50">
              <span className="stat-label flex items-center gap-1"><Shield className="w-2.5 h-2.5" /> SOAR Detection</span>
            </div>
            <div className="px-3 py-2 space-y-2">
              {/* Detection bar */}
              <div className="flex items-center gap-2">
                <span className="text-[10px] text-muted-foreground w-[60px]">Detection</span>
                <div className="flex-1 h-4 bg-zinc-900 rounded-sm overflow-hidden flex">
                  <div className="h-full bg-red-600 transition-all" style={{ width: `${soarRate}%` }} />
                  <div className="h-full bg-emerald-600 transition-all" style={{ width: `${attackStats.successRate}%` }} />
                </div>
              </div>
              <div className="flex items-center gap-3 text-[9px] text-muted-foreground">
                <span><strong className="text-red-400">{soarRate}%</strong> blocked by SOAR</span>
                <span><strong className="text-emerald-400">{attackStats.successRate}%</strong> attacker success</span>
              </div>
              <div className="grid grid-cols-3 gap-2 pt-1">
                <MiniStat label="Blocked" value={blockedCount} color="text-red-400" />
                <MiniStat label="Success" value={attackStats.success} color="text-emerald-400" />
                <MiniStat label="Failed" value={attackStats.failure} color="text-zinc-500" />
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

// -----------------------------------------------------------------------
// Helper components
// -----------------------------------------------------------------------

function StatCell({ label, value, color, accent }: { label: string; value: string | number; color?: string; accent?: boolean }) {
  return (
    <div className={cn("flex flex-col items-center justify-center px-3 py-1.5 border-r border-border/50 min-w-[65px]", accent && "bg-primary/5")}>
      <span className="stat-label">{label}</span>
      <span className={cn("text-base font-bold tabular-nums leading-tight", color || "text-foreground")}>{value}</span>
    </div>
  );
}

function MiniStat({ label, value, color }: { label: string; value: number; color: string }) {
  return (
    <div className="text-center">
      <div className={cn("text-sm font-bold tabular-nums", color)}>{value}</div>
      <div className="text-[9px] text-zinc-600 uppercase">{label}</div>
    </div>
  );
}
