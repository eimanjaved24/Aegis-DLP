import { useState } from 'react';
import { checkDomain, checkIpOrCidr, checkProcess, networkConflicts, networkNotices } from '../lib/networkConfig';

function ListInput({ id, label, values, onChange, check, hint, placeholder }) {
  const [input, setInput] = useState('');
  const [error, setError] = useState(null);

  function add() {
    if (!input.trim()) return;
    const next = [...values];
    for (const raw of input.split(/[\s,]+/).filter(Boolean)) {
      const v = check(raw);
      if (!v) {
        setError(`"${raw}" is not valid. ${hint}`);
        return;
      }
      if (!next.includes(v)) next.push(v);
    }
    setError(null);
    onChange(next);
    setInput('');
  }

  return (
    <div>
      <label className="mb-1 block text-xs font-medium text-slate-700" htmlFor={id}>{label}</label>
      <div className="flex flex-wrap items-center gap-1.5 rounded-md border border-slate-300 px-2 py-1.5">
        {values.map((v) => (
          <span key={v} className="inline-flex items-center gap-1 rounded-full bg-slate-100 px-2 py-0.5 font-mono text-xs text-slate-700">
            {v}
            <button type="button" onClick={() => onChange(values.filter((x) => x !== v))} className="text-slate-400 hover:text-slate-700" aria-label={`Remove ${v}`}>
              ×
            </button>
          </span>
        ))}
        <input
          id={id}
          value={input}
          onChange={(e) => {
            setInput(e.target.value);
            setError(null);
          }}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ',') {
              e.preventDefault();
              add();
            }
          }}
          onBlur={add}
          placeholder={values.length === 0 ? placeholder : 'Add another...'}
          className="min-w-[10rem] flex-1 border-none px-1 py-0.5 text-sm outline-none"
        />
      </div>
      {error && <p className="mt-1 text-xs text-red-600">{error}</p>}
    </div>
  );
}

function Check({ checked, onChange, label, hint }) {
  return (
    <label className="flex items-start gap-2 text-xs text-slate-700">
      <input type="checkbox" className="mt-0.5" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span>
        {label}
        {hint && <span className="block text-slate-400">{hint}</span>}
      </span>
    </label>
  );
}

function Num({ id, label, value, onChange, min, max, hint }) {
  return (
    <div>
      <label className="mb-1 block text-xs font-medium text-slate-700" htmlFor={id}>{label}</label>
      <input id={id} type="number" min={min} max={max} step="1" value={value} onChange={(e) => onChange(e.target.value)}
        className="w-28 rounded-md border border-slate-300 px-2 py-1.5 text-sm" />
      {hint && <span className="mt-1 block text-xs text-slate-400">{hint}</span>}
    </div>
  );
}

// Network monitoring (monitor_network). Alerting only.
export default function NetworkSecuritySettings({ state, onChange }) {
  const set = (patch) => onChange({ ...state, ...patch });
  const conflicts = networkConflicts(state);
  const notices = networkNotices(state);
  const ipHint = 'Use an IPv4 / IPv6 address or CIDR such as 203.0.113.0/24.';
  const domainHint = 'Use a host name such as example.com (subdomains are included) -- no scheme, path or port.';
  const processHint = 'Use a file name such as powershell.exe, not a path.';

  return (
    <div className="space-y-4 rounded-md border border-slate-200 p-3" data-testid="network-security-settings">
      <div className="space-y-1 text-xs text-slate-600">
        <p className="text-sm font-medium text-slate-700">Network monitoring</p>
        <p>
          Records which process (and Windows account) connected to which address and port (TCP and UDP), connection state changes, DNS
          lookups and -- for TCP -- how many bytes each connection moved, and raises explainable alerts. Metadata only: no packets,
          payloads, URLs or HTTPS contents are collected; the application protocol is inferred from the port, never read from traffic.
        </p>
        <p className="text-amber-700" data-testid="network-alert-only">
          Monitoring and alerting only -- this policy never blocks a connection or changes the firewall.
        </p>
      </div>

      <div className="grid gap-3 border-t border-slate-200 pt-3 sm:grid-cols-3">
        <div className="space-y-1">
          <p className="text-xs font-medium text-slate-700">Collect</p>
          <Check checked={state.tcp} onChange={(v) => set({ tcp: v })} label="TCP connections" />
          <Check checked={state.udp} onChange={(v) => set({ udp: v })} label="UDP endpoints" hint="Local endpoint and owner only; Windows keeps no UDP peer." />
          <Check checked={state.includeListeners} onChange={(v) => set({ includeListeners: v })} label="Listening ports" />
          <Check checked={state.includeLoopback} onChange={(v) => set({ includeLoopback: v })} label="Loopback traffic" />
        </div>
        <div className="space-y-1">
          <p className="text-xs font-medium text-slate-700">Sources</p>
          <Check checked={state.etwConnections} onChange={(v) => set({ etwConnections: v })} label="Connection events (ETW)"
            hint="Exact open / close times between polls." />
          <Check checked={state.dnsMonitoring} onChange={(v) => set({ dnsMonitoring: v })} label="DNS lookups (ETW)"
            hint="Windows resolver only; not DNS-over-HTTPS inside a browser." />
          <Check checked={state.threatIntel} onChange={(v) => set({ threatIntel: v })} label="Threat-intelligence matching" />
          <Check checked={state.flowStatistics} onChange={(v) => set({ flowStatistics: v })} label="Traffic volume (TCP byte counts)"
            hint="Windows TCP statistics per connection, counted from when the agent first sees it. UDP has no counters." />
        </div>
        <div className="space-y-1">
          <p className="text-xs font-medium text-slate-700">Privacy</p>
          <Check checked={state.processPaths} onChange={(v) => set({ processPaths: v })} label="Store full process paths"
            hint="Off: process name only. Command lines are never collected." />
        </div>
      </div>

      <div className="space-y-3 border-t border-slate-200 pt-3">
        <p className="text-sm font-medium text-slate-700">Destinations (the most specific allow / block entry wins)</p>
        <div className="grid gap-3 sm:grid-cols-2">
          <ListInput id="net-blocked-ips" label="Blocked IPs / CIDRs (alert)" values={state.blockedIps} onChange={(v) => set({ blockedIps: v })}
            check={checkIpOrCidr} hint={ipHint} placeholder="203.0.113.0/24, then Enter" />
          <ListInput id="net-allowed-ips" label="Allowed IPs / CIDRs (no destination alerts)" values={state.allowedIps} onChange={(v) => set({ allowedIps: v })}
            check={checkIpOrCidr} hint={ipHint} placeholder="10.0.0.0/8, then Enter" />
          <ListInput id="net-blocked-domains" label="Blocked domains (alert)" values={state.blockedDomains} onChange={(v) => set({ blockedDomains: v })}
            check={checkDomain} hint={domainHint} placeholder="example.com, then Enter" />
          <ListInput id="net-allowed-domains" label="Allowed domains" values={state.allowedDomains} onChange={(v) => set({ allowedDomains: v })}
            check={checkDomain} hint={domainHint} placeholder="corp.example, then Enter" />
        </div>
        <p className="text-xs text-slate-400">
          A domain rule matches a connection only when this agent saw the DNS answer that returned its address; shared hosting / CDN
          addresses can belong to many domains.
        </p>
      </div>

      <div className="grid gap-3 border-t border-slate-200 pt-3 sm:grid-cols-2">
        <ListInput id="net-sensitive-processes" label="Sensitive processes (alert on public connections)" values={state.sensitiveProcesses}
          onChange={(v) => set({ sensitiveProcesses: v })} check={checkProcess} hint={processHint} placeholder="powershell.exe, then Enter" />
        <ListInput id="net-excluded-processes" label="Excluded processes (never collected)" values={state.excludedProcesses}
          onChange={(v) => set({ excludedProcesses: v })} check={checkProcess} hint={processHint} placeholder="backup.exe, then Enter" />
        <div>
          <label className="mb-1 block text-xs font-medium text-slate-700" htmlFor="net-suspicious-ports">Suspicious remote ports</label>
          <input id="net-suspicious-ports" value={state.suspiciousPorts} onChange={(e) => set({ suspiciousPorts: e.target.value })}
            className="w-full rounded-md border border-slate-300 px-2 py-1.5 font-mono text-sm" />
          <span className="mt-1 block text-xs text-slate-400">Outbound TCP to a public address on these ports alerts. Comma-separated.</span>
        </div>
      </div>

      <div className="flex flex-wrap gap-4 border-t border-slate-200 pt-3">
        <Num id="net-poll" label="Poll every (seconds)" value={state.pollIntervalSeconds} onChange={(v) => set({ pollIntervalSeconds: v })} min={5} max={300} />
        <Num id="net-rate" label="New connections / min / process" value={state.maxNewConnectionsPerMinute}
          onChange={(v) => set({ maxNewConnectionsPerMinute: v })} min={10} max={100000} />
        <Num id="net-failures" label="Failed attempts in 5 min" value={state.failedAttemptsThreshold}
          onChange={(v) => set({ failedAttemptsThreshold: v })} min={2} max={1000} />
        <Num id="net-limit" label="Events / min (cap)" value={state.eventRateLimitPerMinute} onChange={(v) => set({ eventRateLimitPerMinute: v })}
          min={60} max={100000} hint="Excess non-alert events are counted as dropped." />
        <Num id="net-risk" label="Alert at risk >=" value={state.alertMinRisk} onChange={(v) => set({ alertMinRisk: v })} min={0} max={100}
          hint="0-100 heuristic, not a probability of compromise." />
        <Num id="net-retention" label="Keep events (days)" value={state.retentionDays} onChange={(v) => set({ retentionDays: v })} min={1} max={365} />
      </div>

      {state.flowStatistics && (
        <div className="space-y-2 border-t border-slate-200 pt-3" data-testid="network-volume-settings">
          <p className="text-sm font-medium text-slate-700">Traffic volume rules (public destinations only)</p>
          <div className="flex flex-wrap gap-4">
            <Num id="net-large-upload" label="Large upload, one connection (MB)" value={state.largeUploadMb} onChange={(v) => set({ largeUploadMb: v })}
              min={1} max={102400} />
            <Num id="net-sensitive-upload" label="Sensitive process upload (MB)" value={state.sensitiveUploadMb}
              onChange={(v) => set({ sensitiveUploadMb: v })} min={1} max={102400} hint="Processes in the sensitive list; high severity." />
            <Num id="net-process-volume" label="Upload per process per hour (MB)" value={state.processUploadMbPerHour}
              onChange={(v) => set({ processUploadMbPerHour: v })} min={1} max={1048576} />
            <Num id="net-repeated-volume" label="Large uploads to one destination in 1 h" value={state.repeatedHighVolumeCount}
              onChange={(v) => set({ repeatedHighVolumeCount: v })} min={2} max={100} />
            <Num id="net-large-download" label="Large download (MB)" value={state.largeDownloadMb} onChange={(v) => set({ largeDownloadMb: v })}
              min={1} max={1048576} hint="Informational only; never alerts by itself." />
            <Num id="net-flow-interval" label="Volume report every (seconds)" value={state.flowReportIntervalSeconds}
              onChange={(v) => set({ flowReportIntervalSeconds: v })} min={60} max={3600} />
            <Num id="net-flow-max" label="Connections measured at once" value={state.flowMaxConnections}
              onChange={(v) => set({ flowMaxConnections: v })} min={16} max={4096} hint="Above this, new connections are reported as not collected." />
          </div>
        </div>
      )}

      {(conflicts.length > 0 || notices.length > 0) && (
        <div className="space-y-1 border-t border-slate-200 pt-3 text-xs" data-testid="network-policy-summary">
          {conflicts.map((c) => <p key={c} className="text-red-600">Conflict: {c}</p>)}
          {notices.map((w) => <p key={w} className="text-slate-500">Note: {w}</p>)}
        </div>
      )}
    </div>
  );
}
