import { useMemo, useState } from 'react';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { KQL_DOC, KqlError, runKql, type KqlResult } from '../kql/engine';
import { NOW, tableSchemas, WORLD } from '../engine/sim';
import { AlertTable, Badge, Btn, Card, DataTable, JsonView, Tabs, fmt } from '../ui';
import { useSession } from '../store';

export interface Hunt { name: string; tactic: string; technique: string; desc: string; q: string }
export const HUNTS: Hunt[] = [
  { name: 'Password spray (many targets per source IP)', tactic: 'Credential Access', technique: 'T1110.003', desc: 'One source failing against many accounts is the spray signature, not many failures against one account.', q: 'SigninLogs\n| where ResultType == "50126"\n| summarize Attempts = count(), Targets = dcount(UserPrincipalName), Apps = make_set(AppDisplayName) by IPAddress, Location\n| where Targets >= 5\n| order by Attempts desc' },
  { name: 'MFA fatigue then success', tactic: 'Credential Access', technique: 'T1621', desc: 'Repeated MFA denials from one IP followed by a success for the same user.', q: 'SigninLogs\n| where ResultType in ("500121", "0")\n| summarize Denied = countif(ResultType == "500121"), Success = countif(ResultType == "0") by UserPrincipalName, IPAddress, Location\n| where Denied >= 5 and Success >= 1' },
  { name: 'Suspicious inbox rules (external forward / delete)', tactic: 'Collection', technique: 'T1114.003', desc: 'New-InboxRule with forwarding or deletion actions.', q: 'OfficeActivity\n| where Operation == "New-InboxRule"\n| extend ForwardTo = tostring(parse_json(Parameters).ForwardTo)\n| where isnotempty(ForwardTo)\n| project TimeGenerated, UserId, ClientIP, ForwardTo' },
  { name: 'Encoded / hidden PowerShell', tactic: 'Execution', technique: 'T1059.001', desc: 'Encoded commands are common in malware AND in admin tooling — check the parent process and account.', q: 'DeviceProcessEvents\n| where FileName =~ "powershell.exe"\n| where ProcessCommandLine contains "-enc" or ProcessCommandLine contains "-w hidden"\n| project TimeGenerated, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine' },
  { name: 'Scheduled task creation (4698)', tactic: 'Persistence', technique: 'T1053.005', desc: 'Windows Security 4698 events.', q: 'SecurityEvent\n| where EventID == 4698\n| project TimeGenerated, Computer, Account, Activity' },
  { name: 'LSASS access / dump tooling', tactic: 'Credential Access', technique: 'T1003.001', desc: 'comsvcs.dll MiniDump and handle requests to lsass.', q: 'DeviceProcessEvents\n| where ProcessCommandLine has "comsvcs.dll" and ProcessCommandLine has "MiniDump"\n| project TimeGenerated, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine' },
  { name: 'Service account logon from non-baseline source', tactic: 'Lateral Movement', technique: 'T1021.002', desc: 'svc-backup normally authenticates only from 10.10.0.40.', q: 'SecurityEvent\n| where EventID == 4624 and LogonType == 3 and Account has "svc-backup"\n| where IpAddress != "10.10.0.40"\n| project TimeGenerated, Computer, Account, IpAddress' },
  { name: 'Remote service installation (7045)', tactic: 'Execution', technique: 'T1569.002', desc: 'PsExec-style service creation.', q: 'SecurityEvent\n| where EventID == 7045\n| project TimeGenerated, Computer, Account, Activity, IpAddress' },
  { name: 'DNS beaconing (high-frequency single domain)', tactic: 'Command and Control', technique: 'T1071.004', desc: 'Regular queries to one rare domain from a single host.', q: 'DnsEvents\n| summarize Queries = count(), First = min(TimeGenerated), Last = max(TimeGenerated), Txt = countif(QueryType == "TXT") by Computer, Name\n| where Queries > 30\n| order by Queries desc' },
  { name: 'Archive tools run outside backup paths', tactic: 'Collection', technique: 'T1560.001', desc: 'Compare against the nightly backup baseline before alerting.', q: 'DeviceProcessEvents\n| where FileName =~ "7z.exe"\n| project TimeGenerated, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine' },
  { name: 'Large outbound transfers', tactic: 'Exfiltration', technique: 'T1041', desc: 'Outbound bytes > 100 MB.', q: 'DeviceNetworkEvents\n| where BytesSent > 100000000\n| project TimeGenerated, DeviceName, RemoteUrl, RemoteIP, MB = round(BytesSent / 1048576, 1), InitiatingProcessFileName' },
  { name: 'IOC match: attacker IPs across all tables', tactic: 'Multiple', technique: 'N/A', desc: 'Pivot on the known-bad IP across authentication and cloud activity.', q: 'union SigninLogs, OfficeActivity, AzureActivity\n| where IPAddress == "203.0.113.77" or ClientIP == "203.0.113.77" or CallerIpAddress == "203.0.113.77"\n| project TimeGenerated, UserPrincipalName, UserId, Caller, Operation, OperationName, AppDisplayName' },
];

const truthById = new Map<string, boolean>();
Object.values(WORLD.tables).forEach((rows) => rows.forEach((r) => truthById.set(r._id, r._truth)));

export function idsOf(res: KqlResult): string[] { return res.rows.flatMap((r) => (r._ids ? r._ids : r._id ? [r._id] : [])); }

export function KqlEditor({ initial, storeKey = true, onResult }: { initial?: string; storeKey?: boolean; onResult?: (r: KqlResult, q: string) => void }) {
  const { s, set } = useSession();
  const [q, setQ] = useState(initial ?? s.kql);
  const [res, setRes] = useState<KqlResult | null>(null);
  const [err, setErr] = useState('');
  const [view, setView] = useState('Results');
  const [showDoc, setShowDoc] = useState(false);
  const schemas = useMemo(() => tableSchemas(WORLD.tables), []);
  const run = () => {
    try {
      const r = runKql(q, WORLD.tables, NOW);
      setRes(r); setErr('');
      onResult?.(r, q);
      set((c) => ({ queries: [...c.queries, { q, at: Date.now(), rows: r.rows.length }].slice(-50), ...(storeKey ? { kql: q } : {}) }));
    } catch (e: any) { setRes(null); setErr(e instanceof KqlError ? e.message : 'Internal error: ' + e.message); }
  };
  const cols = res ? res.columns.filter((c) => !c.startsWith('_')) : [];
  const chart = res && cols.length >= 2 && res.rows.length > 0 && res.rows.length <= 60 && typeof res.rows[0][cols[cols.length - 1]] === 'number';
  const evidenceIds = res ? idsOf(res) : [];
  return (
    <div className="grid lg:grid-cols-[230px_1fr] gap-4">
      <Card title="Tables" className="max-h-[520px] overflow-auto">
        {Object.entries(schemas).map(([t, c]) => (
          <details key={t} className="mb-1"><summary className="cursor-pointer text-xs text-blue-300 mono" onDoubleClick={() => setQ(`${t}\n| take 10`)}>{t} <span className="text-slate-500">({WORLD.tables[t].length})</span></summary>
            <div className="pl-3 text-[11px] mono text-slate-400">{c.map((x) => <div key={x}>{x}</div>)}</div></details>))}
        <p className="text-[10px] text-slate-500 mt-2">Double-click a table name to load it into the editor.</p>
      </Card>
      <div className="space-y-3">
        <textarea value={q} onChange={(e) => setQ(e.target.value)} onKeyDown={(e) => { if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); run(); } }} spellCheck={false}
          className="w-full h-48 bg-[#0b0f17] border border-[#222b3f] rounded p-3 mono text-sm text-sky-200 outline-none focus:border-blue-500" />
        <div className="flex items-center gap-2"><Btn kind="primary" onClick={run}>▶ Run (Ctrl+Enter)</Btn><Btn onClick={() => setShowDoc(!showDoc)}>Supported KQL</Btn>
          {res && <span className="text-xs text-slate-400">{res.stats.returned} rows · {res.stats.scanned.toLocaleString()} scanned · {res.stats.ms} ms · time range relative to {fmt(NOW)}</span>}</div>
        {showDoc && <pre className="text-[11px] text-slate-300 bg-[#0b0f17] border border-[#222b3f] rounded p-3 whitespace-pre-wrap">{KQL_DOC}</pre>}
        {err && <div className="text-sm text-red-300 bg-red-500/10 border border-red-500/40 rounded p-3 mono">{err}</div>}
        {res && (
          <div>
            <Tabs tabs={chart ? ['Results', 'Chart', 'JSON'] : ['Results', 'JSON']} value={view} onChange={setView} />
            {view === 'Results' && <DataTable columns={cols} rows={res.rows} />}
            {view === 'JSON' && <JsonView data={res.rows.slice(0, 100).map((r) => Object.fromEntries(Object.entries(r).filter(([k]) => !k.startsWith('_'))))} />}
            {view === 'Chart' && chart && <div className="h-72"><ResponsiveContainer><BarChart data={res.rows.map((r) => ({ k: String(r[cols[0]]).slice(0, 18), v: r[cols[cols.length - 1]] }))}><CartesianGrid stroke="#222b3f" /><XAxis dataKey="k" stroke="#64748b" fontSize={10} /><YAxis stroke="#64748b" fontSize={11} /><Tooltip contentStyle={{ background: '#121826', border: '1px solid #2a3550' }} /><Bar dataKey="v" fill="#3b82f6" /></BarChart></ResponsiveContainer></div>}
            {evidenceIds.length > 0 && <div className="mt-2"><Btn onClick={() => set((c) => ({ evidence: [...new Set([...c.evidence, ...evidenceIds])] }))}>＋ Add {evidenceIds.length} record(s) to case evidence</Btn></div>}
          </div>
        )}
      </div>
    </div>
  );
}

export function Sentinel() {
  const { s, set } = useSession();
  const [tab, setTab] = useState('Overview');
  const [loaded, setLoaded] = useState<string | undefined>();
  const [rule, setRule] = useState<Record<string, { rows: number; tp: number; fp: number } | string>>({});
  const sentinelAlerts = WORLD.alerts.filter((a) => a.platform === 'Sentinel');
  const testRule = (h: Hunt) => {
    try {
      const r = runKql(h.q, WORLD.tables, NOW);
      const ids = idsOf(r);
      const tp = ids.filter((i) => truthById.get(i)).length;
      setRule((x) => ({ ...x, [h.name]: { rows: r.rows.length, tp, fp: ids.length - tp } }));
    } catch (e: any) { setRule((x) => ({ ...x, [h.name]: e.message })); }
  };
  return (
    <div>
      <div className="flex items-center gap-3 mb-3"><div className="w-8 h-8 rounded bg-blue-600 grid place-items-center font-bold">S</div><h2 className="text-lg font-semibold">Microsoft Sentinel <span className="text-xs text-slate-500">— simulator (not the real product)</span></h2></div>
      <Tabs tabs={['Overview', 'Incidents', 'Logs', 'Hunting', 'Analytics rules', 'Watchlists', 'Entity pages', 'Automation']} value={tab} onChange={setTab} />
      {tab === 'Overview' && <div className="space-y-4"><div className="grid grid-cols-3 gap-3">{['High', 'Medium', 'Low'].map((sv) => <Card key={sv}><div className="text-xs text-slate-400">{sv} severity alerts</div><div className="text-3xl font-semibold">{sentinelAlerts.filter((a) => a.severity === sv).length}</div></Card>)}</div><Card title="Recent Sentinel alerts"><AlertTable alerts={[...sentinelAlerts].reverse()} /></Card></div>}
      {tab === 'Incidents' && <Card title="Incidents">{WORLD.incidents.map((i) => <div key={i.id} className="flex items-center gap-3 py-2 border-b border-[#1c2438] text-sm"><span className="mono">{i.id}</span><Badge sev={i.severity} /><span className="flex-1">{i.title}</span><span className="text-xs text-slate-400">{s.closed[i.id] ?? i.status}</span><Btn onClick={() => set({ page: 'incidents' })}>Investigate</Btn></div>)}</Card>}
      {tab === 'Logs' && <KqlEditor key={loaded} initial={loaded} />}
      {tab === 'Hunting' && <div className="space-y-2">{HUNTS.map((h) => <Card key={h.name}><div className="flex items-start gap-3"><div className="flex-1"><div className="font-medium text-sm">{h.name}</div><div className="text-xs text-slate-400 mt-1">{h.desc}</div><div className="text-[11px] mt-1 text-blue-300">{h.tactic} · {h.technique}</div></div><Btn onClick={() => { setLoaded(h.q); setTab('Logs'); }}>Open in Logs</Btn></div></Card>)}</div>}
      {tab === 'Analytics rules' && <div className="space-y-2"><p className="text-xs text-slate-400">Each rule is a scheduled KQL query. “Test” runs it over the 24-hour dataset and reports how many returned records belong to the real attack (hidden ground truth) versus benign activity — a live precision check.</p>
        {HUNTS.map((h) => { const r = rule[h.name]; return <Card key={h.name}><div className="flex items-center gap-3"><div className="flex-1"><div className="text-sm font-medium">{h.name}</div><div className="text-[11px] text-slate-500">Scheduled every 15 min · lookback 24h · {h.technique}</div></div>
          {typeof r === 'object' && <span className="text-xs mono text-slate-300">{r.rows} results · <span className="text-emerald-400">{r.tp} attack</span> · <span className="text-amber-400">{r.fp} benign</span></span>}{typeof r === 'string' && <span className="text-xs text-red-300">{r}</span>}
          <Btn onClick={() => testRule(h)}>Test</Btn></div></Card>; })}</div>}
      {tab === 'Watchlists' && <Card title="Watchlist: ThreatIntel-IOCs (simulated TI feed)"><DataTable columns={['type', 'value', 'note', 'confidence']} rows={WORLD.iocs.filter((i) => i.malicious)} /></Card>}
      {tab === 'Entity pages' && <EntityPage />}
      {tab === 'Automation' && <Card title="Automation rules (simulated)"><ul className="text-sm space-y-2">{[['When incident created with severity High', 'Assign to Tier-2 · Add tag "triage-required"'], ['When alert name contains "Risky sign-in"', 'Run playbook: Revoke-Sessions (see Cortex XSOAR page)'], ['When entity IP in watchlist ThreatIntel-IOCs', 'Increase severity · Add comment']].map(([a, b]) => <li key={a} className="border border-[#222b3f] rounded p-3"><div className="text-slate-200">{a}</div><div className="text-xs text-slate-400">→ {b}</div></li>)}</ul></Card>}
    </div>
  );
}

function EntityPage() {
  const [ent, setEnt] = useState('j.moreau@contoso-lab.example');
  const hits = useMemo(() => {
    const out: any[] = [];
    const needle = ent.toLowerCase();
    for (const [t, rows] of Object.entries(WORLD.tables)) for (const r of rows) {
      if (t === 'ThreatIntelligenceIndicator') continue;
      if (Object.entries(r).some(([k, v]) => !k.startsWith('_') && typeof v === 'string' && v.toLowerCase().includes(needle))) out.push({ Time: r.TimeGenerated, Table: t, Summary: r.Operation ?? r.Activity ?? r.AlertName ?? r.ProcessCommandLine ?? r.Name ?? r.ResultDescription ?? r.RemoteUrl ?? r.Subject ?? '', Source: r.IPAddress ?? r.ClientIP ?? r.Computer ?? r.DeviceName ?? '' });
    }
    return out.sort((a, b) => a.Time.localeCompare(b.Time));
  }, [ent]);
  return <Card title="Entity investigation (user / host / IP)" right={<input value={ent} onChange={(e) => setEnt(e.target.value)} className="bg-[#0b0f17] border border-[#222b3f] rounded px-2 py-1 text-xs w-72 mono" />}>
    <p className="text-xs text-slate-400 mb-2">Searches every table for the entity and builds a timeline. Try a host (WS-FIN-07), an IP (203.0.113.77) or a domain.</p><DataTable columns={['Time', 'Table', 'Source', 'Summary']} rows={hits} pageSize={15} /></Card>;
}
