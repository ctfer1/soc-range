import { useState } from 'react';
import { buildProcessTree, WORLD, type Platform as P, type TreeNode } from '../engine/sim';
import { AlertTable, Btn, Card, DataTable, JsonView, PLAT_COLOR, PLAT_NAME, Tabs, fmt } from '../ui';
import { KqlEditor } from './Sentinel';
import { useSession } from '../store';

const ACTIONS: Record<string, { id: string; label: string; target: 'host' | 'user' | 'ioc' }[]> = {
  CortexXDR: [{ id: 'isolate', label: 'Isolate endpoint', target: 'host' }, { id: 'quarantine', label: 'Quarantine file (SHA256)', target: 'ioc' }, { id: 'killproc', label: 'Terminate process tree', target: 'host' }],
  Defender: [{ id: 'isolate', label: 'Isolate device', target: 'host' }, { id: 'disableuser', label: 'Disable user (Defender for Identity)', target: 'user' }, { id: 'blockioc', label: 'Add IoC indicator (block)', target: 'ioc' }, { id: 'investpkg', label: 'Collect investigation package', target: 'host' }],
  Falcon: [{ id: 'contain', label: 'Network contain host', target: 'host' }, { id: 'ioc', label: 'Add custom IOC (prevent)', target: 'ioc' }, { id: 'rtr', label: 'Real Time Response session', target: 'host' }],
};
const HINT: Record<string, string> = { CortexXDR: 'Query uses the shared KQL-subset engine (Cortex XQL is a different language — this is a training simplification).', Defender: 'Advanced Hunting in Defender uses KQL — this simulator supports a documented subset.', Falcon: 'Falcon Event Search uses its own syntax; here the shared KQL-subset engine is used for training.' };

function Tree({ n, depth = 0 }: { n: TreeNode; depth?: number }) {
  const [open, setOpen] = useState(true);
  const r = n.row;
  const bad = r.SignatureStatus === 'Unsigned' || /-enc|comsvcs|MiniDump|hidden/i.test(r.ProcessCommandLine);
  return (
    <div style={{ marginLeft: depth ? 18 : 0 }} className="border-l border-[#2a3550] pl-3">
      <div className={`py-1 text-xs mono cursor-pointer ${bad ? 'text-red-300' : 'text-slate-200'}`} onClick={() => setOpen(!open)}>
        {n.children.length ? (open ? '▾ ' : '▸ ') : '• '}{r.FileName} <span className="text-slate-500">pid {r.ProcessId} · {r.AccountName} · {r.TimeGenerated.slice(11, 19)}</span> {bad && <span className="ml-1 px-1 rounded bg-red-500/20 border border-red-500/40">suspicious</span>}
        <div className="text-[10px] text-slate-500 whitespace-pre-wrap break-all font-normal">{r.ProcessCommandLine}</div>
      </div>
      {open && n.children.map((c) => <Tree key={c.row._id} n={c} depth={depth + 1} />)}
    </div>
  );
}

export function ProcessTreeView({ platform }: { platform?: P }) {
  const hosts = [...new Set(WORLD.tables.DeviceProcessEvents.map((r) => r.DeviceName))].filter((h) => {
    const a = WORLD.assets.find((x) => x.name === h)!;
    return !platform ? true : platform === 'Defender' ? a.edr.mde : platform === 'CortexXDR' ? a.edr.cortex : a.edr.falcon;
  });
  const [host, setHost] = useState('WS-FIN-07');
  const tree = buildProcessTree(host);
  return <Card title="Process tree" right={<select value={host} onChange={(e) => setHost(e.target.value)} className="bg-[#0b0f17] border border-[#222b3f] rounded px-2 py-1 text-xs">{hosts.map((h) => <option key={h}>{h}</option>)}</select>}>
    <p className="text-xs text-slate-400 mb-2">Built from ProcessId / InitiatingProcessId. Hosts lacking this product's sensor are not listed — telemetry coverage differs per platform.</p>
    <div className="max-h-[480px] overflow-auto">{tree.length === 0 ? <div className="text-slate-500 text-sm">No telemetry for host.</div> : tree.map((n) => <Tree key={n.row._id} n={n} />)}</div></Card>;
}

export function Console({ platform }: { platform: 'CortexXDR' | 'Defender' | 'Falcon' }) {
  const { s, set } = useSession();
  const [tab, setTab] = useState('Alerts');
  const [log, setLog] = useState<string[]>([]);
  const [target, setTarget] = useState<Record<string, string>>({});
  const alerts = WORLD.alerts.filter((a) => a.platform === platform);
  const covered = WORLD.assets.filter((a) => (platform === 'CortexXDR' ? a.edr.cortex : platform === 'Falcon' ? a.edr.falcon : a.edr.mde));
  const [ioc, setIoc] = useState('cdn-update-sync.example');
  const hit = WORLD.iocs.find((i) => i.value.toLowerCase() === ioc.trim().toLowerCase() || i.value.toLowerCase().startsWith(ioc.trim().toLowerCase()) && ioc.length > 5);
  const exec = (a: { id: string; label: string; target: string }) => {
    const t = target[a.id] || (a.target === 'host' ? 'WS-FIN-07' : a.target === 'user' ? 'j.moreau' : 'cdn-update-sync.example');
    const key = `${a.id}:${t}`;
    set((c) => ({ contained: [...new Set([...c.contained, key])] }));
    setLog((l) => [`${fmt(Date.now())}  [${PLAT_NAME[platform]}] ${a.label} → ${t}  (SIMULATED — no real system affected)`, ...l]);
  };
  const tabs = ['Alerts', 'Endpoints', 'Process tree', platform === 'Defender' ? 'Advanced hunting' : 'Threat hunting', 'IOC analysis', 'Response actions', ...(platform === 'Defender' ? ['Identity', 'Email', 'Cloud', 'Vulnerabilities'] : [])];
  return (
    <div>
      <div className="flex items-center gap-3 mb-3"><div className="w-8 h-8 rounded grid place-items-center font-bold" style={{ background: PLAT_COLOR[platform] }}>{PLAT_NAME[platform][0]}</div><h2 className="text-lg font-semibold">{PLAT_NAME[platform]} <span className="text-xs text-slate-500">— simulator (independent training interface)</span></h2></div>
      <Tabs tabs={tabs} value={tab} onChange={setTab} />
      {tab === 'Alerts' && <AlertTable alerts={[...alerts].reverse()} />}
      {tab === 'Endpoints' && <Card title={`Endpoint inventory — ${covered.length}/${WORLD.assets.length} assets have this sensor`}><DataTable columns={['name', 'kind', 'os', 'ip', 'owner', 'criticality', 'sensor']} rows={WORLD.assets.map((a) => ({ ...a, sensor: covered.includes(a) ? 'Installed' : 'NOT INSTALLED' }))} />{!covered.find((a) => a.name === 'SRV-FILE-01') && <p className="text-xs text-amber-300 mt-2">Coverage gap: SRV-FILE-01 is invisible to this platform — activity there must be reconstructed from other consoles.</p>}</Card>}
      {tab === 'Process tree' && <ProcessTreeView platform={platform} />}
      {(tab === 'Threat hunting' || tab === 'Advanced hunting') && <div><p className="text-xs text-slate-400 mb-2">{HINT[platform]}</p><KqlEditor initial={'DeviceProcessEvents\n| where DeviceName == "WS-FIN-07"\n| project TimeGenerated, FileName, InitiatingProcessFileName, ProcessCommandLine\n| order by TimeGenerated asc'} storeKey={false} /></div>}
      {tab === 'IOC analysis' && <Card title="IOC lookup (simulated TI feed)"><input value={ioc} onChange={(e) => setIoc(e.target.value)} className="bg-[#0b0f17] border border-[#222b3f] rounded px-3 py-1.5 text-sm mono w-96" placeholder="IP, domain, hash…" />
        <div className="mt-3 text-sm">{hit ? <div><span className={hit.malicious ? 'text-red-300' : 'text-emerald-300'}>{hit.malicious ? 'MALICIOUS' : 'No malicious verdict'}</span> · confidence {hit.confidence}% <div className="text-xs text-slate-400 mt-1">{hit.note}</div></div> : <span className="text-slate-500">No match in the simulated feed (unknown ≠ benign).</span>}</div>
        {hit && <div className="mt-3"><div className="text-xs text-slate-400">Related telemetry</div><DataTable columns={['TimeGenerated', 'Table', 'Detail']} rows={Object.entries(WORLD.tables).flatMap(([t, rows]) => rows.filter((r) => t !== 'ThreatIntelligenceIndicator' && JSON.stringify(r).toLowerCase().includes(hit.value.toLowerCase())).slice(0, 40).map((r) => ({ TimeGenerated: r.TimeGenerated, Table: t, Detail: r.RemoteUrl || r.Name || r.Operation || r.ResultDescription || r.AlertName || r.IPAddress || '' })))} pageSize={8} /></div>}
      </Card>}
      {tab === 'Response actions' && platform && <div className="grid lg:grid-cols-2 gap-4"><Card title="Containment (simulated)">{ACTIONS[platform].map((a) => (
        <div key={a.id} className="flex items-center gap-2 mb-2"><span className="text-sm flex-1">{a.label}</span>
          {a.target === 'host' && <select value={target[a.id] || 'WS-FIN-07'} onChange={(e) => setTarget({ ...target, [a.id]: e.target.value })} className="bg-[#0b0f17] border border-[#222b3f] rounded px-2 py-1 text-xs">{WORLD.assets.map((h) => <option key={h.name}>{h.name}</option>)}</select>}
          {a.target === 'user' && <select value={target[a.id] || 'j.moreau'} onChange={(e) => setTarget({ ...target, [a.id]: e.target.value })} className="bg-[#0b0f17] border border-[#222b3f] rounded px-2 py-1 text-xs">{WORLD.users.map((u) => <option key={u.upn} value={u.upn.split('@')[0]}>{u.upn.split('@')[0]}</option>)}</select>}
          {a.target === 'ioc' && <select value={target[a.id] || 'cdn-update-sync.example'} onChange={(e) => setTarget({ ...target, [a.id]: e.target.value })} className="bg-[#0b0f17] border border-[#222b3f] rounded px-2 py-1 text-xs">{WORLD.iocs.filter((i) => i.type !== 'account').map((i) => <option key={i.value} value={i.value}>{i.value.slice(0, 40)}</option>)}</select>}
          <Btn kind="danger" onClick={() => exec(a)}>Execute</Btn></div>))}
        <p className="text-[11px] text-slate-500 mt-2">Careless containment is scored: isolating benign hosts (e.g. WS-IT-02) counts as business impact.</p></Card>
        <Card title="Action log"><div className="mono text-[11px] space-y-1 max-h-64 overflow-auto">{(log.length ? log : ['(no actions yet)']).map((l, i) => <div key={i}>{l}</div>)}</div><div className="text-xs text-slate-400 mt-3">Session containment state: {s.contained.length ? s.contained.join(', ') : 'none'}</div></Card></div>}
      {tab === 'Identity' && <Card title="Defender for Identity — suspicious activity"><DataTable columns={['Time', 'User', 'Detail', 'Source']} rows={WORLD.tables.SigninLogs.filter((r) => r.RiskLevel === 'high' || r.ResultType === '500121').map((r) => ({ Time: r.TimeGenerated, User: r.UserPrincipalName, Detail: r.ResultDescription, Source: r.IPAddress + ' ' + r.Location }))} /></Card>}
      {tab === 'Email' && <Card title="Defender for Office 365 — mail flow & mailbox audit"><DataTable columns={['Time', 'User', 'Operation', 'Parameters']} rows={WORLD.tables.OfficeActivity.map((r) => ({ Time: r.TimeGenerated, User: r.UserId, Operation: r.Operation, Parameters: r.Parameters }))} /><p className="text-xs text-slate-400 mt-2">Review EmailEvents and mailbox audit activity; absence of a matching email is not by itself proof of an initial access method.</p></Card>}
      {tab === 'Cloud' && <Card title="Defender for Cloud — Azure activity"><DataTable columns={['TimeGenerated', 'Caller', 'OperationName', 'ActivityStatus', 'CallerIpAddress']} rows={WORLD.tables.AzureActivity} /></Card>}
      {tab === 'Vulnerabilities' && <Card title="Vulnerability exposure (synthetic)"><DataTable columns={['Asset', 'CVE', 'Severity', 'Note']} rows={[{ Asset: 'SRV-FILE-01', CVE: 'CVE-SIM-2026-0101', Severity: 'High', Note: 'SMB signing not required (simulated finding)' }, { Asset: 'WS-FIN-07', CVE: 'CVE-SIM-2026-0207', Severity: 'Medium', Note: 'Office build 6 months behind (simulated)' }, { Asset: 'Tenant', CVE: 'CFG-SIM-0003', Severity: 'High', Note: 'Legacy IMAP auth enabled; MFA number matching off' }]} /></Card>}
    </div>
  );
}

const PB = [
  { id: 'trigger', label: 'Trigger: Sentinel incident INC-1001', kind: 'trigger', x: 0, y: 0 },
  { id: 'enrich', label: 'Enrich IOCs (TI lookup)', kind: 'task', x: 1, y: 0 },
  { id: 'dec', label: 'Any IOC malicious?', kind: 'decision', x: 2, y: 0 },
  { id: 'revoke', label: 'Revoke sessions & disable user', kind: 'task', x: 3, y: 0 },
  { id: 'iso', label: 'Isolate WS-FIN-07 (simulated)', kind: 'task', x: 3, y: 1 },
  { id: 'block', label: 'Block IOCs on firewall/EDR', kind: 'task', x: 4, y: 0 },
  { id: 'notify', label: 'Notify IR lead + create ticket', kind: 'task', x: 4, y: 1 },
  { id: 'close', label: 'Await analyst verdict', kind: 'end', x: 5, y: 0 },
] as const;
const OUT: Record<string, () => any> = {
  trigger: () => ({ incident: 'INC-1001', severity: 'High', entities: ['j.moreau', 'WS-FIN-07', '203.0.113.77'] }),
  enrich: () => WORLD.iocs.filter((i) => i.malicious).map((i) => ({ indicator: i.value, verdict: 'malicious', confidence: i.confidence })),
  dec: () => ({ malicious_count: WORLD.iocs.filter((i) => i.malicious).length, branch: 'containment' }),
  revoke: () => ({ user: 'j.moreau', sessionsRevoked: true, accountDisabled: true }),
  iso: () => ({ host: 'WS-FIN-07', isolated: true, approvedBy: 'analyst' }),
  block: () => ({ blocked: ['203.0.113.77', 'cdn-update-sync.example', 'files-relay.example'] }),
  notify: () => ({ ticket: 'SIM-4821', notified: ['ir-lead@contoso-lab.example'] }),
  close: () => ({ status: 'awaiting human closure' }),
};

export function Xsoar() {
  const { s, set } = useSession();
  const [tab, setTab] = useState('Cases');
  const [sel, setSel] = useState<string>('enrich');
  const [auto, setAuto] = useState<string[]>([]);
  const [running, setRunning] = useState(false);
  const state = (id: string) => s.playbook[id] ?? 'pending';
  const runPlaybook = async () => {
    if (running) return;
    setRunning(true);
    set({ playbook: {} });
    for (const n of PB) {
      set((c) => ({ playbook: { ...c.playbook, [n.id]: 'running' } }));
      setAuto((l) => [`${fmt(Date.now())} task "${n.label}" started`, ...l]);
      await new Promise((r) => setTimeout(r, 700));
      set((c) => ({ playbook: { ...c.playbook, [n.id]: 'done' } }));
      setAuto((l) => [`${fmt(Date.now())} task "${n.label}" completed`, ...l]);
      if (n.id === 'revoke') set((c) => ({ contained: [...new Set([...c.contained, 'disableuser:j.moreau'])] }));
      if (n.id === 'iso') set((c) => ({ contained: [...new Set([...c.contained, 'isolate:WS-FIN-07'])] }));
      if (n.id === 'block') set((c) => ({ contained: [...new Set([...c.contained, 'blockioc:203.0.113.77', 'blockioc:cdn-update-sync.example', 'blockioc:files-relay.example'])] }));
    }
    setRunning(false);
  };
  const color = (st: string) => (st === 'done' ? '#22c55e' : st === 'running' ? '#f59e0b' : '#334155');
  return (
    <div>
      <div className="flex items-center gap-3 mb-3"><div className="w-8 h-8 rounded grid place-items-center font-bold" style={{ background: PLAT_COLOR.XSOAR }}>X</div><h2 className="text-lg font-semibold">Cortex XSOAR <span className="text-xs text-slate-500">— simulator</span></h2></div>
      <Tabs tabs={['Cases', 'Playbook', 'IOC management', 'Automation log']} value={tab} onChange={setTab} />
      {tab === 'Cases' && <Card title="Cases">{WORLD.incidents.map((i) => <div key={i.id} className="flex gap-3 items-center py-2 border-b border-[#1c2438] text-sm"><span className="mono">{i.id}</span><span className="flex-1">{i.title}</span><span className="text-xs text-slate-400">Owner: {i.owner}</span><Btn onClick={() => set({ page: 'incidents', selectedIncident: i.id })}>Open case</Btn></div>)}<p className="text-xs text-slate-500 mt-2">Assignments, notes and closure are done in Incident Management.</p></Card>}
      {tab === 'Playbook' && <div className="space-y-3">
        <div className="flex gap-2"><Btn kind="primary" disabled={running} onClick={runPlaybook}>▶ Run playbook</Btn><Btn disabled={running} onClick={() => set({ playbook: {} })}>Reset</Btn><span className="text-xs text-slate-400 self-center">Running performs simulated containment that counts in your scoring (disable user, isolate host, block IOCs).</span></div>
        <Card title="Playbook: Identity compromise response v1"><div className="overflow-auto"><svg width={1040} height={230}>
          {PB.map((n) => PB.filter((m) => m.x === n.x + 1 && (n.id !== 'dec' || true)).map((m) => (n.id === 'notify' && m.id !== 'close') || (n.id === 'iso' && m.id !== 'notify' && m.id !== 'block') ? null : <line key={n.id + m.id} x1={n.x * 170 + 150} y1={n.y * 100 + 45} x2={m.x * 170 + 10} y2={m.y * 100 + 45} stroke="#475569" />))}
          {PB.map((n) => <g key={n.id} onClick={() => setSel(n.id)} className="cursor-pointer"><rect x={n.x * 170 + 10} y={n.y * 100 + 15} width={140} height={60} rx={n.kind === 'decision' ? 28 : 8} fill="#121826" stroke={color(state(n.id))} strokeWidth={sel === n.id ? 3 : 2} /><text x={n.x * 170 + 80} y={n.y * 100 + 40} fill="#e2e8f0" fontSize={10} textAnchor="middle">{n.label.length > 24 ? n.label.slice(0, 24) : n.label}</text><text x={n.x * 170 + 80} y={n.y * 100 + 56} fill="#e2e8f0" fontSize={10} textAnchor="middle">{n.label.slice(24, 48)}</text><text x={n.x * 170 + 80} y={n.y * 100 + 70} fill={color(state(n.id))} fontSize={9} textAnchor="middle">{state(n.id)}</text></g>)}
        </svg></div></Card>
        <Card title={`Node output: ${sel}`}>{state(sel) === 'done' ? <JsonView data={OUT[sel]()} /> : <div className="text-sm text-slate-500">Run the playbook to produce output for this task.</div>}</Card></div>}
      {tab === 'IOC management' && <Card title="Indicators"><DataTable columns={['type', 'value', 'confidence', 'malicious', 'note']} rows={WORLD.iocs} /></Card>}
      {tab === 'Automation log' && <Card title="Automation log"><div className="mono text-[11px] space-y-1">{(auto.length ? auto : ['(run the playbook to generate entries)']).map((l, i) => <div key={i}>{l}</div>)}</div></Card>}
    </div>
  );
}
