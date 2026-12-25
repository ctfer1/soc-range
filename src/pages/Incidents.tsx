import { useMemo, useState } from 'react';
import { WORLD } from '../engine/sim';
import { AlertTable, Badge, Btn, Card, DataTable, Tabs, fmt, PlatTag } from '../ui';
import { useSession } from '../store';
import { Banner } from './Overview';

const TECHS: [string, string][] = [['T1110.003', 'Password Spraying'], ['T1621', 'MFA Request Generation'], ['T1078', 'Valid Accounts'], ['T1114.003', 'Email Forwarding Rule'], ['T1021.001', 'Remote Desktop Protocol'], ['T1059.001', 'PowerShell'], ['T1053.005', 'Scheduled Task'], ['T1003.001', 'LSASS Memory'], ['T1021.002', 'SMB/Windows Admin Shares'], ['T1569.002', 'Service Execution'], ['T1071.004', 'DNS (C2)'], ['T1560.001', 'Archive via Utility'], ['T1041', 'Exfiltration Over C2 Channel'], ['T1566.001', 'Spearphishing Attachment'], ['T1486', 'Data Encrypted for Impact'], ['T1190', 'Exploit Public-Facing Application'], ['T1547.001', 'Registry Run Keys'], ['T1530', 'Data from Cloud Storage']];
const ROOT = ['Phishing email with malicious attachment on WS-FIN-07', 'Password spray + MFA fatigue led to takeover of j.moreau; attacker used VPN/RDP', 'Exploitation of a public-facing web application', 'Malicious insider (svc-backup owner)'];
const HINTS = ['Start with the alert that has the earliest timestamp in INC-1001. What does it say about source IPs vs targeted accounts?', 'Look at ResultType values in SigninLogs for the victim from the attacker IP. What happened between the failures and the success?', 'Compare what each console saw. One host is blind to EDR — which one, and what telemetry still describes it?', 'Check who logs on to SRV-FILE-01 and from where. Which of those is the normal backup baseline?', 'For each of INC-1002/1003/1004, find the benign explanation (device compliance, parent process, scheduled baseline) before closing as false positive.'];
const IOC_WORDS = ['203.0.113.77', 'cdn-update-sync.example', 'files-relay.example', 'j.moreau', 'svc-backup', 'WS-FIN-07', 'SRV-FILE-01'];
const TRUTH_CLASS: Record<string, string> = { 'INC-1001': 'TruePositive', 'INC-1002': 'FalsePositive', 'INC-1003': 'FalsePositive', 'INC-1004': 'FalsePositive' };

export function score(s: ReturnType<typeof useSession>['s']) {
  const rows: { area: string; got: number; max: number; feedback: string }[] = [];
  const cls = Object.entries(TRUTH_CLASS);
  const okc = cls.filter(([id, t]) => s.closed[id] === t);
  rows.push({ area: 'Alert triage / incident classification', got: Math.round((okc.length / cls.length) * 15), max: 15, feedback: cls.filter(([id, t]) => s.closed[id] !== t).map(([id, t]) => `${id}: expected ${t}, you said ${s.closed[id] ?? 'unclassified'}.`).join(' ') || 'All incidents classified correctly.' });
  const truth = new Set(WORLD.truth.techniques);
  const picked = new Set(s.techniques);
  const hit = [...picked].filter((t) => truth.has(t)).length, wrong = [...picked].filter((t) => !truth.has(t)).length;
  const missed = [...truth].filter((t) => !picked.has(t));
  rows.push({ area: 'MITRE technique identification', got: Math.max(0, Math.round(((hit - wrong * 0.5) / truth.size) * 15)), max: 15, feedback: `Correct ${hit}/${truth.size}. Wrong picks: ${wrong}. Missed: ${missed.join(', ') || 'none'}.` });
  const ev = new Set(s.evidence);
  const stepHits = WORLD.timeline.map((st) => ({ st, ok: st.evidence.some((id) => ev.has(id)) }));
  rows.push({ area: 'Evidence collection & correlation', got: Math.round((stepHits.filter((x) => x.ok).length / stepHits.length) * 20), max: 20, feedback: stepHits.filter((x) => !x.ok).map((x) => `Missed evidence for “${x.st.stage}”.`).join(' ') || 'Evidence collected for every attack stage.' });
  rows.push({ area: 'Root-cause identification', got: s.rootCause === ROOT[1] ? 15 : 0, max: 15, feedback: s.rootCause === ROOT[1] ? 'Correct.' : 'Incorrect. No phishing email exists in EmailEvents and nothing was exposed publicly; authentication telemetry shows spray → MFA fatigue.' });
  const need = ['disableuser:j.moreau', 'disableuser:svc-backup', 'isolate:WS-FIN-07'];
  const hasIoc = s.contained.some((c) => c.startsWith('blockioc') || c.startsWith('ioc'));
  const bad = s.contained.filter((c) => c.endsWith('WS-IT-02') || c.endsWith('c.lefevre') || c.endsWith('SRV-BKP-01'));
  const gotNeed = need.filter((n) => s.contained.includes(n) || (n.startsWith('isolate') && s.contained.includes('contain:WS-FIN-07')));
  rows.push({ area: 'Response decisions', got: Math.max(0, Math.round(((gotNeed.length + (hasIoc ? 1 : 0)) / 4) * 20) - bad.length * 5), max: 20, feedback: `Required containment done: ${gotNeed.length}/3${hasIoc ? ', IOC blocked' : ', no IOC blocked'}. ${bad.length ? 'Business-impacting actions on benign assets: ' + bad.join(', ') + '.' : ''}${!s.contained.includes('disableuser:svc-backup') ? ' The compromised service account svc-backup still has access.' : ''}` });
  const found = IOC_WORDS.filter((w) => s.notes.toLowerCase().includes(w.toLowerCase()));
  rows.push({ area: 'Reporting quality', got: Math.round((found.length / IOC_WORDS.length) * 10), max: 10, feedback: `Report/notes mention ${found.length}/${IOC_WORDS.length} key entities. Missing: ${IOC_WORDS.filter((w) => !found.includes(w)).join(', ') || 'none'}.` });
  rows.push({ area: 'Investigation efficiency', got: Math.max(0, 5 - s.hintsUsed) , max: 5, feedback: `${s.hintsUsed} hint(s) used; ${s.queries.length} queries executed.` });
  const total = rows.reduce((a, r) => a + r.got, 0);
  return { rows, total };
}

export function Incidents() {
  const { s, set } = useSession();
  const [sel, setSel] = useState(s.selectedIncident);
  const [tab, setTab] = useState('Alerts');
  const inc = WORLD.incidents.find((i) => i.id === sel)!;
  const alerts = WORLD.alerts.filter((a) => a.incidentId === sel);
  const evRows = useMemo(() => {
    const all: any[] = [];
    const idset = new Set(s.evidence);
    for (const [t, rows] of Object.entries(WORLD.tables)) for (const r of rows) if (idset.has(r._id)) all.push({ Time: r.TimeGenerated, Table: t, Entity: r.Computer ?? r.DeviceName ?? r.UserPrincipalName ?? r.UserId ?? r.Caller ?? '', Detail: r.ProcessCommandLine ?? r.Operation ?? r.Activity ?? r.ResultDescription ?? r.Name ?? r.RemoteUrl ?? r.OperationName ?? r.AlertName ?? '', ID: r._id });
    return all.sort((a, b) => a.Time.localeCompare(b.Time));
  }, [s.evidence]);
  const result = s.submitted ? score(s) : null;
  const showSol = s.role !== 'Student' || s.submitted;
  return (
    <div className="space-y-4">
      <Banner />
      <div className="grid lg:grid-cols-[300px_1fr] gap-4">
        <Card title="Incident queue">{WORLD.incidents.map((i) => (
          <div key={i.id} onClick={() => setSel(i.id)} className={`p-2 mb-2 rounded border cursor-pointer text-xs ${sel === i.id ? 'border-blue-500 bg-[#1b2745]' : 'border-[#222b3f] hover:bg-[#182036]'}`}>
            <div className="flex justify-between"><span className="mono">{i.id}</span><Badge sev={i.severity} /></div><div className="mt-1 text-slate-200">{i.title}</div>
            <div className="mt-1 text-slate-400">{s.closed[i.id] ? `Verdict: ${s.closed[i.id]}` : `${i.alertIds.length} alerts · ${i.status}`}</div></div>))}
          <div className="text-[11px] text-slate-500">Evidence collected: {s.evidence.length} records · Queries: {s.queries.length} · Hints: {s.hintsUsed}</div></Card>
        <div>
          <h2 className="text-lg font-semibold mb-1">{inc.id} — {inc.title}</h2>
          <Tabs tabs={['Alerts', 'Evidence timeline', 'Hints', 'Notes / report', 'Verdict & response', ...(showSol ? ['Score & solution'] : [])]} value={tab} onChange={setTab} />
          {tab === 'Alerts' && <div className="space-y-2"><p className="text-xs text-slate-400">Cross-platform alerts for this incident. Each platform sees a different slice of the same events: open each console and pivot with the KQL editor to find the underlying records.</p><div className="flex gap-2 flex-wrap">{[...new Set(alerts.map((a) => a.platform))].map((p) => <PlatTag key={p} p={p} />)}</div><AlertTable alerts={alerts} /></div>}
          {tab === 'Evidence timeline' && <Card title="Your evidence timeline" right={<Btn onClick={() => set({ evidence: [] })}>Clear</Btn>}><p className="text-xs text-slate-400 mb-2">Add records from KQL results (“Add to case evidence”). They are placed in chronological order here — reconstruct the attack chain.</p><DataTable columns={['Time', 'Table', 'Entity', 'Detail', 'ID']} rows={evRows} empty="No evidence yet — run queries in Sentinel → Logs and add records." /></Card>}
          {tab === 'Hints' && <Card title="Progressive hints (each one reduces the efficiency score)">{HINTS.slice(0, s.hintsUsed).map((h, i) => <div key={i} className="text-sm border-l-2 border-amber-500 pl-3 mb-2">Hint {i + 1}: {h}</div>)}{s.hintsUsed < HINTS.length ? <Btn onClick={() => set({ hintsUsed: s.hintsUsed + 1 })}>Reveal hint {s.hintsUsed + 1} / {HINTS.length}</Btn> : <div className="text-xs text-slate-500">All hints used.</div>}</Card>}
          {tab === 'Notes / report' && <Card title="Investigation notes & incident report"><textarea value={s.notes} onChange={(e) => set({ notes: e.target.value })} placeholder={'Executive summary\nTimeline\nRoot cause\nAffected assets & accounts\nIOCs\nContainment/eradication/recovery\nLessons learned'} className="w-full h-72 bg-[#0b0f17] border border-[#222b3f] rounded p-3 text-sm outline-none focus:border-blue-500" /><div className="text-xs text-slate-500 mt-1">Saved in this browser session automatically. Reports are scored on coverage of key entities (IOCs, accounts, hosts).</div></Card>}
          {tab === 'Verdict & response' && <div className="space-y-4">
            <Card title="Classify each incident">{WORLD.incidents.map((i) => <div key={i.id} className="flex items-center gap-3 mb-2 text-sm"><span className="mono w-20">{i.id}</span><span className="flex-1 text-xs text-slate-300">{i.title}</span>{['TruePositive', 'FalsePositive'].map((c) => <Btn key={c} kind={s.closed[i.id] === c ? 'primary' : 'default'} onClick={() => set({ closed: { ...s.closed, [i.id]: c } })}>{c}</Btn>)}</div>)}</Card>
            <Card title="Root cause (INC-1001)">{ROOT.map((r) => <label key={r} className="flex gap-2 text-sm mb-1 cursor-pointer"><input type="radio" checked={s.rootCause === r} onChange={() => set({ rootCause: r })} />{r}</label>)}</Card>
            <Card title="MITRE ATT&CK techniques observed"><div className="grid grid-cols-2 lg:grid-cols-3 gap-1">{TECHS.map(([id, n]) => <label key={id} className="flex gap-2 text-xs cursor-pointer"><input type="checkbox" checked={s.techniques.includes(id)} onChange={(e) => set({ techniques: e.target.checked ? [...s.techniques, id] : s.techniques.filter((t) => t !== id) })} /><span className="mono">{id}</span> {n}</label>)}</div></Card>
            <Card title="Response actions taken (from consoles / XSOAR playbook)"><div className="text-sm mono">{s.contained.length ? s.contained.join(' · ') : 'None yet — use the Response actions tab in Cortex XDR / Defender / Falcon or run the XSOAR playbook.'}</div><div className="mt-2"><Btn onClick={() => set({ contained: [] })}>Clear actions</Btn></div></Card>
            <Btn kind="primary" onClick={() => { set({ submitted: true }); setTab('Score & solution'); }}>Submit investigation for scoring</Btn>
          </div>}
          {tab === 'Score & solution' && showSol && <div className="space-y-4">
            {result && <Card title={`Score: ${result.total} / 100`}><table className="w-full text-sm"><tbody>{result.rows.map((r) => <tr key={r.area} className="border-t border-[#1c2438] align-top"><td className="py-2 pr-3 w-64">{r.area}</td><td className="w-16 mono">{r.got}/{r.max}</td><td className="text-xs text-slate-400">{r.feedback}</td></tr>)}</tbody></table></Card>}
            {!result && <div className="text-xs text-amber-300">Instructor view — student has not submitted yet.</div>}
            <Card title="Instructor solution"><div className="text-sm space-y-2"><div><b>Root cause:</b> {WORLD.truth.rootCause}</div><div><b>Compromised:</b> {WORLD.truth.compromisedAccounts.join(', ')} · <b>Hosts:</b> {WORLD.truth.affectedHosts.join(', ')}</div><div><b>Impact:</b> {WORLD.truth.dataLoss}</div>
              <div className="mt-2"><b>Attack timeline</b></div>{WORLD.timeline.map((t) => <div key={t.stage} className="text-xs border-l-2 border-blue-500 pl-3 py-1"><span className="mono text-slate-400">{fmt(t.t)}</span> · <b>{t.stage}</b> · {t.technique} <div className="text-slate-400">{t.summary}</div></div>)}
              <div className="mt-2"><b>Analysis notes</b></div><ul className="list-disc ml-5 text-xs text-slate-300">{WORLD.truth.explanation.map((e) => <li key={e}>{e}</li>)}</ul></div></Card>
            <Btn onClick={() => set({ submitted: false })}>Reopen investigation</Btn>
          </div>}
        </div>
      </div>
    </div>
  );
}
