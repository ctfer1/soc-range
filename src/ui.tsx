import React, { useMemo, useState } from 'react';
import type { Alert } from './engine/sim';

export const fmt = (ms: number | string) => new Date(ms).toISOString().replace('T', ' ').slice(0, 19) + 'Z';
export const SEV: Record<string, string> = { High: 'bg-red-500/15 text-red-300 border-red-500/40', Medium: 'bg-amber-500/15 text-amber-300 border-amber-500/40', Low: 'bg-sky-500/15 text-sky-300 border-sky-500/40', Informational: 'bg-slate-500/15 text-slate-300 border-slate-500/40' };
export const PLAT_COLOR: Record<string, string> = { Sentinel: '#3b82f6', Defender: '#22c55e', CortexXDR: '#f97316', Falcon: '#ef4444', XSOAR: '#a855f7' };
export const PLAT_NAME: Record<string, string> = { Sentinel: 'Microsoft Sentinel', Defender: 'Microsoft Defender', CortexXDR: 'Cortex XDR', Falcon: 'CrowdStrike Falcon', XSOAR: 'Cortex XSOAR' };

export const Badge = ({ sev }: { sev: string }) => <span className={`px-2 py-0.5 text-[11px] rounded border ${SEV[sev] ?? SEV.Informational}`}>{sev}</span>;
export const PlatTag = ({ p }: { p: string }) => <span className="px-2 py-0.5 text-[11px] rounded text-white/90" style={{ background: PLAT_COLOR[p] + '33', border: `1px solid ${PLAT_COLOR[p]}66` }}>{PLAT_NAME[p] ?? p}</span>;

export const Card = ({ title, right, children, className = '' }: { title?: string; right?: React.ReactNode; children: React.ReactNode; className?: string }) => (
  <div className={`bg-[#121826] border border-[#222b3f] rounded-lg ${className}`}>
    {title && <div className="flex items-center justify-between px-4 py-2.5 border-b border-[#222b3f]"><h3 className="text-sm font-semibold text-slate-200">{title}</h3>{right}</div>}
    <div className="p-4">{children}</div>
  </div>
);
export const Btn = ({ children, onClick, kind = 'default', disabled, title }: { children: React.ReactNode; onClick?: () => void; kind?: 'default' | 'primary' | 'danger'; disabled?: boolean; title?: string }) => (
  <button title={title} disabled={disabled} onClick={onClick} className={`px-3 py-1.5 text-xs rounded border transition disabled:opacity-40 disabled:cursor-not-allowed ${kind === 'primary' ? 'bg-blue-600 border-blue-500 hover:bg-blue-500 text-white' : kind === 'danger' ? 'bg-red-600/80 border-red-500 hover:bg-red-500 text-white' : 'bg-[#1a2236] border-[#2a3550] hover:bg-[#222d47] text-slate-200'}`}>{children}</button>
);
export const Tabs = ({ tabs, value, onChange }: { tabs: string[]; value: string; onChange: (t: string) => void }) => (
  <div className="flex gap-1 border-b border-[#222b3f] mb-4 overflow-x-auto">
    {tabs.map((t) => <button key={t} onClick={() => onChange(t)} className={`px-3 py-2 text-sm whitespace-nowrap border-b-2 ${value === t ? 'border-blue-500 text-white' : 'border-transparent text-slate-400 hover:text-slate-200'}`}>{t}</button>)}
  </div>
);
export const Stat = ({ label, value, sub, color = '#60a5fa' }: { label: string; value: React.ReactNode; sub?: string; color?: string }) => (
  <div className="bg-[#121826] border border-[#222b3f] rounded-lg p-4"><div className="text-xs uppercase tracking-wide text-slate-400">{label}</div><div className="text-3xl font-semibold mt-1" style={{ color }}>{value}</div>{sub && <div className="text-xs text-slate-500 mt-1">{sub}</div>}</div>
);

export function JsonView({ data }: { data: any }) {
  return <pre className="mono text-xs bg-[#0b0f17] border border-[#222b3f] rounded p-3 overflow-auto max-h-80 text-emerald-300/90">{JSON.stringify(data, null, 2)}</pre>;
}

export function DataTable({ columns, rows, onRow, pageSize = 25, filterable = true, empty = 'No results' }: { columns: string[]; rows: any[]; onRow?: (r: any) => void; pageSize?: number; filterable?: boolean; empty?: string }) {
  const [q, setQ] = useState(''); const [page, setPage] = useState(0); const [sort, setSort] = useState<{ c: string; d: number } | null>(null); const [sel, setSel] = useState<any>(null);
  const filtered = useMemo(() => {
    let r = q ? rows.filter((x) => JSON.stringify(x).toLowerCase().includes(q.toLowerCase())) : rows;
    if (sort) r = [...r].sort((a, b) => (a[sort.c] > b[sort.c] ? 1 : a[sort.c] < b[sort.c] ? -1 : 0) * sort.d);
    return r;
  }, [rows, q, sort]);
  const pages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const cur = Math.min(page, pages - 1);
  const view = filtered.slice(cur * pageSize, cur * pageSize + pageSize);
  const show = (v: any) => (v == null ? <span className="text-slate-600">null</span> : typeof v === 'object' ? JSON.stringify(v) : String(v));
  return (
    <div>
      {filterable && <div className="flex items-center gap-3 mb-2"><input value={q} onChange={(e) => { setQ(e.target.value); setPage(0); }} placeholder="Filter results…" className="bg-[#0b0f17] border border-[#222b3f] rounded px-3 py-1.5 text-sm w-64 outline-none focus:border-blue-500" /><span className="text-xs text-slate-500">{filtered.length} rows</span></div>}
      <div className="overflow-auto border border-[#222b3f] rounded max-h-[420px]">
        <table className="w-full text-xs">
          <thead className="bg-[#161e30] sticky top-0"><tr>{columns.map((c) => <th key={c} onClick={() => setSort((s) => (s?.c === c ? { c, d: -s.d } : { c, d: 1 }))} className="text-left px-3 py-2 font-medium text-slate-300 cursor-pointer whitespace-nowrap select-none">{c}{sort?.c === c ? (sort.d > 0 ? ' ▲' : ' ▼') : ''}</th>)}</tr></thead>
          <tbody>
            {view.length === 0 && <tr><td colSpan={columns.length} className="px-3 py-6 text-center text-slate-500">{empty}</td></tr>}
            {view.map((r, i) => (
              <tr key={i} onClick={() => { setSel(r); onRow?.(r); }} className={`border-t border-[#1c2438] hover:bg-[#182036] cursor-pointer ${sel === r ? 'bg-[#1b2745]' : ''}`}>
                {columns.map((c) => <td key={c} className="px-3 py-1.5 whitespace-nowrap max-w-[420px] overflow-hidden text-ellipsis mono">{show(r[c])}</td>)}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="flex items-center justify-between mt-2 text-xs text-slate-400"><span>Page {cur + 1} / {pages}</span><div className="flex gap-2"><Btn disabled={cur === 0} onClick={() => setPage(cur - 1)}>Prev</Btn><Btn disabled={cur >= pages - 1} onClick={() => setPage(cur + 1)}>Next</Btn></div></div>
      {sel && <div className="mt-3"><div className="text-xs text-slate-400 mb-1">Selected record (JSON)</div><JsonView data={Object.fromEntries(Object.entries(sel).filter(([k]) => !k.startsWith('_') || k === '_id'))} /></div>}
    </div>
  );
}

export function AlertTable({ alerts, onRow }: { alerts: Alert[]; onRow?: (a: Alert) => void }) {
  const rows = alerts.map((a) => ({ Time: fmt(a.time), Severity: a.severity, Platform: PLAT_NAME[a.platform], Alert: a.name, Entity: a.entity, Techniques: a.techniques.join(', '), Incident: a.incidentId ?? '-', ID: a.id, _a: a }));
  return <DataTable columns={['Time', 'Severity', 'Platform', 'Alert', 'Entity', 'Techniques', 'Incident', 'ID']} rows={rows} onRow={(r) => onRow?.(r._a)} />;
}
