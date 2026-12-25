import { useMemo, useState } from 'react';
import { attackUrl, coverageFor, mitreSource, tactics, techniques, type Coverage, type Technique } from './attack-data';

/** Pass the current session's `s.techniques` to reflect the learner's selections. */
export interface AttackExplorerProps {
  investigatedIds?: readonly string[];
}

const badge = 'rounded border px-1.5 py-0.5 text-[10px] font-medium';
const statusStyles = {
  documented: 'border-slate-600 text-slate-300',
  scenario: 'border-violet-800 bg-violet-950/40 text-violet-300',
  telemetry: 'border-cyan-800 bg-cyan-950/40 text-cyan-300',
  detection: 'border-amber-800 bg-amber-950/40 text-amber-300',
  investigated: 'border-emerald-800 bg-emerald-950/40 text-emerald-300',
};

function StatusBadges({ coverage }: { coverage: Coverage }) {
  return <div className="flex flex-wrap gap-1 mt-2">
    <span className={`${badge} ${statusStyles.documented}`}>Documented</span>
    {coverage.scenario.length > 0 && <span className={`${badge} ${statusStyles.scenario}`}>In scenario</span>}
    {coverage.telemetry > 0 && <span className={`${badge} ${statusStyles.telemetry}`}>Telemetry</span>}
    {coverage.alerts.length > 0 && <span className={`${badge} ${statusStyles.detection}`}>Seeded alert</span>}
    {coverage.investigated && <span className={`${badge} ${statusStyles.investigated}`}>Learner selected</span>}
  </div>;
}

export default function AttackExplorer({ investigatedIds }: AttackExplorerProps) {
  const [query, setQuery] = useState('');
  const [tacticId, setTacticId] = useState('all');
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [selected, setSelected] = useState<string | null>(null);
  const needle = query.trim().toLowerCase();
  const children = useMemo(() => {
    const map = new Map<string, Technique[]>();
    techniques.forEach((technique) => {
      if (technique.subTechniqueOf) map.set(technique.subTechniqueOf, [...(map.get(technique.subTechniqueOf) ?? []), technique]);
    });
    return map;
  }, []);
  const coverage = useMemo(() => new Map(techniques.map((technique) => [technique.id, coverageFor(technique.id, investigatedIds)])), [investigatedIds]);
  const matches = (technique: Technique) => !needle || `${technique.id} ${technique.name} ${technique.description} ${technique.platforms.join(' ')}`.toLowerCase().includes(needle);
  const columns = tactics.filter((tactic) => tacticId === 'all' || tactic.id === tacticId).map((tactic) => {
    const entries = techniques.filter((technique) => !technique.subTechniqueOf && technique.tacticIds.includes(tactic.id)).map((parent) => {
      const subs = (children.get(parent.id) ?? []).filter((sub) => sub.tacticIds.includes(tactic.id));
      const parentMatches = matches(parent);
      const visibleSubs = needle && !parentMatches ? subs.filter(matches) : subs;
      return { parent, subs, visibleSubs, visible: parentMatches || visibleSubs.length > 0 };
    }).filter((entry) => entry.visible);
    return { tactic, entries };
  });
  const detail = techniques.find((technique) => technique.id === selected);
  const detailCoverage = detail && coverage.get(detail.id);
  const parentCount = techniques.filter((technique) => !technique.subTechniqueOf).length;
  const subCount = techniques.length - parentCount;
  const toggle = (id: string) => setExpanded((previous) => {
    const next = new Set(previous);
    if (next.has(id)) next.delete(id); else next.add(id);
    return next;
  });

  return <div className="space-y-4">
    <header>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div><p className="text-xs font-semibold uppercase tracking-widest text-blue-400">Threat intelligence</p><h2 className="mt-1 text-xl font-semibold text-white">MITRE ATT&amp;CK Explorer</h2><p className="mt-1 text-sm text-slate-400">Explore Enterprise techniques and the coverage represented in this training range.</p></div>
        <div className="rounded border border-blue-900 bg-blue-950/30 px-3 py-2 text-xs text-blue-200">Enterprise · v{mitreSource.version}<br/><span className="text-slate-400">{parentCount} techniques · {subCount} sub-techniques</span></div>
      </div>
    </header>
    <div className="rounded-lg border border-[#222b3f] bg-[#101725] p-4 space-y-3">
      <div className="flex flex-wrap gap-3">
        <label className="min-w-[220px] flex-1 text-xs text-slate-400">Search techniques
          <input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search ID, name, description, platform…" className="mt-1 block w-full rounded border border-[#33415a] bg-[#0b0f17] px-3 py-2 text-sm text-white outline-none focus:border-blue-500" />
        </label>
        <label className="min-w-[210px] text-xs text-slate-400">Tactic
          <select value={tacticId} onChange={(event) => setTacticId(event.target.value)} className="mt-1 block w-full rounded border border-[#33415a] bg-[#0b0f17] px-3 py-2 text-sm text-white focus:border-blue-500">
            <option value="all">All tactics</option>{tactics.map((tactic) => <option key={tactic.id} value={tactic.id}>{tactic.name}</option>)}
          </select>
        </label>
      </div>
      <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400"><span>Coverage key:</span>
        <span className={`${badge} ${statusStyles.documented}`}>Documented</span><span className={`${badge} ${statusStyles.scenario}`}>In scenario</span><span className={`${badge} ${statusStyles.telemetry}`}>Telemetry</span><span className={`${badge} ${statusStyles.detection}`}>Seeded alert</span><span className={`${badge} ${statusStyles.investigated}`}>Learner selected</span>
      </div>
      <p className="text-xs leading-relaxed text-slate-400">Documented means present in the local ATT&amp;CK extract, not covered by this lab. Scenario and telemetry refer to mapped INC-1001 timeline steps and their synthetic evidence; detection means a mapped simulated alert, not a validated detection rule. Investigated means selected by the learner in the incident report, not verified correct. {investigatedIds ? 'Learner selections are connected.' : 'Learner selections are not connected.'} States apply to exact IDs and are not inherited by parent techniques.</p>
      <p className="text-xs text-slate-500">Local extract of active Enterprise tactics and attack patterns from ATT&amp;CK v{mitreSource.version}; descriptions show the first paragraph only. This is not the complete STIX dataset. <a href={mitreSource.url} target="_blank" rel="noreferrer" className="text-blue-400 hover:underline">Official source ↗</a> · MITRE ATT&amp;CK is a trademark of The MITRE Corporation.</p>
    </div>
    <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,1fr)_300px] gap-4 items-start">
      <section aria-label="ATT&CK tactic matrix" className="min-w-0 rounded-lg border border-[#222b3f] bg-[#0e1420] p-3">
        <div className="flex justify-between items-center mb-3"><h3 className="font-semibold text-sm">Enterprise matrix</h3><span className="text-xs text-slate-500">Scroll horizontally to explore →</span></div>
        <div className="overflow-x-auto pb-2"><div className="flex gap-2 items-start min-w-max">
          {columns.map(({ tactic, entries }) => <div key={tactic.id} className="w-56 shrink-0">
            <div className="rounded-t bg-[#1c2a42] px-3 py-2 border-t-2 border-blue-500"><div className="text-xs font-semibold text-white">{tactic.name}</div><div className="mt-0.5 text-[10px] text-slate-400">{tactic.id} · {entries.length} techniques</div></div>
            <div className="space-y-1 mt-1">{entries.length === 0 && <p className="p-3 text-xs text-slate-500">No matching techniques</p>}{entries.map(({ parent, subs, visibleSubs }) => {
              const searchExpanded = !!needle && !matches(parent) && visibleSubs.length > 0;
              const open = expanded.has(parent.id) || searchExpanded;
              return <div key={parent.id} className="rounded border border-[#27334a] bg-[#141d2c] overflow-hidden">
                <div className="flex items-start"><button type="button" onClick={() => setSelected(parent.id)} aria-pressed={selected === parent.id} className={`min-w-0 flex-1 text-left p-2 hover:bg-[#1e2b40] focus:outline focus:outline-blue-400 ${selected === parent.id ? 'bg-blue-950/60' : ''}`}><div className="font-mono text-[10px] text-blue-400">{parent.id}</div><div className="text-xs font-medium text-slate-200 leading-snug">{parent.name}</div><StatusBadges coverage={coverage.get(parent.id)!} /></button>
                  {subs.length > 0 && <button type="button" onClick={() => toggle(parent.id)} disabled={searchExpanded} title={searchExpanded ? 'Matching sub-techniques are shown during search' : undefined} aria-label={searchExpanded ? `Matching ${parent.name} sub-techniques shown during search` : `${open ? 'Collapse' : 'Expand'} ${parent.name} sub-techniques`} aria-expanded={open} className="px-2 py-2 text-xs text-slate-400 hover:text-white disabled:opacity-60">{open ? '−' : '+'}<span className="ml-1">{subs.length}</span></button>}
                </div>
                {open && <div className="border-t border-[#27334a]">{visibleSubs.map((sub) => <button type="button" key={sub.id} onClick={() => setSelected(sub.id)} aria-pressed={selected === sub.id} className={`block w-full border-b border-[#27334a] last:border-0 pl-4 pr-2 py-2 text-left hover:bg-[#1e2b40] ${selected === sub.id ? 'bg-blue-950/60' : ''}`}><div className="font-mono text-[10px] text-blue-400">{sub.id}</div><div className="text-xs text-slate-300 leading-snug">{sub.name}</div><StatusBadges coverage={coverage.get(sub.id)!} /></button>)}</div>}
              </div>;
            })}</div>
          </div>)}
        </div></div>
      </section>
      <aside aria-label="Technique details" className="rounded-lg border border-[#222b3f] bg-[#101725] p-4 xl:sticky xl:top-4">
        <h3 className="text-sm font-semibold text-white">Technique details</h3>
        {!detail || !detailCoverage ? <p className="mt-3 text-sm text-slate-400">Select a technique or sub-technique to view details and its training coverage.</p> : <div className="space-y-4 mt-3">
          <div><div className="font-mono text-xs text-blue-400">{detail.id}{detail.subTechniqueOf && ` · sub-technique of ${detail.subTechniqueOf}`}</div><h4 className="mt-1 text-base font-semibold text-white">{detail.name}</h4><StatusBadges coverage={detailCoverage} /></div>
          <p className="text-sm leading-relaxed text-slate-300">{detail.description}</p>
          <div className="text-xs text-slate-400"><b className="text-slate-200">Tactics:</b> {detail.tacticIds.map((id) => tactics.find((tactic) => tactic.id === id)?.name ?? id).join(', ')}</div>
          <div className="text-xs text-slate-400"><b className="text-slate-200">Platforms:</b> {detail.platforms.join(', ') || 'Not specified in extract'}</div>
          <div className="border-t border-[#27334a] pt-3 space-y-2 text-xs text-slate-400"><h5 className="font-semibold text-slate-200">Training evidence · exact ID</h5>
            <p><b className="text-violet-300">Scenario:</b> {detailCoverage.scenario.join('; ') || 'No mapped timeline step'}</p>
            <p><b className="text-cyan-300">Telemetry:</b> {detailCoverage.telemetry ? `${detailCoverage.telemetry} linked synthetic evidence records` : 'No mapped timeline evidence'}</p>
            <p><b className="text-amber-300">Detection:</b> {detailCoverage.alerts.join('; ') || 'No mapped simulated alert'}</p>
            <p><b className="text-emerald-300">Investigated:</b> {!investigatedIds ? 'Learner selections not connected' : detailCoverage.investigated ? 'Selected in learner report' : 'Not selected in learner report'}</p>
          </div>
          <a href={attackUrl(detail.id)} target="_blank" rel="noreferrer" className="inline-block text-xs text-blue-400 hover:underline">View full technique on MITRE ATT&amp;CK ↗</a>
        </div>}
      </aside>
    </div>
  </div>;
}
