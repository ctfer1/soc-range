import { useMemo, useState } from 'react';
import { scenarios, type Scenario } from './data/scenarios';
import { WORLD } from './engine/sim';
import { useSession } from './store';
import { Btn, Card, PlatTag } from './ui';

const field = 'bg-[#0b0f17] border border-[#222b3f] rounded px-3 py-2 text-sm text-slate-200 outline-none focus:border-blue-500';
const label = 'text-xs text-slate-400';

function PageHeader({ title, children }: { title: string; children: React.ReactNode }) {
  return <div><h2 className="text-lg font-semibold text-slate-100">{title}</h2><p className="text-xs text-slate-400 mt-1 leading-5">{children}</p></div>;
}

/** Descriptive scenario catalogue. Only the flagship incident is backed by the shared dataset. */
export function ScenarioLibrary() {
  const { set } = useSession();
  const [search, setSearch] = useState('');
  const [difficulty, setDifficulty] = useState('All');
  const [category, setCategory] = useState('All');
  const [selected, setSelected] = useState<Scenario | null>(null);
  const [hintCount, setHintCount] = useState(0);
  const [page, setPage] = useState(0);
  const categories = useMemo(() => [...new Set(scenarios.map(s => s.category))].sort(), []);
  const matches = useMemo(() => scenarios.filter(s => (difficulty === 'All' || s.difficulty === difficulty) && (category === 'All' || s.category === category) && `${s.id} ${s.title} ${s.description} ${s.techniques.join(' ')}`.toLowerCase().includes(search.toLowerCase().trim())), [search, difficulty, category]);
  const pages = Math.max(1, Math.ceil(matches.length / 12));
  const current = Math.min(page, pages - 1);
  return <div className="space-y-4"><PageHeader title="Scenario Library">Browse fictional investigation briefs. These catalogue entries are discussion exercises, not independently simulated incidents. The shared, playable investigation is Operation Quiet Ledger (INC-1001).</PageHeader>
    <Card title="Playable investigation" right={<Btn kind="primary" onClick={() => set({ page: 'incidents' })}>Open incident management</Btn>}><div className="text-sm text-slate-200">Operation Quiet Ledger · INC-1001</div><p className="text-xs text-slate-400 mt-1">Investigate the seeded identity, endpoint, network and cloud telemetry in the shared range.</p></Card>
    <Card title={`Fictional exercise briefs (${matches.length})`}><div className="flex flex-wrap gap-2 mb-4"><input aria-label="Search scenarios" className={`${field} flex-1 min-w-48`} value={search} onChange={e => { setSearch(e.target.value); setPage(0); }} placeholder="Search title, technique, or ID…" /><select aria-label="Filter difficulty" className={field} value={difficulty} onChange={e => { setDifficulty(e.target.value); setPage(0); }}><option>All</option>{['Beginner', 'Intermediate+', 'Advanced', 'Expert', 'Elite'].map(x => <option key={x}>{x}</option>)}</select><select aria-label="Filter category" className={field} value={category} onChange={e => { setCategory(e.target.value); setPage(0); }}><option>All</option>{categories.map(x => <option key={x}>{x}</option>)}</select></div>
      <div className="grid gap-2 md:grid-cols-2 xl:grid-cols-3">{matches.slice(current * 12, current * 12 + 12).map(s => <button key={s.id} onClick={() => { setSelected(s); setHintCount(0); }} className={`text-left rounded border p-3 hover:border-blue-500 ${selected?.id === s.id ? 'border-blue-500 bg-blue-500/10' : 'border-[#29334a] bg-[#0f1522]'}`}><div className="flex justify-between gap-2 text-[10px] text-slate-400"><span>{s.id} · {s.difficulty}</span><span>{s.duration} min</span></div><div className="mt-2 text-sm font-medium text-slate-100">{s.title}</div><div className="mt-2 text-xs text-slate-400">{s.category} · {s.techniques.join(', ')}</div></button>)}</div>{matches.length === 0 && <p className="text-sm text-slate-400">No matching briefs.</p>}<div className="flex items-center justify-between mt-4 text-xs text-slate-400"><span>Page {current + 1} / {pages}</span><div className="flex gap-2"><Btn disabled={current === 0} onClick={() => setPage(current - 1)}>Previous</Btn><Btn disabled={current >= pages - 1} onClick={() => setPage(current + 1)}>Next</Btn></div></div></Card>
    {selected && <Card title={`${selected.id} · ${selected.title}`} right={<Btn onClick={() => setSelected(null)}>Close</Btn>}><div className="space-y-4"><p className="text-xs text-amber-300">Discussion brief only: named entities and evidence below are fictional and are not loaded into the current telemetry.</p><p className="text-sm text-slate-300">{selected.description}</p><div className="grid gap-4 md:grid-cols-2"><div><h4 className="text-xs font-semibold text-slate-200 mb-2">Objectives</h4><ul className="list-disc ml-4 space-y-1 text-xs text-slate-400">{selected.objectives.map(x => <li key={x}>{x}</li>)}</ul></div><div><h4 className="text-xs font-semibold text-slate-200 mb-2">Suggested tasks</h4><ol className="list-decimal ml-4 space-y-1 text-xs text-slate-400">{selected.tasks.map(x => <li key={x}>{x}</li>)}</ol></div></div><div><h4 className="text-xs font-semibold text-slate-200 mb-2">Decision points</h4><ul className="list-disc ml-4 space-y-1 text-xs text-slate-400">{selected.decisionPoints.map(x => <li key={x}>{x}</li>)}</ul></div><div><Btn disabled={hintCount >= selected.hints.length} onClick={() => setHintCount(hintCount + 1)}>Reveal hint</Btn>{selected.hints.slice(0, hintCount).map((hint, i) => <p className="text-xs text-blue-300 mt-2" key={i}>Hint {i + 1}: {hint}</p>)}</div></div></Card>}
  </div>;
}

/** Replays existing synthetic timeline evidence; does not generate or mutate telemetry. */
export function PurpleTeam() {
  const { set } = useSession();
  const [selected, setSelected] = useState(0);
  const [stage, setStage] = useState(0);
  const [notes, setNotes] = useState('');
  const step = WORLD.timeline[selected];
  const alerts = WORLD.alerts.filter(a => a.incidentId === 'INC-1001' && a.evidence.some(id => step.evidence.includes(id)));
  const matchedIds = new Set(alerts.flatMap(a => a.evidence));
  const linked = step.evidence.filter(id => matchedIds.has(id)).length;
  const select = (index: number) => { setSelected(index); setStage(0); setNotes(''); };
  return <div className="space-y-4"><PageHeader title="Purple Team Validation">Replay an existing synthetic attack stage and compare its evidence to seeded alerts. No attack code runs and no new events are generated.</PageHeader><div className="grid gap-4 lg:grid-cols-[300px_1fr]"><Card title="Available behaviors"><div className="space-y-1">{WORLD.timeline.map((s, i) => <button key={s.stage} className={`w-full text-left rounded px-3 py-2 text-xs ${selected === i ? 'bg-blue-500/15 text-blue-200' : 'text-slate-400 hover:bg-slate-800'}`} onClick={() => select(i)}><span className="block font-medium">{s.stage}</span><span className="text-violet-300">{s.technique}</span></button>)}</div></Card><div className="space-y-4"><Card title={step.stage}><div className="space-y-3"><p className="text-sm text-slate-300">{step.summary}</p><div className="text-xs text-slate-400">{step.tactic} · <span className="text-violet-300">{step.technique}</span></div><div className="flex flex-wrap gap-2">{step.platforms.map(p => <PlatTag key={p} p={p} />)}</div><div className="flex flex-wrap gap-2"><Btn kind="primary" disabled={stage >= 1} onClick={() => setStage(1)}>Replay synthetic evidence</Btn><Btn disabled={stage !== 1} onClick={() => setStage(2)}>Evaluate seeded alerts</Btn><Btn onClick={() => { setStage(0); setNotes(''); }}>Reset exercise</Btn></div></div></Card>
    {stage >= 1 && <Card title="Synthetic evidence available"><p className="text-xs text-slate-400 mb-2">{step.evidence.length} existing event IDs associated with this timeline stage. These were already present in the dataset.</p><div className="text-xs mono break-all text-sky-300">{step.evidence.join(' · ') || 'No linked evidence IDs'}</div></Card>}
    {stage >= 2 && <><Card title="Seeded alert correlation"><p className="text-xs text-slate-400 mb-3">{alerts.length} incident alert{alerts.length === 1 ? '' : 's'} share evidence with this stage; {linked} / {step.evidence.length} stage event IDs are referenced by those alerts. This is a dataset correlation, not a live detection or universal product coverage claim.</p>{alerts.length ? <div className="space-y-2">{alerts.map(a => <div key={a.id} className="flex flex-wrap items-center gap-2 rounded border border-[#222b3f] p-2 text-xs"><PlatTag p={a.platform} /><span className="text-slate-200">{a.name}</span><span className="text-slate-500">{a.id}</span></div>)}</div> : <p className="text-xs text-amber-300">No seeded alert shares this stage's evidence. Investigate telemetry and detection coverage.</p>}</Card><Card title="Validation notes"><textarea aria-label="Purple team validation notes" className={`${field} w-full min-h-24`} value={notes} onChange={e => setNotes(e.target.value)} placeholder="Document observations, gaps and recommended validation…" /><div className="flex gap-2 mt-2"><Btn disabled={!notes.trim()} onClick={() => set(s => ({ notes: `${s.notes}${s.notes ? '\n\n' : ''}Purple validation — ${step.stage}: ${notes.trim()}` }))}>Append to shared incident notes</Btn><Btn onClick={() => set({ page: 'sentinel' })}>Inspect telemetry in Sentinel</Btn></div><p className="mt-2 text-xs text-slate-500">Appending adds to the shared case notes; it does not record a formal control test.</p></Card></>}</div></div></div>;
}

type Lesson = { title: string; content: string; exercise: string; destination: string };
type Course = { id: string; title: string; level: string; description: string; lessons: Lesson[] };
const courses: Course[] = [
  { id: 'foundations', title: 'SOC Foundations', level: 'L1', description: 'Understand triage, classification, and evidence.', lessons: [
    { title: 'Triage the signal', content: 'An alert is a detection, not proof of compromise. Establish who, what, when and where, then compare the activity with a plausible baseline.', exercise: 'Review an alert and identify the entity, timestamp, and a benign explanation.', destination: 'ops' },
    { title: 'Document evidence', content: 'Preserve event identifiers, source, timestamps and observations. Distinguish direct observations from inferences and acknowledge missing data.', exercise: 'Collect a relevant event in Sentinel and review it in incident management.', destination: 'sentinel' },
    { title: 'Choose a disposition', content: 'Classify using multiple corroborating facts. Escalate when uncertainty or impact warrants it; avoid destructive response without appropriate authorization.', exercise: 'Compare an incident with a known benign baseline and record a justified disposition.', destination: 'incidents' },
  ] },
  { id: 'investigation', title: 'Hunting & Investigation', level: 'L2', description: 'Investigate a hypothesis with synthetic telemetry.', lessons: [
    { title: 'Form a hypothesis', content: 'A useful hypothesis identifies a behavior, the telemetry that should show it, and what would count against it.', exercise: 'Pick a hunting hypothesis and state an expected observable behavior.', destination: 'hunting' },
    { title: 'Query and pivot', content: 'Use constrained time windows and entity identifiers to join observations. Review raw records and avoid treating correlation as causation.', exercise: 'Run a query and pivot from an identity to related endpoint events.', destination: 'sentinel' },
    { title: 'Test a detection', content: 'Detection quality depends on both sensitivity and false positives. Test with attack and benign activity and document the limits of the test.', exercise: 'Test a query in detection engineering and examine the results.', destination: 'detection' },
  ] },
  { id: 'response', title: 'Incident Response', level: 'L3', description: 'Use evidence to scope response and communicate uncertainty.', lessons: [
    { title: 'Scope and preserve', content: 'Construct a timeline from independent sources and preserve evidence before actions that may alter volatile state.', exercise: 'Collect supporting evidence and identify at least one visibility gap.', destination: 'dfir' },
    { title: 'Containment tradeoffs', content: 'Containment can interrupt business services. Scope identity, host and network actions; seek approval and document why each action is appropriate.', exercise: 'Review available simulated containment actions and assess their impact.', destination: 'incidents' },
    { title: 'Validate the control', content: 'A simulated exercise checks only the specific behavior and telemetry tested. Record coverage gaps and avoid generalizing to a product or environment.', exercise: 'Replay a stage in Purple Team and compare its events to seeded alerts.', destination: 'purple' },
  ] },
];
const progressKey = 'soc-range-course-progress-v1';
function readProgress(): string[] { try { const value = JSON.parse(sessionStorage.getItem(progressKey) || '[]'); return Array.isArray(value) ? value.filter(x => typeof x === 'string') : []; } catch { return []; } }

/** Local, session-scoped course checklist; does not claim certification or backend LMS integration. */
export function Courses() {
  const { set } = useSession();
  const [courseIndex, setCourseIndex] = useState(0);
  const [lessonIndex, setLessonIndex] = useState(0);
  const [completed, setCompleted] = useState<string[]>(readProgress);
  const course = courses[courseIndex];
  const lesson = course.lessons[lessonIndex];
  const lessonKey = `${course.id}:${lessonIndex}`;
  const toggle = () => { const next = completed.includes(lessonKey) ? completed.filter(x => x !== lessonKey) : [...completed, lessonKey]; setCompleted(next); try { sessionStorage.setItem(progressKey, JSON.stringify(next)); } catch { /* progress remains in memory */ } };
  return <div className="space-y-4"><PageHeader title="Training Courses">Short guided learning paths with optional links to the shared range. Completion is self-reported and stored in this browser session; no certificate or backend LMS is provided.</PageHeader><div className="grid gap-3 md:grid-cols-3">{courses.map((c, i) => { const done = c.lessons.filter((_, n) => completed.includes(`${c.id}:${n}`)).length; return <button key={c.id} className={`text-left rounded-lg border p-4 ${courseIndex === i ? 'border-blue-500 bg-blue-500/10' : 'border-[#222b3f] bg-[#121826] hover:border-slate-600'}`} onClick={() => { setCourseIndex(i); setLessonIndex(0); }}><span className="text-xs text-blue-300">{c.level}</span><h3 className="text-sm font-semibold mt-2">{c.title}</h3><p className="text-xs text-slate-400 mt-2">{c.description}</p><p className="text-xs text-slate-500 mt-3">{done} / {c.lessons.length} lessons marked complete</p></button>; })}</div><div className="grid gap-4 lg:grid-cols-[260px_1fr]"><Card title="Lessons"><div className="space-y-1">{course.lessons.map((l, i) => <button key={l.title} className={`w-full text-left rounded px-3 py-2 text-xs ${lessonIndex === i ? 'bg-blue-500/15 text-blue-200' : 'text-slate-400 hover:bg-slate-800'}`} onClick={() => setLessonIndex(i)}>{completed.includes(`${course.id}:${i}`) ? '✓' : '○'} {i + 1}. {l.title}</button>)}</div></Card><Card title={lesson.title}><div className="space-y-4"><p className="text-sm leading-6 text-slate-300">{lesson.content}</p><div className="rounded border border-[#29334a] bg-[#0b0f17] p-3"><h4 className="text-xs font-semibold text-blue-300">Suggested practice</h4><p className="text-xs leading-5 text-slate-400 mt-2">{lesson.exercise}</p><div className="mt-3"><Btn onClick={() => set({ page: lesson.destination })}>Open related lab</Btn></div></div><div className="flex flex-wrap gap-2"><Btn kind="primary" onClick={toggle}>{completed.includes(lessonKey) ? 'Mark incomplete' : 'Mark lesson complete'}</Btn><Btn disabled={lessonIndex === 0} onClick={() => setLessonIndex(lessonIndex - 1)}>Previous lesson</Btn><Btn disabled={lessonIndex === course.lessons.length - 1} onClick={() => setLessonIndex(lessonIndex + 1)}>Next lesson</Btn></div></div></Card></div></div>;
}
