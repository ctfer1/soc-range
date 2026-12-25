import React, { createContext, useContext, useEffect, useState } from 'react';

export type Role = 'Student' | 'Instructor' | 'Administrator';

export interface Session {
  role: Role;
  page: string;
  selectedIncident: string;
  notes: string;
  hintsUsed: number;
  queries: { q: string; at: number; rows: number }[];
  evidence: string[];
  classification: string;
  techniques: string[];
  actions: string[];
  rootCause: string;
  submitted: boolean;
  closed: Record<string, string>;
  playbook: Record<string, 'pending' | 'running' | 'done'>;
  kql: string;
  contained: string[];
}

const initial: Session = {
  role: 'Student', page: 'dashboard', selectedIncident: 'INC-1001', notes: '', hintsUsed: 0, queries: [], evidence: [], classification: '', techniques: [], actions: [], rootCause: '',
  submitted: false, closed: {}, playbook: {}, kql: 'SigninLogs\n| where TimeGenerated > ago(12h)\n| where ResultType != "0"\n| summarize Failures = count(), Users = dcount(UserPrincipalName) by IPAddress, Location\n| order by Failures desc', contained: [],
};

const KEY = 'soc-range-session-v1';
const Ctx = createContext<{ s: Session; set: (p: Partial<Session> | ((s: Session) => Partial<Session>)) => void; reset: () => void }>(null as any);

export function Provider({ children }: { children: React.ReactNode }) {
  const [s, setS] = useState<Session>(() => { try { return { ...initial, ...JSON.parse(sessionStorage.getItem(KEY) || '{}') }; } catch { return initial; } });
  useEffect(() => { try { sessionStorage.setItem(KEY, JSON.stringify(s)); } catch { /* ignore */ } }, [s]);
  const set = (p: Partial<Session> | ((s: Session) => Partial<Session>)) => setS((cur) => ({ ...cur, ...(typeof p === 'function' ? p(cur) : p) }));
  return <Ctx.Provider value={{ s, set, reset: () => setS(initial) }}>{children}</Ctx.Provider>;
}
export const useSession = () => useContext(Ctx);
