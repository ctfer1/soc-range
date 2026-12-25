import React, { createContext, useContext, useEffect, useMemo, useState } from 'react';
import { initialAlerts, initialIncidents, type Incident, type SecurityAlert, type Asset, assets } from '../data/simulation';

export type Role = 'Student' | 'Instructor' | 'Administrator';
export interface Note { id:string; incidentId:string; body:string; time:string; author:string; }
export interface DetectionRule { id:string; name:string; query:string; severity:string; techniques:string[]; enabled:boolean; status:'Draft'|'Tested'|'Production'; falsePositives:number; truePositives:number; description:string; }
export interface LearnerState { completed:string[]; scores:Record<string,number>; hints:Record<string,number>; notes:Note[]; reports:Record<string,{rootCause:string;classification:string;response:string;submitted:boolean;score?:number}>; }
interface State {
  alerts:SecurityAlert[]; incidents:Incident[]; assets:Asset[]; role:Role; live:boolean;
  learner:LearnerState; detections:DetectionRule[]; activity:string[];
  toast:(message:string)=>void; setRole:(r:Role)=>void; setLive:(v:boolean)=>void;
  updateAlert:(id:string,patch:Partial<SecurityAlert>)=>void; updateIncident:(id:string,patch:Partial<Incident>)=>void;
  containHost:(name:string)=>void; addNote:(incidentId:string,body:string)=>void;
  saveReport:(incidentId:string,rootCause:string,classification:string,response:string)=>void;
  completeScenario:(id:string,score:number)=>void; revealHint:(id:string)=>void;
  saveDetection:(rule:DetectionRule)=>void; addActivity:(text:string)=>void;
  newAlert:(alert:SecurityAlert)=>void;
}
const defaultRules:DetectionRule[] = [
  {id:'RULE-001',name:'Impossible travel and MFA fatigue',query:`SigninLogs\n| where ResultType == '0' and MfaResult == 'Approved' and IPAddress !startswith '10.'\n| project TimeGenerated, UserPrincipalName, IPAddress, MfaResult`,severity:'High',techniques:['T1078','T1621'],enabled:true,status:'Production',falsePositives:2,truePositives:14,description:'Finds successful external authentications for triage against push-bombing activity. Add trusted travel and managed-device context before production use.'},
  {id:'RULE-002',name:'Office parent spawning script interpreter',query:`DeviceProcessEvents\n| where ParentProcessName in~ ('winword.exe','excel.exe','outlook.exe') and FileName in~ ('powershell.exe','cmd.exe','wscript.exe')`,severity:'Critical',techniques:['T1204.002','T1059.001'],enabled:true,status:'Production',falsePositives:1,truePositives:22,description:'Correlates an unusual Office parent-child chain in endpoint process telemetry.'},
  {id:'RULE-003',name:'Rare large outbound transfer',query:`DeviceNetworkEvents\n| where SentBytes > 10000000 and RemoteIP !startswith '10.'\n| project TimeGenerated, DeviceName, RemoteUrl, SentBytes, InitiatingProcessFileName`,severity:'High',techniques:['T1041'],enabled:false,status:'Tested',falsePositives:5,truePositives:9,description:'Detects significant outbound byte volume; needs destination rarity and business-service exclusions.'},
];
const initialLearner:LearnerState={completed:['BEG-001'],scores:{'BEG-001':88},hints:{},notes:[],reports:{}};
function load<T>(key:string,fallback:T):T { try { const v=localStorage.getItem(key); return v?{...fallback,...JSON.parse(v)}:fallback; } catch { return fallback; } }
const Context=createContext<State|null>(null);
export function RangeProvider({children}:{children:React.ReactNode}) {
  const [alerts,setAlerts]=useState<SecurityAlert[]>(initialAlerts);
  const [incidents,setIncidents]=useState<Incident[]>(initialIncidents);
  const [hosts,setHosts]=useState<Asset[]>(assets);
  const [role,setRole]=useState<Role>('Student');
  const [live,setLive]=useState(true);
  const [learner,setLearner]=useState<LearnerState>(()=>load('aegis-learner-v1',initialLearner));
  const [detections,setDetections]=useState<DetectionRule[]>(defaultRules);
  const [activity,setActivity]=useState<string[]>(['14:29 · INC-2048 investigation opened','14:24 · Analyst assignment updated','14:18 · Rare outbound transfer alert received','14:07 · XSOAR correlation completed']);
  const [message,setMessage]=useState('');
  useEffect(()=>{ localStorage.setItem('aegis-learner-v1',JSON.stringify(learner)); },[learner]);
  useEffect(()=>{ if(!message)return; const t=setTimeout(()=>setMessage(''),3500); return()=>clearTimeout(t); },[message]);
  const toast=(m:string)=>setMessage(m);
  const addActivity=(text:string)=>setActivity(a=>[`${new Date().toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'})} · ${text}`,...a].slice(0,30));
  const value=useMemo<State>(()=>({
    alerts,incidents,assets:hosts,role,live,learner,detections,activity,toast,setRole,setLive,
    updateAlert:(id,patch)=>{setAlerts(xs=>xs.map(x=>x.id===id?{...x,...patch}:x));addActivity(`${id} updated: ${Object.keys(patch).join(', ')}`);toast('Alert updated');},
    updateIncident:(id,patch)=>{setIncidents(xs=>xs.map(x=>x.id===id?{...x,...patch}:x));addActivity(`${id} updated: ${Object.keys(patch).join(', ')}`);toast('Incident updated');},
    containHost:(name)=>{setHosts(xs=>xs.map(x=>x.name===name?{...x,health: x.health==='Contained'?'Online':'Contained'}:x));setIncidents(xs=>xs.map(i=>i.hosts.includes(name)?{...i,status:'Contained'}:i));setAlerts(xs=>xs.map(a=>a.host===name?{...a,status:'Contained'}:a));addActivity(`${name} containment state changed`);toast(`Simulated network containment updated for ${name}`);},
    addNote:(incidentId,body)=>{const n={id:crypto.randomUUID(),incidentId,body,time:new Date().toISOString(),author:'Alex Morgan'};setLearner(s=>({...s,notes:[n,...s.notes]}));addActivity(`Evidence note added to ${incidentId}`);toast('Investigation note saved');},
    saveReport:(incidentId,rootCause,classification,response)=>{setLearner(s=>({...s,reports:{...s.reports,[incidentId]:{rootCause,classification,response,submitted:true}}}));addActivity(`Incident report submitted for ${incidentId}`);toast('Report submitted for automated evaluation');},
    completeScenario:(id,score)=>{setLearner(s=>({...s,completed:[...new Set([...s.completed,id])],scores:{...s.scores,[id]:Math.max(s.scores[id]||0,score)}}));addActivity(`Scenario ${id} completed with ${score}%`);toast(`Assessment submitted · Score ${score}%`);},
    revealHint:(id)=>setLearner(s=>({...s,hints:{...s.hints,[id]:Math.min(3,(s.hints[id]||0)+1)}})),
    saveDetection:(rule)=>{setDetections(xs=>xs.some(x=>x.id===rule.id)?xs.map(x=>x.id===rule.id?rule:x):[rule,...xs]);addActivity(`Detection ${rule.name} saved`);toast('Detection rule saved');},
    newAlert:(alert)=>{setAlerts(a=>[alert,...a]);addActivity(`New synthetic alert ${alert.id}`);},
    addActivity,
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }),[alerts,incidents,hosts,role,live,learner,detections,activity,message]);
  return <Context.Provider value={value}>{children}{message&&<div className="fixed bottom-5 right-5 z-[100] max-w-md rounded-lg border border-emerald-400/25 bg-[#10251f] px-4 py-3 text-sm text-emerald-100 shadow-2xl"><span className="mr-2 text-emerald-400">✓</span>{message}</div>}</Context.Provider>;
}
export function useRange(){const v=useContext(Context);if(!v)throw new Error('RangeProvider missing');return v;}
