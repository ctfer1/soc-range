// Central SOC simulation engine. One seeded world -> shared telemetry for every console.
// All data is synthetic. Domains use reserved example TLDs; IPs use RFC 5737 documentation ranges.
import type { Row, Tables } from '../kql/engine';

export const NOW = Date.parse('2026-12-23T12:00:00Z');
const MIN = 60000, HOUR = 3600000;

export type Platform = 'Sentinel' | 'Defender' | 'CortexXDR' | 'Falcon' | 'XSOAR';
export interface User { upn: string; name: string; dept: string; title: string; host: string; privileged?: boolean }
export interface Asset { name: string; kind: 'Workstation' | 'Server' | 'Cloud'; os: string; ip: string; owner?: string; criticality: 'Low' | 'Medium' | 'High' | 'Critical'; edr: { cortex: boolean; falcon: boolean; mde: boolean } }
export interface Alert {
  id: string; time: number; name: string; severity: 'Informational' | 'Low' | 'Medium' | 'High'; platform: Platform;
  entity: string; techniques: string[]; incidentId: string | null; evidence: string[]; description: string; status: 'New' | 'Active' | 'Closed';
  truth: 'TruePositive' | 'FalsePositive' | 'Benign';
}
export interface Incident { id: string; title: string; severity: Alert['severity']; status: 'New' | 'Active' | 'Closed'; owner: string; created: number; alertIds: string[]; classification: 'TruePositive' | 'FalsePositive' | 'Undetermined' }
export interface Ioc { type: 'ip' | 'domain' | 'sha256' | 'url' | 'email' | 'account'; value: string; note: string; confidence: number; malicious: boolean }
export interface TimelineStep { t: number; stage: string; tactic: string; technique: string; summary: string; platforms: Platform[]; evidence: string[] }

function rng(seed: number) {
  let a = seed >>> 0;
  return () => { a |= 0; a = (a + 0x6d2b79f5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
}
const iso = (ms: number) => new Date(ms).toISOString();

const FIRST = ['Julien', 'Camille', 'Nadia', 'Lucas', 'Emma', 'Hugo', 'Sofia', 'Thomas', 'Chloe', 'Mehdi', 'Ines', 'Paul', 'Lea', 'Karim', 'Manon', 'Antoine', 'Sarah', 'Victor', 'Zoe', 'Yanis', 'Alice', 'Bastien', 'Clara', 'Dylan'];
const LAST = ['Moreau', 'Lefevre', 'Benali', 'Garnier', 'Roux', 'Petit', 'Marchand', 'Girard', 'Faure', 'Bonnet', 'Dupuis', 'Henry', 'Lambert', 'Masson', 'Perrin', 'Blanc', 'Chevalier', 'Gauthier', 'Meyer', 'Colin', 'Vidal', 'Noel', 'Rey', 'Barre'];
const DEPTS: [string, string][] = [['Finance', 'Financial Analyst'], ['Finance', 'Accountant'], ['HR', 'HR Partner'], ['Engineering', 'Software Engineer'], ['Engineering', 'DevOps Engineer'], ['Sales', 'Account Executive'], ['Legal', 'Counsel'], ['IT', 'Sysadmin'], ['Marketing', 'Designer']];

export interface World {
  seed: number; domain: string; users: User[]; assets: Asset[]; tables: Tables; alerts: Alert[]; incidents: Incident[];
  iocs: Ioc[]; timeline: TimelineStep[]; truth: { rootCause: string; patientZero: string; compromisedAccounts: string[]; affectedHosts: string[]; dataLoss: string; techniques: string[]; explanation: string[] };
}

export function buildWorld(seed = 1337): World {
  const R = rng(seed);
  const pick = <T,>(a: T[]) => a[Math.floor(R() * a.length)];
  const DOMAIN = 'contoso-lab.example';
  const users: User[] = FIRST.map((f, i) => {
    const l = LAST[i];
    const [dept, title] = DEPTS[i % DEPTS.length];
    return { upn: `${f[0].toLowerCase()}.${l.toLowerCase()}@${DOMAIN}`, name: `${f} ${l}`, dept, title, host: `WS-${dept.slice(0, 3).toUpperCase()}-${String(i + 1).padStart(2, '0')}` };
  });
  // fixed cast members for the flagship story
  const victim = users[0]; // j.moreau, Finance
  victim.upn = `j.moreau@${DOMAIN}`; victim.host = 'WS-FIN-07'; victim.name = 'Julien Moreau'; victim.dept = 'Finance'; victim.title = 'Financial Analyst';
  const travel = users[1]; travel.upn = `c.lefevre@${DOMAIN}`; travel.name = 'Camille Lefevre';
  const svcBackup: User = { upn: `svc-backup@${DOMAIN}`, name: 'svc-backup (service account)', dept: 'IT', title: 'Service Account', host: 'SRV-BKP-01', privileged: true };
  const svcIt: User = { upn: `svc-it-automation@${DOMAIN}`, name: 'svc-it-automation', dept: 'IT', title: 'Service Account', host: 'WS-IT-02', privileged: true };
  users.push(svcBackup, svcIt);

  const assets: Asset[] = users.filter((u) => !u.privileged).map((u, i) => ({ name: u.host, kind: 'Workstation', os: 'Windows 11 23H2', ip: `10.20.${1 + (i % 4)}.${10 + i}`, owner: u.upn, criticality: u.dept === 'Finance' ? 'High' : 'Medium', edr: { cortex: true, falcon: i % 5 !== 3, mde: true } }));
  assets.push({ name: 'WS-IT-02', kind: 'Workstation', os: 'Windows 11 23H2', ip: '10.20.5.12', owner: svcIt.upn, criticality: 'High', edr: { cortex: true, falcon: true, mde: true } });
  assets.push({ name: 'SRV-DC-01', kind: 'Server', os: 'Windows Server 2022', ip: '10.10.0.5', criticality: 'Critical', edr: { cortex: true, falcon: true, mde: true } });
  assets.push({ name: 'SRV-FILE-01', kind: 'Server', os: 'Windows Server 2019', ip: '10.10.0.21', criticality: 'High', edr: { cortex: false, falcon: false, mde: false } });
  assets.push({ name: 'SRV-APP-02', kind: 'Server', os: 'Windows Server 2022', ip: '10.10.0.34', criticality: 'High', edr: { cortex: true, falcon: true, mde: true } });
  assets.push({ name: 'SRV-BKP-01', kind: 'Server', os: 'Windows Server 2022', ip: '10.10.0.40', criticality: 'High', edr: { cortex: true, falcon: false, mde: true } });
  assets.push({ name: 'vm-az-web-01', kind: 'Cloud', os: 'Ubuntu 22.04 (Azure)', ip: '172.16.4.10', criticality: 'Medium', edr: { cortex: false, falcon: true, mde: true } });
  assets.push({ name: 'stfinancearchive', kind: 'Cloud', os: 'Azure Storage Account', ip: 'n/a', criticality: 'High', edr: { cortex: false, falcon: false, mde: false } });
  const ipOf = (h: string) => assets.find((a) => a.name === h)?.ip ?? '10.20.9.9';

  const T: Tables = { SigninLogs: [], SecurityEvent: [], DeviceProcessEvents: [], DeviceNetworkEvents: [], DnsEvents: [], OfficeActivity: [], EmailEvents: [], AzureActivity: [], SecurityAlert: [], ThreatIntelligenceIndicator: [] };
  let seq = 0;
  const add = (table: string, time: number, row: Row, _truth = false) => {
    const _id = `${table.slice(0, 3).toUpperCase()}-${String(++seq).padStart(5, '0')}`;
    T[table].push({ TimeGenerated: iso(time), ...row, _id, _truth });
    return _id;
  };

  // ---------- benign baseline (24h) ----------
  const T_START = NOW - 24 * HOUR;
  const workHour = (day: number) => day + 7 * HOUR + R() * 10 * HOUR;
  const benignProcs: [string, string, string][] = [['chrome.exe', '"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"', 'explorer.exe'], ['OUTLOOK.EXE', '"C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE"', 'explorer.exe'], ['Teams.exe', '"C:\\Users\\%u\\AppData\\Local\\Microsoft\\Teams\\Teams.exe"', 'explorer.exe'], ['EXCEL.EXE', '"C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE" /e', 'explorer.exe'], ['msedge.exe', '"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe"', 'explorer.exe'], ['Code.exe', '"C:\\Users\\%u\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe"', 'explorer.exe'], ['OneDrive.exe', '"C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe" /background', 'explorer.exe'], ['svchost.exe', 'C:\\Windows\\system32\\svchost.exe -k netsvcs -p', 'services.exe']];
  const benignDomains = ['login.microsoftonline.com', 'outlook.office365.com', 'teams.microsoft.com', 'github.com', 'www.google.com', 'update.microsoft.com', 'slack.com', 'cdn.jsdelivr.net', 'login.salesforce.com', 'sharepoint.com', 'zoom.us', 'fonts.googleapis.com'];
  const benignIps = ['13.107.42.14', '52.96.166.130', '140.82.112.3', '142.250.74.36', '20.190.159.4', '151.101.1.69', '104.18.32.47'];
  const cities: [string, string][] = [['Paris, FR', '192.0.2.10'], ['Lyon, FR', '192.0.2.44'], ['Paris, FR', '192.0.2.18'], ['Marseille, FR', '192.0.2.62']];
  const apps = ['Office 365 Exchange Online', 'Microsoft Teams', 'SharePoint Online', 'Azure Portal', 'Microsoft Office'];

  users.filter((u) => !u.privileged).forEach((u, idx) => {
    const [loc, ip] = cities[idx % cities.length];
    const n = 3 + Math.floor(R() * 4);
    for (let i = 0; i < n; i++) {
      const t = workHour(T_START + (R() < 0.35 ? 0 : 1) * 0) + (R() < 0.3 ? -12 * HOUR : 0);
      const tt = NOW - R() * 22 * HOUR;
      const hr = new Date(tt).getUTCHours();
      if (hr < 6 || hr > 18) { i--; continue; }
      void t;
      add('SigninLogs', tt, { UserPrincipalName: u.upn, IPAddress: ip, Location: loc, AppDisplayName: pick(apps), ResultType: '0', ResultDescription: 'Success', ClientAppUsed: 'Browser', DeviceCompliant: true, RiskLevel: 'none', UserAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120' });
    }
    if (R() < 0.25) add('SigninLogs', NOW - R() * 20 * HOUR, { UserPrincipalName: u.upn, IPAddress: ip, Location: loc, AppDisplayName: 'Office 365 Exchange Online', ResultType: '50126', ResultDescription: 'Invalid username or password', ClientAppUsed: 'Browser', DeviceCompliant: true, RiskLevel: 'none', UserAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120' });
    for (let i = 0; i < 28; i++) {
      const tt = NOW - R() * 22 * HOUR; const hr = new Date(tt).getUTCHours(); if (hr < 6 || hr > 18) { i--; continue; }
      const [fn, cl, parent] = pick(benignProcs);
      const pid = 1000 + Math.floor(R() * 60000);
      add('DeviceProcessEvents', tt, { DeviceName: u.host, AccountName: u.upn.split('@')[0], FileName: fn, ProcessCommandLine: cl.replace('%u', u.upn.split('@')[0]), InitiatingProcessFileName: parent, ProcessId: pid, InitiatingProcessId: 700, SHA256: 'b0' + (pid * 7919).toString(16).padStart(62, '0'), SignatureStatus: 'Signed' });
    }
    for (let i = 0; i < 45; i++) {
      const tt = NOW - R() * 22 * HOUR; const hr = new Date(tt).getUTCHours(); if (hr < 6 || hr > 18) { i--; continue; }
      const d = pick(benignDomains);
      add('DnsEvents', tt, { Computer: u.host, ClientIP: ipOf(u.host), Name: d, QueryType: 'A', Result: pick(benignIps) });
      if (i % 3 === 0) add('DeviceNetworkEvents', tt + 500, { DeviceName: u.host, RemoteIP: pick(benignIps), RemotePort: 443, RemoteUrl: d, BytesSent: Math.floor(R() * 30000), InitiatingProcessFileName: pick(['chrome.exe', 'msedge.exe', 'Teams.exe', 'OUTLOOK.EXE']), ActionType: 'ConnectionSuccess' });
    }
    add('SecurityEvent', NOW - R() * 8 * HOUR, { Computer: u.host, EventID: 4624, Activity: '4624 - An account was successfully logged on', Account: `CONTOSO\\${u.upn.split('@')[0]}`, LogonType: 2, IpAddress: '-' });
    if (R() < 0.6) add('EmailEvents', NOW - R() * 20 * HOUR, { RecipientEmailAddress: u.upn, SenderFromAddress: pick(['newsletter@vendor-news.example', 'noreply@billing.example', 'hr-comms@contoso-lab.example']), Subject: pick(['Weekly digest', 'Invoice available', 'Benefits enrollment reminder']), ThreatTypes: '', DeliveryAction: 'Delivered' });
  });

  // ---------- benign-but-noisy decoys ----------
  // 1) Legit travel: c.lefevre signs in from Madrid with compliant device and MFA
  const travelIds = [add('SigninLogs', NOW - 5 * HOUR, { UserPrincipalName: travel.upn, IPAddress: '198.51.100.140', Location: 'Madrid, ES', AppDisplayName: 'Office 365 Exchange Online', ResultType: '0', ResultDescription: 'Success (MFA satisfied)', ClientAppUsed: 'Browser', DeviceCompliant: true, RiskLevel: 'low', UserAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120' })];
  add('EmailEvents', NOW - 6 * HOUR, { RecipientEmailAddress: travel.upn, SenderFromAddress: 'travel@corp-travel.example', Subject: 'Your itinerary: Paris → Madrid', ThreatTypes: '', DeliveryAction: 'Delivered' });
  // 2) IT automation using encoded PowerShell nightly
  const itCmd = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand R2V0LUhvdEZpeCB8IEV4cG9ydC1Dc3Y=';
  const itIds: string[] = [];
  for (let d = 0; d < 2; d++) {
    const t = NOW - 10 * HOUR - d * 24 * HOUR;
    const pid = 4400 + d;
    itIds.push(add('DeviceProcessEvents', t, { DeviceName: 'WS-IT-02', AccountName: 'svc-it-automation', FileName: 'powershell.exe', ProcessCommandLine: itCmd, InitiatingProcessFileName: 'ccmexec.exe', ProcessId: pid, InitiatingProcessId: 3100, SHA256: 'a1' + '0'.repeat(62), SignatureStatus: 'Signed' }));
  }
  // 3) Nightly backup archive job
  const bkpIds: string[] = [];
  for (let d = 0; d < 2; d++) {
    const t = NOW - 11 * HOUR - d * 24 * HOUR;
    bkpIds.push(add('SecurityEvent', t, { Computer: 'SRV-FILE-01', EventID: 4624, Activity: '4624 - An account was successfully logged on', Account: 'CONTOSO\\svc-backup', LogonType: 3, IpAddress: '10.10.0.40' }));
    bkpIds.push(add('DeviceProcessEvents', t + MIN, { DeviceName: 'SRV-BKP-01', AccountName: 'svc-backup', FileName: '7z.exe', ProcessCommandLine: '7z.exe a -t7z D:\\nightly\\fileshare_' + d + '.7z \\\\SRV-FILE-01\\Shared', InitiatingProcessFileName: 'veeamagent.exe', ProcessId: 5200 + d, InitiatingProcessId: 5100, SHA256: 'c3' + '1'.repeat(62), SignatureStatus: 'Signed' }));
  }

  // ---------- flagship incident: "Operation Quiet Ledger" (fictional) ----------
  const T0 = NOW - 9 * HOUR;
  const ATT_IP = '203.0.113.77', ATT_IP2 = '198.51.100.23';
  const C2_DOM = 'cdn-update-sync.example', C2_IP = '192.0.2.88', EXFIL_DOM = 'files-relay.example', EXFIL_IP = '192.0.2.99';
  const timeline: TimelineStep[] = [];
  const step = (s: TimelineStep) => timeline.push(s);
  const ev: Record<string, string[]> = { spray: [], mfa: [], mail: [], rdp: [], ps: [], task: [], lsass: [], lat: [], dns: [], arc: [], exfil: [] };

  // Stage 1: password spray (T1110.003) against Finance + others
  const sprayTargets = users.filter((u) => !u.privileged).slice(0, 12);
  for (let i = 0; i < 70; i++) {
    const u = sprayTargets[i % sprayTargets.length];
    ev.spray.push(add('SigninLogs', T0 + i * 33000, { UserPrincipalName: u.upn, IPAddress: i % 2 ? ATT_IP : ATT_IP2, Location: i % 2 ? 'Amsterdam, NL' : 'Frankfurt, DE', AppDisplayName: 'Azure Active Directory PowerShell', ResultType: '50126', ResultDescription: 'Invalid username or password', ClientAppUsed: 'Other clients; IMAP4', DeviceCompliant: false, RiskLevel: 'medium', UserAgent: 'python-requests/2.31' }, true));
  }
  ev.spray.push(add('SigninLogs', T0 + 41 * MIN, { UserPrincipalName: victim.upn, IPAddress: ATT_IP, Location: 'Amsterdam, NL', AppDisplayName: 'Office 365 Exchange Online', ResultType: '50074', ResultDescription: 'Strong Authentication required', ClientAppUsed: 'Browser', DeviceCompliant: false, RiskLevel: 'medium', UserAgent: 'Mozilla/5.0 (X11; Linux x86_64) Firefox/121' }, true));
  step({ t: T0, stage: '1. Password spray', tactic: 'Credential Access', technique: 'T1110.003', summary: '70 failed sign-ins across 12 accounts from 2 external IPs using legacy IMAP/PowerShell clients', platforms: ['Sentinel', 'Defender'], evidence: ev.spray });
  // Stage 2: MFA fatigue (T1621)
  for (let i = 0; i < 9; i++) ev.mfa.push(add('SigninLogs', T0 + 42 * MIN + i * 70000, { UserPrincipalName: victim.upn, IPAddress: ATT_IP, Location: 'Amsterdam, NL', AppDisplayName: 'Office 365 Exchange Online', ResultType: '500121', ResultDescription: 'Authentication failed during strong authentication request (user denied/no response)', ClientAppUsed: 'Browser', DeviceCompliant: false, RiskLevel: 'medium', UserAgent: 'Mozilla/5.0 (X11; Linux x86_64) Firefox/121' }, true));
  ev.mfa.push(add('SigninLogs', T0 + 54 * MIN, { UserPrincipalName: victim.upn, IPAddress: ATT_IP, Location: 'Amsterdam, NL', AppDisplayName: 'Office 365 Exchange Online', ResultType: '0', ResultDescription: 'Success (MFA approved)', ClientAppUsed: 'Browser', DeviceCompliant: false, RiskLevel: 'high', UserAgent: 'Mozilla/5.0 (X11; Linux x86_64) Firefox/121' }, true));
  step({ t: T0 + 42 * MIN, stage: '2. MFA fatigue → account takeover', tactic: 'Credential Access', technique: 'T1621', summary: '9 MFA prompts denied/unanswered then approved; victim J. Moreau signs in from Amsterdam on a non-compliant device', platforms: ['Sentinel', 'Defender'], evidence: ev.mfa });
  // Stage 3: mailbox abuse (T1114.003 / T1564.008)
  ev.mail.push(add('OfficeActivity', T0 + 62 * MIN, { UserId: victim.upn, Operation: 'New-InboxRule', ClientIP: ATT_IP, OfficeWorkload: 'Exchange', Parameters: '{"Name":"..","ForwardTo":"archive.mailbox@mail-sync.example","DeleteMessage":true,"SubjectContainsWords":"invoice,payment,wire"}' }, true));
  for (let i = 0; i < 6; i++) ev.mail.push(add('OfficeActivity', T0 + 64 * MIN + i * 40000, { UserId: victim.upn, Operation: 'MailItemsAccessed', ClientIP: ATT_IP, OfficeWorkload: 'Exchange', Parameters: `{"Folder":"${pick(['Inbox', 'Sent Items', 'Finance/Q4'])}","Count":${40 + i * 31}}` }, true));
  step({ t: T0 + 62 * MIN, stage: '3. Mailbox rule & collection', tactic: 'Collection', technique: 'T1114.003', summary: 'Hidden inbox rule forwards finance-related mail externally and deletes originals; bulk MailItemsAccessed', platforms: ['Sentinel', 'Defender'], evidence: ev.mail });
  // Stage 4: VPN + RDP to victim workstation (T1078, T1021.001)
  ev.rdp.push(add('SigninLogs', T0 + 88 * MIN, { UserPrincipalName: victim.upn, IPAddress: ATT_IP, Location: 'Amsterdam, NL', AppDisplayName: 'Corporate VPN (SAML)', ResultType: '0', ResultDescription: 'Success', ClientAppUsed: 'Other clients', DeviceCompliant: false, RiskLevel: 'high', UserAgent: 'GlobalProtect/6.1' }, true));
  ev.rdp.push(add('SecurityEvent', T0 + 92 * MIN, { Computer: 'WS-FIN-07', EventID: 4624, Activity: '4624 - An account was successfully logged on', Account: 'CONTOSO\\j.moreau', LogonType: 10, IpAddress: '10.8.0.44' }, true));
  step({ t: T0 + 88 * MIN, stage: '4. VPN + RDP to victim workstation', tactic: 'Initial Access / Lateral Movement', technique: 'T1021.001', summary: 'Stolen identity connects over VPN (10.8.0.44) and RDPs (LogonType 10) into WS-FIN-07 at 08:32 local — outside normal hours', platforms: ['Sentinel', 'CortexXDR', 'Defender', 'Falcon'], evidence: ev.rdp });
  // Stage 5: encoded PowerShell, process chain (T1059.001) on WS-FIN-07
  const P = { svc: 880, expl: 4120, cmd: 6212, ps: 7340, rundll: 8010, schtasks: 8104 };
  const proc = (t: number, file: string, cmd: string, parent: string, pid: number, ppid: number, sha = '', sig = 'Signed', acct = 'j.moreau') =>
    add('DeviceProcessEvents', t, { DeviceName: 'WS-FIN-07', AccountName: acct, FileName: file, ProcessCommandLine: cmd, InitiatingProcessFileName: parent, ProcessId: pid, InitiatingProcessId: ppid, SHA256: sha || 'd4' + (pid * 104729).toString(16).padStart(62, '0'), SignatureStatus: sig }, true);
  const t5 = T0 + 97 * MIN;
  ev.ps.push(proc(t5, 'explorer.exe', 'C:\\Windows\\Explorer.EXE', 'userinit.exe', P.expl, P.svc));
  ev.ps.push(proc(t5 + 20000, 'cmd.exe', 'cmd.exe /c powershell -nop -w hidden -ep bypass -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA', 'explorer.exe', P.cmd, P.expl));
  ev.ps.push(proc(t5 + 22000, 'powershell.exe', 'powershell -nop -w hidden -ep bypass -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA', 'cmd.exe', P.ps, P.cmd, 'e5' + '9'.repeat(62)));
  ev.ps.push(add('DeviceNetworkEvents', t5 + 30000, { DeviceName: 'WS-FIN-07', RemoteIP: C2_IP, RemotePort: 443, RemoteUrl: `https://${C2_DOM}/update/agent.bin`, BytesSent: 912, InitiatingProcessFileName: 'powershell.exe', ActionType: 'ConnectionSuccess' }, true));
  ev.ps.push(proc(t5 + 41000, 'syncagent.exe', 'C:\\Users\\j.moreau\\AppData\\Roaming\\SyncHelper\\syncagent.exe', 'powershell.exe', 7410, P.ps, 'f6' + 'a'.repeat(62), 'Unsigned'));
  step({ t: t5, stage: '5. Hidden encoded PowerShell → payload', tactic: 'Execution', technique: 'T1059.001', summary: 'explorer→cmd→powershell (-w hidden -enc) downloads syncagent.exe from cdn-update-sync.example and runs it from AppData', platforms: ['CortexXDR', 'Defender', 'Falcon', 'Sentinel'], evidence: ev.ps });
  // Stage 6: persistence scheduled task (T1053.005)
  ev.task.push(proc(T0 + 101 * MIN, 'schtasks.exe', 'schtasks /create /tn "OneDrive Sync Helper" /tr "C:\\Users\\j.moreau\\AppData\\Roaming\\SyncHelper\\syncagent.exe" /sc onlogon /rl highest', 'syncagent.exe', P.schtasks, 7410));
  ev.task.push(add('SecurityEvent', T0 + 101 * MIN + 2000, { Computer: 'WS-FIN-07', EventID: 4698, Activity: '4698 - A scheduled task was created', Account: 'CONTOSO\\j.moreau', LogonType: 0, IpAddress: '-' }, true));
  step({ t: T0 + 101 * MIN, stage: '6. Persistence via scheduled task', tactic: 'Persistence', technique: 'T1053.005', summary: 'Task disguised as "OneDrive Sync Helper" runs the unsigned payload at logon with highest privileges', platforms: ['CortexXDR', 'Defender', 'Sentinel'], evidence: ev.task });
  // Stage 7: credential dumping (T1003.001) — Falcon-specific coverage
  ev.lsass.push(proc(T0 + 118 * MIN, 'rundll32.exe', 'rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 692 C:\\Windows\\Temp\\vmware-tmp.dmp full', 'syncagent.exe', P.rundll, 7410, '', 'Signed'));
  ev.lsass.push(add('SecurityEvent', T0 + 118 * MIN + 1500, { Computer: 'WS-FIN-07', EventID: 4656, Activity: '4656 - A handle to an object was requested (lsass.exe)', Account: 'CONTOSO\\j.moreau', LogonType: 0, IpAddress: '-' }, true));
  step({ t: T0 + 118 * MIN, stage: '7. LSASS memory dump', tactic: 'Credential Access', technique: 'T1003.001', summary: 'Signed binary rundll32 loads comsvcs.dll MiniDump against lsass PID 692 → dump staged in Windows\\Temp', platforms: ['CortexXDR', 'Falcon', 'Defender'], evidence: ev.lsass });
  // Stage 8: lateral movement to file server with svc-backup (T1021.002 / T1569.002)
  const tL = T0 + 140 * MIN;
  ev.lat.push(add('SecurityEvent', tL, { Computer: 'SRV-FILE-01', EventID: 4624, Activity: '4624 - An account was successfully logged on', Account: 'CONTOSO\\svc-backup', LogonType: 3, IpAddress: ipOf('WS-FIN-07') }, true));
  ev.lat.push(add('SecurityEvent', tL + 3000, { Computer: 'SRV-FILE-01', EventID: 5140, Activity: '5140 - A network share object was accessed (ADMIN$)', Account: 'CONTOSO\\svc-backup', LogonType: 3, IpAddress: ipOf('WS-FIN-07') }, true));
  ev.lat.push(add('SecurityEvent', tL + 6000, { Computer: 'SRV-FILE-01', EventID: 7045, Activity: '7045 - A service was installed (PSEXESVC)', Account: 'CONTOSO\\svc-backup', LogonType: 0, IpAddress: ipOf('WS-FIN-07') }, true));
  ev.lat.push(add('DeviceNetworkEvents', tL - 2000, { DeviceName: 'WS-FIN-07', RemoteIP: ipOf('SRV-FILE-01'), RemotePort: 445, RemoteUrl: '', BytesSent: 48211, InitiatingProcessFileName: 'syncagent.exe', ActionType: 'ConnectionSuccess' }, true));
  step({ t: tL, stage: '8. Lateral movement to SRV-FILE-01', tactic: 'Lateral Movement', technique: 'T1021.002', summary: 'Compromised svc-backup logs on (type 3) from the workstation — not the backup server — touches ADMIN$ and installs PSEXESVC. SRV-FILE-01 has no EDR agent.', platforms: ['Sentinel', 'CortexXDR'], evidence: ev.lat });
  // Stage 9: C2 beaconing DNS (T1071.004) — 6h of ~5-min intervals with jitter
  for (let t = T0 + 106 * MIN; t < NOW - 20 * MIN; t += 5 * MIN + Math.floor((R() - 0.5) * 30000)) {
    ev.dns.push(add('DnsEvents', t, { Computer: 'WS-FIN-07', ClientIP: ipOf('WS-FIN-07'), Name: C2_DOM, QueryType: R() < 0.2 ? 'TXT' : 'A', Result: C2_IP }, true));
  }
  step({ t: T0 + 106 * MIN, stage: '9. DNS beaconing', tactic: 'Command and Control', technique: 'T1071.004', summary: `Regular ~5 min DNS lookups for ${C2_DOM} from WS-FIN-07 for 6+ hours with TXT responses`, platforms: ['Sentinel', 'CortexXDR', 'Falcon'], evidence: ev.dns.slice(0, 25) });
  // Stage 10: staging + exfil (T1560.001, T1567/T1041)
  const tA = T0 + 175 * MIN;
  ev.arc.push(add('DeviceProcessEvents', tA, { DeviceName: 'SRV-FILE-01', AccountName: 'svc-backup', FileName: '7z.exe', ProcessCommandLine: '7z.exe a -p******** C:\\Windows\\Temp\\ledger_q4.7z D:\\Shares\\Finance\\*', InitiatingProcessFileName: 'PSEXESVC.exe', ProcessId: 9100, InitiatingProcessId: 9001, SHA256: 'c3' + '1'.repeat(62), SignatureStatus: 'Signed' }, true));
  ev.arc.push(add('SecurityEvent', tA + 30000, { Computer: 'SRV-FILE-01', EventID: 4663, Activity: '4663 - An attempt was made to access an object (1,847 files read in Finance share)', Account: 'CONTOSO\\svc-backup', LogonType: 0, IpAddress: '-' }, true));
  step({ t: tA, stage: '10a. Data staging', tactic: 'Collection', technique: 'T1560.001', summary: 'Password-protected 7z archive of the Finance share created in Windows\\Temp, outside the normal backup path (D:\\nightly) and hours', platforms: ['Sentinel'], evidence: ev.arc });
  const tE = T0 + 205 * MIN;
  ev.exfil.push(add('DeviceNetworkEvents', tE, { DeviceName: 'SRV-FILE-01', RemoteIP: EXFIL_IP, RemotePort: 443, RemoteUrl: `https://${EXFIL_DOM}/upload`, BytesSent: 2469606195, InitiatingProcessFileName: 'curl.exe', ActionType: 'ConnectionSuccess' }, true));
  ev.exfil.push(add('DnsEvents', tE - 1000, { Computer: 'SRV-FILE-01', ClientIP: ipOf('SRV-FILE-01'), Name: EXFIL_DOM, QueryType: 'A', Result: EXFIL_IP }, true));
  ev.exfil.push(add('AzureActivity', tE + 20 * MIN, { Caller: victim.upn, OperationName: 'Microsoft.Storage/storageAccounts/listKeys/action', ResourceId: '/subscriptions/0000/resourceGroups/rg-fin/providers/Microsoft.Storage/storageAccounts/stfinancearchive', ActivityStatus: 'Succeeded', CallerIpAddress: ATT_IP }, true));
  step({ t: tE, stage: '11. Exfiltration to external host', tactic: 'Exfiltration', technique: 'T1041', summary: '≈2.3 GB sent from SRV-FILE-01 (no EDR) to files-relay.example; same attacker IP later lists storage account keys (cloud pivot)', platforms: ['Sentinel', 'Defender'], evidence: ev.exfil });

  // ---------- IOCs ----------
  const iocs: Ioc[] = [
    { type: 'ip', value: ATT_IP, note: 'Spray / MFA-fatigue / mailbox / VPN source (Amsterdam, NL)', confidence: 95, malicious: true },
    { type: 'ip', value: ATT_IP2, note: 'Password spray source (Frankfurt, DE)', confidence: 80, malicious: true },
    { type: 'domain', value: C2_DOM, note: 'C2 / payload hosting, 5-min DNS beaconing', confidence: 97, malicious: true },
    { type: 'ip', value: C2_IP, note: 'Resolves for ' + C2_DOM, confidence: 90, malicious: true },
    { type: 'domain', value: EXFIL_DOM, note: 'Exfiltration endpoint (2.3 GB upload)', confidence: 95, malicious: true },
    { type: 'sha256', value: 'f6' + 'a'.repeat(62), note: 'syncagent.exe — unsigned payload in AppData\\Roaming', confidence: 92, malicious: true },
    { type: 'email', value: 'archive.mailbox@mail-sync.example', note: 'External forwarding target of malicious inbox rule', confidence: 90, malicious: true },
    { type: 'account', value: 'j.moreau', note: 'Initially compromised identity', confidence: 100, malicious: false },
    { type: 'account', value: 'svc-backup', note: 'Abused service account (lateral movement)', confidence: 100, malicious: false },
    { type: 'ip', value: '198.51.100.140', note: 'c.lefevre legit travel (Madrid) — benign', confidence: 5, malicious: false },
    { type: 'sha256', value: 'a1' + '0'.repeat(62), note: 'IT automation PowerShell host — benign', confidence: 3, malicious: false },
  ];
  iocs.filter((i) => i.malicious).forEach((i) => add('ThreatIntelligenceIndicator', NOW - 2 * HOUR, { IndicatorType: i.type, Indicator: i.value, Description: i.note, Confidence: i.confidence, ThreatType: 'Malicious', Source: 'Simulated TI feed' }));

  // ---------- alerts per platform (same underlying evidence) ----------
  let an = 0;
  const alerts: Alert[] = [];
  const A = (a: Omit<Alert, 'id' | 'status'> & { status?: Alert['status'] }) => { const al: Alert = { id: `ALT-${String(1000 + ++an)}`, status: 'New', ...a }; alerts.push(al); return al; };
  const mk = (e: string[]) => e;
  A({ time: T0 + 38 * MIN, name: 'Password spray attack detected', severity: 'Medium', platform: 'Sentinel', entity: ATT_IP, techniques: ['T1110.003'], incidentId: 'INC-1001', evidence: mk(ev.spray.slice(0, 20)), description: 'Many failed sign-ins across multiple accounts from a single IP range.', truth: 'TruePositive' });
  A({ time: T0 + 55 * MIN, name: 'Successful sign-in after multiple MFA failures', severity: 'High', platform: 'Sentinel', entity: victim.upn, techniques: ['T1621'], incidentId: 'INC-1001', evidence: ev.mfa, description: 'Possible MFA fatigue followed by approval.', truth: 'TruePositive' });
  A({ time: T0 + 56 * MIN, name: 'Risky sign-in: anonymous/atypical location', severity: 'High', platform: 'Defender', entity: victim.upn, techniques: ['T1078'], incidentId: 'INC-1001', evidence: ev.mfa.slice(-1), description: 'Identity Protection flagged a high-risk sign-in for Julien Moreau.', truth: 'TruePositive' });
  A({ time: T0 + 63 * MIN, name: 'Suspicious inbox forwarding rule', severity: 'High', platform: 'Defender', entity: victim.upn, techniques: ['T1114.003', 'T1564.008'], incidentId: 'INC-1001', evidence: ev.mail.slice(0, 1), description: 'Defender for Office 365: rule forwards to external address and deletes messages.', truth: 'TruePositive' });
  A({ time: T0 + 92 * MIN, name: 'Remote logon from VPN pool outside working hours', severity: 'Low', platform: 'Sentinel', entity: 'WS-FIN-07', techniques: ['T1021.001'], incidentId: 'INC-1001', evidence: ev.rdp, description: 'RDP logon (type 10) to a finance workstation at an unusual time.', truth: 'TruePositive' });
  A({ time: T0 + 98 * MIN, name: 'Suspicious PowerShell command line', severity: 'High', platform: 'Defender', entity: 'WS-FIN-07', techniques: ['T1059.001'], incidentId: 'INC-1001', evidence: ev.ps, description: 'Defender for Endpoint: hidden window, bypass policy, encoded command.', truth: 'TruePositive' });
  A({ time: T0 + 98 * MIN, name: 'Behavioral Threat Protection: PowerShell download cradle', severity: 'High', platform: 'CortexXDR', entity: 'WS-FIN-07', techniques: ['T1059.001', 'T1105'], incidentId: 'INC-1001', evidence: ev.ps, description: 'Process chain explorer.exe → cmd.exe → powershell.exe made an outbound request and dropped an unsigned executable.', truth: 'TruePositive' });
  A({ time: T0 + 98 * MIN, name: 'Suspicious Scripting Interpreter Detected', severity: 'High', platform: 'Falcon', entity: 'WS-FIN-07', techniques: ['T1059.001'], incidentId: 'INC-1001', evidence: ev.ps, description: 'Falcon sensor: obfuscated PowerShell with network connection to a low-reputation domain.', truth: 'TruePositive' });
  A({ time: T0 + 101 * MIN, name: 'Persistence: Scheduled task created by unsigned binary', severity: 'Medium', platform: 'CortexXDR', entity: 'WS-FIN-07', techniques: ['T1053.005'], incidentId: 'INC-1001', evidence: ev.task, description: 'A scheduled task with highest privileges launches an unsigned executable from AppData.', truth: 'TruePositive' });
  A({ time: T0 + 118 * MIN, name: 'Credential Access: LSASS memory dump via comsvcs.dll', severity: 'High', platform: 'Falcon', entity: 'WS-FIN-07', techniques: ['T1003.001'], incidentId: 'INC-1001', evidence: ev.lsass, description: 'Credential theft tooling pattern blocked-by-policy: not blocked (detect-only).', truth: 'TruePositive' });
  A({ time: T0 + 118 * MIN, name: 'Credential dumping activity', severity: 'High', platform: 'CortexXDR', entity: 'WS-FIN-07', techniques: ['T1003.001'], incidentId: 'INC-1001', evidence: ev.lsass, description: 'Process rundll32.exe accessed lsass.exe memory with MiniDump.', truth: 'TruePositive' });
  A({ time: T0 + 141 * MIN, name: 'Remote service installation (PSEXESVC) with service account', severity: 'Medium', platform: 'Sentinel', entity: 'SRV-FILE-01', techniques: ['T1021.002', 'T1569.002'], incidentId: 'INC-1001', evidence: ev.lat, description: 'Windows Event 7045 followed by ADMIN$ access from a non-admin workstation.', truth: 'TruePositive' });
  A({ time: T0 + 6 * HOUR, name: 'Beaconing behaviour to rare domain', severity: 'Medium', platform: 'Sentinel', entity: 'WS-FIN-07', techniques: ['T1071.004'], incidentId: 'INC-1001', evidence: ev.dns.slice(0, 25), description: 'Statistical beaconing analytics on DNS queries (periodicity ≈ 300s).', truth: 'TruePositive' });
  A({ time: tE + 2 * MIN, name: 'Anomalous large outbound transfer from file server', severity: 'High', platform: 'Sentinel', entity: 'SRV-FILE-01', techniques: ['T1041'], incidentId: 'INC-1001', evidence: ev.exfil, description: '2.3 GB uploaded to a domain first seen 8 hours ago.', truth: 'TruePositive' });
  A({ time: tE + 22 * MIN, name: 'Storage account keys listed from risky IP', severity: 'Medium', platform: 'Defender', entity: victim.upn, techniques: ['T1528', 'T1530'], incidentId: 'INC-1001', evidence: ev.exfil.slice(2), description: 'Defender for Cloud: listKeys on stfinancearchive from a flagged IP.', truth: 'TruePositive' });
  // false positives
  A({ time: NOW - 5 * HOUR + 3 * MIN, name: 'Atypical travel (impossible travel)', severity: 'Medium', platform: 'Defender', entity: travel.upn, techniques: ['T1078'], incidentId: 'INC-1002', evidence: travelIds, description: 'Sign-in from Madrid shortly after a Paris sign-in.', truth: 'FalsePositive' });
  A({ time: NOW - 10 * HOUR + MIN, name: 'Encoded PowerShell command line', severity: 'Medium', platform: 'CortexXDR', entity: 'WS-IT-02', techniques: ['T1059.001'], incidentId: 'INC-1003', evidence: itIds, description: 'powershell.exe launched with -EncodedCommand by svc-it-automation.', truth: 'FalsePositive' });
  A({ time: NOW - 11 * HOUR + 2 * MIN, name: 'Archive utility used on file share', severity: 'Low', platform: 'Sentinel', entity: 'SRV-BKP-01', techniques: ['T1560.001'], incidentId: 'INC-1004', evidence: bkpIds, description: '7z.exe invoked with network share path.', truth: 'FalsePositive' });
  // XSOAR ingests
  A({ time: T0 + 63 * MIN, name: 'XSOAR: Phishing-style mailbox compromise playbook triggered', severity: 'High', platform: 'XSOAR', entity: victim.upn, techniques: ['T1114.003'], incidentId: 'INC-1001', evidence: ev.mail.slice(0, 1), description: 'Case created from Sentinel incident; awaiting analyst assignment and containment approval.', truth: 'TruePositive' });

  alerts.sort((a, b) => a.time - b.time);
  alerts.forEach((a) => add('SecurityAlert', a.time, { AlertName: a.name, AlertSeverity: a.severity, ProviderName: a.platform, Entities: a.entity, Tactics: a.techniques.join(','), SystemAlertId: a.id, IncidentId: a.incidentId }));

  const incidents: Incident[] = [
    { id: 'INC-1001', title: 'Identity compromise leading to file server data theft (Operation Quiet Ledger)', severity: 'High', status: 'Active', owner: 'Unassigned', created: T0 + 38 * MIN, alertIds: alerts.filter((a) => a.incidentId === 'INC-1001').map((a) => a.id), classification: 'Undetermined' },
    { id: 'INC-1002', title: 'Atypical travel — c.lefevre', severity: 'Medium', status: 'New', owner: 'Unassigned', created: NOW - 5 * HOUR, alertIds: alerts.filter((a) => a.incidentId === 'INC-1002').map((a) => a.id), classification: 'Undetermined' },
    { id: 'INC-1003', title: 'Encoded PowerShell on WS-IT-02', severity: 'Medium', status: 'New', owner: 'Unassigned', created: NOW - 10 * HOUR, alertIds: alerts.filter((a) => a.incidentId === 'INC-1003').map((a) => a.id), classification: 'Undetermined' },
    { id: 'INC-1004', title: '7z on file share from SRV-BKP-01', severity: 'Low', status: 'New', owner: 'Unassigned', created: NOW - 11 * HOUR, alertIds: alerts.filter((a) => a.incidentId === 'INC-1004').map((a) => a.id), classification: 'Undetermined' },
  ];

  Object.values(T).forEach((rows) => rows.sort((a, b) => Date.parse(a.TimeGenerated) - Date.parse(b.TimeGenerated)));

  return {
    seed, domain: DOMAIN, users, assets, tables: T, alerts, incidents, iocs, timeline,
    truth: {
      rootCause: 'MFA-fatigue takeover of j.moreau after a password spray (no number-matching, legacy IMAP auth allowed), then VPN → RDP to WS-FIN-07.',
      patientZero: 'j.moreau@' + DOMAIN,
      compromisedAccounts: ['j.moreau', 'svc-backup'],
      affectedHosts: ['WS-FIN-07', 'SRV-FILE-01'],
      dataLoss: 'Finance share archive (~2.3 GB) exfiltrated to files-relay.example; mailbox forwarding exposed invoice/payment mail; storage account keys listed.',
      techniques: [...new Set(timeline.map((s) => s.technique)), 'T1078', 'T1569.002', 'T1564.008', 'T1105', 'T1528', 'T1530'],
      explanation: [
        'False positives: c.lefevre travel (compliant device + MFA satisfied), WS-IT-02 encoded PowerShell (parent ccmexec.exe, svc-it-automation, nightly), SRV-BKP-01 nightly 7z (veeamagent parent, D:\\nightly).',
        'Telemetry gap: SRV-FILE-01 has no EDR; lateral movement and staging are only visible via SecurityEvent and network data from WS-FIN-07/SRV-FILE-01.',
        'Conflict: svc-backup legitimately logs on to SRV-FILE-01 at night from 10.10.0.40; the malicious logon comes from the workstation IP 10.20.x.x.',
      ],
    },
  };
}

export const WORLD = buildWorld();

export function tableSchemas(tables: Tables) {
  return Object.fromEntries(Object.entries(tables).map(([k, rows]) => [k, rows[0] ? Object.keys(rows[0]).filter((c) => !c.startsWith('_')) : []]));
}

export interface TreeNode { row: Row; children: TreeNode[] }
export function buildProcessTree(host: string, tables: Tables = WORLD.tables): TreeNode[] {
  // PIDs are reused. Preserve every process event and only link to the latest
  // earlier event with the expected parent name; never attach to a future PID.
  const rows = (tables.DeviceProcessEvents ?? []).filter((r) => r.DeviceName === host)
    .slice().sort((a, b) => Date.parse(a.TimeGenerated) - Date.parse(b.TimeGenerated));
  const byPid = new Map<number, TreeNode[]>();
  const roots: TreeNode[] = [];
  for (const row of rows) {
    const node: TreeNode = { row, children: [] };
    const candidates = byPid.get(row.InitiatingProcessId) ?? [];
    const parent = [...candidates].reverse().find((candidate) =>
      String(candidate.row.FileName ?? '').toLowerCase() === String(row.InitiatingProcessFileName ?? '').toLowerCase());
    if (parent) parent.children.push(node); else roots.push(node);
    const processes = byPid.get(row.ProcessId) ?? [];
    processes.push(node);
    byPid.set(row.ProcessId, processes);
  }
  return roots;
}

const LIVE_NAMES: [string, Alert['severity'], Platform, string[]][] = [
  ['Sign-in from new device', 'Low', 'Defender', ['T1078']],
  ['Suspicious browser extension installed', 'Low', 'CortexXDR', ['T1176']],
  ['Port scan detected from internal host', 'Medium', 'Sentinel', ['T1046']],
  ['Potentially unwanted application blocked', 'Informational', 'Falcon', []],
  ['Malicious URL click blocked (Safe Links)', 'Medium', 'Defender', ['T1566.002']],
  ['Multiple failed logons from single host', 'Low', 'Sentinel', ['T1110']],
  ['Anomalous process injection attempt', 'Medium', 'CortexXDR', ['T1055']],
  ['Cloud API call volume spike', 'Low', 'Sentinel', ['T1580']],
  ['USB mass storage device connected', 'Informational', 'Falcon', ['T1052']],
];
export function liveAlert(n: number): Alert {
  const R = rng(9000 + n);
  const [name, severity, platform, techniques] = LIVE_NAMES[Math.floor(R() * LIVE_NAMES.length)];
  const u = WORLD.users[Math.floor(R() * 12) + 2];
  return { id: `LIVE-${n}`, time: Date.now(), name, severity, platform, entity: R() < 0.5 ? u.host : u.upn, techniques, incidentId: null, evidence: [], description: 'Simulated background alert (live stream).', status: 'New', truth: 'Benign' };
}
