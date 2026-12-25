import enterprise from './attack-enterprise-17.1.json';
import { WORLD } from './engine/sim';

/** Active Enterprise tactics and attack patterns extracted from the official STIX 2.1 v17.1 bundle.
 * Descriptions retain the first paragraph only; citation markers and Markdown links are removed.
 * Sub-technique relationships and tactic order are taken from the STIX relationships and matrix.
 */
export interface Technique {
  id: string;
  name: string;
  tacticIds: string[];
  description: string;
  platforms: string[];
  subTechniqueOf?: string;
}
export interface Tactic { id: string; name: string; shortname: string; order: number }
export const tactics: Tactic[] = enterprise.tactics;
export const techniques: Technique[] = enterprise.techniques;
export const mitreSource = {
  version: '17.1',
  url: 'https://github.com/mitre-attack/attack-stix-data/blob/master/enterprise-attack/enterprise-attack-17.1.json',
} as const;

export interface Coverage {
  scenario: string[];
  telemetry: number;
  alerts: string[];
  investigated: boolean;
}

/** Exact technique IDs only: child coverage is not silently attributed to its parent. */
export function coverageFor(id: string, investigatedIds: readonly string[] = []): Coverage {
  const steps = WORLD.timeline.filter((step) => step.technique === id);
  const alerts = WORLD.alerts.filter((alert) => alert.incidentId === 'INC-1001' && alert.techniques.includes(id));
  return {
    scenario: steps.map((step) => step.stage),
    telemetry: new Set(steps.flatMap((step) => step.evidence)).size,
    alerts: alerts.map((alert) => `${alert.platform}: ${alert.name}`),
    investigated: investigatedIds.includes(id),
  };
}

export function attackUrl(id: string): string {
  return `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`;
}
