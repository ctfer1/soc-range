# SOC Range

SOC Range (shown in the interface as Aegis Range) is a browser-based security operations training application. It provides synthetic incidents, investigations, simulated security consoles and learning exercises for practicing SOC workflows.

**Live application:** [soc-range.vercel.app](https://soc-range.vercel.app)  
**Instructions:** [User manual](MANUAL.md)

> This is a training simulation, not a production security product. Telemetry, alerts, users, metrics and response actions are synthetic. The platform does not connect to the named commercial products or control real assets. Role selection is not authentication or access control. Do not enter sensitive real-world data.

## Features

- Dashboards, alert triage, incident investigation and evidence notes.
- Simulated Sentinel, Cortex XDR, Cortex XSOAR, Defender and CrowdStrike Falcon views.
- Scenario exercises, courses, assessments and MITRE ATT&CK exploration.
- Threat hunting, detection engineering, digital forensics and purple-team exercises.
- An in-browser KQL workbench operating on synthetic tables with a **subset** of KQL.

Some controls, metrics and learning content are illustrative; the interface should not be treated as a full implementation of the products it resembles.

## Run locally

Requirements: Node.js **20.19+ or 22.12+** (a current LTS release is recommended) and npm.

```bash
npm ci
npm run dev
```

Open the URL printed by Vite in your browser. Stop the development server with `Ctrl+C`. The `dev` script uses `--host`, so it may expose the server to your local network; only run it on a trusted network.

```bash
npm run typecheck  # TypeScript checks
npm run build      # Type-check and create dist/
npm run preview    # Serve the production build locally
```

The application is a React, TypeScript, Vite and Tailwind CSS frontend. It does not require backend credentials or environment variables for its synthetic workflows.

## Data and persistence

Learner progress, scores, hints, investigation notes and submitted reports are stored in the current browser's local storage. Other state—including alert and incident changes, host containment and detection rules—is in memory and resets on reload. Data is not synchronized between browsers or devices. Clearing site data removes locally saved learner data; see the [manual](MANUAL.md).

## Deployment

The production build is in `dist/`. The existing Vercel deployment was created with the CLI and is not currently connected to GitHub for automatic deployments. Pushing to GitHub alone does not update the live site. Connect the repository to the Vercel project or deploy explicitly through Vercel to publish future changes.

## Project layout

- `src/pages/` — screens and learning modules
- `src/components/` — shared UI, investigation tools and KQL workbench
- `src/data/` — synthetic scenarios and telemetry
- `src/state/` — application and learner state
- `src/kql/` — client-side KQL subset interpreter
