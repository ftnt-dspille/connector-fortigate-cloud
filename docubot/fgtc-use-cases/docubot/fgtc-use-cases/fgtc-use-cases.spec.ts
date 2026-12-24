// FortiGate Cloud connector use-case proof. One read-only leg per proven run: the pinned run
// rendered into the executed-logs panel (status + graph), then the step that wrote the run's
// summary, opened on its OUTPUT tab. Runs are pinned in runs.json (written from the live test
// harness), so the shots show exactly the runs the tests judged.
// Read-only: nothing on the box is created, changed or deleted.
//
// Run (from the docubot kit):
//   make chapter T=../../connector-fortigate-cloud/docubot/fgtc-use-cases CH=fgtc-use-cases

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { chapter, expect, fortisoar, fortisoarPolicy, type FortisoarSession, type StepCtx } from 'docubot';
import { log, openRun, type Run } from './open-run';

// The capture gate refuses pictures that show an address. DOCUBOT_SHOWABLE_IPS is a regular expression for the ones that may show.
const SHOWABLE_IPS = process.env.DOCUBOT_SHOWABLE_IPS ? [new RegExp(process.env.DOCUBOT_SHOWABLE_IPS)] : [];

const RUNS: Run[] = JSON.parse(readFileSync(join(__dirname, 'runs.json'), 'utf8'));

async function leg(ctx: StepCtx, r: Run): Promise<void> {
  const soar: FortisoarSession = await ctx.open(fortisoar, 'soar');
  const text = await soar.raw('the logs list has no driver method that pages to a run by its time', (page) => openRun(page, soar, r));
  const status = text.split('\n').map((l) => l.trim()).find((l) => /^(FINISHED|FAILED)/i.test(l)) || '';
  log(`${r.id}: pk=${r.pk} status=${status}`);
  const finished = /^FINISHED/i.test(status);
  const errored = /error/i.test(status);
  expect(finished && errored === r.expectError, `${r.id}: run status "${status}"`).toBe(true);
  await soar.shot(`${r.id}-run`, { expect: r.playbook.split(':')[0], ocrAllow: SHOWABLE_IPS });
  for (const step of r.summarySteps) {
    let out = '';
    try {
      await soar.ui.executionLog.openExecutionLogStep(step);
      await soar.ui.executionLog.stepTab('OUTPUT');
      out = (await soar.ui.executionLog.jsonText()).trim();
    } catch { continue; /* step not executed in this run: try the next */ }
    if (!out.includes('summary')) continue;
    // Outside the try: a refused picture must fail the step with the gate's own reason.
    // The narrow pane wraps the key as "sum / mary"; the step title in the pane header is what OCR can read.
    await soar.shot(`${r.id}-summary`, { expect: step, ocrAllow: SHOWABLE_IPS });
    log(`${r.id}: summary via "${step}"`);
    return;
  }
  expect.soft('', `${r.id}: no summary step output found`).toBe('summary');
}

export default chapter('fgtc-use-cases', {
  devices: ['soar'],
  policy: fortisoarPolicy,
  stepTimeoutMs: 600_000,
  steps: Object.fromEntries(RUNS.map((r, i) => [`fuc01-${String(i + 1).padStart(2, '0')}-${r.id}`, (ctx: StepCtx) => leg(ctx, r)])),
});
