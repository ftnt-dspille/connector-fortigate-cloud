// Open one run in the playbook logs the way a person does: page the list to its row and click it.
import type { Page } from '@playwright/test';
import { expect, pollUntil, reloadAppRoot, waitForAngular, type FortisoarSession } from 'docubot';
import { fsrPages } from 'docubot/products/fortisoar';

const { showHistorical } = fsrPages.executionLog;

export const log = (m: string): void => console.log(`[fgtc-use-cases ${new Date().toISOString().slice(11, 19)}] ${m}`);

export type Run = {
  id: string;            // shot slug, e.g. "reporting-add"
  playbook: string;      // the playbook's exact name
  pk: string;            // the pinned run
  iri: string;           // its @id (kept for reference)
  listTime: string;      // 'hh:mm AM' as the logs list prints it
  nth: number;           // index among this playbook's runs in the same minute, newest first
  expectError: boolean;  // a rejection case: the run is meant to finish with an error
  summarySteps: string[];// steps that write vars.summary, first match wins
};

async function reloadBootSettled(page: Page): Promise<void> {
  await reloadAppRoot(page);
  await page.locator('body.state-wait, body.app-loader-body').first().waitFor({ state: 'detached', timeout: 180_000 });
  await page.locator('[title="Playbook Logs"], [title="Click to see Executed Playbook Logs"]').first()
    .waitFor({ state: 'visible', timeout: 90_000 });
  await waitForAngular(page);
}

/** The text of the run's panel, once it shows this run and its own graph. */
export async function openRun(page: Page, soar: FortisoarSession, r: Run): Promise<string> {
  await reloadBootSettled(page);
  await soar.ui.executionLog.openExecutionLogs();
  // The user's path to a run: the logs list, page to its row, click it. The panel's
  // direct-render seam loses an archived run's step outputs, the list does not.
  const rows = page.locator('#mySidenav div.rcard[data-ng-repeat]');
  const prefix = r.playbook.slice(0, 22);
  // A fresh run is still in the Recent list; the box moves it to Historical only once it is archived.
  const find = async (where: string, pages: number): Promise<boolean> => {
    await rows.first().waitFor({ timeout: 180_000 });
    for (let pg = 1; pg <= pages; pg++) {
      const hit = rows.filter({ hasText: prefix }).filter({ hasText: r.listTime });
      if (await hit.count() > r.nth) { await hit.nth(r.nth).click(); log(`${r.id}: ${where} row on page ${pg}`); return true; }
      const next = page.locator('#mySidenav [data-ng-click*="pageNext"]').first();
      if (pg === pages || !(await next.isVisible().catch(() => false))) return false;
      const first = (await rows.first().innerText()).trim();
      await next.evaluate((b) => (b as HTMLElement).click());
      const moved = await pollUntil(`${where} page ${pg + 1}`, async () => ((await rows.first().innerText()).trim() !== first ? true : null), { timeoutMs: 60_000, intervalMs: 500 }).catch(() => false);
      if (!moved) return false;
    }
    return false;
  };
  let clicked = await find('recent', 5);
  if (!clicked) { await showHistorical(page); clicked = await find('historical', 80); }
  expect(clicked, `${r.id}: run row "${prefix}" at ${r.listTime} not found in the Recent or Historical list`).toBe(true);
  const header = page.locator('#mySidenav .running-playbook-designer-container').first();
  // The header updates before the graph: after a row click the canvas can still hold the previous run's
  // nodes (a Change graph under a Respond header). Wait until a node this run's summary can
  // come from is drawn, so the picture shows this playbook's own graph.
  return pollUntil(`${r.id} renders its own graph`, async () => {
    const t = await header.innerText().catch(() => '');
    return t.startsWith(r.playbook) && t.includes(r.listTime) && r.summarySteps.some((s) => t.includes(s)) ? t : null;
  }, { timeoutMs: 180_000, intervalMs: 500 });
}
