// Installed workflow: real UI review/queue and rendered evidence, real Runner/Gate.
const { chromium, expect } = require('playwright/test');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const readline = require('node:readline');
const assert = require('node:assert/strict');
const delivery = require('./delivery.cjs');

const input = readline.createInterface({ input: process.stdin })[Symbol.asyncIterator]();
const event = data => console.log('GATE_EVENT ' + JSON.stringify(data));
async function acknowledge() {
  const next = await input.next();
  assert(!next.done);
  const reply = JSON.parse(next.value);
  assert.equal(reply.continue, true);
  return reply;
}
async function composer(page) {
  await page.locator('nav').getByRole('button', {name:/Dashboard$/}).click();
  const picker = page.getByRole('button', {name:'Select vardrgate',exact:true});
  if (!(await picker.isVisible())) await page.getByRole('button', {name:/Tools .*show all/}).click();
  await picker.click();
}

(async () => {
  const cases = JSON.parse(process.env.FIXTURE_CASES);
  const engagement = process.env.FIXTURE_ENGAGEMENT;
  const origin = process.env.FIXTURE_ORIGIN;
  const db = `${process.env.HOME}/.pki/nssdb`;
  fs.mkdirSync(db, {recursive: true});
  execFileSync('certutil', ['-N', '--empty-password', '-d', `sql:${db}`]);
  execFileSync('certutil', ['-A', '-d', `sql:${db}`, '-n', 'VardrSec disposable test CA', '-t', 'C,,', '-i', '/trust/root.crt']);
  const browser = await chromium.launch();
  let page;
  try {
    page = await browser.newPage({ viewport: {width: 1440, height: 1100} });
    await page.goto('https://localhost:8443'); // Normal certificate verification.
    await page.getByLabel('Local username').fill('operator');
    await page.getByLabel('Local password').fill(process.env.FIXTURE_PASSWORD);
    await page.getByRole('button', {name:'Sign in locally',exact:true}).click();
    await page.getByLabel('Active Engagement').selectOption(engagement);
    // Researcher setup through the interface only: scope, client, window, authorization.
    const local = ms => {
      const d = new Date(Date.now() + ms), pad = n => String(n).padStart(2, '0');
      return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
    };
    const waitSaved = (suffix, method) => page.waitForResponse(r => r.url().endsWith(suffix) && r.request().method() === method && r.ok());
    await page.locator('nav').getByRole('button', {name:/Scope$/}).click();
    await page.getByText('Value', {exact:true}).first().locator('xpath=following-sibling::input').fill(origin);
    await page.getByText('Kind', {exact:true}).first().locator('xpath=following-sibling::input').fill('url');
    const scoped = waitSaved(`/engagements/${engagement}/scope/in`, 'POST');
    await page.getByRole('button', {name:'Add In-Scope Asset',exact:true}).click();
    await scoped;
    await page.locator('nav').getByRole('button', {name:/Overview$/}).click();
    await page.getByLabel('New client name').fill('Disposable fixture client');
    let step = waitSaved('/clients', 'POST');
    const linked = waitSaved(`/engagements/${engagement}`, 'PATCH');
    await page.getByRole('button', {name:'Save client',exact:true}).click();
    await step; await linked;
    await page.getByLabel('Testing window starts').fill(local(-3_600_000));
    await page.getByLabel('Testing window ends').fill(local(3_600_000));
    step = waitSaved(`/engagements/${engagement}`, 'PATCH');
    await page.getByRole('button', {name:'Save testing window',exact:true}).click();
    await step;
    await page.getByLabel('Authorized by').fill('Disposable target owner');
    await page.getByLabel('Reference').fill('Installed lifecycle fixture only');
    await page.getByLabel('Permits').fill('Synthetic isolated target testing');
    await page.getByLabel('Authorization window starts').fill(local(-3_600_000));
    await page.getByLabel('Authorization window ends').fill(local(3_600_000));
    step = waitSaved(`/engagements/${engagement}/authorizations`, 'POST');
    await page.getByRole('button', {name:'Record authorization',exact:true}).click();
    await step;
    await page.locator('nav').getByRole('button', {name:/Review$/}).click();
    await page.getByRole('button', {name:'API Surface',exact:true}).click();
    await page.getByRole('heading', {name:'Draft authorization tests',exact:true}).waitFor();
    await page.getByLabel('Draft source').selectOption('openapi');
    await page.getByLabel('OpenAPI document', {exact:true}).fill(JSON.stringify({
      openapi: '3.1.0', info: {title:'Disposable authorization target',version:'1.0'},
      servers: [{url:origin}],
      paths: {'/vulnerable/records/42': {get: {responses: {'200': {description:'Fixture'}}}}},
    }));
    await page.getByRole('button', {name:'Generate draft cases',exact:true}).click();
    const editor = page.getByLabel('Draft cases JSON');
    await editor.waitFor();
    const drafts = JSON.parse(await editor.inputValue());
    assert(drafts.length > 0 && drafts.every(d => d.spec.expected_access.every(e => e.decision === 'skip')));
    await editor.fill(JSON.stringify(cases));
    await page.getByRole('checkbox', {name:/I reviewed the request targets/}).check();
    const saving = page.waitForResponse(r => r.url().endsWith('/test-cases/reviewed') && r.request().method() === 'POST');
    await page.getByRole('button', {name:'Save reviewed cases',exact:true}).click();
    const saved = await saving;
    assert.equal(saved.status(), 201);
    const stored = (await saved.json()).test_cases;
    assert.equal(stored.length, 4);
    event({type:'reviewed', cases:stored});
    await page.getByRole('status').filter({hasText:'4 reviewed cases saved'}).waitFor();
    await composer(page);
    let state, firstEvidence;
    const base = `/engagements/${engagement}`;
    for (const scenario of ['blocked', 'vulnerable', 'fixed', 'unavailable', 'write-vulnerable', 'write-fixed']) {
      if (scenario === 'write-fixed') {
        event({type:'repair'});
        await acknowledge();
        await delivery.remediation(page, base);
        await composer(page);
      }
      const name = scenario.startsWith('write-') ? 'write' : scenario === 'blocked' ? 'vulnerable' : scenario;
      const selected = stored.find(c => c.name === name);
      assert(selected);
      await page.getByLabel('Authorization test case', {exact:true}).selectOption(selected.id);
      const queued = page.waitForResponse(r => r.url().endsWith(`/engagements/${engagement}/jobs`) && r.request().method() === 'POST');
      await page.getByRole('button', {name:'Queue Job',exact:true}).click();
      const response = await queued;
      assert(response.ok(), "Queue " + scenario + " returned HTTP " + response.status());
      const job = await response.json();
      assert.equal(job.status, 'pending');
      const panel = page.getByRole('heading', {name:'API assessment & execution evidence',exact:true}).locator('..');
      await expect(panel).toContainText(`Job: ${job.id}`);
      event({type:'queued', scenario, job:job.id, case:selected.id});
      // The host runs only the explicitly announced job, then acknowledges completion.
      const reply = await acknowledge();
      const status = scenario === 'blocked' || scenario === 'unavailable' ? 'inconclusive' : 'conclusive';
      await expect(panel).toContainText(`Assessment: ${status}.`, {timeout:30000});
      await expect(panel).toContainText('Job completion alone does not establish authorization or a clean result.');
      if (scenario !== 'blocked') {
        await expect(panel).toContainText('Result matches claimed case snapshot: reported hash matches.');
        await expect(panel).toContainText('Identity preflight: passed.');
        await expect(panel).toContainText('Scanner findings remain candidates.');
        const record = panel.locator('div.rounded.border')
          .filter({has:page.getByText(/Identity: peer$/)})
          .filter({hasText:'Expected deny'});
        await expect(record).toHaveCount(1);
        await record.getByText('Redacted execution record', {exact:true}).click();
        await expect(record.locator('pre')).toContainText('peer');
        await expect(record).toContainText('SHA-256');
        if (scenario.startsWith('write-')) {
          await expect(panel).toContainText('Reader reader: preflight passed');
          await expect(panel).toContainText(`write readback: ${scenario === 'write-fixed' ? 'verified no effect' : 'verified effect'}`);
        }
      }
      await panel.screenshot({path:`/artifacts/${scenario}.png`});
      event({type:'rendered', scenario});
      if (scenario === 'write-vulnerable') {
        firstEvidence = reply.evidence;
        state = await delivery.confirm(page, base, reply.evidence, job.id);
        event({type:'confirmed', ...state});
        await acknowledge();
      } else if (scenario === 'write-fixed') {
        await delivery.complete(page, base, state, reply.evidence, job.id, firstEvidence);
        event({type:'delivered', ...state});
        await acknowledge();
      }
    }
    event({type:'surface'});
    await acknowledge();
    await page.locator('nav').getByRole('button', {name:/Review$/}).click();
    await page.getByRole('button', {name:'API Surface',exact:true}).click();
    await expect(page.getByRole('heading', {name:'Authorization coverage',exact:true})).toBeVisible();
    await expect(page.getByRole('heading', {name:'Boundary questions',exact:true})).toBeVisible();
    await page.getByRole('button', {name:/^Draft authorization test:.*Same-tenant peer$/}).first().click();
    const previewing = waitSaved(`/engagements/${engagement}/test-cases/preview`, 'POST');
    await page.getByRole('button', {name:'Generate draft cases',exact:true}).click();
    const preview = await previewing;
    assert.equal(preview.status(), 200);
    const proposed = await preview.json();
    assert.equal(proposed.boundary_context.boundary, 'same_tenant_peer');
    assert.equal(proposed.boundary_context.ready_to_run, false);
    assert.equal(proposed.drafts.length, 1);
    const proposedCase = proposed.drafts[0].spec;
    assert(proposedCase.identities.some(i => i.id === 'owner'));
    assert(proposedCase.identities.some(i => i.id === 'peer'));
    assert(proposedCase.expected_access.every(e => e.decision === 'skip'));
    assert(proposedCase.identities.every(i => i.credential.value === undefined));
    await expect(page.getByRole('note')).toContainText('Not ready to run');
    await page.getByLabel('Draft cases JSON').waitFor();
    await page.getByRole('heading', {name:'Boundary questions',exact:true}).screenshot({path:'/artifacts/boundary-questions.png'});
    event({type:'surface-rendered'});
    await acknowledge();
    console.log('PASS: six installed assessments rendered; explicit finding confirmation, evidence links, retests and immutable delivered report exports verified through the UI');
    await page.getByRole('button', {name:'Sign out',exact:true}).click();
    await page.getByRole('button', {name:'Sign in locally',exact:true}).waitFor();
  } catch (error) {
    await page?.screenshot({path:'/artifacts/failure.png', fullPage:true}).catch(() => {});
    throw error;
  } finally {
    input.return?.();
    await browser.close();
  }
})().catch(error => { console.error(error.message); process.exitCode = 1; }).finally(() => process.stdin.destroy());
