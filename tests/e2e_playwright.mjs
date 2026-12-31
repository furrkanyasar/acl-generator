/**
 * Automated Headless Chromium E2E & Accessibility Regression Gate (Playwright)
 * Runs against the hardened local server (default: http://127.0.0.1:8005).
 * Verifies: zero console/page/network errors, WAI-ARIA tablist keyboard nav,
 * modal focus restoration, draft preservation on delete, TCP established UI + focus
 * retention on protocol switch, localized TR/EN labels, mobile 390x844 zero-overflow, and reset.
 */

import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';

const BASE_URL = process.env.BASE_URL || 'http://127.0.0.1:8005';

async function loadPlaywright() {
  if (process.env.PLAYWRIGHT_MODULE_PATH) {
    return import(pathToFileURL(process.env.PLAYWRIGHT_MODULE_PATH).href);
  }
  return import('playwright');
}

async function runE2E() {
  const { chromium } = await loadPlaywright();
  const browser = await chromium.launch({ headless: true });

  const consoleErrors = [];
  const pageErrors = [];
  const failedRequests = [];

  try {
    const context = await browser.newContext({ viewport: { width: 1280, height: 720 } });
    const page = await context.newPage();

    page.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text());
    });
    page.on('pageerror', (err) => pageErrors.push(String(err)));
    page.on('response', (res) => {
      if (res.status() >= 400) failedRequests.push(`${res.status()} ${res.url()}`);
    });
    page.on('dialog', async (dialog) => {
      await dialog.accept();
    });

    // 1. Initial load & clean headers
    const resp = await page.goto(BASE_URL, { waitUntil: 'networkidle' });
    assert.equal(resp.status(), 200, 'Expected HTTP 200 from local server');

    // 2. WAI-ARIA Tablist Keyboard Navigation (#console-tablist)
    const activeTabBefore = await page.locator('#console-tablist [role="tab"][aria-selected="true"]').getAttribute('id');
    assert.ok(activeTabBefore, 'Expected an initially selected tab');
    await page.locator(`#${activeTabBefore}`).focus();
    await page.keyboard.press('ArrowRight');
    const afterRight = await page.evaluate(() => document.activeElement?.id || '');
    assert.notEqual(afterRight, activeTabBefore, 'ArrowRight must move focus to next tab');
    assert.equal(await page.locator(`#${afterRight}`).getAttribute('aria-selected'), 'true');
    assert.equal(await page.locator(`#${afterRight}`).getAttribute('tabindex'), '0');
    assert.equal(await page.locator(`#${activeTabBefore}`).getAttribute('tabindex'), '-1');

    await page.keyboard.press('End');
    assert.equal(await page.evaluate(() => document.activeElement?.id), 'tab-btn-syslog');
    await page.keyboard.press('Home');
    assert.equal(await page.evaluate(() => document.activeElement?.id), 'tab-btn-cli');

    // 3. Modal Focus Restoration After Template Load
    await page.click('#btn-templates');
    await page.waitForSelector('#template-card-0');
    await page.click('#template-card-0');
    assert.equal(await page.locator('#modal-bg').count(), 0, 'Modal should close after template selection');
    assert.equal(
      await page.evaluate(() => document.activeElement?.id),
      'btn-templates',
      'Focus must restore to #btn-templates after full template re-render'
    );

    // 4. RuleForm Draft Preservation on Unrelated Rule Deletion
    const beforeCount = await page.locator('#rule-table-body tr').count();
    assert.ok(beforeCount >= 2, `Expected >=2 template rules, got ${beforeCount}`);
    await page.fill('#rule-remark', 'draft-keep-check');
    await page.locator('#rule-table-body tr .btn-danger').first().click();
    assert.equal(await page.locator('#rule-table-body tr').count(), beforeCount - 1);
    assert.equal(await page.inputValue('#rule-remark'), 'draft-keep-check');

    // 5. RuleForm retrigger() Focus Retention & TCP Established End-to-End
    await page.focus('#rule-protocol');
    await page.selectOption('#rule-protocol', 'tcp');
    assert.equal(
      await page.evaluate(() => document.activeElement?.id),
      'rule-protocol',
      'Focus must remain on #rule-protocol after reactive re-render'
    );
    await page.check('#rule-established');
    await page.fill('#rule-remark', 'Allow Established Return');
    await page.click('#rule-form button[type="submit"]');
    await page.click('#tab-btn-cli');
    const cliText = await page.locator('#cli-code-block').innerText();
    assert.ok(cliText.includes('established'), 'CLI output must include TCP established keyword');

    // 6. Localized TR/EN Labels & Traffic Simulator Established + ICMP Markup
    assert.equal(await page.locator('#console-tablist').getAttribute('aria-label'), 'Konsol Görünümleri');
    await page.click('#lang-btn-en');
    assert.equal(await page.locator('#console-tablist').getAttribute('aria-label'), 'Console Views');
    assert.equal(await page.locator('[role="group"]').getAttribute('aria-label'), 'Language');

    await page.click('#tab-btn-sim');
    assert.ok(await page.locator('#sim-established').isVisible(), 'TCP established toggle visible in simulator');
    const orphanLabels = await page.evaluate(() => {
      const panel = document.getElementById('right-tab-content-root');
      return Array.from(panel.querySelectorAll('label')).filter((lbl) => {
        const forId = lbl.getAttribute('for');
        return forId ? !document.getElementById(forId) : !lbl.querySelector('input,select,textarea');
      }).length;
    });
    assert.equal(orphanLabels, 0, 'Traffic Simulator must have zero orphan <label> elements');

    await page.selectOption('#sim-protocol', 'icmp');
    assert.equal(await page.evaluate(() => document.activeElement?.id), 'sim-protocol');
    const icmpFirstOption = await page.locator('#sim-icmp-type option').first().textContent();
    assert.ok(icmpFirstOption && icmpFirstOption.includes('Echo Request'), `Expected localized ICMP option, got ${icmpFirstOption}`);

    // 7. Responsive Mobile Viewport (390x844) Zero Horizontal Overflow
    await page.setViewportSize({ width: 390, height: 844 });
    const mobileOverflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    assert.ok(mobileOverflow <= 0, `Expected <=0px horizontal overflow at 390x844, got ${mobileOverflow}px`);

    // 8. Clean Reset
    await page.setViewportSize({ width: 1280, height: 720 });
    await page.click('#btn-reset');
    assert.equal(await page.locator('#rule-table-body tr').count(), 2, 'Reset should restore default 2 rules');

    assert.deepEqual(consoleErrors, [], `Unexpected console errors: ${consoleErrors.join('; ')}`);
    assert.deepEqual(pageErrors, [], `Unexpected page errors: ${pageErrors.join('; ')}`);
    assert.deepEqual(failedRequests, [], `Unexpected failed requests: ${failedRequests.join('; ')}`);

    console.log('[E2E-PASS] All Chromium UI, A11y, Focus, TCP Established, i18n, and Mobile checks passed (0 errors).');
  } finally {
    await browser.close();
  }
}

runE2E().catch((err) => {
  console.error('[E2E-FAIL]', err);
  process.exitCode = 1;
});
