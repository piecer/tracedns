'use strict';
const {expect} = require('@playwright/test');
const success = 'Catalog reloaded; draft retained — review it before saving.';

// Both real browser drivers must wait on the same startup and reload actions.
// A second read returning the same revision cannot acknowledge Reload.
async function openDecoderDraft(page, revision, name, observer = {}) {
  await page.locator('#settingsTabCustom').click();
  await expect.poll(async () => {
    const value = await page.evaluate(() => decoderRevision);
    if (value === null && observer.startupPending) await observer.startupPending();
    return value;
  }).toBe(revision);
  const preview = page.locator('#customPreviewResult');
  await expect(preview).toBeEmpty();
  await page.locator('#reloadCustom').click();
  if (observer.observeReload) observer.observeReload(preview);
  await expect(preview).toHaveText(success);
  await expect.poll(() => page.evaluate(() => decoderRevision)).toBe(revision);
  await page.locator('#custom_decoder_type').selectOption('TXT');
  await page.locator('#custom_name').fill(name);
  await page.locator('#custom_steps').fill('[{"op":"ascii"}]');
  await page.locator('#custom_sample').fill('MTkyLjAuMi4x');
  await page.locator('#decoderLocalAI').click();
}

module.exports = {openDecoderDraft, success};
