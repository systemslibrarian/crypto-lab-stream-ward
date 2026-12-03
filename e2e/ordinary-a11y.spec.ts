import { expect, test } from '@playwright/test'
import { boot, expectNoHorizontalOverflow, NARROW, scan } from './gate'

for (const theme of ['dark', 'light'] as const) {
  test(`the ordinary stream and memory verdicts are accessible in ${theme}`, async ({ page }) => {
    await page.setViewportSize(NARROW)
    await boot(page, theme)
    await expect(page.locator('#delivered')).toContainText('256 of 256 bytes identical')
    await page.locator('#mode-naive').check()
    await expect(page.locator('#delivered')).toContainText('256 of 256 bytes identical')
    await page.locator('#run-memory').press('Enter')
    await expect(page.locator('#memory-verdict')).toContainText('131,201 bytes')
    await expectNoHorizontalOverflow(page, theme)
    await scan(page, theme)
  })
}
