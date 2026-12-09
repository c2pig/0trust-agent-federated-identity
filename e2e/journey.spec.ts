import { expect, test } from '@playwright/test';

test('procure-to-pay lab loads behind Access with both panes and a healthy API', async ({ page, request }) => {
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));

  const status = await request.get('/api/agent-federated-identity/status');
  expect(status.ok(), 'status endpoint reachable through Access').toBeTruthy();

  await page.goto('/agent-federated-identity');
  await expect(page.getByText('Procurement Desk').first()).toBeVisible({ timeout: 30_000 });
  await expect(page.getByText('Agent Control Plane').first()).toBeVisible();
  expect(errors).toEqual([]);
});
