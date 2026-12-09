import { expect, test } from '@playwright/test';

test('procure-to-pay lab loads behind Access with both panes and a lease-gated API', async ({ page, request }) => {
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));

  // The router lease-gates /api/* behind a Turnstile-protected 5-minute lease, so unauthenticated API calls
  // correctly answer 423 LEASE_REQUIRED. Assert the gate is closed; API flows are covered by `npm run smoke`.
  const api = await request.get('/api/agent-federated-identity/status');
  expect(api.status(), 'API is lease-gated at the router').toBe(423);

  await page.goto('/agent-federated-identity');
  await expect(page.getByText('Procurement Desk').first()).toBeVisible({ timeout: 30_000 });
  await expect(page.getByText('Agent Control Plane').first()).toBeVisible();
  expect(errors).toEqual([]);
});
