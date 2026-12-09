import { expect, test } from '@playwright/test';

test('procure-to-pay lab loads behind Access, shows the lease screen, and the API is lease-gated', async ({ page, request }) => {
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));

  // The router lease-gates /api/* behind a Turnstile-protected 5-minute lease, so unauthenticated API calls
  // correctly answer 423 LEASE_REQUIRED. Assert the gate is closed; API flows are covered by `npm run smoke`.
  const api = await request.get('/api/agent-federated-identity/status');
  expect(api.status(), 'API is lease-gated at the router').toBe(423);

  await page.goto('/agent-federated-identity');
  // The lab shell shows the lease screen (Turnstile-protected) before the two panes, which an automated client cannot pass.
  await expect(page.getByRole('heading', { name: 'Agent Federated Identity' })).toBeVisible({ timeout: 30_000 });
  expect(errors).toEqual([]);
});
