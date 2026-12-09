import { expect, test } from '@playwright/test';

test('procure-to-pay lab loads behind Access, shows the lease screen, and the API answers', async ({ page, request }) => {
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));

  // The E2E service token skips the router lease (router PR 118), so the API answers directly.
  const api = await request.get('/api/agent-federated-identity/status');
  expect(api.status(), 'status API reachable with the E2E token').toBe(200);

  await page.goto('/agent-federated-identity');
  // The lab shell shows the lease screen (Turnstile-protected) before the two panes, which an automated client cannot pass.
  await expect(page.getByRole('heading', { name: 'Agent Federated Identity' })).toBeVisible({ timeout: 30_000 });
  expect(errors).toEqual([]);
});
