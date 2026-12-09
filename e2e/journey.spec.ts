import { expect, test } from '@playwright/test';

test('procure-to-pay lab loads behind Access, shows the lease screen, and the API answers', async ({ page, request }) => {
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));

  // The E2E service token skips the router lease (router PR 118), so the API answers directly.
  // A cold Cloud Run instance can exceed the router's 15s limit on the first call, so poll until it is warm.
  await expect
    .poll(
      async () => {
        const res = await request.get('/api/agent-federated-identity/status');
        // A redirect to a login page also ends in 200, so require a JSON body.
        return res.status() === 200 && (res.headers()['content-type'] ?? '').includes('json') ? 200 : -res.status();
      },
      { timeout: 90_000, intervals: [1_000, 5_000, 10_000] }
    )
    .toBe(200);

  await page.goto('/agent-federated-identity');
  // The lab shell shows the lease screen (Turnstile-protected) before the two panes, which an automated client cannot pass.
  await expect(page.getByRole('heading', { name: 'Agent Federated Identity' })).toBeVisible({ timeout: 30_000 });
  expect(errors).toEqual([]);
});
