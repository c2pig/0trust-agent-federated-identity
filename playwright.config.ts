import { defineConfig } from '@playwright/test';

// Real-browser journeys against a deployed lab. Passes Cloudflare Access with a service token, so no interactive login.
//   E2E_BASE_URL=https://new-lab.0trust.dev CF_ACCESS_CLIENT_ID=... CF_ACCESS_CLIENT_SECRET=... npm run e2e
const headers: Record<string, string> = {};
if (process.env.CF_ACCESS_CLIENT_ID && process.env.CF_ACCESS_CLIENT_SECRET) {
  headers['CF-Access-Client-Id'] = process.env.CF_ACCESS_CLIENT_ID;
  headers['CF-Access-Client-Secret'] = process.env.CF_ACCESS_CLIENT_SECRET;
}
// The router treats a service-token call without a CI run id as an incident (J09 phase 1b). GitHub sets GITHUB_RUN_ID in Actions.
if (process.env.GITHUB_RUN_ID) headers['X-CI-Run-Id'] = process.env.GITHUB_RUN_ID;

export default defineConfig({
  testDir: 'e2e',
  timeout: 60_000,
  retries: 1,
  reporter: [['list']],
  use: {
    baseURL: process.env.E2E_BASE_URL ?? 'https://new-lab.0trust.dev',
    extraHTTPHeaders: headers,
    trace: 'off'
  }
});
