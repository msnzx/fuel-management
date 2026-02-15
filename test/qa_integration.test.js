// Minimal test for QA pipeline integration API
import assert from 'assert';
import fetch from 'node-fetch';

const base = 'http://localhost:3000';

async function testQaResultsPost() {
  const res = await fetch(base + '/api/qa-results', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      pipeline: 'github-actions',
      runId: 'test-001',
      status: 'failed',
      tests: [
        { name: 'LoginTest', status: 'passed' },
        { name: 'FuelLogTest', status: 'failed', reason: 'Timeout' }
      ],
      metadata: { branch: 'main' }
    })
  });
  const data = await res.json();
  assert.strictEqual(data.ok, true, 'QA result POST should return ok:true');
}

async function testQaInsightsGet() {
  // No auth, should get 302 redirect
  const res = await fetch(base + '/api/qa-insights', { redirect: 'manual' });
  assert.strictEqual(res.status, 302, 'Should redirect to login if not authed');
}

(async () => {
  await testQaResultsPost();
  await testQaInsightsGet();
  console.log('QA integration API tests passed.');
})();
