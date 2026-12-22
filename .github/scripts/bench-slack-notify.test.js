const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { test } = require('node:test');
const { runInNewContext } = require('node:vm');

const source = readFileSync(`${__dirname}/bench-slack-notify.js`, 'utf8');
const postSource = readFileSync(__dirname + '/bench-slack-post.js', 'utf8');
const context = { eventName: 'issue_comment', repo: { owner: 'tempoxyz', repo: 'tempo' }, serverUrl: 'https://github.com', runId: 1 };

async function run({ kind = 'e2e', sig = 'good', env = {}, response, event = 'success', trigger = 'issue_comment' } = {}) {
  const calls = [], changes = { tps: { sig } };
  const summary = { config: {}, results: { baseline: {}, feature: {}, changes }, changes,
    wait_times: { persist: { title: 'Persist' } } };
  const module = { exports: {} };
  const postModule = { exports: {} };
  const warnings = [], audiences = [];
  runInNewContext(postSource, {
    module: postModule, AbortSignal, process: { env },
    fetch: async (url, request) => {
      const body = JSON.parse(request.body);
      calls.push({ url, headers: request.headers, ...body });
      const channel = body.channel === 'UACTOR' ? 'DTHREAD' : body.channel;
      return { ok: !response || response.ok, json: async () => response || { ok: true, channel, ts: '1.2' } };
    },
  });
  runInNewContext(source, {
    module, __dirname, process: { env: { SLACK_BENCH_CHANNEL: 'CHANNEL', BENCH_ACTOR: 'actor', ...env } },
    require: name => name === './bench-slack-post' ? postModule.exports : name === 'fs' ? { readFileSync: file => JSON.stringify(
      file.endsWith('bench-slack-users.json') ? { actor: 'UACTOR' } : summary) } : require(name),
  });
  const core = {
    info() {},
    warning: message => warnings.push(message),
    getIDToken: async audience => { audiences.push(audience); return 'oidc-token'; },
  };
  await module.exports[kind][event]({ context: { ...context, eventName: trigger }, core, failedStep: 'build' });
  assert.deepEqual(audiences, calls.map(() => 'slack-notifier.tempoxyz.net'));
  return { calls, warnings };
}

// Test shared policy once; keep replay threading here and real Zones cases in its existing matrix.
test('shared routing and replay thread delivery', async () => {
  for (const [options, target] of [
    [{}, 'CHANNEL'],
    [{ env: { BENCH_SLACK: 'on-win' } }, 'CHANNEL'],
    [{ sig: 'neutral' }, 'UACTOR'],
    [{ sig: 'bad' }, 'UACTOR'],
    [{ sig: 'neutral', env: { BENCH_SLACK: 'on-win' } }, null],
    [{ env: { SLACK_BENCH_CHANNEL: '' } }, 'UACTOR'],
    [{ env: { SLACK_BENCH_CHANNEL: '', BENCH_SLACK: 'on-win' } }, null],
    [{ sig: 'neutral', env: { BENCH_ACTOR: 'unmapped' } }, null],
    [{ event: 'failure', env: { BENCH_SLACK: 'on-win' } }, 'UACTOR'],
    [{ response: { ok: false } }, 'CHANNEL'],
    [{ kind: 'replay' }, 'CHANNEL'],
    [{ kind: 'replay', sig: 'neutral' }, 'UACTOR'],
    [{ kind: 'replay', response: { ok: false } }, 'CHANNEL'],
    [{ kind: 'replay', event: 'failure' }, 'UACTOR'],
  ]) {
    const { calls, warnings } = await run(options);
    const threaded = target && options.kind === 'replay' && options.event !== 'failure' && !options.response;
    const channels = target ? [target] : [];
    if (threaded) channels.push(target === 'UACTOR' ? 'DTHREAD' : target);
    assert.deepEqual(calls.map(c => c.channel), channels, JSON.stringify(options));
    for (const call of calls) {
      assert.equal(call.url, 'https://slack-notifier.tempoxyz.net/v1/messages?policy=tempo-bench');
      assert.equal(call.headers.Authorization, 'Bearer oidc-token');
      assert.equal(call.unfurl_links, false);
    }
    assert.equal(warnings.length, options.response ? 1 : 0);
    if (threaded) assert.equal(calls[1].thread_ts, '1.2');
  }
});

test('selects the sender policy for direct and reusable manual runs', async () => {
  for (const [file, policy] of [
    ['bench-e2e', 'tempo-bench-manual'],
    ['bench-replay', 'tempo-bench-manual'],
    ['zones-prover-benchmark', 'tempo-bench-manual'],
    ['bench-e2e-scheduled', 'tempo-bench-manual-reusable'],
    ['bench-replay-scheduled', 'tempo-bench-manual-reusable'],
    ['zones-benchmark', 'tempo-bench-manual-reusable'],
  ]) {
    const workflowRef = 'tempoxyz/tempo/.github/workflows/' + file + '.yml@refs/heads/main';
    const { calls } = await run({ trigger: 'workflow_dispatch', env: { GITHUB_WORKFLOW_REF: workflowRef } });
    assert.equal(new URL(calls[0].url).searchParams.get('policy'), policy);
  }
});
