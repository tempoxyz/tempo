const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');
const { spawnSync } = require('node:child_process');

// Execute the workflow's inline dispatcher without checking out or running PR code.
const yaml = fs.readFileSync(path.join(__dirname, '../workflows/docker-pr.yml'), 'utf8');
function scriptFor(name) {
  const step = yaml.split(`      - name: ${name}\n`)[1].split('\n      - name: ')[0].split('\n  acknowledge:')[0];
  return step.split('          script: |\n')[1].split('\n')
    .map(line => line.replace(/^ {12}/, '')).join('\n');
}
const detectScript = scriptFor('Detect Docker command');
const receiptScript = scriptFor('Confirm Docker command receipt');
const updateReceiptScript = scriptFor('Update Docker request receipt');
const membershipScript = scriptFor('Check org membership');
const dispatchScript = scriptFor('Queue Docker build');

test('dispatch uses the STS app token so build lifecycle reporters can run', () => {
  const step = yaml.split('      - name: Queue Docker build\n')[1].split('\n  acknowledge:')[0];
  assert.ok(step.includes('github-token: ${{ steps.github-sts.outputs.token }}'));
  const policy = fs.readFileSync(path.join(__dirname, '../sts/docker-pr.sts.yaml'), 'utf8');
  assert.match(policy, /^  actions: write$/m);
  assert.match(policy, /^  members: read$/m);
  assert.match(policy, /^  pull_requests: read$/m);
  const dispatchJob = yaml.split('\n  dispatch:')[1].split('\n  acknowledge:')[0];
  assert.ok(!dispatchJob.includes('actions: write'));
});

for (const [workflow, prefix] of [
  ['docker.yml', 'docker-build'],
  ['docker-profiling.yml', 'docker-profiling-build'],
]) {
  test(`${workflow} preserves the supplied ref unless a PR number overrides it`, async () => {
    const build = fs.readFileSync(path.join(__dirname, '../workflows', workflow), 'utf8');
    const step = build.split('      - name: Resolve build source\n')[1].split('\n      - name: ')[0];
    assert.ok(step.includes('BRANCH_NAME: ${{ github.head_ref || github.ref_name }}'));
    const script = step.split('          script: |\n')[1].split('\n')
      .map(line => line.replace(/^ {12}/, '')).join('\n');
    const requests = [{ number: '' }, { number: '123' }];
    if (workflow === 'docker.yml') {
      const compat = 'b'.repeat(40);
      requests.push({ number: '123', compat }, { number: '', compat },
        { number: '123', compat, nightly: true }, { number: '123', compat: 'a'.repeat(40) });
    }
    for (const branch of ['main', 'feature/nested', 'v1.2.3', '123/merge']) {
      for (const { number, compat, nightly } of requests) {
        const outputs = {};
        let lookups = 0;
        const summary = { addHeading() { return this; }, addTable() { return this; }, async write() {} };
        const result = vm.runInNewContext(`(async () => {${script}\n})()`, {
          process: { env: { PR_NUMBER: number, BRANCH_NAME: branch, COMPAT_SHA: compat, NIGHTLY: String(nightly) } },
          context: { payload: {}, ref: `refs/heads/${branch}`, sha: 'a'.repeat(40), repo: { owner: 'tempoxyz', repo: 'tempo' } },
          core: { setOutput: (key, value) => { outputs[key] = value; }, summary },
          github: { rest: { pulls: { get: async () => {
            lookups++;
            return { data: { state: 'open', head: {
              sha: 'b'.repeat(40), ref: 'pr/branch', repo: { full_name: 'tempoxyz/tempo' },
            } } };
          } } } },
        });
        if (compat && (branch !== 'main' || !number || nightly)) {
          await assert.rejects(result, /Compat requires/);
          continue;
        }
        if (compat && compat !== 'b'.repeat(40)) {
          await assert.rejects(result, /PR head changed/);
          continue;
        }
        await result;
        if (workflow === 'docker.yml') {
          assert.equal(outputs.revision_tag, compat ? `compat-sha-${outputs.sha}` : `sha-${outputs.sha.slice(0, 7)}`);
        }
        assert.equal(outputs.branch, number ? 'pr/branch' : branch);
        assert.equal(outputs.sha, (number ? 'b' : 'a').repeat(40));
        assert.equal(lookups, number ? 1 : 0);
      }
    }
  });

  test(`${workflow} scopes cancellation to PR builds in its own namespace`, () => {
    const build = fs.readFileSync(path.join(__dirname, '../workflows', workflow), 'utf8');
    const concurrency = build.split('\nconcurrency:\n')[1].split('\n\n')[0];
    const group = workflow === 'docker.yml'
      ? "format('pr-{0}{1}', inputs.pr_number, inputs.compat_sha && format('-compat-{0}', inputs.compat_sha) || '')"
      : "format('pr-{0}', inputs.pr_number)";
    assert.equal(concurrency, [
      `  group: ${prefix}-` + "${{ inputs.pr_number && " + group + " || format('run-{0}', github.run_id) }}",
      "  cancel-in-progress: ${{ github.event_name == 'workflow_dispatch' && inputs.pr_number != '' }}",
    ].join('\n'));
  });
}

for (const event of ['pull_request', 'merge_group', 'fork']) {
  test(`docker.yml resolves the ${event} event without a source input`, async () => {
    const build = fs.readFileSync(path.join(__dirname, '../workflows/docker.yml'), 'utf8');
    const step = build.split('      - name: Resolve build source\n')[1].split('\n      - name: ')[0];
    const script = step.split('          script: |\n')[1].split('\n')
      .map(line => line.replace(/^ {12}/, '')).join('\n');
    const head = 'b'.repeat(40);
    const merge = 'a'.repeat(40);
    const payload = event === 'merge_group' ? { merge_group: { head_sha: merge } } : {
      pull_request: { head: { sha: head, repo: { full_name: event === 'fork' ? 'fork/tempo' : 'tempoxyz/tempo' } } },
    };
    const outputs = {};
    const summary = { addHeading() { return this; }, addTable() { return this; }, async write() {} };
    const result = vm.runInNewContext(`(async () => {${script}\n})()`, {
      process: { env: { PR_NUMBER: '', BRANCH_NAME: 'feature', BUILD_TAG: 'ci-42-1' } },
      context: { payload, sha: merge, repo: { owner: 'tempoxyz', repo: 'tempo' } },
      core: { setOutput: (key, value) => { outputs[key] = value; }, summary },
    });
    if (event === 'fork') {
      await assert.rejects(result, /not forks/);
    } else {
      await result;
      const expected = event === 'pull_request' ? head : merge;
      assert.equal(outputs.sha, expected);
      assert.equal(outputs.short_sha, expected.slice(0, 7));
      assert.equal(outputs.image_tag, 'ci-42-1');
      const dispatch = fs.readFileSync(path.join(__dirname, '../workflows/network-e2e.yml'), 'utf8');
      const tagGuard = dispatch.split('\n').find(line => line.includes('[[ "$IMAGE_TAG" =~'));
      assert.ok(tagGuard);
      for (const [tag, code] of [[outputs.image_tag, 0], ['build-42-1', 1], ['sha-abcdef0', 1]]) {
        assert.equal(spawnSync('bash', ['-c', tagGuard], { env: { IMAGE_TAG: tag } }).status, code);
      }
      assert.equal(outputs.revision_label, event === 'pull_request' ? `org.opencontainers.image.revision=${head}` : '');
    }
  });
}

function fixture(options = {}) {
  const command = options.command ?? '/docker';
  const calls = [];
  const links = [];
  const outputs = {};
  const commentCalls = [];
  const events = [];
  const summary = {
    addHeading() { return this; },
    addLink(text, url) { links.push(url); return this; },
    addRaw() { return this; },
    async write() {},
  };
  const repo = { owner: 'tempoxyz', repo: 'tempo' };
  const pr = {
    state: options.state || 'open',
    user: { login: 'pr-author' },
    head: { sha: 'b'.repeat(40), repo: options.deleted ? null : { full_name: options.repo || 'tempoxyz/tempo' } },
  };
  const record = (method, result, error) => async args => {
    events.push(method);
    calls.push({ method, args });
    if (error) throw error;
    return { data: result };
  };
  let recognized = false;
  const sandbox = {
    context: {
      repo, actor: 'requester', runId: 999,
      payload: {
        sender: { login: options.label ? 'labeler' : 'comment-author' },
        repository: { default_branch: 'main' },
        ...(options.label ? {
          label: { name: options.label }, number: 123,
          pull_request: { ...pr, head: { ...pr.head, sha: options.labeledSha ?? pr.head.sha } },
        } : {
          comment: { id: 321, body: command, user: { login: 'comment-author' } },
          issue: { number: 123, pull_request: options.issue ? undefined : {} },
        }),
      },
    },
    process: { env: { GITHUB_RUN_ATTEMPT: options.attempt || '1', REQUEST_ID: '321' } },
    core: {
      info() {}, summary,
      setOutput(key, value) {
        outputs[key] = value;
        if (key === 'recognized') recognized = value;
      },
      setFailed(message) { throw new Error(message); },
    },
    github: { rest: {
      issues: {
        createComment: async args => {
          events.push('receipt');
          commentCalls.push({ method: 'create', args });
          if (options.receiptError) throw options.receiptError;
          return { data: { id: 789 } };
        },
        updateComment: async args => {
          commentCalls.push({ method: 'update', args });
          if (options.updateReceiptError) throw options.updateReceiptError;
        },
      },
      orgs: { checkMembershipForUser: async args => {
        events.push('membership');
        calls.push({ method: 'membership', args });
        assert.equal(args.org, 'tempoxyz');
        const who = args.username === 'pr-author' ? 'author' : 'commenter';
        if (options[`${who}Error`]) throw options[`${who}Error`];
        return { status: options[`${who}Status`] ?? 204 };
      } },
      repos: { getCollaboratorPermissionLevel: record('permission',
        { permission: options.permission || 'write' }, options.permissionError) },
      pulls: { get: record('pull', pr, options.pullError) },
      actions: { createWorkflowDispatch: record('dispatch',
        { workflow_run_id: 456, html_url: 'https://github.com/tempoxyz/tempo/actions/runs/456' }, options.dispatchError) },
    } },
  };
  const execute = script => vm.runInNewContext(`(async () => {${script}\n})`, sandbox)();
  const run = async () => {
    // Model the job guard and default success() gating between workflow steps.
    if (options.issue || (options.attempt && options.attempt !== '1')) return;
    await execute(detectScript);
    if (!recognized) return;
    if (!options.label) {
      try { await execute(receiptScript); } catch { /* continue-on-error */ }
    }
    try {
      if (options.stsError) throw options.stsError;
      await execute(membershipScript);
      await execute(dispatchScript);
    } finally {
      if (outputs['comment-id'] && outputs['dispatch-started'] !== 'true') {
        sandbox.process.env.RECEIPT_ID = outputs['comment-id'];
        try { await execute(updateReceiptScript); } catch { /* continue-on-error */ }
      }
    }
  };
  return { run, calls, links, outputs, commentCalls, events };
}

test('receipt is posted before authorization and handed to the status reporter', async () => {
  const f = fixture();
  await f.run();
  assert.equal(f.events[0], 'receipt');
  assert.equal(f.commentCalls.length, 1);
  const [created] = f.commentCalls;
  assert.equal(created.args.issue_number, 123);
  assert.match(created.args.body, /Received `\/docker`\. Checking permissions/);
  assert.match(created.args.body, /actions\/runs\/999/);
  assert.ok(created.args.body.startsWith('<!-- tempo-docker-request:321 -->\n'));
  assert.equal(f.calls.find(c => c.method === 'dispatch').args.inputs.request_id, '321');
});

for (const options of [
  { stsError: new Error('STS unavailable') },
  { commenterStatus: 403 },
  { permission: 'read' },
]) {
  test(`receipt explains an unsuccessful request: ${JSON.stringify(options)}`, async () => {
    const f = fixture(options);
    await assert.rejects(f.run());
    assert.equal(f.commentCalls.length, 2);
    assert.match(f.commentCalls[1].args.body, /request failed before a build could be queued/);
    assert.match(f.commentCalls[1].args.body, /actions\/runs\/999/);
  });
}

test('receipt API failure is not retried and does not block the build', async () => {
  const f = fixture({ receiptError: new Error('comment unavailable') });
  await f.run();
  assert.equal(f.commentCalls.length, 1);
  assert.equal(f.outputs['run-id'], '456');
});

test('receipt update failure preserves the authorization failure', async () => {
  const f = fixture({ permission: 'read', updateReceiptError: new Error('comment unavailable') });
  await assert.rejects(f.run(), /write access/);
  assert.equal(f.commentCalls.length, 2);
  assert.equal(f.outputs['run-id'], undefined);
  const step = yaml.split('      - name: Update Docker request receipt\n')[1].split('\n  acknowledge:')[0];
  assert.ok(step.includes('continue-on-error: true'));
});

test('a lost dispatch response never overwrites an early lifecycle report', async () => {
  const f = fixture({ dispatchError: new Error('response lost') });
  await assert.rejects(f.run(), /response lost/);
  assert.equal(f.outputs['dispatch-started'], 'true');
  assert.equal(f.commentCalls.length, 1);
  const step = yaml.split('      - name: Update Docker request receipt\n')[1].split('\n  acknowledge:')[0];
  assert.ok(step.includes("steps.build.outputs.dispatch-started != 'true'"));
});

for (const [command, workflow, nightly = false] of [
  ['/docker', 'docker.yml'], ['/docker profiling', 'docker-profiling.yml'],
  ['/docker nightly', 'docker.yml', true],
  [' \n/docker\n ', 'docker.yml'],
]) {
  test(`${command.trim()} dispatches the trusted workflow`, async () => {
    const f = fixture({ command });
    await f.run();
    assert.deepEqual(f.calls.map(call => call.method), ['membership', 'pull', 'membership', 'permission', 'pull', 'dispatch']);
    assert.deepEqual(f.calls.filter(call => call.method === 'membership').map(call => call.args.username), ['comment-author', 'pr-author']);
    const dispatch = JSON.parse(JSON.stringify(f.calls.find(call => call.method === 'dispatch').args));
    assert.equal(dispatch.workflow_id, workflow);
    assert.equal(dispatch.ref, 'main');
    assert.deepEqual(dispatch.inputs, { pr_number: '123', request_id: '321', ...(nightly ? { nightly: 'true' } : {}) });
    assert.equal(dispatch.return_run_details, true);
    assert.equal(f.calls.find(call => call.method === 'permission').args.username, 'comment-author');
    assert.deepEqual(f.links, ['https://github.com/tempoxyz/tempo/actions/runs/456']);
    assert.equal(f.outputs['run-id'], '456');
  });
}

test('compat checks the labeler and PR author before dispatching on main', async () => {
  const f = fixture({ label: 'compat' });
  await f.run();
  assert.deepEqual(f.calls.filter(c => c.method === 'membership').map(c => c.args.username), ['labeler', 'pr-author']);
  assert.equal(f.calls.find(c => c.method === 'permission').args.username, 'labeler');
  const { args } = f.calls.find(c => c.method === 'dispatch');
  assert.equal(args.workflow_id, 'docker.yml');
  assert.equal(args.ref, 'main');
  assert.deepEqual({ ...args.inputs }, { pr_number: '123', compat_sha: 'b'.repeat(40) });
  assert.equal(f.commentCalls.length, 0);
});

test('compat rejects a push between labeling and dispatch', async () => {
  const f = fixture({ label: 'compat', labeledSha: 'a'.repeat(40) });
  await assert.rejects(f.run(), /PR head changed/);
  assert.ok(!f.calls.some(c => c.method === 'dispatch'));
});

for (const options of [{ permission: 'triage' }, { commenterStatus: 403 }, { authorStatus: 403 }, { repo: 'fork/tempo' }]) {
  test(`reject unauthorized compat request: ${JSON.stringify(options)}`, async () => {
    const f = fixture({ label: 'compat', ...options });
    await assert.rejects(f.run());
    assert.ok(!f.calls.some(c => c.method === 'dispatch'));
  });
}

for (const who of ['commenter', 'author']) {
  for (const status of [200, 403, 404]) {
    test(`${who} membership status ${status} blocks dispatch even with admin access`, async () => {
      const f = fixture({ permission: 'admin', [`${who}Status`]: status });
      await assert.rejects(f.run(), /not a member of tempoxyz/);
      assert.ok(!f.calls.some(call => call.method === 'permission' || call.method === 'dispatch'));
    });
  }
  test(`${who} membership lookup errors fail closed`, async () => {
    const f = fixture({ [`${who}Error`]: new Error('Membership API unavailable') });
    await assert.rejects(f.run(), /not a member of tempoxyz/);
    assert.ok(!f.calls.some(call => call.method === 'dispatch'));
  });
  test(`${who} membership status 302 matches the benchmark membership gate`, async () => {
    const f = fixture({ [`${who}Status`]: 302 });
    await f.run();
    assert.equal(f.calls.filter(call => call.method === 'dispatch').length, 1);
  });
}

for (const permission of ['read', 'triage', 'none']) {
  test(`${permission} access cannot queue a build request`, async () => {
    const f = fixture({ permission });
    await assert.rejects(f.run(), /write access/);
    assert.deepEqual(f.calls.map(call => call.method), ['membership', 'pull', 'membership', 'permission']);
  });
}

for (const permission of ['maintain', 'admin']) {
  test(`${permission} access can request a build`, async () => {
    const f = fixture({ permission });
    await f.run();
    assert.ok(f.calls.some(call => call.method === 'dispatch'));
  });
}

for (const options of [{ state: 'closed' }, { repo: 'contributor/tempo' }, { deleted: true }]) {
  test(`reject unsupported PR: ${JSON.stringify(options)}`, async () => {
    const f = fixture(options);
    await assert.rejects(f.run(), /open PR with a branch in this repository/);
    assert.ok(!f.calls.some(call => call.method === 'dispatch'));
  });
}

for (const options of [
  { issue: true }, { label: 'other' }, { attempt: '2' }, { command: 'unrelated' }, { command: '__proto__' },
  { command: '> /docker' }, { command: '/docker-extra' },
  { command: '/docker profiling nightly' },
  { command: '/docker\nand some extra text' }, { command: '' },
]) {
  test(`ignore inactive request: ${JSON.stringify(options)}`, async () => {
    const f = fixture(options);
    await f.run();
    assert.equal(f.calls.length, 0);
    assert.equal(f.commentCalls.length, 0);
  });
}

for (const stage of ['permission', 'pull', 'dispatch']) {
  test(`${stage} API failure does not retry the dispatch`, async () => {
    const f = fixture({ [`${stage}Error`]: new Error('API unavailable') });
    await assert.rejects(f.run(), /API unavailable/);
    assert.equal(f.calls.filter(call => call.method === 'dispatch').length, stage === 'dispatch' ? 1 : 0);
    assert.equal(f.outputs['run-id'], undefined);
  });
}
