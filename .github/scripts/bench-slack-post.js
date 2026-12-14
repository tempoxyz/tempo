// Slack Notifier sets the sender. Ask GitHub for a token with its audience only
// when there is a message to send, and never retry an ambiguous delivery.
const audience = 'slack-notifier.tempoxyz.net';

function resultPolicy(eventName, workflowRef = process.env.GITHUB_WORKFLOW_REF) {
  if (eventName !== 'workflow_dispatch') return 'tempo-bench';
  // For a reusable workflow, GITHUB_WORKFLOW_REF still names the caller.
  const isScheduler = /^tempoxyz\/tempo\/\.github\/workflows\/(?:bench-(?:e2e|replay)-scheduled|zones-benchmark)\.yml@refs\/heads\/main$/.test(workflowRef);
  return isScheduler ? 'tempo-bench-manual-reusable' : 'tempo-bench-manual';
}

async function postMessage(core, policy, message) {
  const token = await core.getIDToken(audience);
  const response = await fetch(`https://${audience}/v1/messages?policy=${policy}`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(message),
    signal: AbortSignal.timeout(15000),
  });
  const result = await response.json().catch(() => null);
  if (!response.ok || !result?.ok) {
    throw new Error(`Slack alert failed: ${result?.error || `HTTP ${response.status}`}`);
  }
  return result;
}

module.exports = { postMessage, resultPolicy };
