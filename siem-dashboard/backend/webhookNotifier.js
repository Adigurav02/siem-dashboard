/**
 * webhookNotifier.js
 * Sends rich notifications to Slack and/or Microsoft Teams via incoming webhooks.
 *
 * Both platforms use simple HTTP POST with JSON — no SDK needed.
 * Falls back to console logging when no webhook URL is configured.
 *
 * ── Configuration (.env) ──────────────────────────────────────────────────────
 *   SLACK_WEBHOOK_URL        Slack Incoming Webhook URL
 *   TEAMS_WEBHOOK_URL        Microsoft Teams Incoming Webhook URL
 *   WEBHOOK_DASHBOARD_URL    Base URL of the dashboard (default: http://localhost:5173)
 *
 * ── Slack quick-start ─────────────────────────────────────────────────────────
 *   1. Go to https://api.slack.com/apps → Create New App → From scratch
 *   2. Enable "Incoming Webhooks" under Features
 *   3. Click "Add New Webhook to Workspace" → choose a channel
 *   4. Copy the webhook URL and set SLACK_WEBHOOK_URL in .env
 *
 * ── Microsoft Teams quick-start ───────────────────────────────────────────────
 *   1. Open Teams → go to the channel you want notifications in
 *   2. Click ··· → Connectors → Incoming Webhook → Configure
 *   3. Give it a name ("SIEM Dashboard"), upload an icon, click Create
 *   4. Copy the webhook URL and set TEAMS_WEBHOOK_URL in .env
 */

// ─── Helpers ──────────────────────────────────────────────────────────────────

const DASHBOARD_URL = () => process.env.WEBHOOK_DASHBOARD_URL ?? 'http://localhost:5173';

/** Severity → emoji + hex colour */
const SEV_META = {
  critical: { emoji: '🔴', color: '#ef4444', label: 'CRITICAL' },
  high:     { emoji: '🟠', color: '#f97316', label: 'HIGH'     },
  medium:   { emoji: '🟡', color: '#f59e0b', label: 'MEDIUM'   },
  low:      { emoji: '🔵', color: '#3b82f6', label: 'LOW'      },
};

function sevMeta(severity) {
  return SEV_META[severity?.toLowerCase()] ?? SEV_META.medium;
}

function formatTs(iso) {
  if (!iso) return '—';
  try {
    return new Date(iso).toLocaleString('en-US', {
      month: 'short', day: 'numeric',
      hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false,
    });
  } catch { return iso; }
}

/** Fire-and-forget HTTP POST to a webhook URL */
async function postWebhook(url, payload) {
  const res = await fetch(url, {
    method:  'POST',
    headers: { 'Content-Type': 'application/json' },
    body:    JSON.stringify(payload),
    signal:  AbortSignal.timeout(8000),
  });
  if (!res.ok) {
    const body = await res.text().catch(() => '');
    throw new Error(`Webhook ${res.status}: ${body.slice(0, 120)}`);
  }
  return res;
}

// ─── Slack payload builders ───────────────────────────────────────────────────

/**
 * Build a Slack Block Kit message for a new alert.
 * Uses rich blocks for a professional SOC-style notification.
 */
function buildSlackAlertPayload(alert) {
  const meta = sevMeta(alert.severity);
  const mitreTags = (alert.mitre ?? []).map((t) => `\`${t.id}\``).join(' ');
  const dashUrl   = `${DASHBOARD_URL()}`;

  return {
    text: `${meta.emoji} *${meta.label} Alert:* ${alert.title}`,  // fallback for notifications
    attachments: [
      {
        color:    meta.color,
        fallback: `${meta.label} Alert: ${alert.title} from ${alert.source ?? '—'}`,
        blocks: [
          {
            type: 'header',
            text: {
              type:  'plain_text',
              text:  `${meta.emoji} ${meta.label} Security Alert`,
              emoji: true,
            },
          },
          {
            type: 'section',
            text: {
              type: 'mrkdwn',
              text: `*${alert.title}*\n${alert.description ?? '_No description_'}`,
            },
          },
          {
            type:   'section',
            fields: [
              { type: 'mrkdwn', text: `*Alert ID*\n\`#${alert.id}\`` },
              { type: 'mrkdwn', text: `*Source IP*\n\`${alert.source ?? '—'}\`` },
              { type: 'mrkdwn', text: `*Risk Score*\n${alert.priorityScore ?? '—'}/100` },
              { type: 'mrkdwn', text: `*Detected*\n${formatTs(alert.timestamp)}` },
              { type: 'mrkdwn', text: `*Occurrences*\n${alert.count ?? 1} event(s)` },
              { type: 'mrkdwn', text: `*Status*\n${alert.status ?? 'active'}` },
            ],
          },
          ...(mitreTags ? [{
            type: 'section',
            text: { type: 'mrkdwn', text: `*MITRE ATT&CK:* ${mitreTags}` },
          }] : []),
          {
            type: 'actions',
            elements: [
              {
                type:  'button',
                text:  { type: 'plain_text', text: '🔍 Investigate', emoji: true },
                url:   `${dashUrl}`,
                style: 'danger',
              },
              {
                type: 'button',
                text: { type: 'plain_text', text: '📋 View Alerts', emoji: true },
                url:  `${dashUrl}`,
              },
            ],
          },
          {
            type: 'context',
            elements: [
              {
                type: 'mrkdwn',
                text: `🛡️ SIEM Dashboard · ${formatTs(new Date().toISOString())} · All response actions are simulated`,
              },
            ],
          },
        ],
      },
    ],
  };
}

/**
 * Build a Slack Block Kit message for a new case.
 */
function buildSlackCasePayload(caseData) {
  const meta    = sevMeta(caseData.severity);
  const dashUrl = `${DASHBOARD_URL()}`;

  return {
    text: `📁 *New Investigation Case Created:* ${caseData.id}`,
    attachments: [
      {
        color:    '#4f46e5',
        fallback: `New Case ${caseData.id}: ${caseData.title}`,
        blocks: [
          {
            type: 'header',
            text: { type: 'plain_text', text: '📁 New Investigation Case', emoji: true },
          },
          {
            type: 'section',
            text: {
              type: 'mrkdwn',
              text: `*${caseData.title}*\n_Case ${caseData.id} has been opened for investigation._`,
            },
          },
          {
            type:   'section',
            fields: [
              { type: 'mrkdwn', text: `*Case ID*\n\`${caseData.id}\`` },
              { type: 'mrkdwn', text: `*Alert ID*\n\`#${caseData.alertId ?? '—'}\`` },
              { type: 'mrkdwn', text: `*Severity*\n${meta.emoji} ${meta.label}` },
              { type: 'mrkdwn', text: `*Status*\n${(caseData.status ?? 'open').replace(/_/g, ' ').toUpperCase()}` },
              { type: 'mrkdwn', text: `*Source IP*\n\`${caseData.source ?? '—'}\`` },
              { type: 'mrkdwn', text: `*Assigned To*\n${caseData.assignee ?? '_Unassigned_'}` },
              { type: 'mrkdwn', text: `*Created By*\n${caseData.createdBy ?? 'system'}` },
              { type: 'mrkdwn', text: `*Created*\n${formatTs(caseData.createdAt)}` },
            ],
          },
          ...(caseData.notes?.trim() ? [{
            type: 'section',
            text: { type: 'mrkdwn', text: `*Notes:*\n${caseData.notes}` },
          }] : []),
          {
            type: 'actions',
            elements: [
              {
                type:  'button',
                text:  { type: 'plain_text', text: '📁 View Case', emoji: true },
                url:   `${dashUrl}`,
                style: 'primary',
              },
            ],
          },
          {
            type: 'context',
            elements: [
              { type: 'mrkdwn', text: `🛡️ SIEM Dashboard · ${formatTs(new Date().toISOString())}` },
            ],
          },
        ],
      },
    ],
  };
}

// ─── Teams payload builders ───────────────────────────────────────────────────

/**
 * Build a Microsoft Teams Adaptive Card message for a new alert.
 * Uses the MessageCard format (compatible with all Teams versions).
 */
function buildTeamsAlertPayload(alert) {
  const meta    = sevMeta(alert.severity);
  const dashUrl = `${DASHBOARD_URL()}`;
  const mitre   = (alert.mitre ?? []).map((t) => `${t.id} · ${t.name}`).join(', ');

  return {
    '@type':      'MessageCard',
    '@context':   'http://schema.org/extensions',
    themeColor:   meta.color.replace('#', ''),
    summary:      `${meta.label} Alert: ${alert.title}`,
    title:        `${meta.emoji} ${meta.label} Security Alert`,
    text:         `**${alert.title}**\n\n${alert.description ?? ''}`,
    sections: [
      {
        facts: [
          { name: 'Alert ID',    value: `#${alert.id}` },
          { name: 'Severity',    value: meta.label },
          { name: 'Source IP',   value: alert.source ?? '—' },
          { name: 'Risk Score',  value: `${alert.priorityScore ?? '—'}/100` },
          { name: 'Occurrences', value: String(alert.count ?? 1) },
          { name: 'Detected',    value: formatTs(alert.timestamp) },
          ...(mitre ? [{ name: 'MITRE ATT&CK', value: mitre }] : []),
        ],
      },
    ],
    potentialAction: [
      {
        '@type': 'OpenUri',
        name:    '🔍 Investigate in SIEM Dashboard',
        targets: [{ os: 'default', uri: dashUrl }],
      },
    ],
  };
}

/**
 * Build a Microsoft Teams MessageCard for a new case.
 */
function buildTeamsCasePayload(caseData) {
  const meta    = sevMeta(caseData.severity);
  const dashUrl = `${DASHBOARD_URL()}`;

  return {
    '@type':    'MessageCard',
    '@context': 'http://schema.org/extensions',
    themeColor: '4f46e5',
    summary:    `New Case ${caseData.id}: ${caseData.title}`,
    title:      `📁 New Investigation Case — ${caseData.id}`,
    text:       `**${caseData.title}**\n\nA new investigation case has been opened.`,
    sections: [
      {
        facts: [
          { name: 'Case ID',    value: caseData.id },
          { name: 'Alert ID',   value: `#${caseData.alertId ?? '—'}` },
          { name: 'Severity',   value: `${meta.emoji} ${meta.label}` },
          { name: 'Status',     value: (caseData.status ?? 'open').replace(/_/g, ' ').toUpperCase() },
          { name: 'Source IP',  value: caseData.source ?? '—' },
          { name: 'Assigned',   value: caseData.assignee ?? 'Unassigned' },
          { name: 'Created By', value: caseData.createdBy ?? 'system' },
          { name: 'Created',    value: formatTs(caseData.createdAt) },
        ],
      },
    ],
    potentialAction: [
      {
        '@type': 'OpenUri',
        name:    '📁 View Case in SIEM Dashboard',
        targets: [{ os: 'default', uri: dashUrl }],
      },
    ],
  };
}

// ─── Console fallback ─────────────────────────────────────────────────────────

function logToConsole(type, data) {
  const isAlert = type === 'alert';
  const meta    = sevMeta(isAlert ? data.severity : data.severity);
  console.log(`\n💬 [WEBHOOK NOTIFICATION — console fallback]`);
  if (isAlert) {
    console.log(`   ${meta.emoji} ${meta.label} Alert: ${data.title}`);
    console.log(`   Source IP:  ${data.source ?? '—'}`);
    console.log(`   Risk Score: ${data.priorityScore ?? '—'}/100`);
    console.log(`   Alert ID:   #${data.id}`);
  } else {
    console.log(`   📁 New Case: ${data.id} — ${data.title}`);
    console.log(`   Severity:   ${meta.label}`);
    console.log(`   Source IP:  ${data.source ?? '—'}`);
  }
  console.log(`   → Set SLACK_WEBHOOK_URL or TEAMS_WEBHOOK_URL in .env to send real notifications\n`);
}

// ─── Public API ───────────────────────────────────────────────────────────────

/**
 * Send a notification when a new alert fires.
 * Posts to Slack and/or Teams if configured; falls back to console.
 *
 * @param {object} alert  Alert object
 * @returns {Promise<{ slack?: object, teams?: object }>}
 */
export async function notifyAlert(alert) {
  const slackUrl = process.env.SLACK_WEBHOOK_URL;
  const teamsUrl = process.env.TEAMS_WEBHOOK_URL;

  if (!slackUrl && !teamsUrl) {
    logToConsole('alert', alert);
    return { method: 'console' };
  }

  const results = {};

  if (slackUrl) {
    try {
      await postWebhook(slackUrl, buildSlackAlertPayload(alert));
      console.log(`💬 Slack alert notification sent for: ${alert.title}`);
      results.slack = { sent: true };
    } catch (err) {
      console.error(`💬 Slack notification failed: ${err.message}`);
      results.slack = { sent: false, error: err.message };
    }
  }

  if (teamsUrl) {
    try {
      await postWebhook(teamsUrl, buildTeamsAlertPayload(alert));
      console.log(`💬 Teams alert notification sent for: ${alert.title}`);
      results.teams = { sent: true };
    } catch (err) {
      console.error(`💬 Teams notification failed: ${err.message}`);
      results.teams = { sent: false, error: err.message };
    }
  }

  return results;
}

/**
 * Send a notification when a new investigation case is created.
 *
 * @param {object} caseData  Case object
 * @returns {Promise<{ slack?: object, teams?: object }>}
 */
export async function notifyCase(caseData) {
  const slackUrl = process.env.SLACK_WEBHOOK_URL;
  const teamsUrl = process.env.TEAMS_WEBHOOK_URL;

  if (!slackUrl && !teamsUrl) {
    logToConsole('case', caseData);
    return { method: 'console' };
  }

  const results = {};

  if (slackUrl) {
    try {
      await postWebhook(slackUrl, buildSlackCasePayload(caseData));
      console.log(`💬 Slack case notification sent for: ${caseData.id}`);
      results.slack = { sent: true };
    } catch (err) {
      console.error(`💬 Slack case notification failed: ${err.message}`);
      results.slack = { sent: false, error: err.message };
    }
  }

  if (teamsUrl) {
    try {
      await postWebhook(teamsUrl, buildTeamsCasePayload(caseData));
      console.log(`💬 Teams case notification sent for: ${caseData.id}`);
      results.teams = { sent: true };
    } catch (err) {
      console.error(`💬 Teams case notification failed: ${err.message}`);
      results.teams = { sent: false, error: err.message };
    }
  }

  return results;
}

/**
 * Send a test notification to verify webhook configuration.
 * @param {'slack'|'teams'|'both'} target
 */
export async function sendTestWebhook(target = 'both') {
  const testAlert = {
    id:            'TEST-001',
    title:         'Test Alert — Webhook Configuration Verified',
    severity:      'medium',
    source:        '203.0.113.45',
    description:   'This is a test notification from your SIEM Dashboard to verify webhook integration.',
    priorityScore: 42,
    count:         1,
    timestamp:     new Date().toISOString(),
    status:        'active',
    mitre:         [{ id: 'T1110', name: 'Brute Force', url: 'https://attack.mitre.org/techniques/T1110/' }],
  };

  const results = {};

  if ((target === 'slack' || target === 'both') && process.env.SLACK_WEBHOOK_URL) {
    try {
      await postWebhook(process.env.SLACK_WEBHOOK_URL, buildSlackAlertPayload(testAlert));
      results.slack = { success: true };
    } catch (err) {
      results.slack = { success: false, error: err.message };
    }
  }

  if ((target === 'teams' || target === 'both') && process.env.TEAMS_WEBHOOK_URL) {
    try {
      await postWebhook(process.env.TEAMS_WEBHOOK_URL, buildTeamsAlertPayload(testAlert));
      results.teams = { success: true };
    } catch (err) {
      results.teams = { success: false, error: err.message };
    }
  }

  if (!process.env.SLACK_WEBHOOK_URL && !process.env.TEAMS_WEBHOOK_URL) {
    return { success: false, error: 'No webhook URLs configured. Set SLACK_WEBHOOK_URL or TEAMS_WEBHOOK_URL in .env' };
  }

  return { success: true, results };
}

export function isWebhookConfigured() {
  return Boolean(process.env.SLACK_WEBHOOK_URL || process.env.TEAMS_WEBHOOK_URL);
}

export function getWebhookStatus() {
  return {
    slack: {
      configured: Boolean(process.env.SLACK_WEBHOOK_URL),
      url:        process.env.SLACK_WEBHOOK_URL ? '***configured***' : null,
    },
    teams: {
      configured: Boolean(process.env.TEAMS_WEBHOOK_URL),
      url:        process.env.TEAMS_WEBHOOK_URL ? '***configured***' : null,
    },
  };
}
