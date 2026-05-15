/**
 * emailNotifier.js
 * Sends email alerts via Nodemailer when critical security events occur.
 *
 * Configuration (all optional — falls back to console logging if not set):
 *   EMAIL_HOST      SMTP host          e.g. smtp.gmail.com
 *   EMAIL_PORT      SMTP port          e.g. 587
 *   EMAIL_SECURE    true for port 465  default: false
 *   EMAIL_USER      SMTP username / sender address
 *   EMAIL_PASS      SMTP password or app password
 *   EMAIL_TO        Recipient address  default: same as EMAIL_USER
 *
 * Gmail quick-start:
 *   1. Enable 2FA on your Google account
 *   2. Go to https://myaccount.google.com/apppasswords
 *   3. Create an app password for "Mail"
 *   4. Set EMAIL_HOST=smtp.gmail.com, EMAIL_PORT=587, EMAIL_USER=you@gmail.com,
 *      EMAIL_PASS=<app-password>, EMAIL_TO=recipient@example.com
 *
 * If no EMAIL_HOST is set, all notifications are logged to the console only.
 */

import nodemailer from 'nodemailer';

// ─── Transport ────────────────────────────────────────────────────────────────

let _transporter = null;
let _configured  = false;

function getTransporter() {
  if (_transporter) return _transporter;

  const host = process.env.EMAIL_HOST;
  if (!host) return null;

  _transporter = nodemailer.createTransport({
    host,
    port:   Number(process.env.EMAIL_PORT ?? 587),
    secure: process.env.EMAIL_SECURE === 'true',
    auth: {
      user: process.env.EMAIL_USER,
      pass: process.env.EMAIL_PASS,
    },
    // Reasonable timeouts so a bad config doesn't hang the server
    connectionTimeout: 5000,
    greetingTimeout:   5000,
    socketTimeout:     10000,
  });

  _configured = true;
  console.log(`📧 Email notifier configured — host: ${host}, user: ${process.env.EMAIL_USER}`);
  return _transporter;
}

// ─── Severity colours for HTML email ─────────────────────────────────────────

const SEV_COLORS = {
  critical: { bg: '#fef2f2', border: '#ef4444', text: '#ef4444', badge: '#ef4444' },
  high:     { bg: '#fff7ed', border: '#f97316', text: '#f97316', badge: '#f97316' },
  medium:   { bg: '#fffbeb', border: '#f59e0b', text: '#f59e0b', badge: '#f59e0b' },
  low:      { bg: '#eff6ff', border: '#3b82f6', text: '#3b82f6', badge: '#3b82f6' },
};

// ─── Email templates ──────────────────────────────────────────────────────────

function buildAlertEmailHtml(alert, actions = []) {
  const sev    = SEV_COLORS[alert.severity] ?? SEV_COLORS.medium;
  const ts     = new Date(alert.timestamp ?? Date.now()).toLocaleString('en-US', {
    dateStyle: 'medium', timeStyle: 'medium',
  });

  const actionsHtml = actions.length > 0
    ? `
      <div style="margin-top:20px;">
        <h3 style="margin:0 0 10px;font-size:14px;color:#374151;">Automated Response Actions Taken</h3>
        <table style="width:100%;border-collapse:collapse;">
          ${actions.map((a) => `
            <tr>
              <td style="padding:6px 10px;border-bottom:1px solid #e5e7eb;font-size:13px;color:#374151;">
                ${a.action?.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase())}
              </td>
              <td style="padding:6px 10px;border-bottom:1px solid #e5e7eb;font-size:13px;color:#6b7280;">
                ${a.description ?? '—'}
              </td>
            </tr>
          `).join('')}
        </table>
      </div>`
    : '';

  const mitreHtml = alert.mitre?.length > 0
    ? `
      <div style="margin-top:16px;">
        <strong style="font-size:13px;color:#374151;">MITRE ATT&CK:</strong>
        ${alert.mitre.map((t) => `
          <a href="${t.url}" style="display:inline-block;margin:4px 4px 0 0;padding:2px 8px;
             background:#eff6ff;color:#3b82f6;border:1px solid #dbeafe;border-radius:9999px;
             font-size:12px;font-weight:600;text-decoration:none;">${t.id} · ${t.name}</a>
        `).join('')}
      </div>`
    : '';

  return `
<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:0;background:#f3f4f6;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;">
  <div style="max-width:600px;margin:32px auto;background:#fff;border-radius:12px;overflow:hidden;box-shadow:0 4px 24px rgba(0,0,0,.08);">

    <!-- Header -->
    <div style="background:linear-gradient(135deg,#4f46e5,#7c3aed);padding:24px 32px;">
      <div style="display:flex;align-items:center;gap:12px;">
        <div style="width:36px;height:36px;background:rgba(255,255,255,.2);border-radius:8px;display:flex;align-items:center;justify-content:center;font-size:18px;">🛡️</div>
        <div>
          <div style="color:#fff;font-size:18px;font-weight:700;letter-spacing:-.3px;">SIEM Dashboard</div>
          <div style="color:rgba(255,255,255,.7);font-size:12px;text-transform:uppercase;letter-spacing:.5px;">Security Alert Notification</div>
        </div>
      </div>
    </div>

    <!-- Alert banner -->
    <div style="background:${sev.bg};border-left:4px solid ${sev.border};padding:16px 32px;margin:0;">
      <div style="display:flex;align-items:center;gap:10px;">
        <span style="background:${sev.badge};color:#fff;font-size:11px;font-weight:700;padding:3px 10px;border-radius:9999px;text-transform:uppercase;letter-spacing:.5px;">${alert.severity}</span>
        <span style="color:${sev.text};font-size:14px;font-weight:600;">${alert.title}</span>
      </div>
    </div>

    <!-- Body -->
    <div style="padding:24px 32px;">

      <!-- Description -->
      <p style="margin:0 0 20px;color:#374151;font-size:14px;line-height:1.6;">${alert.description ?? 'No description available.'}</p>

      <!-- Details grid -->
      <table style="width:100%;border-collapse:collapse;margin-bottom:20px;">
        <tr style="background:#f9fafb;">
          <td style="padding:10px 14px;font-size:12px;font-weight:600;color:#6b7280;text-transform:uppercase;letter-spacing:.4px;width:120px;">Alert ID</td>
          <td style="padding:10px 14px;font-size:13px;color:#111827;font-family:monospace;">#${alert.id}</td>
        </tr>
        <tr>
          <td style="padding:10px 14px;font-size:12px;font-weight:600;color:#6b7280;text-transform:uppercase;letter-spacing:.4px;">Source IP</td>
          <td style="padding:10px 14px;font-size:13px;color:#3b82f6;font-family:monospace;">${alert.source ?? '—'}</td>
        </tr>
        <tr style="background:#f9fafb;">
          <td style="padding:10px 14px;font-size:12px;font-weight:600;color:#6b7280;text-transform:uppercase;letter-spacing:.4px;">Risk Score</td>
          <td style="padding:10px 14px;font-size:13px;color:${sev.text};font-weight:700;">${alert.priorityScore ?? '—'} / 100</td>
        </tr>
        <tr>
          <td style="padding:10px 14px;font-size:12px;font-weight:600;color:#6b7280;text-transform:uppercase;letter-spacing:.4px;">Detected</td>
          <td style="padding:10px 14px;font-size:13px;color:#374151;">${ts}</td>
        </tr>
        ${alert.count > 1 ? `
        <tr style="background:#f9fafb;">
          <td style="padding:10px 14px;font-size:12px;font-weight:600;color:#6b7280;text-transform:uppercase;letter-spacing:.4px;">Occurrences</td>
          <td style="padding:10px 14px;font-size:13px;color:#374151;font-weight:600;">${alert.count} events</td>
        </tr>` : ''}
      </table>

      ${mitreHtml}
      ${actionsHtml}

      <!-- CTA -->
      <div style="margin-top:24px;padding-top:20px;border-top:1px solid #e5e7eb;text-align:center;">
        <a href="http://localhost:5173" style="display:inline-block;background:linear-gradient(135deg,#4f46e5,#7c3aed);color:#fff;font-size:14px;font-weight:600;padding:12px 28px;border-radius:8px;text-decoration:none;letter-spacing:.2px;">
          Open SIEM Dashboard →
        </a>
      </div>
    </div>

    <!-- Footer -->
    <div style="background:#f9fafb;padding:16px 32px;border-top:1px solid #e5e7eb;text-align:center;">
      <p style="margin:0;font-size:11px;color:#9ca3af;">
        This is an automated security notification from your SIEM Dashboard.<br>
        All response actions shown are simulated — no real network changes were made.
      </p>
    </div>

  </div>
</body>
</html>`;
}

function buildAlertEmailText(alert, actions = []) {
  const ts = new Date(alert.timestamp ?? Date.now()).toLocaleString();
  const actionsText = actions.length > 0
    ? '\nAUTOMATED RESPONSE ACTIONS:\n' + actions.map((a) => `  • ${a.description}`).join('\n')
    : '';

  return `
SIEM DASHBOARD — SECURITY ALERT
================================
Severity:   ${alert.severity?.toUpperCase()}
Alert:      ${alert.title}
Alert ID:   #${alert.id}
Source IP:  ${alert.source ?? '—'}
Risk Score: ${alert.priorityScore ?? '—'}/100
Detected:   ${ts}
${alert.count > 1 ? `Occurrences: ${alert.count} events\n` : ''}
Description:
${alert.description ?? 'No description available.'}
${actionsText}

Open dashboard: http://localhost:5173
(All response actions are simulated — no real network changes were made)
`.trim();
}

// ─── Public API ───────────────────────────────────────────────────────────────

/**
 * Send an alert notification email.
 * Falls back to console logging if email is not configured.
 *
 * @param {object}   alert    The alert object
 * @param {object[]} actions  Response actions already taken (optional)
 * @returns {Promise<{ sent: boolean, method: string, error?: string }>}
 */
export async function sendAlertEmail(alert, actions = []) {
  const transport = getTransporter();

  if (!transport) {
    // No email configured — log to console as fallback
    console.log(`\n📧 [EMAIL NOTIFICATION — console fallback]`);
    console.log(`   Alert:    ${alert.title} (${alert.severity?.toUpperCase()})`);
    console.log(`   Source:   ${alert.source ?? '—'}`);
    console.log(`   Score:    ${alert.priorityScore ?? '—'}/100`);
    if (actions.length > 0) {
      console.log(`   Actions:  ${actions.map((a) => a.action).join(', ')}`);
    }
    console.log(`   → Set EMAIL_HOST in .env to send real emails\n`);
    return { sent: false, method: 'console' };
  }

  const to      = process.env.EMAIL_TO ?? process.env.EMAIL_USER;
  const subject = `[SIEM] ${alert.severity?.toUpperCase()} Alert: ${alert.title}`;

  try {
    const info = await transport.sendMail({
      from:    `"SIEM Dashboard" <${process.env.EMAIL_USER}>`,
      to,
      subject,
      text:    buildAlertEmailText(alert, actions),
      html:    buildAlertEmailHtml(alert, actions),
    });

    console.log(`📧 Alert email sent to ${to} — messageId: ${info.messageId}`);
    return { sent: true, method: 'smtp', messageId: info.messageId, to };
  } catch (err) {
    console.error(`📧 Failed to send alert email: ${err.message}`);
    return { sent: false, method: 'smtp', error: err.message };
  }
}

/**
 * Test the email configuration by sending a test message.
 */
export async function sendTestEmail() {
  const transport = getTransporter();
  if (!transport) {
    return { success: false, error: 'EMAIL_HOST not configured in .env' };
  }

  const to = process.env.EMAIL_TO ?? process.env.EMAIL_USER;
  try {
    await transport.sendMail({
      from:    `"SIEM Dashboard" <${process.env.EMAIL_USER}>`,
      to,
      subject: '[SIEM] Test Email — Configuration Verified',
      text:    'Your SIEM Dashboard email notifications are working correctly.',
      html:    '<p>Your <strong>SIEM Dashboard</strong> email notifications are working correctly.</p>',
    });
    return { success: true, to };
  } catch (err) {
    return { success: false, error: err.message };
  }
}

export function isEmailConfigured() {
  return Boolean(process.env.EMAIL_HOST);
}
