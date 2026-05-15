/**
 * reportGenerator.js
 * Generates professional SOC-style PDF incident reports using PDFKit.
 *
 * Report sections:
 *   1. Cover page     — case ID, title, severity, classification
 *   2. Executive summary — key facts at a glance
 *   3. Alert details  — full alert information
 *   4. MITRE ATT&CK   — mapped techniques
 *   5. Timeline       — chronological event sequence
 *   6. Affected assets — IPs, accounts, hosts
 *   7. Response actions — automated + manual actions taken
 *   8. Investigation notes & comments
 *   9. Resolution     — outcome and recommendations
 *  10. Audit trail    — chain of custody
 */

import PDFDocument from 'pdfkit';

// ─── Design tokens ────────────────────────────────────────────────────────────

const COLORS = {
  brand:      '#4f46e5',
  brandDark:  '#3730a3',
  critical:   '#ef4444',
  high:       '#f97316',
  medium:     '#f59e0b',
  low:        '#3b82f6',
  green:      '#10b981',
  text:       '#1a2332',
  textMuted:  '#8fa0b4',
  border:     '#e4e9f0',
  surface:    '#f8f9fc',
  white:      '#ffffff',
};

const FONTS = {
  normal:  'Helvetica',
  bold:    'Helvetica-Bold',
  oblique: 'Helvetica-Oblique',
};

function sevColor(severity) {
  return COLORS[severity?.toLowerCase()] ?? COLORS.medium;
}

function sevLabel(severity) {
  return (severity ?? 'unknown').toUpperCase();
}

function formatDate(iso) {
  if (!iso) return '—';
  try {
    return new Date(iso).toLocaleString('en-US', {
      year: 'numeric', month: 'long', day: 'numeric',
      hour: '2-digit', minute: '2-digit', second: '2-digit',
      hour12: false, timeZoneName: 'short',
    });
  } catch { return iso; }
}

function formatDateShort(iso) {
  if (!iso) return '—';
  try {
    return new Date(iso).toLocaleString('en-US', {
      month: 'short', day: 'numeric',
      hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false,
    });
  } catch { return iso; }
}

// ─── Layout helpers ───────────────────────────────────────────────────────────

const PAGE_W = 595.28;  // A4 width in points
const PAGE_H = 841.89;  // A4 height in points
const MARGIN  = 50;
const CONTENT_W = PAGE_W - MARGIN * 2;

class ReportBuilder {
  constructor(doc) {
    this.doc = doc;
    this.y   = MARGIN;
  }

  // ── Page management ──────────────────────────────────────────────────────

  newPage() {
    this.doc.addPage();
    this.y = MARGIN;
    this._drawPageFooter();
  }

  checkPageBreak(needed = 60) {
    if (this.y + needed > PAGE_H - 60) this.newPage();
  }

  _drawPageFooter() {
    const doc = this.doc;
    const pageNum = doc.bufferedPageRange().count;
    doc.save()
       .fontSize(8).font(FONTS.normal).fillColor(COLORS.textMuted)
       .text(`SIEM Dashboard — Confidential Incident Report`, MARGIN, PAGE_H - 35, { width: CONTENT_W / 2 })
       .text(`Page ${pageNum}`, MARGIN + CONTENT_W / 2, PAGE_H - 35, { width: CONTENT_W / 2, align: 'right' })
       .restore();
  }

  // ── Drawing primitives ───────────────────────────────────────────────────

  hLine(y = this.y, color = COLORS.border) {
    this.doc.save()
            .strokeColor(color).lineWidth(0.5)
            .moveTo(MARGIN, y).lineTo(PAGE_W - MARGIN, y).stroke()
            .restore();
    return this;
  }

  rect(x, y, w, h, color) {
    this.doc.save().fillColor(color).rect(x, y, w, h).fill().restore();
    return this;
  }

  // ── Text helpers ─────────────────────────────────────────────────────────

  h1(text, color = COLORS.text) {
    this.checkPageBreak(40);
    this.doc.font(FONTS.bold).fontSize(20).fillColor(color)
            .text(text, MARGIN, this.y, { width: CONTENT_W });
    this.y = this.doc.y + 8;
    return this;
  }

  h2(text, color = COLORS.text) {
    this.checkPageBreak(32);
    this.doc.font(FONTS.bold).fontSize(13).fillColor(color)
            .text(text, MARGIN, this.y, { width: CONTENT_W });
    this.y = this.doc.y + 4;
    this.hLine(this.y);
    this.y += 10;
    return this;
  }

  h3(text, color = COLORS.text) {
    this.checkPageBreak(24);
    this.doc.font(FONTS.bold).fontSize(10).fillColor(color)
            .text(text, MARGIN, this.y, { width: CONTENT_W });
    this.y = this.doc.y + 6;
    return this;
  }

  body(text, indent = 0) {
    this.checkPageBreak(20);
    this.doc.font(FONTS.normal).fontSize(9).fillColor(COLORS.text)
            .text(text, MARGIN + indent, this.y, { width: CONTENT_W - indent });
    this.y = this.doc.y + 4;
    return this;
  }

  muted(text, indent = 0) {
    this.checkPageBreak(16);
    this.doc.font(FONTS.normal).fontSize(8).fillColor(COLORS.textMuted)
            .text(text, MARGIN + indent, this.y, { width: CONTENT_W - indent });
    this.y = this.doc.y + 3;
    return this;
  }

  space(n = 12) { this.y += n; return this; }

  // ── Key-value row ────────────────────────────────────────────────────────

  kv(key, value, labelW = 130) {
    this.checkPageBreak(18);
    const doc = this.doc;
    doc.font(FONTS.bold).fontSize(8).fillColor(COLORS.textMuted)
       .text(key.toUpperCase(), MARGIN, this.y, { width: labelW });
    doc.font(FONTS.normal).fontSize(9).fillColor(COLORS.text)
       .text(String(value ?? '—'), MARGIN + labelW, this.y, { width: CONTENT_W - labelW });
    this.y = Math.max(doc.y, this.y + 14) + 2;
    return this;
  }

  // ── Severity badge ───────────────────────────────────────────────────────

  badge(text, color, x, y, w = 70) {
    const doc = this.doc;
    doc.save()
       .fillColor(color).roundedRect(x, y - 2, w, 16, 4).fill()
       .font(FONTS.bold).fontSize(8).fillColor(COLORS.white)
       .text(text, x, y + 1, { width: w, align: 'center' })
       .restore();
    return this;
  }

  // ── Timeline event ───────────────────────────────────────────────────────

  timelineEvent(ts, title, detail, color = COLORS.brand) {
    this.checkPageBreak(36);
    const doc = this.doc;
    const x   = MARGIN + 16;

    // Dot
    doc.save().fillColor(color).circle(MARGIN + 5, this.y + 5, 4).fill().restore();
    // Vertical line (drawn before next event)
    doc.save().strokeColor(COLORS.border).lineWidth(1)
       .moveTo(MARGIN + 5, this.y + 9).lineTo(MARGIN + 5, this.y + 32).stroke().restore();

    doc.font(FONTS.bold).fontSize(8).fillColor(COLORS.textMuted)
       .text(ts, x, this.y, { width: 120 });
    doc.font(FONTS.bold).fontSize(9).fillColor(COLORS.text)
       .text(title, x + 125, this.y, { width: CONTENT_W - 141 });
    this.y = doc.y + 2;
    if (detail) {
      doc.font(FONTS.normal).fontSize(8).fillColor(COLORS.textMuted)
         .text(detail, x + 125, this.y, { width: CONTENT_W - 141 });
      this.y = doc.y + 2;
    }
    this.y += 6;
    return this;
  }

  // ── Action row ───────────────────────────────────────────────────────────

  actionRow(action) {
    this.checkPageBreak(24);
    const doc   = this.doc;
    const label = action.action?.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase()) ?? action.action;
    const color = action.action === 'block_ip' || action.action === 'isolate_host'
      ? COLORS.critical : action.action === 'notify_admin' ? COLORS.brand : COLORS.medium;

    // Left accent bar
    doc.save().fillColor(color).rect(MARGIN, this.y, 3, 20).fill().restore();

    doc.font(FONTS.bold).fontSize(9).fillColor(color)
       .text(label, MARGIN + 10, this.y, { width: 140 });
    doc.font(FONTS.normal).fontSize(8).fillColor(COLORS.text)
       .text(action.description ?? '—', MARGIN + 155, this.y, { width: CONTENT_W - 165 });
    this.y = Math.max(doc.y, this.y + 14) + 4;
    return this;
  }
}

// ─── Main generator ───────────────────────────────────────────────────────────

/**
 * Generate a PDF incident report and pipe it to the response stream.
 *
 * @param {object}   caseData    The case object from the case store
 * @param {object}   alertData   The related alert (optional)
 * @param {object[]} auditTrail  Audit log entries for this case/alert
 * @param {object[]} actions     Response actions taken
 * @param {object}   res         Express response object (stream target)
 */
export function generateIncidentReport(caseData, alertData, auditTrail, actions, res) {
  const doc = new PDFDocument({
    size:    'A4',
    margins: { top: MARGIN, bottom: 60, left: MARGIN, right: MARGIN },
    info: {
      Title:    `Incident Report — ${caseData.id}`,
      Author:   'SIEM Dashboard',
      Subject:  caseData.title,
      Keywords: 'SIEM, incident, security, SOC',
      Creator:  'SIEM Dashboard v2.1.0',
    },
    bufferPages: true,
  });

  // Pipe to response
  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Disposition', `attachment; filename="incident-report-${caseData.id}.pdf"`);
  doc.pipe(res);

  const b = new ReportBuilder(doc);

  // ── 1. Cover page ──────────────────────────────────────────────────────────

  // Header band
  doc.save()
     .fillColor(COLORS.brand)
     .rect(0, 0, PAGE_W, 180).fill()
     .restore();

  // Logo area
  doc.save()
     .fillColor('rgba(255,255,255,0.15)')
     .circle(PAGE_W - 80, 90, 60).fill()
     .restore();

  doc.font(FONTS.bold).fontSize(11).fillColor('rgba(255,255,255,0.7)')
     .text('SIEM DASHBOARD', MARGIN, 40, { width: CONTENT_W });
  doc.font(FONTS.bold).fontSize(26).fillColor(COLORS.white)
     .text('Incident Report', MARGIN, 60, { width: CONTENT_W });
  doc.font(FONTS.normal).fontSize(11).fillColor('rgba(255,255,255,0.8)')
     .text('Security Operations Center — Confidential', MARGIN, 95, { width: CONTENT_W });

  // Classification banner
  const sevC = sevColor(caseData.severity);
  doc.save()
     .fillColor(sevC)
     .rect(MARGIN, 130, CONTENT_W, 28).fill()
     .font(FONTS.bold).fontSize(11).fillColor(COLORS.white)
     .text(`SEVERITY: ${sevLabel(caseData.severity)}  ·  CLASSIFICATION: CONFIDENTIAL`, MARGIN + 10, 138, { width: CONTENT_W - 20 })
     .restore();

  b.y = 200;

  // Case ID box
  doc.save()
     .fillColor(COLORS.surface).rect(MARGIN, b.y, CONTENT_W, 80).fill()
     .strokeColor(COLORS.border).lineWidth(1).rect(MARGIN, b.y, CONTENT_W, 80).stroke()
     .restore();

  doc.font(FONTS.bold).fontSize(28).fillColor(COLORS.brand)
     .text(caseData.id, MARGIN + 20, b.y + 14, { width: CONTENT_W - 40 });
  doc.font(FONTS.normal).fontSize(13).fillColor(COLORS.text)
     .text(caseData.title, MARGIN + 20, b.y + 48, { width: CONTENT_W - 40 });
  b.y += 100;

  // Key facts grid
  b.space(10);
  const facts = [
    ['Alert ID',     `#${caseData.alertId ?? '—'}`],
    ['Status',       (caseData.status ?? '—').replace(/_/g, ' ').toUpperCase()],
    ['Created By',   caseData.createdBy ?? '—'],
    ['Assigned To',  caseData.assignee ?? 'Unassigned'],
    ['Source IP',    caseData.source ?? '—'],
    ['Created',      formatDate(caseData.createdAt)],
    ['Last Updated', formatDate(caseData.updatedAt)],
    ['Report Date',  formatDate(new Date().toISOString())],
  ];

  const colW = CONTENT_W / 2 - 10;
  facts.forEach(([k, v], i) => {
    const col = i % 2;
    const row = Math.floor(i / 2);
    const x   = MARGIN + col * (colW + 20);
    const y   = b.y + row * 28;
    doc.font(FONTS.bold).fontSize(7).fillColor(COLORS.textMuted)
       .text(k.toUpperCase(), x, y, { width: colW });
    doc.font(FONTS.normal).fontSize(9).fillColor(COLORS.text)
       .text(v, x, y + 10, { width: colW });
  });
  b.y += Math.ceil(facts.length / 2) * 28 + 20;

  // Footer note
  b.hLine(b.y);
  b.y += 8;
  b.muted('This report was automatically generated by SIEM Dashboard. All response actions marked [SIMULATED] did not affect real systems.');

  // ── 2. Executive Summary ───────────────────────────────────────────────────

  b.newPage();
  b.h2('1. Executive Summary');

  if (alertData) {
    b.body(alertData.description ?? caseData.title);
    b.space(8);
  }

  // Summary table
  const summaryRows = [
    ['Incident ID',    caseData.id],
    ['Alert Title',    alertData?.title ?? caseData.title],
    ['Severity',       sevLabel(caseData.severity)],
    ['Risk Score',     alertData?.priorityScore != null ? `${alertData.priorityScore}/100` : '—'],
    ['Source IP',      caseData.source ?? '—'],
    ['Status',         (caseData.status ?? '').replace(/_/g, ' ').toUpperCase()],
    ['Assigned To',    caseData.assignee ?? 'Unassigned'],
    ['Detection Time', formatDate(alertData?.timestamp ?? caseData.createdAt)],
    ['Response Time',  formatDate(caseData.createdAt)],
    ['Resolution',     caseData.status === 'closed' || caseData.status === 'resolved' ? formatDate(caseData.updatedAt) : 'Ongoing'],
  ];

  summaryRows.forEach(([k, v]) => b.kv(k, v));

  if (caseData.notes?.trim()) {
    b.space(8);
    b.h3('Investigation Notes');
    b.body(caseData.notes);
  }

  // ── 3. Alert Details ───────────────────────────────────────────────────────

  if (alertData) {
    b.space(16);
    b.h2('2. Alert Details');
    b.kv('Alert ID',     `#${alertData.id}`);
    b.kv('Title',        alertData.title);
    b.kv('Severity',     sevLabel(alertData.severity));
    b.kv('Status',       alertData.status);
    b.kv('Source IP',    alertData.source ?? '—');
    b.kv('Occurrences',  alertData.count ?? 1);
    b.kv('First Seen',   formatDate(alertData.timestamp));
    b.kv('Last Seen',    formatDate(alertData.lastSeen ?? alertData.timestamp));
    b.kv('Rule ID',      alertData.ruleId ?? '—');
    b.kv('Detection',    alertData.detection?.engine ?? 'rule');

    if (alertData.description) {
      b.space(6);
      b.h3('Description');
      b.body(alertData.description);
    }

    if (alertData.tags?.length > 0) {
      b.space(6);
      b.h3('Tags');
      b.body(alertData.tags.join('  ·  '));
    }
  }

  // ── 4. MITRE ATT&CK ────────────────────────────────────────────────────────

  const mitre = alertData?.mitre ?? [];
  if (mitre.length > 0) {
    b.space(16);
    b.h2('3. MITRE ATT&CK Mapping');

    mitre.forEach((tech) => {
      b.checkPageBreak(50);
      b.h3(`${tech.id} — ${tech.name}`);
      b.kv('Tactic',  tech.tactic ?? '—');
      b.kv('URL',     tech.url ?? '—');
      b.body(tech.description ?? '—', 10);
      b.space(8);
    });
  }

  // ── 5. Timeline ────────────────────────────────────────────────────────────

  b.newPage();
  b.h2(`${mitre.length > 0 ? '4' : '3'}. Incident Timeline`);

  const timelineEvents = [];

  if (alertData?.timestamp) {
    timelineEvents.push({
      ts:     formatDateShort(alertData.timestamp),
      title:  'Alert Detected',
      detail: `${alertData.title} from ${alertData.source ?? '—'}`,
      color:  sevColor(alertData.severity),
    });
  }

  if (caseData.createdAt) {
    timelineEvents.push({
      ts:     formatDateShort(caseData.createdAt),
      title:  'Case Created',
      detail: `Case ${caseData.id} opened by ${caseData.createdBy}`,
      color:  COLORS.brand,
    });
  }

  // Add audit trail events
  auditTrail.slice(0, 20).reverse().forEach((entry) => {
    timelineEvents.push({
      ts:     formatDateShort(entry.timestamp),
      title:  entry.action.replace(/\./g, ' → ').replace(/\b\w/g, (c) => c.toUpperCase()),
      detail: entry.detail,
      color:  entry.severity === 'critical' ? COLORS.critical
            : entry.category === 'response' ? COLORS.high
            : COLORS.brand,
    });
  });

  // Add response actions
  actions.slice(0, 10).forEach((a) => {
    timelineEvents.push({
      ts:     formatDateShort(a.executedAt),
      title:  `Response: ${(a.action ?? '').replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase())}`,
      detail: a.description,
      color:  COLORS.high,
    });
  });

  if (caseData.updatedAt && caseData.updatedAt !== caseData.createdAt) {
    timelineEvents.push({
      ts:     formatDateShort(caseData.updatedAt),
      title:  `Case Updated → ${(caseData.status ?? '').replace(/_/g, ' ').toUpperCase()}`,
      detail: `Assigned: ${caseData.assignee ?? 'Unassigned'}`,
      color:  caseData.status === 'resolved' || caseData.status === 'closed' ? COLORS.green : COLORS.brand,
    });
  }

  // Sort by timestamp
  timelineEvents.sort((a, b) => a.ts.localeCompare(b.ts));

  if (timelineEvents.length === 0) {
    b.muted('No timeline events recorded.');
  } else {
    timelineEvents.forEach((e) => b.timelineEvent(e.ts, e.title, e.detail, e.color));
  }

  // ── 6. Affected Assets ─────────────────────────────────────────────────────

  b.space(16);
  b.h2(`${mitre.length > 0 ? '5' : '4'}. Affected Assets`);

  const ips = new Set();
  if (caseData.source) ips.add(caseData.source);
  if (alertData?.source) ips.add(alertData.source);
  actions.forEach((a) => { if (a.targetType === 'ip') ips.add(a.target); });

  if (ips.size > 0) {
    b.h3('IP Addresses');
    [...ips].forEach((ip) => b.kv('IP', ip));
  }

  const accounts = new Set();
  actions.forEach((a) => { if (a.targetType === 'account') accounts.add(a.target); });
  if (accounts.size > 0) {
    b.space(8);
    b.h3('Accounts');
    [...accounts].forEach((acc) => b.kv('Account', acc));
  }

  const hosts = new Set();
  actions.forEach((a) => { if (a.targetType === 'host') hosts.add(a.target); });
  if (hosts.size > 0) {
    b.space(8);
    b.h3('Hosts');
    [...hosts].forEach((h) => b.kv('Host', h));
  }

  if (ips.size === 0 && accounts.size === 0 && hosts.size === 0) {
    b.muted('No specific assets identified.');
  }

  // ── 7. Response Actions ────────────────────────────────────────────────────

  b.newPage();
  const secNum = mitre.length > 0 ? '6' : '5';
  b.h2(`${secNum}. Response Actions`);

  if (actions.length === 0) {
    b.muted('No automated or manual response actions were recorded.');
  } else {
    b.muted(`${actions.length} action(s) executed — all simulated unless noted otherwise.`);
    b.space(8);
    actions.forEach((a) => b.actionRow(a));
  }

  // ── 8. Comments ────────────────────────────────────────────────────────────

  const comments = caseData.comments ?? [];
  if (comments.length > 0) {
    b.space(16);
    const sn2 = mitre.length > 0 ? '7' : '6';
    b.h2(`${sn2}. Analyst Comments`);

    comments.forEach((c) => {
      b.checkPageBreak(40);
      b.h3(`${c.author ?? 'Unknown'}  ·  ${formatDateShort(c.createdAt)}`);
      b.body(c.text ?? '—', 10);
      b.space(6);
    });
  }

  // ── 9. Audit Trail ─────────────────────────────────────────────────────────

  b.newPage();
  const sn3 = mitre.length > 0 ? (comments.length > 0 ? '8' : '7') : (comments.length > 0 ? '7' : '6');
  b.h2(`${sn3}. Chain of Custody — Audit Trail`);
  b.muted('Immutable record of all actions taken during this investigation.');
  b.space(10);

  if (auditTrail.length === 0) {
    b.muted('No audit records found for this case.');
  } else {
    // Table header
    const cols = [80, 90, 100, CONTENT_W - 280];
    const headers = ['Timestamp', 'Actor', 'Action', 'Detail'];
    let tx = MARGIN;

    doc.save().fillColor(COLORS.surface).rect(MARGIN, b.y, CONTENT_W, 18).fill().restore();
    headers.forEach((h, i) => {
      doc.font(FONTS.bold).fontSize(7).fillColor(COLORS.textMuted)
         .text(h.toUpperCase(), tx + 4, b.y + 5, { width: cols[i] - 4 });
      tx += cols[i];
    });
    b.y += 20;
    b.hLine(b.y);
    b.y += 4;

    auditTrail.slice(0, 50).forEach((entry, idx) => {
      b.checkPageBreak(20);
      if (idx % 2 === 0) {
        doc.save().fillColor('#f9fafb').rect(MARGIN, b.y - 2, CONTENT_W, 16).fill().restore();
      }
      tx = MARGIN;
      const row = [
        formatDateShort(entry.timestamp),
        entry.actor ?? '—',
        entry.action ?? '—',
        entry.detail ?? '—',
      ];
      row.forEach((cell, i) => {
        doc.font(FONTS.normal).fontSize(7.5).fillColor(COLORS.text)
           .text(String(cell).slice(0, 60), tx + 4, b.y, { width: cols[i] - 8, ellipsis: true });
        tx += cols[i];
      });
      b.y += 14;
    });

    if (auditTrail.length > 50) {
      b.space(4);
      b.muted(`… and ${auditTrail.length - 50} more entries (truncated for readability).`);
    }
  }

  // ── 10. Signature block ────────────────────────────────────────────────────

  b.checkPageBreak(120);
  b.space(30);
  b.hLine(b.y);
  b.y += 16;

  doc.font(FONTS.bold).fontSize(10).fillColor(COLORS.text)
     .text('Report Certification', MARGIN, b.y);
  b.y += 16;

  doc.font(FONTS.normal).fontSize(9).fillColor(COLORS.textMuted)
     .text('This report was generated automatically by SIEM Dashboard. The information contained herein is based on data collected at the time of the incident and may not reflect subsequent changes.', MARGIN, b.y, { width: CONTENT_W });
  b.y = doc.y + 20;

  // Signature lines
  const sigCols = [CONTENT_W / 3, CONTENT_W / 3, CONTENT_W / 3];
  const sigLabels = ['Analyst Signature', 'Reviewer Signature', 'Date'];
  let sx = MARGIN;
  sigLabels.forEach((label, i) => {
    doc.save().strokeColor(COLORS.border).lineWidth(0.5)
       .moveTo(sx, b.y + 30).lineTo(sx + sigCols[i] - 20, b.y + 30).stroke().restore();
    doc.font(FONTS.normal).fontSize(7).fillColor(COLORS.textMuted)
       .text(label, sx, b.y + 34, { width: sigCols[i] - 20 });
    sx += sigCols[i];
  });

  // Finalize
  doc.flushPages();
  doc.end();
}
