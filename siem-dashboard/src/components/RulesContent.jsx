import { useState, useEffect, useCallback, useMemo, memo } from 'react';
import { getEngineRules, getEngineCorrelationRules, getEngineStats, runEngine, reloadEngineRules, getRuleAccuracy } from '../services/api';
import './RulesContent.css';

const SEV_STYLES = {
  critical: { bg: 'var(--color-red-light)',    color: 'var(--color-red)'    },
  high:     { bg: '#fff4ee',                   color: '#f97316'             },
  medium:   { bg: 'var(--color-amber-light)',  color: 'var(--color-amber)'  },
  low:      { bg: 'var(--color-blue-light)',   color: 'var(--color-blue)'   },
  info:     { bg: 'var(--color-surface-2)',    color: 'var(--color-text-muted)' },
};

const COND_TYPE_LABELS = {
  threshold:     'Threshold',
  unique_count:  'Unique Count',
  pattern_match: 'Pattern Match',
  time_window:   'Time Window',
};

// ─── Condition summary (single-event rules) ───────────────────────────────────
function ConditionSummary({ condition }) {
  const { type, field, operator, value, window_seconds, group_by, pattern } = condition;
  switch (type) {
    case 'threshold':
    case 'unique_count':
      return (
        <span className="cond-summary">
          <code>{field}</code> {operator} <strong>{value}</strong>
          {window_seconds && <> within <strong>{window_seconds}s</strong></>}
          {group_by && <> grouped by <code>{group_by}</code></>}
        </span>
      );
    case 'pattern_match':
      return (
        <span className="cond-summary">
          <code>{field}</code> matches <code className="cond-pattern">{pattern}</code>
        </span>
      );
    case 'time_window':
      return (
        <span className="cond-summary">
          hour {operator} [{Array.isArray(value) ? value.join('–') : value}]
        </span>
      );
    default:
      return <span className="cond-summary">{JSON.stringify(condition)}</span>;
  }
}

// ─── Step chain (correlation rules) ──────────────────────────────────────────
function StepChain({ steps }) {
  return (
    <div className="step-chain">
      {steps.map((step, i) => (
        <div key={step.id} className="step-chain-item">
          {i > 0 && (
            <div className="step-chain-arrow">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <line x1="12" y1="5" x2="12" y2="19"/>
                <polyline points="19 12 12 19 5 12"/>
              </svg>
              {step.must_follow && (
                <span className="step-chain-follows">after</span>
              )}
            </div>
          )}
          <div className="step-box">
            <div className="step-number">{i + 1}</div>
            <div className="step-content">
              <span className="step-label">{step.label}</span>
              {step.condition && (
                <span className="step-condition">
                  {step.condition.type === 'unique_count'
                    ? `≥ ${step.condition.value} distinct ${step.condition.field?.replace(/_/g, ' ')}`
                    : `${step.condition.operator} ${step.condition.value} events`}
                </span>
              )}
            </div>
          </div>
        </div>
      ))}
    </div>
  );
}

// ─── Single-event rule card ───────────────────────────────────────────────────
const RuleCard = memo(function RuleCard({ rule }) {
  const sev = SEV_STYLES[rule.severity] || SEV_STYLES.info;
  return (
    <div className={`rule-card ${rule.enabled ? '' : 'rule-disabled'}`}>
      <div className="rule-card-header">
        <div className="rule-card-title-row">
          <span className="rule-severity-badge" style={{ background: sev.bg, color: sev.color }}>
            {rule.severity}
          </span>
          <h3 className="rule-name">{rule.name}</h3>
          {!rule.enabled && <span className="rule-disabled-badge">Disabled</span>}
        </div>
        <span className="rule-id">#{rule.id}</span>
      </div>

      <p className="rule-description">{rule.description}</p>

      <div className="rule-meta-grid">
        <div className="rule-meta-item">
          <span className="rule-meta-label">Type</span>
          <span className="rule-meta-value">{COND_TYPE_LABELS[rule.condition.type] ?? rule.condition.type}</span>
        </div>
        <div className="rule-meta-item">
          <span className="rule-meta-label">Condition</span>
          <span className="rule-meta-value"><ConditionSummary condition={rule.condition} /></span>
        </div>
        <div className="rule-meta-item">
          <span className="rule-meta-label">Cooldown</span>
          <span className="rule-meta-value">{rule.cooldown_seconds}s</span>
        </div>
        {rule.filters?.length > 0 && (
          <div className="rule-meta-item">
            <span className="rule-meta-label">Filters</span>
            <span className="rule-meta-value">{rule.filters.length} filter{rule.filters.length !== 1 ? 's' : ''}</span>
          </div>
        )}
      </div>

      {rule.tags?.length > 0 && (
        <div className="rule-tags">
          {rule.tags.map((tag) => <span key={tag} className="rule-tag">{tag}</span>)}
        </div>
      )}
    </div>
  );
});

// ─── Correlation rule card ────────────────────────────────────────────────────
const CorrelationRuleCard = memo(function CorrelationRuleCard({ rule }) {
  const sev = SEV_STYLES[rule.severity] || SEV_STYLES.info;
  return (
    <div className={`rule-card rule-card-correlation ${rule.enabled ? '' : 'rule-disabled'}`}>
      <div className="rule-card-header">
        <div className="rule-card-title-row">
          <span className="rule-severity-badge" style={{ background: sev.bg, color: sev.color }}>
            {rule.severity}
          </span>
          <span className="rule-corr-badge">
            <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
              <polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>
            </svg>
            Correlation
          </span>
          <h3 className="rule-name">{rule.name}</h3>
          {!rule.enabled && <span className="rule-disabled-badge">Disabled</span>}
        </div>
        <span className="rule-id">#{rule.id}</span>
      </div>

      <p className="rule-description">{rule.description}</p>

      <div className="rule-steps-section">
        <span className="rule-meta-label" style={{ marginBottom: 'var(--space-3)', display: 'block' }}>
          Detection Sequence ({rule.steps.length} steps)
        </span>
        <StepChain steps={rule.steps} />
      </div>

      <div className="rule-meta-grid">
        <div className="rule-meta-item">
          <span className="rule-meta-label">Window</span>
          <span className="rule-meta-value">{rule.window_seconds}s</span>
        </div>
        <div className="rule-meta-item">
          <span className="rule-meta-label">Group by</span>
          <span className="rule-meta-value"><code>{rule.group_by ?? 'none'}</code></span>
        </div>
        <div className="rule-meta-item">
          <span className="rule-meta-label">Cooldown</span>
          <span className="rule-meta-value">{rule.cooldown_seconds}s</span>
        </div>
        <div className="rule-meta-item">
          <span className="rule-meta-label">Steps</span>
          <span className="rule-meta-value">{rule.steps.length}</span>
        </div>
      </div>

      {rule.tags?.length > 0 && (
        <div className="rule-tags">
          {rule.tags.map((tag) => <span key={tag} className="rule-tag rule-tag-corr">{tag}</span>)}
        </div>
      )}
    </div>
  );
});

// ─── Stat tile ────────────────────────────────────────────────────────────────
const StatTile = memo(function StatTile({ label, value, sub, accent }) {
  return (
    <div className="engine-stat-tile" style={accent ? { borderTop: `3px solid ${accent}` } : {}}>
      <div className="engine-stat-value">{value ?? '—'}</div>
      <div className="engine-stat-label">{label}</div>
      {sub && <div className="engine-stat-sub">{sub}</div>}
    </div>
  );
});

// ─── Main component ───────────────────────────────────────────────────────────
export default function RulesContent() {
  const [rules,      setRules]      = useState([]);
  const [corrRules,  setCorrRules]  = useState([]);
  const [stats,      setStats]      = useState(null);
  const [accuracy,   setAccuracy]   = useState([]);
  const [showAccuracy, setShowAccuracy] = useState(false);
  const [loading,    setLoading]    = useState(true);
  const [running,    setRunning]    = useState(false);
  const [reloading,  setReloading]  = useState(false);
  const [lastRun,    setLastRun]    = useState(null);
  const [search,     setSearch]     = useState('');
  const [sevFilter,  setSevFilter]  = useState('all');
  const [activeTab,  setActiveTab]  = useState('correlation');
  const [toast,      setToast]      = useState(null); // { type: 'success'|'error', msg }

  // Auto-dismiss toast after 3 s
  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 3000);
    return () => clearTimeout(t);
  }, [toast]);

  const fetchAll = useCallback(async () => {
    setLoading(true);
    try {
      const [rulesRes, corrRes, statsRes, accRes] = await Promise.all([
        getEngineRules(),
        getEngineCorrelationRules(),
        getEngineStats(),
        getRuleAccuracy(),
      ]);
      if (rulesRes.success) setRules(rulesRes.data);
      if (corrRes.success)  setCorrRules(corrRes.data);
      if (statsRes.success) setStats(statsRes.data);
      if (accRes.success)   setAccuracy(accRes.data ?? []);
    } catch {
      // backend may be offline — keep existing data
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { fetchAll(); }, [fetchAll]);

  const handleRunEngine = useCallback(async () => {
    setRunning(true);
    try {
      const res = await runEngine();
      if (res.success) {
        setLastRun(res.data);
        await fetchAll();
        const fired = (res.data?.alertsFired ?? 0) + (res.data?.correlationAlertsFired ?? 0);
        setToast({ type: 'success', msg: fired > 0 ? `Engine run complete — ${fired} alert(s) fired` : 'Engine run complete — no new alerts' });
      } else {
        setToast({ type: 'error', msg: res.error ?? 'Engine run failed' });
      }
    } catch {
      setToast({ type: 'error', msg: 'Could not reach the backend' });
    } finally {
      setRunning(false);
    }
  }, [fetchAll]);

  const handleReload = useCallback(async () => {
    setReloading(true);
    try {
      const res = await reloadEngineRules();
      if (res.success) {
        await fetchAll();
        setToast({ type: 'success', msg: `Rules reloaded — ${res.data?.stats?.enabledRules ?? ''} detection + ${res.data?.stats?.enabledCorrelationRules ?? ''} correlation rules active` });
      } else {
        setToast({ type: 'error', msg: res.error ?? 'Reload failed' });
      }
    } catch {
      setToast({ type: 'error', msg: 'Could not reach the backend' });
    } finally {
      setReloading(false);
    }
  }, [fetchAll]);

  // Memoize filter function to avoid recreating on every render
  const filterFn = useCallback((r) => {
    const matchSearch = !search ||
      r.name.toLowerCase().includes(search.toLowerCase()) ||
      r.id.toLowerCase().includes(search.toLowerCase()) ||
      r.tags?.some((t) => t.toLowerCase().includes(search.toLowerCase()));
    const matchSev = sevFilter === 'all' || r.severity === sevFilter;
    return matchSearch && matchSev;
  }, [search, sevFilter]);

  const filteredRules     = useMemo(() => rules.filter(filterFn),     [rules,     filterFn]);
  const filteredCorrRules = useMemo(() => corrRules.filter(filterFn), [corrRules, filterFn]);
  const activeList        = activeTab === 'rules' ? filteredRules : filteredCorrRules;
  const totalShown        = activeTab === 'rules' ? rules.length  : corrRules.length;

  return (
    <div className="rules-content">

      {/* ── Toast ── */}
      {toast && (
        <div className={`rules-toast rules-toast-${toast.type}`} role="alert">
          {toast.type === 'success' ? (
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
              <polyline points="20 6 9 17 4 12"/>
            </svg>
          ) : (
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/>
              <line x1="12" y1="16" x2="12.01" y2="16"/>
            </svg>
          )}
          {toast.msg}
          <button className="rules-toast-close" onClick={() => setToast(null)}>×</button>
        </div>
      )}

      {/* ── Header ── */}
      <div className="page-header">
        <div className="page-header-text">
          <h1>Detection Rules</h1>
          <p>JSON-driven engine — edit <code>rules.json</code> or <code>correlationRules.json</code> to add rules</p>
        </div>
        <div className="rules-header-actions">
          <button
            className={`btn-ghost${showAccuracy ? ' active' : ''}`}
            onClick={() => setShowAccuracy((v) => !v)}
            title="View false positive rate per rule"
          >
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/>
              <polyline points="22 4 12 14.01 9 11.01"/>
            </svg>
            Accuracy
            {accuracy.filter((r) => r.noisy).length > 0 && (
              <span style={{
                marginLeft: 4, background: '#d97706', color: '#fff',
                borderRadius: '50%', width: 16, height: 16, fontSize: 10,
                display: 'inline-flex', alignItems: 'center', justifyContent: 'center',
                fontWeight: 700,
              }}>{accuracy.filter((r) => r.noisy).length}</span>
            )}
          </button>
          <button className="btn-reload" onClick={handleReload} disabled={reloading}>
            {reloading ? <span className="btn-spinner-dark" /> : (
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <polyline points="23 4 23 10 17 10"/>
                <path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/>
              </svg>
            )}
            Reload
          </button>
          <button className="btn-run-engine" onClick={handleRunEngine} disabled={running}>
            {running ? <span className="btn-spinner-light" /> : (
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <polygon points="5 3 19 12 5 21 5 3"/>
              </svg>
            )}
            {running ? 'Running…' : 'Run Engine'}
          </button>
        </div>
      </div>

      {/* ── Engine stats ── */}
      {stats && (
        <div className="engine-stats-strip">
          <StatTile label="Detection Rules"      value={stats.enabledRules}            accent="var(--color-blue)"   />
          <StatTile label="Correlation Rules"    value={stats.enabledCorrelationRules} accent="var(--color-purple)" />
          <StatTile label="Event Buffer"         value={stats.eventBufferSize}         sub="events stored"          />
          <StatTile label="Engine Runs"          value={stats.runCount}                                             />
          <StatTile label="Rule Alerts"          value={stats.totalAlerts}             accent="var(--color-amber)"  />
          <StatTile label="Correlation Alerts"   value={stats.totalCorrelationAlerts}  accent="var(--color-red)"    />
          <StatTile label="Last Run"
            value={stats.lastRunAt ? new Date(stats.lastRunAt).toLocaleTimeString() : 'Never'}
            sub={stats.lastRunMs ? `${stats.lastRunMs}ms` : null}
          />
        </div>
      )}

      {/* ── Rule Accuracy Panel ── */}
      {showAccuracy && (
        <div className="accuracy-panel">
          <div className="accuracy-panel-header">
            <span className="accuracy-panel-title">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/>
                <polyline points="22 4 12 14.01 9 11.01"/>
              </svg>
              Rule Accuracy — False Positive Rates
              {accuracy.filter((r) => r.noisy).length > 0 && (
                <span className="accuracy-noisy-count">
                  {accuracy.filter((r) => r.noisy).length} noisy rule{accuracy.filter((r) => r.noisy).length !== 1 ? 's' : ''}
                </span>
              )}
            </span>
            <span style={{ fontSize: 'var(--text-xs)', color: 'var(--color-text-muted)' }}>
              Based on analyst-marked false positives
            </span>
          </div>

          {accuracy.length === 0 ? (
            <div className="accuracy-empty">
              No false positives recorded yet. Mark alerts as FP from the Alerts page to track rule accuracy.
            </div>
          ) : (
            <table className="accuracy-table">
              <thead>
                <tr>
                  <th>Rule</th>
                  <th>Severity</th>
                  <th>Total Alerts</th>
                  <th>False Positives</th>
                  <th>FP Rate</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {accuracy.map((r) => {
                  const fpColor = r.fpRate >= 20 ? '#ef4444' : r.fpRate >= 5 ? '#f59e0b' : '#10b981';
                  const SEV = {
                    critical: { bg: 'var(--color-red-light)',   color: 'var(--color-red)'   },
                    high:     { bg: '#fff4ee',                  color: '#f97316'             },
                    medium:   { bg: 'var(--color-amber-light)', color: 'var(--color-amber)'  },
                    low:      { bg: 'var(--color-blue-light)',  color: 'var(--color-blue)'   },
                  };
                  const sev = SEV[r.severity] ?? SEV.low;
                  return (
                    <tr key={r.ruleId}>
                      <td>
                        <div className="accuracy-rule-name" title={r.ruleName}>{r.ruleName}</div>
                        <div style={{ fontSize: 'var(--text-xs)', color: 'var(--color-text-muted)', fontFamily: 'var(--font-mono)' }}>
                          #{r.ruleId} {r.isCorrelation && '· Correlation'}
                        </div>
                      </td>
                      <td>
                        <span className="rule-severity-badge" style={{ background: sev.bg, color: sev.color }}>
                          {r.severity}
                        </span>
                      </td>
                      <td style={{ fontFamily: 'var(--font-mono)', fontWeight: 600 }}>{r.total}</td>
                      <td style={{ fontFamily: 'var(--font-mono)', fontWeight: 600, color: r.fp > 0 ? '#d97706' : 'var(--color-text-muted)' }}>
                        {r.fp}
                      </td>
                      <td className="accuracy-rate-cell">
                        <div className="accuracy-rate-inner">
                          <div className="accuracy-rate-bar-track">
                            <div
                              className="accuracy-rate-bar-fill"
                              style={{ width: `${Math.min(100, r.fpRate)}%`, background: fpColor }}
                            />
                          </div>
                          <span className="accuracy-rate-pct" style={{ color: fpColor }}>{r.fpRate}%</span>
                        </div>
                      </td>
                      <td>
                        {r.noisy ? (
                          <span className="accuracy-noisy-badge">⚠ Noisy</span>
                        ) : r.fp === 0 ? (
                          <span style={{ fontSize: 'var(--text-xs)', color: 'var(--color-green)', fontWeight: 600 }}>✓ Clean</span>
                        ) : (
                          <span style={{ fontSize: 'var(--text-xs)', color: 'var(--color-text-muted)' }}>OK</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      )}

      {/* ── Last run results ── */}
      {lastRun && (
        <div className="last-run-card">
          <div className="last-run-header">
            <span className="last-run-title">Last Engine Run</span>
            <div style={{ display: 'flex', gap: 'var(--space-2)' }}>
              {lastRun.alertsFired > 0 && (
                <span className="last-run-badge fired">{lastRun.alertsFired} rule alert(s)</span>
              )}
              {lastRun.correlationAlertsFired > 0 && (
                <span className="last-run-badge corr-fired">{lastRun.correlationAlertsFired} correlation alert(s)</span>
              )}
              {lastRun.alertsFired === 0 && lastRun.correlationAlertsFired === 0 && (
                <span className="last-run-badge clean">No new alerts</span>
              )}
            </div>
          </div>
          <div className="last-run-results">
            {[...(lastRun.results ?? []), ...(lastRun.correlationResults ?? [])].map((r, i) => (
              <div key={i} className={`run-result-row status-${r.status}`}>
                <span className="run-result-rule">
                  {r.type === 'correlation' && (
                    <span className="run-result-corr-dot" title="Correlation rule" />
                  )}
                  {r.ruleName ?? r.ruleId}
                </span>
                <span className="run-result-group">{r.groupValue ?? ''}</span>
                {r.steps && (
                  <span className="run-result-steps">
                    {r.steps.map((s) => s.label).join(' → ')}
                  </span>
                )}
                <span className={`run-result-status ${r.status}`}>{r.status}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* ── Tab bar + filters ── */}
      <div className="rules-toolbar">
        <div className="rules-tabs">
          <button
            className={`rules-tab ${activeTab === 'correlation' ? 'active' : ''}`}
            onClick={() => setActiveTab('correlation')}
          >
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>
            </svg>
            Correlation Rules
            <span className="tab-count">{corrRules.length}</span>
          </button>
          <button
            className={`rules-tab ${activeTab === 'rules' ? 'active' : ''}`}
            onClick={() => setActiveTab('rules')}
          >
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
            </svg>
            Detection Rules
            <span className="tab-count">{rules.length}</span>
          </button>
        </div>

        <div className="rules-controls">
          <div className="search-field">
            <span className="search-field-icon">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>
              </svg>
            </span>
            <input
              type="text"
              placeholder="Search by name, id, or tag…"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <select className="filter-select" value={sevFilter} onChange={(e) => setSevFilter(e.target.value)}>
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <span className="rules-count">{activeList.length} / {totalShown}</span>
        </div>
      </div>

      {/* ── Rule cards ── */}
      {loading ? (
        <div className="rules-skeleton-grid">
          {Array.from({ length: 4 }).map((_, i) => (
            <div key={i} className="rule-card-skeleton">
              <div className="skel" style={{ height: 20, width: '30%' }} />
              <div className="skel" style={{ height: 16, width: '70%', marginTop: 8 }} />
              <div className="skel" style={{ height: 80, marginTop: 12 }} />
            </div>
          ))}
        </div>
      ) : activeList.length === 0 ? (
        <div className="rules-empty">
          <div className="rules-empty-icon">
            <svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
              <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/>
              <polyline points="14 2 14 8 20 8"/>
            </svg>
          </div>
          <h3>No rules match</h3>
          <p>Try a different search or add rules to <code>{activeTab === 'rules' ? 'rules.json' : 'correlationRules.json'}</code></p>
        </div>
      ) : (
        <div className="rules-grid">
          {activeTab === 'rules'
            ? filteredRules.map((rule) => <RuleCard key={rule.id} rule={rule} />)
            : filteredCorrRules.map((rule) => <CorrelationRuleCard key={rule.id} rule={rule} />)
          }
        </div>
      )}

    </div>
  );
}
