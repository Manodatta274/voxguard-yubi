import React from 'react';
import { Activity, AlertTriangle, CheckCircle2, Database, ShieldAlert, ShieldCheck } from 'lucide-react';
import { EmptyState, ErrorBanner, LoadingState, RiskBadge, StatusBadge } from '../components/Badges';

const RISK_COLORS = {
  Critical: '#dc2626',
  High: '#ea580c',
  Medium: '#d97706',
  Low: '#2563eb',
  Safe: '#16a34a',
};

export function OverviewPage({
  analytics,
  history,
  loading,
  error,
  onSelectConversation,
  onLoadSamples,
  seeding,
}) {
  if (loading) return <LoadingState label="Loading live overview metrics from SQLite..." />;

  const total = analytics?.total_audited ?? 0;
  const riskDist = analytics?.risk_distribution || {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
    Safe: 0,
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <ErrorBanner message={error} />

      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">
            <span>Total Audited</span>
            <Activity size={16} color="#0284c7" />
          </div>
          <div className="kpi-value">{total}</div>
          <div className="kpi-meta">Avg latency: {analytics?.average_processing_ms ?? 0} ms/call</div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">
            <span>Safe Conversations</span>
            <CheckCircle2 size={16} color="#16a34a" />
          </div>
          <div className="kpi-value" style={{ color: '#16a34a' }}>{analytics?.safe_count ?? 0}</div>
          <div className="kpi-meta">
            {total > 0 ? `${Math.round(((analytics?.safe_count ?? 0) / total) * 100)}% verified compliant` : 'No records yet'}
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">
            <span>Violations Detected</span>
            <ShieldAlert size={16} color="#dc2626" />
          </div>
          <div className="kpi-value" style={{ color: '#dc2626' }}>{analytics?.violation_count ?? 0}</div>
          <div className="kpi-meta">
            Potential risks: {analytics?.potential_risk_count ?? 0}
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">
            <span>Critical &amp; High Risk</span>
            <AlertTriangle size={16} color="#ea580c" />
          </div>
          <div className="kpi-value" style={{ color: '#ea580c' }}>
            {analytics?.critical_and_high_count ?? 0}
          </div>
          <div className="kpi-meta">
            Invariant pass rate: {analytics?.invariant_pass_rate ?? 100}%
          </div>
        </div>
      </div>

      {total === 0 ? (
        <div className="card">
          <EmptyState
            title="No Audited Conversations Stored Yet"
            description="Submit a transcript on the Conversation Audit page, upload a JSON file, or run the bundled sample evaluation dataset through the verification engine."
            action={
              <button className="btn btn-primary" onClick={onLoadSamples} disabled={seeding}>
                <Database size={16} />
                {seeding ? 'Auditing Sample Corpus...' : 'Run Sample Evaluation Corpus'}
              </button>
            }
          />
        </div>
      ) : (
        <div className="grid-2">
          <div className="card">
            <div className="card-header">
              <div>
                <h3 className="card-title">Risk Distribution</h3>
                <p className="card-subtitle">Live classification breakdown across all stored audits</p>
              </div>
              <ShieldCheck size={18} color="#0284c7" />
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              {['Critical', 'High', 'Medium', 'Low', 'Safe'].map((level) => {
                const count = riskDist[level] || 0;
                const pct = total > 0 ? Math.round((count / total) * 100) : 0;
                return (
                  <div key={level} className="bar-row">
                    <div className="bar-label">
                      <span>{level}</span>
                      <span className="mono">{count} ({pct}%)</span>
                    </div>
                    <div className="bar-track">
                      <div
                        className="bar-fill"
                        style={{ width: `${pct}%`, background: RISK_COLORS[level] }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="card">
            <div className="card-header">
              <div>
                <h3 className="card-title">Top Triggered Policies</h3>
                <p className="card-subtitle">Most frequent policy and multi-turn violations</p>
              </div>
            </div>
            {(!analytics?.top_policies || analytics.top_policies.length === 0) ? (
              <EmptyState
                title="Zero Violations Recorded"
                description="All audited transcripts are currently safe."
              />
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Policy ID</th>
                      <th>Rule Name</th>
                      <th>Severity</th>
                      <th>Hits</th>
                    </tr>
                  </thead>
                  <tbody>
                    {analytics.top_policies.map((p) => (
                      <tr key={p.policy_id}>
                        <td className="mono" style={{ fontWeight: 600 }}>{p.policy_id}</td>
                        <td>{p.policy_name}</td>
                        <td><RiskBadge value={p.severity} /></td>
                        <td className="mono" style={{ fontWeight: 700 }}>{p.count}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      <div className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">Recent Audit Activity</h3>
            <p className="card-subtitle">Click any audited conversation to inspect full evidence and redacted turns</p>
          </div>
          {total > 0 && (
            <button className="btn btn-secondary btn-sm" onClick={onLoadSamples} disabled={seeding}>
              <Database size={14} />
              {seeding ? 'Auditing...' : 'Re-run Sample Corpus'}
            </button>
          )}
        </div>
        {history.length === 0 ? (
          <EmptyState
            title="No Recent Activity"
            description="Audit records will appear here in reverse chronological order once transcripts are processed."
          />
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Conversation ID</th>
                  <th>Agent</th>
                  <th>Turns</th>
                  <th>Status</th>
                  <th>Risk</th>
                  <th>Score</th>
                  <th>Findings</th>
                  <th>Audited At</th>
                </tr>
              </thead>
              <tbody>
                {history.slice(0, 10).map((item) => (
                  <tr
                    key={`${item.audit_record_id || item.conversation_id}`}
                    className="clickable"
                    onClick={() => onSelectConversation(item)}
                  >
                    <td className="mono" style={{ fontWeight: 600 }}>{item.conversation_id}</td>
                    <td>{item.agent_id}</td>
                    <td className="mono">{item.turn_count}</td>
                    <td><StatusBadge status={item.status} /></td>
                    <td><RiskBadge value={item.risk_classification} /></td>
                    <td className="mono">{item.risk_score}</td>
                    <td className="mono">{item.findings?.length ?? 0}</td>
                    <td className="mono" style={{ fontSize: '0.78rem', color: '#64748b' }}>
                      {item.audited_at?.slice(0, 19).replace('T', ' ')}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
