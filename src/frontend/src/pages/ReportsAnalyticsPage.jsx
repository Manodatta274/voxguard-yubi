import React, { useState } from 'react';
import { BarChart3, Download, FileJson, FileSpreadsheet } from 'lucide-react';
import { api } from '../api/client';
import { EmptyState, ErrorBanner, LoadingState, RiskBadge } from '../components/Badges';

export function ReportsAnalyticsPage({ analytics, loading, error }) {
  const [riskFilter, setRiskFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');

  if (loading) return <LoadingState label="Computing audit analytics and report summaries..." />;

  const total = analytics?.total_audited ?? 0;
  const riskDist = analytics?.risk_distribution || {};
  const trend = analytics?.recent_trend || [];
  const topPolicies = analytics?.top_policies || [];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <ErrorBanner message={error} />

      <div className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">Export Audit Reports</h3>
            <p className="card-subtitle">
              Download filtered or full conversation audit reports, violation summaries, and risk distributions
            </p>
          </div>
          <BarChart3 size={20} color="#0284c7" />
        </div>

        <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', alignItems: 'center' }}>
          <select
            className="select"
            style={{ width: 200 }}
            value={riskFilter}
            onChange={(e) => setRiskFilter(e.target.value)}
          >
            <option value="">All Risk Levels</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
            <option value="Safe">Safe</option>
          </select>

          <select
            className="select"
            style={{ width: 200 }}
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
          >
            <option value="">All Statuses</option>
            <option value="Violation">Violation</option>
            <option value="Potential Risk">Potential Risk</option>
            <option value="Safe">Safe</option>
          </select>

          <a
            className="btn btn-primary"
            href={api.getExportUrl({
              format: 'csv',
              risk_classification: riskFilter,
              status: statusFilter,
            })}
            download
          >
            <FileSpreadsheet size={16} /> Export CSV Report
          </a>

          <a
            className="btn btn-secondary"
            href={api.getExportUrl({
              format: 'json',
              risk_classification: riskFilter,
              status: statusFilter,
            })}
            download
          >
            <FileJson size={16} /> Export JSON Report
          </a>
        </div>
      </div>

      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label"><span>Total Audited</span></div>
          <div className="kpi-value">{total}</div>
          <div className="kpi-meta">Persisted in SQLite audit log</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label"><span>Average Risk Score</span></div>
          <div className="kpi-value">{analytics?.average_risk_score ?? 0}</div>
          <div className="kpi-meta">Scale: 0 (Safe) to 100 (Critical)</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label"><span>Avg Audit Latency</span></div>
          <div className="kpi-value">{analytics?.average_processing_ms ?? 0} ms</div>
          <div className="kpi-meta">Target daily rate: ~1.16 calls/s (100k/day)</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label"><span>Invariant Pass Rate</span></div>
          <div className="kpi-value">{analytics?.invariant_pass_rate ?? 100}%</div>
          <div className="kpi-meta">Latest formal invariant suite</div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Risk Distribution Summary</h3>
          </div>
          {total === 0 ? (
            <EmptyState title="No Data" description="Audit conversations to populate distribution analytics." />
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Classification</th>
                    <th>Count</th>
                    <th>Share</th>
                  </tr>
                </thead>
                <tbody>
                  {['Critical', 'High', 'Medium', 'Low', 'Safe'].map((level) => {
                    const cnt = riskDist[level] || 0;
                    const pct = total > 0 ? ((cnt / total) * 100).toFixed(1) : '0.0';
                    return (
                      <tr key={level}>
                        <td><RiskBadge value={level} /></td>
                        <td className="mono">{cnt}</td>
                        <td className="mono">{pct}%</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Violation Trends (By Audit Time Bucket)</h3>
          </div>
          {trend.length === 0 ? (
            <EmptyState title="No Trend Data" description="Run audits to observe time-bucketed violation trends." />
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>UTC Minute Bucket</th>
                    <th>Total</th>
                    <th>Violations</th>
                    <th>Safe</th>
                  </tr>
                </thead>
                <tbody>
                  {trend.map((t) => (
                    <tr key={t.bucket}>
                      <td className="mono">{t.bucket}</td>
                      <td className="mono">{t.total}</td>
                      <td className="mono" style={{ color: '#dc2626', fontWeight: 600 }}>{t.violations}</td>
                      <td className="mono" style={{ color: '#16a34a', fontWeight: 600 }}>{t.safe}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <h3 className="card-title">Policy Violation Breakdown</h3>
          <a className="btn btn-secondary btn-sm" href={api.getExportUrl({ format: 'json' })} download>
            <Download size={14} /> Full JSON Snapshot
          </a>
        </div>
        {topPolicies.length === 0 ? (
          <EmptyState title="No Violations Logged" description="Policy hits will appear here as violations are detected." />
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Policy ID</th>
                  <th>Policy Name</th>
                  <th>Severity</th>
                  <th>Total Occurrences</th>
                </tr>
              </thead>
              <tbody>
                {topPolicies.map((p) => (
                  <tr key={p.policy_id}>
                    <td className="mono" style={{ fontWeight: 600 }}>{p.policy_id}</td>
                    <td>{p.policy_name}</td>
                    <td><RiskBadge value={p.severity} /></td>
                    <td className="mono">{p.count}</td>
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
