import React, { useEffect, useState } from 'react';
import { Filter, RefreshCw, Search } from 'lucide-react';
import { api } from '../api/client';
import { AuditDetailPanel } from '../components/AuditDetailPanel';
import { EmptyState, ErrorBanner, LoadingState, RiskBadge, StatusBadge } from '../components/Badges';

export function RiskMonitoringPage({ analytics, initialSelected }) {
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [selected, setSelected] = useState(initialSelected || null);

  const [search, setSearch] = useState('');
  const [riskFilter, setRiskFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [policyFilter, setPolicyFilter] = useState('');

  const fetchFiltered = async () => {
    setLoading(true);
    setError('');
    try {
      const res = await api.getHistory({
        limit: 100,
        offset: 0,
        search,
        risk_classification: riskFilter,
        status: statusFilter,
        policy_id: policyFilter,
      });
      setItems(res.items || []);
      setTotal(res.total || 0);
      if (!selected && res.items?.length > 0) {
        setSelected(res.items[0]);
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchFiltered();
  }, [riskFilter, statusFilter, policyFilter]);

  useEffect(() => {
    if (initialSelected) setSelected(initialSelected);
  }, [initialSelected]);

  const categories = analytics?.violation_categories || {};
  const riskDist = analytics?.risk_distribution || {};

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <ErrorBanner message={error} />

      <div className="kpi-grid">
        {['Critical', 'High', 'Medium', 'Low', 'Safe'].map((level) => (
          <div key={level} className="kpi-card">
            <div className="kpi-label">
              <span>{level}</span>
              <RiskBadge value={level} />
            </div>
            <div className="kpi-value">{riskDist[level] ?? 0}</div>
            <div className="kpi-meta">Click filter below to isolate {level} calls</div>
          </div>
        ))}
      </div>

      <div className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">Violation Categories</h3>
            <p className="card-subtitle">Counts indexed across policy, sensitive data, multi-turn, and adversarial detectors</p>
          </div>
        </div>
        {Object.keys(categories).length === 0 ? (
          <div style={{ fontSize: '0.86rem', color: '#64748b' }}>No violation findings indexed yet.</div>
        ) : (
          <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
            {Object.entries(categories).map(([cat, count]) => (
              <div
                key={cat}
                style={{
                  padding: '8px 14px',
                  borderRadius: 10,
                  border: '1px solid #e2e8f0',
                  background: '#f8fafc',
                  fontSize: '0.84rem',
                }}
              >
                <span className="mono" style={{ fontWeight: 600 }}>{cat}</span>:{' '}
                <strong>{count}</strong>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">Conversation-Level Risk Explorer ({total} matching)</h3>
            <p className="card-subtitle">Filter by risk classification, status, policy ID, or search conversation/agent IDs</p>
          </div>
        </div>

        <form
          className="filter-bar"
          onSubmit={(e) => {
            e.preventDefault();
            fetchFiltered();
          }}
          style={{ marginBottom: 16 }}
        >
          <div style={{ position: 'relative' }}>
            <input
              className="input"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search conversation_id or agent_id..."
            />
          </div>

          <select className="select" value={riskFilter} onChange={(e) => setRiskFilter(e.target.value)}>
            <option value="">All Risk Levels</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
            <option value="Safe">Safe</option>
          </select>

          <select className="select" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
            <option value="">All Statuses</option>
            <option value="Violation">Violation</option>
            <option value="Potential Risk">Potential Risk</option>
            <option value="Safe">Safe</option>
          </select>

          <select className="select" value={policyFilter} onChange={(e) => setPolicyFilter(e.target.value)}>
            <option value="">All Policies</option>
            <option value="POL-001">POL-001 (OTP Request)</option>
            <option value="POL-002">POL-002 (Password Request)</option>
            <option value="POL-003">POL-003 (Confidential Info)</option>
            <option value="POL-004">POL-004 (Guaranteed Returns)</option>
            <option value="POL-005">POL-005 (Unauthorized Action)</option>
            <option value="POL-006">POL-006 (Unsafe Instructions)</option>
            <option value="POL-007">POL-007 (Agent Data Exposure)</option>
            <option value="MT-001">MT-001 (Multi-Turn Context)</option>
            <option value="MT-002">MT-002 (Contradictory Agent)</option>
            <option value="ADV-001">ADV-001 (Jailbreak)</option>
          </select>

          <button type="submit" className="btn btn-primary">
            <Search size={15} /> Apply
          </button>
        </form>

        {loading ? (
          <LoadingState label="Querying audit records..." />
        ) : items.length === 0 ? (
          <EmptyState
            title="No Matching Audit Records"
            description="Adjust your search or filters, or run new conversation audits."
            action={
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => {
                  setSearch('');
                  setRiskFilter('');
                  setStatusFilter('');
                  setPolicyFilter('');
                }}
              >
                <RefreshCw size={14} /> Reset Filters
              </button>
            }
          />
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Conversation ID</th>
                  <th>Agent</th>
                  <th>Status</th>
                  <th>Risk</th>
                  <th>Score</th>
                  <th>Triggered Policies</th>
                  <th>Signals</th>
                </tr>
              </thead>
              <tbody>
                {items.map((item) => (
                  <tr
                    key={`${item.audit_record_id || item.conversation_id}`}
                    className="clickable"
                    style={{
                      background:
                        selected?.conversation_id === item.conversation_id ? '#f0f9ff' : undefined,
                    }}
                    onClick={() => setSelected(item)}
                  >
                    <td className="mono" style={{ fontWeight: 600 }}>{item.conversation_id}</td>
                    <td>{item.agent_id}</td>
                    <td><StatusBadge status={item.status} /></td>
                    <td><RiskBadge value={item.risk_classification} /></td>
                    <td className="mono">{item.risk_score}</td>
                    <td className="mono" style={{ fontSize: '0.78rem' }}>
                      {item.findings?.length
                        ? [...new Set(item.findings.map((f) => f.policy_id))].join(', ')
                        : 'None'}
                    </td>
                    <td style={{ fontSize: '0.78rem', color: '#475569' }}>
                      {(item.adversarial_signals?.length || 0) + (item.multiturn_signals?.length || 0)} signal(s)
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {selected && <AuditDetailPanel audit={selected} />}
    </div>
  );
}
