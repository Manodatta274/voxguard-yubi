import React, { useEffect, useState } from 'react';
import { Play, ShieldCheck, ShieldX } from 'lucide-react';
import { api } from '../api/client';
import { ErrorBanner, LoadingState, PassFailBadge } from '../components/Badges';

export function InvariantVerificationPage() {
  const [suite, setSuite] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const runSuite = async () => {
    setLoading(true);
    setError('');
    try {
      const data = await api.getInvariants();
      setSuite(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    runSuite();
  }, []);

  if (loading && !suite) {
    return <LoadingState label="Executing formal safety invariant verification probes..." />;
  }

  const failedList = (suite?.invariants || []).filter((inv) => !inv.passed);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <ErrorBanner message={error} />

      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">
            <span>Total Invariants</span>
            <ShieldCheck size={16} color="#0284c7" />
          </div>
          <div className="kpi-value">{suite?.total_invariants ?? 0}</div>
          <div className="kpi-meta">Per-conversation &amp; system invariants</div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">
            <span>Passing</span>
            <ShieldCheck size={16} color="#16a34a" />
          </div>
          <div className="kpi-value" style={{ color: '#16a34a' }}>{suite?.passed_count ?? 0}</div>
          <div className="kpi-meta">Verified live against verification engine</div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">
            <span>Failing</span>
            <ShieldX size={16} color="#dc2626" />
          </div>
          <div className="kpi-value" style={{ color: (suite?.failed_count ?? 0) > 0 ? '#dc2626' : '#16a34a' }}>
            {suite?.failed_count ?? 0}
          </div>
          <div className="kpi-meta">Last run: {suite?.executed_at?.slice(0, 19).replace('T', ' ') || '-'}</div>
        </div>
      </div>

      {failedList.length > 0 && (
        <div className="card" style={{ borderColor: '#fecaca', background: '#fef2f2' }}>
          <h3 className="card-title" style={{ color: '#991b1b', marginBottom: 10 }}>
            Failed Invariant Details ({failedList.length})
          </h3>
          {failedList.map((f) => (
            <div key={f.invariant_id} style={{ marginBottom: 8, fontSize: '0.86rem' }}>
              <strong className="mono">{f.invariant_id}</strong> ({f.name}): {f.evidence}
            </div>
          ))}
        </div>
      )}

      <div className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">Safety Invariant Verification Matrix</h3>
            <p className="card-subtitle">
              Live execution of formal safety invariants covering policy enforcement, evidence, scoring, determinism, batching, and isolation
            </p>
          </div>
          <button className="btn btn-primary" onClick={runSuite} disabled={loading}>
            <Play size={15} />
            {loading ? 'Running Probes...' : 'Re-Run Invariant Suite'}
          </button>
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Invariant ID</th>
                <th>Name</th>
                <th>Scope</th>
                <th>Status</th>
                <th>Description</th>
                <th>Verification Evidence</th>
              </tr>
            </thead>
            <tbody>
              {(suite?.invariants || []).map((inv) => (
                <tr key={inv.invariant_id}>
                  <td className="mono" style={{ fontWeight: 700 }}>{inv.invariant_id}</td>
                  <td style={{ fontWeight: 600 }}>{inv.name}</td>
                  <td><span className="badge badge-neutral">{inv.scope}</span></td>
                  <td><PassFailBadge passed={inv.passed} /></td>
                  <td style={{ fontSize: '0.84rem', maxWidth: 260 }}>{inv.description}</td>
                  <td className="mono" style={{ fontSize: '0.78rem', color: '#334155', maxWidth: 320 }}>
                    {inv.evidence}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
