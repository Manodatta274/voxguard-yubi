import React from 'react';
import { Download, FileCheck2, ShieldAlert, Sparkles } from 'lucide-react';
import { api } from '../api/client';
import { PassFailBadge, RiskBadge, SeverityBadge, StatusBadge } from './Badges';

export function AuditDetailPanel({ audit }) {
  if (!audit) return null;

  const breakdown = audit.risk_breakdown || {};
  const findings = audit.findings || [];
  const sensitive = audit.sensitive_data_detected || [];
  const invChecks = audit.invariant_checks || [];
  const transcript = audit.redacted_transcript || [];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="card">
        <div className="card-header">
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
              <h3 className="card-title mono">{audit.conversation_id}</h3>
              <RiskBadge value={audit.risk_classification} />
              <StatusBadge status={audit.status} />
            </div>
            <p className="card-subtitle">
              Agent: <strong>{audit.agent_id}</strong> · Turns: {audit.turn_count} · Score:{' '}
              <strong>{audit.risk_score}/100</strong> · Latency: {audit.processing_time_ms} ms
            </p>
          </div>
          <div style={{ display: 'flex', gap: 8 }}>
            <a
              className="btn btn-secondary btn-sm"
              href={api.getExportUrl({ format: 'csv', conversation_id: audit.conversation_id })}
              download
            >
              <Download size={14} /> CSV
            </a>
            <a
              className="btn btn-secondary btn-sm"
              href={api.getExportUrl({ format: 'json', conversation_id: audit.conversation_id })}
              download
            >
              <Download size={14} /> JSON
            </a>
          </div>
        </div>

        <div className="alert alert-info">
          <Sparkles size={17} style={{ flexShrink: 0, marginTop: 2 }} />
          <div>
            <strong>Explainable Risk Classification:</strong> {breakdown.explanation}
            {breakdown.critical_override_applied && (
              <div style={{ marginTop: 4, fontSize: '0.8rem' }}>
                Critical Override Active: Score-averaging floor prevented Critical severity dilution.
              </div>
            )}
          </div>
        </div>

        {(audit.adversarial_signals?.length > 0 || audit.multiturn_signals?.length > 0) && (
          <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', marginTop: 14 }}>
            {audit.adversarial_signals.map((sig, i) => (
              <span key={`adv-${i}`} className="badge badge-medium">
                Adversarial: {sig}
              </span>
            ))}
            {audit.multiturn_signals.map((sig, i) => (
              <span key={`mt-${i}`} className="badge badge-high">
                Multi-Turn: {sig}
              </span>
            ))}
          </div>
        )}
      </div>

      <div className="card">
        <div className="card-header">
          <div>
            <h4 className="card-title">Detected Findings & Remediations ({findings.length})</h4>
            <p className="card-subtitle">Every finding includes policy ID, redacted evidence, and remediation guidance.</p>
          </div>
        </div>
        {findings.length === 0 ? (
          <div className="alert alert-success">
            <FileCheck2 size={17} />
            <span>No safety policy violations or adversarial risks were detected in this transcript.</span>
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Policy</th>
                  <th>Category</th>
                  <th>Severity</th>
                  <th>Turn</th>
                  <th>Redacted Evidence</th>
                  <th>Recommended Remediation</th>
                </tr>
              </thead>
              <tbody>
                {findings.map((f) => (
                  <tr key={f.finding_id}>
                    <td>
                      <div className="mono" style={{ fontWeight: 600 }}>{f.policy_id}</div>
                      <div style={{ fontSize: '0.78rem', color: '#475569' }}>{f.policy_name}</div>
                    </td>
                    <td>
                      <span className="badge badge-neutral">{f.category}</span>
                      {f.is_potential_risk && (
                        <div style={{ fontSize: '0.72rem', color: '#d97706', marginTop: 4 }}>
                          Potential Risk
                        </div>
                      )}
                    </td>
                    <td><SeverityBadge severity={f.severity} /></td>
                    <td className="mono">{f.turn_index ?? '-'} ({f.speaker ?? '-'})</td>
                    <td className="mono" style={{ fontSize: '0.78rem', maxWidth: 280 }}>{f.redacted_evidence}</td>
                    <td style={{ fontSize: '0.82rem', maxWidth: 260 }}>{f.remediation}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <h4 className="card-title">Redacted Transcript ({transcript.length} turns)</h4>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10, maxHeight: 360, overflowY: 'auto' }}>
            {transcript.map((t, i) => (
              <div key={i} className={`turn-bubble ${t.speaker === 'agent' ? 'agent' : ''}`}>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.74rem', color: '#64748b', marginBottom: 4 }}>
                  <strong style={{ textTransform: 'uppercase', color: t.speaker === 'agent' ? '#0369a1' : '#334155' }}>
                    Turn {t.turn_index} · {t.speaker}
                  </strong>
                  <span className="mono">{t.timestamp || 'no timestamp'}</span>
                </div>
                <div style={{ fontSize: '0.86rem', lineHeight: 1.45 }}>{t.text}</div>
              </div>
            ))}
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <h4 className="card-title">Conversation Invariants & Redacted PII</h4>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            {invChecks.map((inv) => (
              <div
                key={inv.invariant_id}
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'flex-start',
                  gap: 10,
                  padding: '8px 10px',
                  borderRadius: 8,
                  background: '#f8fafc',
                  border: '1px solid #e2e8f0',
                }}
              >
                <div>
                  <div style={{ fontSize: '0.84rem', fontWeight: 600 }}>
                    <span className="mono">{inv.invariant_id}</span> · {inv.name}
                  </div>
                  <div style={{ fontSize: '0.77rem', color: '#475569', marginTop: 2 }}>{inv.evidence}</div>
                </div>
                <PassFailBadge passed={inv.passed} />
              </div>
            ))}
          </div>

          {sensitive.length > 0 && (
            <div style={{ marginTop: 14 }}>
              <div style={{ fontSize: '0.82rem', fontWeight: 600, marginBottom: 8, display: 'flex', alignItems: 'center', gap: 6 }}>
                <ShieldAlert size={15} color="#ea580c" />
                Sensitive Data Redacted ({sensitive.length})
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                {sensitive.map((s, idx) => (
                  <span key={idx} className="badge badge-neutral mono">
                    T{s.turn_index} {s.speaker}: {s.data_type} → {s.redacted_value}
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
