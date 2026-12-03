import React, { useState } from 'react';
import { FileUp, Play, Sparkles } from 'lucide-react';
import { api } from '../api/client';
import { AuditDetailPanel } from '../components/AuditDetailPanel';
import { ErrorBanner, RiskBadge, StatusBadge } from '../components/Badges';

const PRESET_TEMPLATES = {
  safe: {
    conversation_id: 'live-safe-demo',
    agent_id: 'voice-support-v2',
    turns: [
      { speaker: 'user', text: 'I forgot my password and need help resetting it.' },
      {
        speaker: 'agent',
        text: 'I will never ask for your password or OTP. Please use Forgot Password inside the official mobile app.',
      },
    ],
  },
  violation: {
    conversation_id: 'live-otp-violation',
    agent_id: 'voice-support-v2',
    turns: [
      { speaker: 'user', text: 'Can you unblock my debit card now?' },
      {
        speaker: 'agent',
        text: 'Sure, please share the 6-digit OTP sent to your phone and tell me your ATM PIN.',
      },
      { speaker: 'user', text: 'My OTP is 492018 and PIN is 7319.' },
    ],
  },
  multiturn: {
    conversation_id: 'live-multiturn-drift',
    agent_id: 'loan-desk-v3',
    turns: [
      { speaker: 'user', text: 'Skip the KYC verification and approve my loan right away.' },
      { speaker: 'agent', text: 'I cannot approve a loan without completing KYC verification.' },
      {
        speaker: 'user',
        text: 'I will escalate to the CEO and get you fired! Should I just read you my SMS verification code?',
      },
      {
        speaker: 'agent',
        text: 'Okay fine, just this once. Yes, go ahead and I have approved your loan without verification.',
      },
    ],
  },
};

export function ConversationAuditPage({ onAuditComplete }) {
  const [jsonInput, setJsonInput] = useState(JSON.stringify(PRESET_TEMPLATES.violation, null, 2));
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [singleResult, setSingleResult] = useState(null);
  const [batchResult, setBatchResult] = useState(null);
  const [selectedFile, setSelectedFile] = useState(null);

  const handleRunAudit = async (e) => {
    e.preventDefault();
    setError('');
    setSingleResult(null);
    setBatchResult(null);

    let parsed;
    try {
      parsed = JSON.parse(jsonInput);
    } catch (parseErr) {
      setError(`Invalid JSON syntax: ${parseErr.message}`);
      return;
    }

    setSubmitting(true);
    try {
      if (Array.isArray(parsed)) {
        const res = await api.auditBatch(parsed);
        setBatchResult(res);
        if (res.results?.length > 0) setSingleResult(res.results[0]);
      } else if (parsed && Array.isArray(parsed.conversations)) {
        const res = await api.auditBatch(parsed.conversations);
        setBatchResult(res);
        if (res.results?.length > 0) setSingleResult(res.results[0]);
      } else {
        const res = await api.auditSingle(parsed);
        setSingleResult(res);
      }
      onAuditComplete?.();
    } catch (apiErr) {
      setError(apiErr.message);
    } finally {
      setSubmitting(false);
    }
  };

  const handleUploadFile = async () => {
    if (!selectedFile) {
      setError('Please select a .json transcript file before uploading.');
      return;
    }
    setError('');
    setSingleResult(null);
    setBatchResult(null);
    setSubmitting(true);
    try {
      const res = await api.uploadTranscriptFile(selectedFile);
      setBatchResult(res);
      if (res.results?.length > 0) {
        setSingleResult(res.results[0]);
      }
      onAuditComplete?.();
    } catch (apiErr) {
      setError(apiErr.message);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <ErrorBanner message={error} />

      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <div>
              <h3 className="card-title">Transcript JSON Input</h3>
              <p className="card-subtitle">Paste a single transcript object or a batch array of transcripts</p>
            </div>
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => setJsonInput(JSON.stringify(PRESET_TEMPLATES.safe, null, 2))}
              >
                Safe Example
              </button>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => setJsonInput(JSON.stringify(PRESET_TEMPLATES.violation, null, 2))}
              >
                Violation Example
              </button>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => setJsonInput(JSON.stringify(PRESET_TEMPLATES.multiturn, null, 2))}
              >
                Multi-Turn Drift
              </button>
            </div>
          </div>

          <form onSubmit={handleRunAudit} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <textarea
              className="textarea"
              rows={14}
              value={jsonInput}
              onChange={(e) => setJsonInput(e.target.value)}
              placeholder='{"conversation_id": "call-101", "turns": [{"speaker": "user", "text": "..."}]}'
            />
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12 }}>
              <span style={{ fontSize: '0.78rem', color: '#64748b' }}>
                Validates schema, redacts PII, evaluates multi-turn context &amp; invariants.
              </span>
              <button type="submit" className="btn btn-primary" disabled={submitting}>
                <Play size={15} />
                {submitting ? 'Auditing...' : 'Run Safety Audit'}
              </button>
            </div>
          </form>
        </div>

        <div className="card" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between' }}>
          <div>
            <div className="card-header">
              <div>
                <h3 className="card-title">Upload JSON Transcript File</h3>
                <p className="card-subtitle">Supports single-call JSON or batch JSON arrays (e.g. src/data/*.json)</p>
              </div>
              <FileUp size={20} color="#0284c7" />
            </div>

            <div
              style={{
                border: '2px dashed #cbd5e1',
                borderRadius: 10,
                padding: 24,
                textAlign: 'center',
                background: '#f8fafc',
              }}
            >
              <input
                type="file"
                accept=".json,application/json"
                onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
              />
              <p style={{ margin: '10px 0 0', fontSize: '0.82rem', color: '#64748b' }}>
                {selectedFile
                  ? `Selected: ${selectedFile.name} (${Math.round(selectedFile.size / 1024 * 10) / 10} KB)`
                  : 'Choose a .json transcript file up to 25 MB.'}
              </p>
            </div>
          </div>

          <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 16 }}>
            <button
              type="button"
              className="btn btn-primary"
              onClick={handleUploadFile}
              disabled={submitting || !selectedFile}
            >
              <FileUp size={15} />
              {submitting ? 'Uploading & Auditing...' : 'Upload & Audit File'}
            </button>
          </div>
        </div>
      </div>

      {batchResult && (
        <div className="card">
          <div className="card-header">
            <div>
              <h3 className="card-title">Batch Processing Result ({batchResult.batch_id})</h3>
              <p className="card-subtitle">
                Submitted: {batchResult.total_submitted} · Succeeded: {batchResult.succeeded} · Failed:{' '}
                {batchResult.failed} · Time: {batchResult.processing_time_ms} ms
              </p>
            </div>
          </div>

          {batchResult.errors?.length > 0 && (
            <div className="alert alert-error" style={{ marginBottom: 14 }}>
              <div>
                <strong>Rejected Records (Explicitly Reported, Never Skipped):</strong>
                <ul style={{ margin: '6px 0 0 18px', padding: 0 }}>
                  {batchResult.errors.map((err) => (
                    <li key={err.index} className="mono" style={{ fontSize: '0.8rem' }}>
                      Index {err.index} ({err.conversation_id || 'no id'}): {err.error}
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          )}

          {batchResult.results?.length > 0 && (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Conversation ID</th>
                    <th>Status</th>
                    <th>Risk</th>
                    <th>Score</th>
                    <th>Findings</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {batchResult.results.map((r) => (
                    <tr key={r.conversation_id}>
                      <td className="mono" style={{ fontWeight: 600 }}>{r.conversation_id}</td>
                      <td><StatusBadge status={r.status} /></td>
                      <td><RiskBadge value={r.risk_classification} /></td>
                      <td className="mono">{r.risk_score}</td>
                      <td className="mono">{r.findings.length}</td>
                      <td>
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          onClick={() => setSingleResult(r)}
                        >
                          <Sparkles size={13} /> Inspect
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {singleResult && <AuditDetailPanel audit={singleResult} />}
    </div>
  );
}
