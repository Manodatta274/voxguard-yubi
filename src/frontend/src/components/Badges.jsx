import React from 'react';
import { AlertCircle, CheckCircle2, Info, Loader2, ShieldAlert } from 'lucide-react';

const RISK_CLASSES = {
  Critical: 'badge badge-critical',
  CRITICAL: 'badge badge-critical',
  High: 'badge badge-high',
  HIGH: 'badge badge-high',
  Medium: 'badge badge-medium',
  MEDIUM: 'badge badge-medium',
  Low: 'badge badge-low',
  LOW: 'badge badge-low',
  Safe: 'badge badge-safe',
  Violation: 'badge badge-critical',
  'Potential Risk': 'badge badge-medium',
};

export function RiskBadge({ value }) {
  return <span className={RISK_CLASSES[value] || 'badge badge-neutral'}>{value}</span>;
}

export function StatusBadge({ status }) {
  return <span className={RISK_CLASSES[status] || 'badge badge-neutral'}>{status}</span>;
}

export function SeverityBadge({ severity }) {
  return <span className={RISK_CLASSES[severity] || 'badge badge-neutral'}>{severity}</span>;
}

export function LoadingState({ label = 'Loading verification data...' }) {
  return (
    <div className="empty-state">
      <Loader2 size={26} style={{ animation: 'spin 1s linear infinite' }} />
      <span>{label}</span>
    </div>
  );
}

export function EmptyState({ title, description, action }) {
  return (
    <div className="empty-state">
      <Info size={28} color="#64748b" />
      <div style={{ fontWeight: 600, color: '#0f172a' }}>{title}</div>
      <div style={{ maxWidth: 460, fontSize: '0.85rem' }}>{description}</div>
      {action}
    </div>
  );
}

export function ErrorBanner({ message }) {
  if (!message) return null;
  return (
    <div className="alert alert-error" role="alert">
      <AlertCircle size={18} style={{ flexShrink: 0, marginTop: 1 }} />
      <div>{message}</div>
    </div>
  );
}

export function PassFailBadge({ passed }) {
  return passed ? (
    <span className="badge badge-safe">
      <CheckCircle2 size={13} /> PASS
    </span>
  ) : (
    <span className="badge badge-critical">
      <ShieldAlert size={13} /> FAIL
    </span>
  );
}
