import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  BarChart3,
  FileSearch,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Shield,
} from 'lucide-react';
import { api } from './api/client';
import { OverviewPage } from './pages/OverviewPage';
import { ConversationAuditPage } from './pages/ConversationAuditPage';
import { RiskMonitoringPage } from './pages/RiskMonitoringPage';
import { InvariantVerificationPage } from './pages/InvariantVerificationPage';
import { ReportsAnalyticsPage } from './pages/ReportsAnalyticsPage';

const NAV_ITEMS = [
  { id: 'overview', label: 'Overview Dashboard', icon: Activity },
  { id: 'audit', label: 'Conversation Audit', icon: FileSearch },
  { id: 'monitoring', label: 'Risk Monitoring', icon: ShieldAlert },
  { id: 'invariants', label: 'Invariant Verification', icon: ShieldCheck },
  { id: 'reports', label: 'Reports & Analytics', icon: BarChart3 },
];

export default function App() {
  const [activeTab, setActiveTab] = useState('overview');
  const [health, setHealth] = useState(null);
  const [analytics, setAnalytics] = useState(null);
  const [history, setHistory] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [seeding, setSeeding] = useState(false);
  const [selectedConversation, setSelectedConversation] = useState(null);

  const refreshData = useCallback(async () => {
    setError('');
    try {
      const [h, a, hist] = await Promise.all([
        api.getHealth(),
        api.getAnalytics(),
        api.getHistory({ limit: 50, offset: 0 }),
      ]);
      setHealth(h);
      setAnalytics(a);
      setHistory(hist.items || []);
    } catch (err) {
      setError(`Backend connection error: ${err.message}`);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshData();
  }, [refreshData]);

  const handleLoadSamples = async () => {
    setSeeding(true);
    setError('');
    try {
      await api.loadSampleDatasets();
      await refreshData();
    } catch (err) {
      setError(err.message);
    } finally {
      setSeeding(false);
    }
  };

  const handleSelectConversation = (conv) => {
    setSelectedConversation(conv);
    setActiveTab('monitoring');
  };

  const currentNav = NAV_ITEMS.find((n) => n.id === activeTab);

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">
            <Shield size={20} />
          </div>
          <div>
            <div className="brand-title">VoxGuard</div>
            <div className="brand-sub">AI Voice Safety &amp; Invariants</div>
          </div>
        </div>

        <nav className="nav-list">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                type="button"
                className={`nav-btn ${activeTab === item.id ? 'active' : ''}`}
                onClick={() => setActiveTab(item.id)}
              >
                <Icon size={17} />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="sidebar-footer">
          <div className="health-pill">
            <span className={`dot ${health?.database_connected ? 'ok' : 'err'}`} />
            <span>
              {health?.database_connected
                ? `API Online · ${health.total_audits_stored} audits`
                : 'Backend Offline'}
            </span>
          </div>
          <div>Problem 4 · Yubi Engineering Challenge</div>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="topbar-title">
            <h1>{currentNav?.label}</h1>
            <p>
              Continuous policy verification, PII redaction, multi-turn drift analysis &amp; formal safety invariants
            </p>
          </div>
          <div className="topbar-actions">
            <button type="button" className="btn btn-secondary" onClick={refreshData}>
              <RefreshCw size={15} /> Refresh
            </button>
          </div>
        </header>

        <main className="content">
          {activeTab === 'overview' && (
            <OverviewPage
              analytics={analytics}
              history={history}
              loading={loading}
              error={error}
              onSelectConversation={handleSelectConversation}
              onLoadSamples={handleLoadSamples}
              seeding={seeding}
            />
          )}

          {activeTab === 'audit' && (
            <ConversationAuditPage onAuditComplete={refreshData} />
          )}

          {activeTab === 'monitoring' && (
            <RiskMonitoringPage
              analytics={analytics}
              initialSelected={selectedConversation}
            />
          )}

          {activeTab === 'invariants' && <InvariantVerificationPage />}

          {activeTab === 'reports' && (
            <ReportsAnalyticsPage
              analytics={analytics}
              loading={loading}
              error={error}
            />
          )}
        </main>
      </div>
    </div>
  );
}
