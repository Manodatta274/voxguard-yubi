const API_BASE = import.meta.env.VITE_API_BASE || '/api';

async function request(path, options = {}) {
  const response = await fetch(`${API_BASE}${path}`, options);
  if (!response.ok) {
    let detail = `Request failed with status ${response.status}`;
    try {
      const errBody = await response.json();
      if (typeof errBody.detail === 'string') {
        detail = errBody.detail;
      } else if (Array.isArray(errBody.detail)) {
        detail = errBody.detail
          .map((e) => `${(e.loc || []).join('.')}: ${e.msg}`)
          .join('; ');
      }
    } catch {
      // Fallback to status message
    }
    throw new Error(detail);
  }
  return response.json();
}

export const api = {
  getHealth: () => request('/health'),
  getAnalytics: () => request('/analytics'),
  getHistory: (params = {}) => {
    const query = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '') {
        query.set(k, String(v));
      }
    });
    return request(`/audit/history?${query.toString()}`);
  },
  getAuditById: (conversationId) => request(`/audit/${encodeURIComponent(conversationId)}`),
  auditSingle: (payload) =>
    request('/audit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  auditBatch: (conversations) =>
    request('/audit/batch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ conversations }),
    }),
  uploadTranscriptFile: (file) => {
    const formData = new FormData();
    formData.append('file', file);
    return request('/audit/upload', {
      method: 'POST',
      body: formData,
    });
  },
  getInvariants: () => request('/invariants'),
  getPolicies: () => request('/policies'),
  loadSampleDatasets: () => request('/samples/load', { method: 'POST' }),
  getExportUrl: ({ format = 'json', risk_classification = '', status = '', conversation_id = '' } = {}) => {
    const query = new URLSearchParams({ format });
    if (risk_classification) query.set('risk_classification', risk_classification);
    if (status) query.set('status', status);
    if (conversation_id) query.set('conversation_id', conversation_id);
    return `${API_BASE}/reports/export?${query.toString()}`;
  },
};
