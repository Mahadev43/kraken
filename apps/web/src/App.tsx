import React, { useEffect, useState } from 'react';
import type { ToolMetadata, HealthResponse, ToolExecutionResult, ToolCategory } from './types.js';
import { ToolCard } from './components/ToolCard.js';
import { HealthStatus } from './components/HealthStatus.js';
import {
  ShieldAlert,
  Search,
  Filter,
  RefreshCw,
  CheckCircle2,
  AlertOctagon,
  HelpCircle,
  FileText
} from 'lucide-react';

export const App: React.FC = () => {
  const [tools, setTools] = useState<ToolMetadata[]>([]);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedCategory, setSelectedCategory] = useState<string>('all');
  const [selectedStatusFilter, setSelectedStatusFilter] = useState<'all' | 'usable' | 'restricted' | 'missing'>('all');
  const [searchTerm, setSearchTerm] = useState('');

  const loadData = async () => {
    setLoading(true);
    setError(null);
    try {
      const [toolsRes, healthRes] = await Promise.all([
        fetch('/api/tools'),
        fetch('/api/health')
      ]);

      if (!toolsRes.ok) throw new Error(`HTTP ${toolsRes.status} loading tools`);
      const toolsData = (await toolsRes.json()) as ToolMetadata[];
      setTools(toolsData);

      if (healthRes.ok) {
        const healthData = (await healthRes.json()) as HealthResponse;
        setHealth(healthData);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Error connecting to Kraken API');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadData();
  }, []);

  const handleExecute = async (toolId: string, args: Record<string, unknown>): Promise<ToolExecutionResult> => {
    const res = await fetch(`/api/tools/${encodeURIComponent(toolId)}/run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ arguments: args })
    });

    const data = (await res.json()) as ToolExecutionResult | { error: string };
    if (!res.ok && 'error' in data) {
      throw new Error(data.error);
    }
    return data as ToolExecutionResult;
  };

  // Filter computation
  const filteredTools = tools.filter((tool) => {
    // Search filter
    const matchesSearch =
      searchTerm.trim() === '' ||
      tool.name.toLowerCase().includes(searchTerm.toLowerCase()) ||
      tool.id.toLowerCase().includes(searchTerm.toLowerCase()) ||
      tool.description.toLowerCase().includes(searchTerm.toLowerCase());

    // Category filter
    const matchesCategory =
      selectedCategory === 'all' || tool.category === selectedCategory;

    // Status filter
    let matchesStatus = true;
    if (selectedStatusFilter === 'usable') {
      matchesStatus = tool.usable === true;
    } else if (selectedStatusFilter === 'restricted') {
      matchesStatus = tool.installed !== false && (tool.permissionLimited === true || !tool.usable);
    } else if (selectedStatusFilter === 'missing') {
      matchesStatus = tool.installed === false;
    }

    return matchesSearch && matchesCategory && matchesStatus;
  });

  const totalCount = tools.length;
  const usableCount = tools.filter((t) => t.usable === true).length;
  const restrictedCount = tools.filter((t) => t.installed !== false && (t.permissionLimited === true || !t.usable)).length;
  const missingCount = tools.filter((t) => t.installed === false).length;

  const categories: Array<{ id: string; label: string }> = [
    { id: 'all', label: 'All Categories' },
    { id: 'network', label: 'Network' },
    { id: 'system', label: 'System' },
    { id: 'firewall', label: 'Firewall' },
    { id: 'logs', label: 'Logs' },
    { id: 'audit', label: 'Audit' },
    { id: 'antimalware', label: 'Antimalware' },
    { id: 'packet-analysis', label: 'Packet Analysis' },
    { id: 'utility', label: 'Utility' }
  ];

  return (
    <div className="kraken-app">
      {/* Header */}
      <header className="kraken-header">
        <div className="header-left">
          <div className="logo-badge">
            <ShieldAlert size={28} className="logo-icon" />
          </div>
          <div>
            <div className="brand-title">
              <h1>Kraken Security Center</h1>
              <span className="phase-pill">Phase 3 – Foundation</span>
            </div>
            <p className="brand-subtitle">
              Unified Security Tool Registry & System Inspection Platform
            </p>
          </div>
        </div>

        <div className="header-right">
          <HealthStatus health={health} loading={loading} />
          <button className="refresh-button" onClick={() => void loadData()} title="Refresh tool availability">
            <RefreshCw size={16} className={loading ? 'spinning' : ''} />
          </button>
        </div>
      </header>

      {/* Main Content */}
      <main className="kraken-main">
        {/* Statistics Cards */}
        <div className="stats-row">
          <div className="stat-card">
            <span className="stat-number">{totalCount}</span>
            <span className="stat-label">Registered Tools</span>
          </div>
          <div className="stat-card stat-usable" onClick={() => setSelectedStatusFilter('usable')}>
            <span className="stat-number">{usableCount}</span>
            <span className="stat-label">
              <CheckCircle2 size={14} /> Ready & Usable
            </span>
          </div>
          <div className="stat-card stat-restricted" onClick={() => setSelectedStatusFilter('restricted')}>
            <span className="stat-number">{restrictedCount}</span>
            <span className="stat-label">
              <AlertOctagon size={14} /> Permission Restricted
            </span>
          </div>
          <div className="stat-card stat-missing" onClick={() => setSelectedStatusFilter('missing')}>
            <span className="stat-number">{missingCount}</span>
            <span className="stat-label">
              <HelpCircle size={14} /> Not Installed
            </span>
          </div>
        </div>

        {/* Filter Toolbar */}
        <div className="toolbar">
          <div className="search-box">
            <Search size={16} className="search-icon" />
            <input
              type="text"
              placeholder="Search tools by name, command, or keywords..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
            />
          </div>

          <div className="filter-group">
            <div className="status-tabs">
              <button
                className={`tab-btn ${selectedStatusFilter === 'all' ? 'active' : ''}`}
                onClick={() => setSelectedStatusFilter('all')}
              >
                All ({totalCount})
              </button>
              <button
                className={`tab-btn ${selectedStatusFilter === 'usable' ? 'active' : ''}`}
                onClick={() => setSelectedStatusFilter('usable')}
              >
                Usable ({usableCount})
              </button>
              <button
                className={`tab-btn ${selectedStatusFilter === 'restricted' ? 'active' : ''}`}
                onClick={() => setSelectedStatusFilter('restricted')}
              >
                Restricted ({restrictedCount})
              </button>
              <button
                className={`tab-btn ${selectedStatusFilter === 'missing' ? 'active' : ''}`}
                onClick={() => setSelectedStatusFilter('missing')}
              >
                Missing ({missingCount})
              </button>
            </div>
          </div>
        </div>

        {/* Category Filter Pills */}
        <div className="category-pills">
          {categories.map((cat) => (
            <button
              key={cat.id}
              className={`cat-pill ${selectedCategory === cat.id ? 'active' : ''}`}
              onClick={() => setSelectedCategory(cat.id)}
            >
              {cat.label}
            </button>
          ))}
        </div>

        {/* Tools Grid */}
        {error ? (
          <div className="error-banner">
            <AlertOctagon size={20} />
            <div>
              <strong>Error connecting to Kraken backend:</strong> {error}
              <p>Make sure the Fastify API is running at 127.0.0.1:8787 (npm run dev:api).</p>
            </div>
          </div>
        ) : filteredTools.length === 0 ? (
          <div className="empty-state">
            <Filter size={32} />
            <p>No security tools match the selected filters.</p>
            <button
              className="clear-filters-btn"
              onClick={() => {
                setSearchTerm('');
                setSelectedCategory('all');
                setSelectedStatusFilter('all');
              }}
            >
              Clear filters
            </button>
          </div>
        ) : (
          <div className="tools-grid">
            {filteredTools.map((tool) => (
              <ToolCard key={tool.id} tool={tool} onExecute={handleExecute} />
            ))}
          </div>
        )}
      </main>

      {/* Embedded CSS */}
      <style>{`
        :root {
          --bg-dark: #080d17;
          --bg-card: #0f172a;
          --bg-card-border: #1e293b;
          --bg-muted: #1e293b;
          --text-main: #f1f5f9;
          --text-muted: #94a3b8;
          --accent-blue: #0ea5e9;
          --accent-cyan: #06b6d4;
          --status-green: #10b981;
          --status-amber: #f59e0b;
          --status-red: #ef4444;
          --font-sans: system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
        }

        * {
          box-sizing: border-box;
          margin: 0;
          padding: 0;
        }

        body {
          background-color: var(--bg-dark);
          color: var(--text-main);
          font-family: var(--font-sans);
          min-height: 100vh;
        }

        .kraken-app {
          max-width: 1300px;
          margin: 0 auto;
          padding: 24px;
        }

        .kraken-header {
          display: flex;
          justify-content: space-between;
          align-items: center;
          padding-bottom: 24px;
          border-bottom: 1px solid var(--bg-card-border);
          margin-bottom: 24px;
          flex-wrap: wrap;
          gap: 16px;
        }

        .header-left {
          display: flex;
          align-items: center;
          gap: 16px;
        }

        .logo-badge {
          background: linear-gradient(135deg, #0284c7, #0369a1);
          padding: 12px;
          border-radius: 12px;
          color: #fff;
          display: flex;
          align-items: center;
          justify-content: center;
        }

        .brand-title {
          display: flex;
          align-items: center;
          gap: 12px;
        }

        .brand-title h1 {
          font-size: 1.5rem;
          font-weight: 700;
          letter-spacing: -0.02em;
        }

        .phase-pill {
          background: rgba(14, 165, 233, 0.15);
          color: var(--accent-blue);
          border: 1px solid rgba(14, 165, 233, 0.3);
          font-size: 0.75rem;
          padding: 2px 8px;
          border-radius: 9999px;
          font-weight: 600;
        }

        .brand-subtitle {
          font-size: 0.875rem;
          color: var(--text-muted);
          margin-top: 4px;
        }

        .header-right {
          display: flex;
          align-items: center;
          gap: 12px;
        }

        .health-bar {
          display: flex;
          align-items: center;
          gap: 16px;
          background: var(--bg-card);
          padding: 8px 16px;
          border-radius: 8px;
          border: 1px solid var(--bg-card-border);
          font-size: 0.8125rem;
        }

        .health-item {
          display: flex;
          align-items: center;
          gap: 6px;
        }

        .status-ok { color: var(--status-green); }
        .status-warn { color: var(--status-amber); }
        .status-err { color: var(--status-red); }

        .uptime-badge {
          color: var(--text-muted);
          font-family: monospace;
          border-left: 1px solid var(--bg-card-border);
          padding-left: 12px;
        }

        .refresh-button {
          background: var(--bg-card);
          border: 1px solid var(--bg-card-border);
          color: var(--text-main);
          padding: 8px 12px;
          border-radius: 8px;
          cursor: pointer;
          display: flex;
          align-items: center;
          justify-content: center;
          transition: background 0.15s;
        }

        .refresh-button:hover {
          background: var(--bg-muted);
        }

        .spinning {
          animation: spin 1s linear infinite;
        }

        @keyframes spin {
          from { transform: rotate(0deg); }
          to { transform: rotate(360deg); }
        }

        /* Stats Row */
        .stats-row {
          display: grid;
          grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
          gap: 16px;
          margin-bottom: 24px;
        }

        .stat-card {
          background: var(--bg-card);
          border: 1px solid var(--bg-card-border);
          padding: 16px;
          border-radius: 10px;
          display: flex;
          flex-direction: column;
          gap: 4px;
          cursor: pointer;
          transition: border-color 0.15s;
        }

        .stat-card:hover {
          border-color: #334155;
        }

        .stat-number {
          font-size: 1.75rem;
          font-weight: 700;
        }

        .stat-label {
          font-size: 0.8125rem;
          color: var(--text-muted);
          display: flex;
          align-items: center;
          gap: 6px;
        }

        .stat-usable .stat-number { color: var(--status-green); }
        .stat-restricted .stat-number { color: var(--status-amber); }
        .stat-missing .stat-number { color: var(--status-red); }

        /* Toolbar */
        .toolbar {
          display: flex;
          justify-content: space-between;
          align-items: center;
          margin-bottom: 16px;
          gap: 16px;
          flex-wrap: wrap;
        }

        .search-box {
          position: relative;
          flex: 1;
          min-width: 280px;
        }

        .search-box input {
          width: 100%;
          background: var(--bg-card);
          border: 1px solid var(--bg-card-border);
          padding: 10px 12px 10px 36px;
          border-radius: 8px;
          color: var(--text-main);
          font-size: 0.875rem;
          outline: none;
        }

        .search-box input:focus {
          border-color: var(--accent-blue);
        }

        .search-icon {
          position: absolute;
          left: 12px;
          top: 12px;
          color: var(--text-muted);
        }

        .status-tabs {
          display: flex;
          gap: 6px;
          background: var(--bg-card);
          padding: 4px;
          border-radius: 8px;
          border: 1px solid var(--bg-card-border);
        }

        .tab-btn {
          background: none;
          border: none;
          color: var(--text-muted);
          padding: 6px 12px;
          border-radius: 6px;
          font-size: 0.8125rem;
          cursor: pointer;
          font-weight: 500;
          transition: all 0.15s;
        }

        .tab-btn.active {
          background: var(--bg-muted);
          color: #fff;
        }

        /* Category pills */
        .category-pills {
          display: flex;
          gap: 8px;
          overflow-x: auto;
          padding-bottom: 8px;
          margin-bottom: 24px;
        }

        .cat-pill {
          background: var(--bg-card);
          border: 1px solid var(--bg-card-border);
          color: var(--text-muted);
          padding: 6px 14px;
          border-radius: 9999px;
          font-size: 0.8125rem;
          cursor: pointer;
          white-space: nowrap;
          transition: all 0.15s;
        }

        .cat-pill.active {
          background: rgba(14, 165, 233, 0.15);
          color: var(--accent-blue);
          border-color: var(--accent-blue);
        }

        /* Tools Grid */
        .tools-grid {
          display: grid;
          grid-template-columns: repeat(auto-fill, minmax(360px, 1fr));
          gap: 20px;
        }

        .tool-card {
          background: var(--bg-card);
          border: 1px solid var(--bg-card-border);
          border-radius: 12px;
          padding: 20px;
          display: flex;
          flex-direction: column;
          gap: 14px;
          position: relative;
        }

        .card-usable { border-top: 3px solid var(--status-green); }
        .card-restricted { border-top: 3px solid var(--status-amber); }
        .card-missing { border-top: 3px solid var(--status-red); opacity: 0.85; }

        .card-header {
          display: flex;
          justify-content: space-between;
          align-items: flex-start;
          gap: 12px;
        }

        .title-row {
          display: flex;
          align-items: center;
          gap: 12px;
        }

        .tool-icon-wrapper {
          background: rgba(14, 165, 233, 0.1);
          color: var(--accent-blue);
          padding: 8px;
          border-radius: 8px;
        }

        .tool-name {
          font-size: 1.05rem;
          font-weight: 600;
        }

        .tool-id-tag {
          font-family: monospace;
          font-size: 0.75rem;
          color: var(--text-muted);
        }

        .badge {
          display: inline-flex;
          align-items: center;
          gap: 4px;
          font-size: 0.75rem;
          padding: 3px 8px;
          border-radius: 9999px;
          font-weight: 500;
        }

        .badge-usable {
          background: rgba(16, 185, 129, 0.15);
          color: var(--status-green);
          border: 1px solid rgba(16, 185, 129, 0.3);
        }

        .badge-restricted {
          background: rgba(245, 158, 11, 0.15);
          color: var(--status-amber);
          border: 1px solid rgba(245, 158, 11, 0.3);
        }

        .badge-missing {
          background: rgba(239, 68, 68, 0.15);
          color: var(--status-red);
          border: 1px solid rgba(239, 68, 68, 0.3);
        }

        .tool-description {
          font-size: 0.875rem;
          color: var(--text-muted);
          line-height: 1.45;
          min-height: 40px;
        }

        .metadata-grid {
          display: grid;
          grid-template-columns: repeat(2, 1fr);
          gap: 8px;
          background: rgba(15, 23, 42, 0.6);
          padding: 10px;
          border-radius: 8px;
          border: 1px solid rgba(30, 41, 59, 0.8);
        }

        .meta-item {
          display: flex;
          flex-direction: column;
          gap: 2px;
        }

        .meta-label {
          font-size: 0.6875rem;
          color: var(--text-muted);
          text-transform: uppercase;
          letter-spacing: 0.05em;
        }

        .meta-value {
          font-size: 0.8125rem;
          font-weight: 500;
        }

        .category-tag {
          color: var(--accent-cyan);
          text-transform: capitalize;
        }

        .status-reason-banner {
          background: rgba(245, 158, 11, 0.08);
          border: 1px solid rgba(245, 158, 11, 0.25);
          color: var(--status-amber);
          padding: 8px 10px;
          border-radius: 6px;
          font-size: 0.8125rem;
          display: flex;
          align-items: center;
          gap: 8px;
        }

        .permissions-section {
          display: flex;
          flex-direction: column;
          gap: 6px;
        }

        .permissions-tags {
          display: flex;
          flex-wrap: wrap;
          gap: 6px;
        }

        .permission-tag, .approval-tag {
          display: inline-flex;
          align-items: center;
          gap: 4px;
          font-size: 0.75rem;
          padding: 2px 8px;
          border-radius: 4px;
        }

        .permission-tag {
          background: var(--bg-muted);
          color: var(--text-muted);
        }

        .approval-tag {
          background: rgba(245, 158, 11, 0.15);
          color: var(--status-amber);
        }

        .card-actions {
          margin-top: auto;
          padding-top: 8px;
        }

        .run-btn {
          width: 100%;
          background: #1e293b;
          border: 1px solid #334155;
          color: #fff;
          padding: 8px 14px;
          border-radius: 6px;
          font-size: 0.875rem;
          font-weight: 500;
          cursor: pointer;
          display: flex;
          align-items: center;
          justify-content: center;
          gap: 8px;
          transition: all 0.15s;
        }

        .run-btn:hover:not(:disabled) {
          background: #334155;
          border-color: #475569;
        }

        .run-btn:disabled {
          opacity: 0.5;
          cursor: not-allowed;
        }

        /* Modal */
        .modal-backdrop {
          position: fixed;
          top: 0; left: 0; right: 0; bottom: 0;
          background: rgba(0, 0, 0, 0.7);
          display: flex;
          align-items: center;
          justify-content: center;
          z-index: 100;
          padding: 20px;
        }

        .modal-content {
          background: var(--bg-card);
          border: 1px solid var(--bg-card-border);
          border-radius: 12px;
          width: 100%;
          max-width: 560px;
          padding: 24px;
          max-height: 85vh;
          overflow-y: auto;
        }

        .modal-header {
          display: flex;
          justify-content: space-between;
          align-items: center;
          margin-bottom: 16px;
        }

        .modal-header h4 {
          font-size: 1.15rem;
        }

        .close-btn {
          background: none;
          border: none;
          color: var(--text-muted);
          font-size: 1.5rem;
          cursor: pointer;
        }

        .modal-input {
          width: 100%;
          background: var(--bg-dark);
          border: 1px solid var(--bg-card-border);
          color: #fff;
          padding: 8px 12px;
          border-radius: 6px;
          margin-top: 6px;
          font-family: monospace;
        }

        .approval-checkbox {
          margin: 16px 0;
          font-size: 0.875rem;
          color: var(--status-amber);
        }

        .approval-checkbox label {
          display: flex;
          align-items: center;
          gap: 8px;
          cursor: pointer;
        }

        .execute-confirm-btn {
          background: var(--accent-blue);
          color: #fff;
          border: none;
          padding: 10px 16px;
          border-radius: 6px;
          font-size: 0.875rem;
          font-weight: 600;
          cursor: pointer;
          width: 100%;
        }

        .execute-confirm-btn:disabled {
          opacity: 0.5;
          cursor: not-allowed;
        }

        .modal-error {
          background: rgba(239, 68, 68, 0.15);
          color: var(--status-red);
          padding: 10px;
          border-radius: 6px;
          margin-top: 12px;
          font-size: 0.875rem;
        }

        .result-viewer {
          margin-top: 16px;
          background: var(--bg-dark);
          padding: 14px;
          border-radius: 8px;
          border: 1px solid var(--bg-card-border);
          display: flex;
          flex-direction: column;
          gap: 10px;
        }

        .result-status-row {
          display: flex;
          justify-content: space-between;
          font-size: 0.8125rem;
          color: var(--text-muted);
        }

        .status-success { color: var(--status-green); }
        .status-not_run { color: var(--accent-blue); }
        .status-permission_error { color: var(--status-amber); }
        .status-failed { color: var(--status-red); }

        .result-summary {
          font-size: 0.875rem;
          line-height: 1.4;
        }

        .evidence-block pre {
          font-size: 0.75rem;
          background: #020617;
          padding: 10px;
          border-radius: 6px;
          overflow-x: auto;
          color: #38bdf8;
          max-height: 180px;
        }

        .evidence-header, .warnings-header {
          font-size: 0.75rem;
          text-transform: uppercase;
          color: var(--text-muted);
          font-weight: 600;
          margin-bottom: 4px;
          display: block;
        }

        .empty-state {
          padding: 60px 20px;
          text-align: center;
          color: var(--text-muted);
          display: flex;
          flex-direction: column;
          align-items: center;
          gap: 12px;
        }

        .clear-filters-btn {
          background: var(--bg-card);
          border: 1px solid var(--bg-card-border);
          color: var(--accent-blue);
          padding: 6px 14px;
          border-radius: 6px;
          cursor: pointer;
        }
      `}</style>
    </div>
  );
};
export default App;
