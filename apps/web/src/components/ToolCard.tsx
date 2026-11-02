import React, { useState } from 'react';
import type { ToolMetadata, ToolExecutionResult } from '../types.js';
import {
  Shield,
  CheckCircle,
  AlertTriangle,
  XCircle,
  Terminal,
  Lock,
  Play,
  Info,
  Clock,
  Cpu
} from 'lucide-react';

interface ToolCardProps {
  tool: ToolMetadata;
  onExecute: (toolId: string, args: Record<string, unknown>) => Promise<ToolExecutionResult>;
}

export const ToolCard: React.FC<ToolCardProps> = ({ tool, onExecute }) => {
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<ToolExecutionResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [showModal, setShowModal] = useState(false);
  const [targetInput, setTargetInput] = useState('127.0.0.1');
  const [approvedInput, setApprovedInput] = useState(false);

  const isUsable = tool.usable === true;
  const isInstalled = tool.installed !== false;
  const isPermissionLimited = tool.permissionLimited === true;

  const handleRun = async () => {
    setRunning(true);
    setError(null);
    try {
      const args: Record<string, unknown> = {};
      if (tool.approvalRequired) {
        args.approved = true;
      }
      if (tool.id.startsWith('nmap')) {
        args.target = targetInput;
        args.approved = true;
      } else if (tool.id === 'calculator') {
        args.expression = '42 * 2 + 16';
      }
      const res = await onExecute(tool.id, args);
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Execution failed');
    } finally {
      setRunning(false);
    }
  };

  const getStatusBadge = () => {
    if (!isInstalled) {
      return (
        <span className="badge badge-missing">
          <XCircle size={14} /> Missing / Not Installed
        </span>
      );
    }
    if (isPermissionLimited || !isUsable) {
      return (
        <span className="badge badge-restricted">
          <AlertTriangle size={14} /> Permission Restricted
        </span>
      );
    }
    return (
      <span className="badge badge-usable">
        <CheckCircle size={14} /> Ready & Usable
      </span>
    );
  };

  return (
    <div className={`tool-card ${!isInstalled ? 'card-missing' : isPermissionLimited ? 'card-restricted' : 'card-usable'}`}>
      <div className="card-header">
        <div className="title-row">
          <div className="tool-icon-wrapper">
            <Shield size={20} className="tool-icon" />
          </div>
          <div>
            <h3 className="tool-name">{tool.name}</h3>
            <span className="tool-id-tag">{tool.id}</span>
          </div>
        </div>
        <div>{getStatusBadge()}</div>
      </div>

      <p className="tool-description">{tool.description}</p>

      <div className="metadata-grid">
        <div className="meta-item">
          <span className="meta-label">Category</span>
          <span className="meta-value category-tag">{tool.category ?? 'general'}</span>
        </div>
        <div className="meta-item">
          <span className="meta-label">Version</span>
          <span className="meta-value">{tool.version ?? 'Not detected'}</span>
        </div>
        <div className="meta-item">
          <span className="meta-label">Mode</span>
          <span className="meta-value">{tool.readOnly ? 'Read-only' : 'Active'}</span>
        </div>
        <div className="meta-item">
          <span className="meta-label">Timeout</span>
          <span className="meta-value">{(tool.timeoutMs / 1000).toFixed(0)}s</span>
        </div>
      </div>

      {tool.statusReason && (
        <div className="status-reason-banner">
          <Info size={14} className="reason-icon" />
          <span>{tool.statusReason}</span>
        </div>
      )}

      <div className="permissions-section">
        <span className="meta-label">Permissions required:</span>
        <div className="permissions-tags">
          {tool.permissions.map((p, idx) => (
            <span key={idx} className="permission-tag">
              <Lock size={12} /> {p}
            </span>
          ))}
          {tool.approvalRequired && (
            <span className="approval-tag">
              <AlertTriangle size={12} /> Approval Required
            </span>
          )}
        </div>
      </div>

      <div className="card-actions">
        <button
          className="run-btn"
          disabled={running || !isInstalled}
          onClick={() => setShowModal(true)}
        >
          <Play size={14} />
          {running ? 'Checking...' : tool.approvalRequired ? 'Run (Approval)' : 'Inspect / Test'}
        </button>
      </div>

      {/* Execution Dialog / Results */}
      {showModal && (
        <div className="modal-backdrop" onClick={() => setShowModal(false)}>
          <div className="modal-content" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h4>Execute {tool.name}</h4>
              <button className="close-btn" onClick={() => setShowModal(false)}>×</button>
            </div>

            <div className="modal-body">
              {tool.id.startsWith('nmap') && (
                <div className="input-group">
                  <label>Target IPv4 (localhost / RFC1918):</label>
                  <input
                    type="text"
                    value={targetInput}
                    onChange={(e) => setTargetInput(e.target.value)}
                    className="modal-input"
                  />
                </div>
              )}

              {tool.approvalRequired && (
                <div className="approval-checkbox">
                  <label>
                    <input
                      type="checkbox"
                      checked={approvedInput}
                      onChange={(e) => setApprovedInput(e.target.checked)}
                    />
                    I explicitly approve executing this security inspection tool.
                  </label>
                </div>
              )}

              <div className="modal-actions">
                <button
                  className="execute-confirm-btn"
                  disabled={running || (tool.approvalRequired && !approvedInput)}
                  onClick={handleRun}
                >
                  {running ? 'Executing...' : 'Confirm & Run'}
                </button>
              </div>

              {error && <div className="modal-error">{error}</div>}

              {result && (
                <div className="result-viewer">
                  <div className="result-status-row">
                    <span>Status: <strong className={`status-${result.status}`}>{result.status}</strong></span>
                    <span>Duration: {result.durationMs}ms</span>
                  </div>
                  <div className="result-summary">{result.summary}</div>
                  {result.evidence && result.evidence.length > 0 && (
                    <div className="evidence-block">
                      <span className="evidence-header">Evidence</span>
                      <pre>{result.evidence.join('\n')}</pre>
                    </div>
                  )}
                  {result.warnings && result.warnings.length > 0 && (
                    <div className="warnings-block">
                      <span className="warnings-header">Warnings</span>
                      <ul>
                        {result.warnings.map((w, idx) => (
                          <li key={idx}>{w}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
