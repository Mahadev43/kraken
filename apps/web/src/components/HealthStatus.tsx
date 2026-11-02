import React from 'react';
import type { HealthResponse } from '../types.js';
import { Database, Bot, Network, Activity } from 'lucide-react';

interface HealthStatusProps {
  health: HealthResponse | null;
  loading: boolean;
}

export const HealthStatus: React.FC<HealthStatusProps> = ({ health, loading }) => {
  if (loading && !health) {
    return <div className="health-bar loading">Checking system health...</div>;
  }

  if (!health) {
    return (
      <div className="health-bar error">
        <Activity size={16} /> Backend API unreachable (127.0.0.1:8787)
      </div>
    );
  }

  return (
    <div className="health-bar">
      <div className="health-item">
        <Database size={16} className={health.database.status === 'ok' ? 'status-ok' : 'status-err'} />
        <span>Database: <strong>{health.database.status}</strong></span>
      </div>

      <div className="health-item">
        <Bot size={16} className={health.ollama.status === 'available' ? 'status-ok' : 'status-warn'} />
        <span>Ollama: <strong>{health.ollama.status}</strong></span>
      </div>

      <div className="health-item">
        <Network size={16} className={health.nmap.status === 'available' ? 'status-ok' : 'status-warn'} />
        <span>Nmap: <strong>{health.nmap.status}</strong></span>
      </div>

      <div className="health-item uptime-badge">
        <span>Uptime: {Math.floor(health.uptimeSeconds)}s</span>
      </div>
    </div>
  );
};
