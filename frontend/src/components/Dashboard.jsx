import React, { useState, useEffect } from 'react';
import axios from 'axios';
import './Dashboard.css';

const Dashboard = () => {
  const [url, setUrl] = useState('');
  const [scanResult, setScanResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [stats, setStats] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    fetchStats();
  }, []);

  const fetchStats = async () => {
    try {
      const response = await axios.get('/api/v1/scan/stats/');
      setStats(response.data);
    } catch (err) {
      console.error('Failed to fetch stats:', err);
    }
  };

  const handleScan = async (e) => {
    e.preventDefault();
    if (!url.trim()) return;

    setLoading(true);
    setError('');
    setScanResult(null);

    try {
      const response = await axios.post('/api/v1/scan/scan/', { url });
      setScanResult(response.data);
    } catch (err) {
      setError(err.response?.data?.error || 'Scan failed. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  const getRiskColor = (riskLevel) => {
    switch (riskLevel) {
      case 'HIGH': return '#dc3545';
      case 'MEDIUM': return '#ffc107';
      case 'LOW': return '#28a745';
      default: return '#6c757d';
    }
  };

  const getStatusIcon = (isPhishing) => {
    return isPhishing ? '🚨' : '✅';
  };

  return (
    <div className="dashboard">
      <header className="dashboard-header">
        <div className="header-content">
          <h1>🛡️ PhishingGuard</h1>
          <div className="status-indicator">
            <span className="status-dot online"></span>
            System Online
          </div>
        </div>
      </header>

      <div className="dashboard-content">
        <div className="scan-section">
          <div className="scan-form-container">
            <h2>URL Security Scanner</h2>
            <form onSubmit={handleScan} className="scan-form">
              <div className="input-group">
                <input
                  type="url"
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                  placeholder="Enter URL to scan (e.g., https://example.com)"
                  required
                  className="url-input"
                />
                <button
                  type="submit"
                  disabled={loading}
                  className="scan-button"
                >
                  {loading ? '🔍 Scanning...' : '🔍 Scan URL'}
                </button>
              </div>
            </form>

            {error && (
              <div className="error-message">
                ❌ {error}
              </div>
            )}
          </div>

          {scanResult && (
            <div className="results-card">
              <div className="result-header">
                <h3>Scan Results</h3>
                <div
                  className="status-badge"
                  style={{ backgroundColor: getRiskColor(scanResult.risk_level) }}
                >
                  {getStatusIcon(scanResult.is_phishing)}
                  {scanResult.is_phishing ? 'PHISHING DETECTED' : 'SAFE'}
                </div>
              </div>

              <div className="result-details">
                <div className="metric">
                  <span className="label">Confidence:</span>
                  <span className="value">{(scanResult.confidence * 100).toFixed(1)}%</span>
                </div>

                <div className="metric">
                  <span className="label">Risk Level:</span>
                  <span
                    className="value"
                    style={{ color: getRiskColor(scanResult.risk_level) }}
                  >
                    {scanResult.risk_level}
                  </span>
                </div>

                {scanResult.ml_analysis?.suspicious_indicators && (
                  <div className="indicators-section">
                    <h4>Suspicious Indicators:</h4>
                    <ul className="indicators-list">
                      {scanResult.ml_analysis.suspicious_indicators.map((indicator, index) => (
                        <li key={index}>{indicator}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {scanResult.blockchain_check?.is_blacklisted && (
                  <div className="blockchain-verification">
                    <h4>🔗 Blockchain Verification:</h4>
                    <p>⚠️ This URL is blacklisted on the blockchain with severity level {scanResult.blockchain_check.severity}/10</p>
                  </div>
                )}

                <div className="scan-info">
                  <small>
                    Scan ID: {scanResult.scan_id} | Timestamp: {new Date(scanResult.timestamp).toLocaleString()}
                  </small>
                </div>
              </div>
            </div>
          )}
        </div>

        {stats && (
          <div className="stats-grid">
            <div className="stat-card">
              <div className="stat-icon">🔍</div>
              <div className="stat-content">
                <div className="stat-number">{stats.total_scans?.toLocaleString() || 0}</div>
                <div className="stat-label">Total Scans</div>
              </div>
            </div>

            <div className="stat-card">
              <div className="stat-icon">🛡️</div>
              <div className="stat-content">
                <div className="stat-number">{stats.threats_blocked?.toLocaleString() || 0}</div>
                <div className="stat-label">Threats Blocked</div>
              </div>
            </div>

            <div className="stat-card">
              <div className="stat-icon">⛓️</div>
              <div className="stat-content">
                <div className="stat-number">{stats.blockchain_reports?.toLocaleString() || 0}</div>
                <div className="stat-label">Blockchain Reports</div>
              </div>
            </div>

            <div className="stat-card">
              <div className="stat-icon">⚡</div>
              <div className="stat-content">
                <div className="stat-number">{stats.avg_response_time || 0}ms</div>
                <div className="stat-label">Avg Response Time</div>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

export default Dashboard;