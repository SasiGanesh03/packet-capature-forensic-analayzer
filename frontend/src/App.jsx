import React, { useState, useEffect, useRef } from 'react';
import axios from 'axios';
import {
  ShieldAlert,
  UploadCloud,
  Activity,
  FileText,
  AlertTriangle,
  Server,
  Crosshair,
  CheckCircle2,
  XCircle,
  FileSearch,
  LogOut,
  Network
} from 'lucide-react';
import Login from './Login';

const API_BASE = 'http://localhost:5000/api';

// Setup axios interceptor to attach token if it exists
axios.interceptors.request.use(
  (config) => {
    const token = localStorage.getItem('token');
    if (token) {
      config.headers['Authorization'] = `Bearer ${token}`;
    }
    return config;
  },
  (error) => {
    return Promise.reject(error);
  }
);

function App() {
  const [token, setToken] = useState(localStorage.getItem('token'));
  const [stats, setStats] = useState({ total_packets: 0, analyzed_files: 0, total_alerts: 0 });
  const [alerts, setAlerts] = useState([]);
  const [connections, setConnections] = useState([]);
  const [isUploading, setIsUploading] = useState(false);
  const [uploadStatus, setUploadStatus] = useState('');
  const [uploadState, setUploadState] = useState('idle'); // idle, checking, uploading, success, error
  const [selectedFile, setSelectedFile] = useState(null);
  const [dragActive, setDragActive] = useState(false);
  const fileInputRef = useRef(null);

  const fetchDashboardData = async () => {
    if (!token) return;
    try {
      const statsRes = await axios.get(`${API_BASE}/stats`);
      const alertsRes = await axios.get(`${API_BASE}/alerts`);
      const connectionsRes = await axios.get(`${API_BASE}/connections`);
      setStats(statsRes.data);
      setAlerts(alertsRes.data);
      setConnections(connectionsRes.data);
    } catch (err) {
      console.error('Error fetching dashboard data:', err);
      if (err.response && err.response.status === 401) {
        handleLogout();
      }
    }
  };

  useEffect(() => {
    if (token) {
      fetchDashboardData();
      const interval = setInterval(fetchDashboardData, 10000);
      return () => clearInterval(interval);
    }
  }, [token]);

  const handleLogin = (newToken) => {
    localStorage.setItem('token', newToken);
    setToken(newToken);
  };

  const handleLogout = () => {
    localStorage.removeItem('token');
    setToken(null);
  };

  const handleDrag = (e) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.type === "dragenter" || e.type === "dragover") {
      setDragActive(true);
    } else if (e.type === "dragleave") {
      setDragActive(false);
    }
  };

  const handleDrop = async (e) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      await processFile(e.dataTransfer.files[0]);
    }
  };

  const handleFileChange = async (e) => {
    if (e.target.files && e.target.files[0]) {
      await processFile(e.target.files[0]);
    }
  };

  const processFile = async (file) => {
    setSelectedFile({
      name: file.name,
      size: (file.size / (1024 * 1024)).toFixed(2) + ' MB'
    });

    setUploadState('checking');
    setIsUploading(true);
    setUploadStatus('Checking file format and integrity...');

    // Simulate frontend checking sequence
    await new Promise(resolve => setTimeout(resolve, 800));

    if (!file.name.endsWith('.pcap') && !file.name.endsWith('.pcapng')) {
      setUploadState('error');
      setUploadStatus('Invalid format! Please upload a valid .pcap or .pcapng file.');
      setIsUploading(false);
      return;
    }

    if (file.size === 0) {
      setUploadState('error');
      setUploadStatus('File is empty.');
      setIsUploading(false);
      return;
    }

    // Pass the frontend checks, now upload to backend
    setUploadState('uploading');
    setUploadStatus('Transferring to processing engine...');

    const formData = new FormData();
    formData.append('file', file);

    try {
      const res = await axios.post(`${API_BASE}/upload`, formData, {
        headers: { 'Content-Type': 'multipart/form-data' }
      });

      const severity = res.data.severity || 'Low';
      setUploadState('success');

      if (severity === 'High') {
        setUploadStatus(`⚠️ High Threat Detected in ${file.name}`);
      } else if (severity === 'Medium') {
        setUploadStatus(`⚠️ Medium Threat Detected in ${file.name}`);
      } else {
        setUploadStatus(`✅ Clean - Low Threat in ${file.name}`);
      }

      fetchDashboardData();
    } catch (err) {
      console.error(err);
      setUploadState('error');
      setUploadStatus('Backend parsing failed. Ensure the PCAP is not corrupted.');
    } finally {
      setIsUploading(false);
      setTimeout(() => {
        setUploadState('idle');
        setUploadStatus('');
        setSelectedFile(null);
        if (fileInputRef.current) fileInputRef.current.value = "";
      }, 4000);
    }
  };

  const getSeverityBadge = (severity) => {
    const s = severity.toLowerCase();
    let badgeClass = 'badge-low';
    if (s === 'high') badgeClass = 'badge-high';
    else if (s === 'medium') badgeClass = 'badge-medium';
    return <span className={`badge ${badgeClass}`}>{severity}</span>;
  };

  const renderUploaderIcon = () => {
    if (uploadState === 'checking') return <FileSearch className="uploader-icon" style={{ color: 'var(--warning)' }} />;
    if (uploadState === 'uploading' || isUploading) return <div className="loader"></div>;
    if (uploadState === 'success') return <CheckCircle2 className="uploader-icon" style={{ color: 'var(--success)' }} />;
    if (uploadState === 'error') return <XCircle className="uploader-icon" style={{ color: 'var(--danger)' }} />;
    return <UploadCloud className="uploader-icon" />;
  };

  if (!token) {
    return <Login onLogin={handleLogin} />;
  }

  return (
    <div className="container dashboard-container">
      <header className="header">
        <div className="logo">
          <ShieldAlert size={32} />
          <span>PCAP Analyzer</span>
        </div>
        <button className="logout-button" onClick={handleLogout}>
          <LogOut size={18} />
          <span>Logout</span>
        </button>
      </header>

      <div className="dashboard-grid">
        <div className="card stat-card">
          <div className="stat-icon" style={{ color: "var(--accent-primary)" }}>
            <Activity size={24} />
          </div>
          <div className="stat-value">{stats.total_packets.toLocaleString()}</div>
          <div className="stat-label">Total Packets Parsed</div>
        </div>

        <div className="card stat-card">
          <div className="stat-icon" style={{ color: "var(--success)" }}>
            <FileText size={24} />
          </div>
          <div className="stat-value">{stats.analyzed_files}</div>
          <div className="stat-label">Files Analyzed</div>
        </div>

        <div className="card stat-card">
          <div className="stat-icon" style={{ color: "var(--danger)" }}>
            <AlertTriangle size={24} />
          </div>
          <div className="stat-value">{stats.total_alerts}</div>
          <div className="stat-label">Threats Detected</div>
        </div>
      </div>

      <div className="dashboard-grid" style={{ gridTemplateColumns: '1fr' }}>
        <div className="card">
          <h2 style={{ marginBottom: '1.5rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <Server size={20} /> Upload Capture
          </h2>
          <div
            className={`uploader-area ${dragActive ? "drag-active" : ""}`}
            onDragEnter={(e) => {
              if (uploadState === 'idle') handleDrag(e);
            }}
            onDragLeave={(e) => {
              if (uploadState === 'idle') handleDrag(e);
            }}
            onDragOver={(e) => {
              if (uploadState === 'idle') handleDrag(e);
            }}
            onDrop={(e) => {
              if (uploadState === 'idle') handleDrop(e);
            }}
            onClick={() => {
              if (uploadState === 'idle') fileInputRef.current.click()
            }}
            style={{ cursor: uploadState === 'idle' ? 'pointer' : 'default' }}
          >
            <input
              type="file"
              ref={fileInputRef}
              style={{ display: "none" }}
              accept=".pcap,.pcapng"
              onChange={handleFileChange}
            />
            {renderUploaderIcon()}

            <div className="upload-text">
              {uploadState === 'idle' ? 'Drag & Drop your PCAP file here' : (
                selectedFile ? <span style={{ color: 'var(--accent-primary)' }}>{selectedFile.name} ({selectedFile.size})</span> : ''
              )}
            </div>
            <div className="upload-subtext" style={{
              color: uploadState === 'error' ? 'var(--danger)' :
                uploadState === 'success' ? 'var(--success)' : 'var(--text-secondary)'
            }}>
              {uploadStatus || 'or click to browse from your computer'}
            </div>
          </div>
        </div>
      </div>

      <div className="card" style={{ marginTop: '2rem' }}>
        <h2 style={{ marginBottom: '1.5rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <Crosshair size={20} /> Threat Intel Log
        </h2>
        <div className="table-container">
          <table className="data-table">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Type</th>
                <th>Severity</th>
                <th>Source IP</th>
                <th>Target IP</th>
                <th>Description</th>
              </tr>
            </thead>
            <tbody>
              {alerts.length === 0 ? (
                <tr>
                  <td colSpan="6" style={{ textAlign: "center", padding: "2rem", color: "var(--text-secondary)" }}>
                    No threats detected yet. Upload a PCAP to begin.
                  </td>
                </tr>
              ) : null}
              {alerts.map((alert) => (
                <tr key={alert.id}>
                  <td>{new Date(alert.timestamp).toLocaleString()}</td>
                  <td style={{ fontWeight: 500 }}>{alert.type}</td>
                  <td>{getSeverityBadge(alert.severity)}</td>
                  <td style={{ fontFamily: "monospace" }}>{alert.source_ip}</td>
                  <td style={{ fontFamily: "monospace" }}>{alert.target_ip}</td>
                  <td>{alert.description}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card" style={{ marginTop: '2rem' }}>
        <h2 style={{ marginBottom: '1.5rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <Network size={20} /> Network Connections
        </h2>
        <div className="table-container">
          <table className="data-table">
            <thead>
              <tr>
                <th>Source IP</th>
                <th>Target IP</th>
                <th>Protocol</th>
                <th>Packets Transferred</th>
              </tr>
            </thead>
            <tbody>
              {connections.length === 0 ? (
                <tr>
                  <td colSpan="4" style={{ textAlign: "center", padding: "2rem", color: "var(--text-secondary)" }}>
                    No connections recorded yet.
                  </td>
                </tr>
              ) : null}
              {connections.map((conn) => (
                <tr key={conn.id}>
                  <td style={{ fontFamily: "monospace" }}>{conn.source_ip}</td>
                  <td style={{ fontFamily: "monospace" }}>{conn.target_ip}</td>
                  <td style={{ fontWeight: 500 }}>{conn.protocol}</td>
                  <td>{conn.packet_count.toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

export default App;
