import React, { useState, useEffect } from 'react';
import { PageLayout } from '../components/layout';
import { 
  FiActivity, 
  FiAlertCircle, 
  FiCheckCircle, 
  FiXCircle, 
  FiTrendingUp,
  FiBarChart2,
  FiClock,
  FiServer,
  FiHardDrive,
  FiCpu,
  FiDatabase,
  FiRefreshCw
} from 'react-icons/fi';
import { useTheme } from '../contexts/ThemeContext';
import axios from 'axios';

const MonitoringDashboard = () => {
  const [healthStatus, setHealthStatus] = useState(null);
  const [metrics, setMetrics] = useState({});
  const [alerts, setAlerts] = useState([]);
  const [logStats, setLogStats] = useState({});
  const [errorStats, setErrorStats] = useState({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [selectedMetric, setSelectedMetric] = useState('');
  const [metricData, setMetricData] = useState([]);
  const { isDark } = useTheme();
  const token = localStorage.getItem('token');

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 10000);
    return () => clearInterval(interval);
  }, []);

  useEffect(() => {
    if (selectedMetric) {
      fetchMetricData();
    }
  }, [selectedMetric]);

  const fetchData = async () => {
    try {
      setError(null);
      const [healthResponse, metricsResponse, alertsResponse, logStatsResponse, errorStatsResponse] = await Promise.all([
        axios.get('/api/health', { params: { token } }).catch((e) => {
          console.error('Health fetch error:', e);
          return { data: {} };
        }),
        axios.get('/api/metrics/summary', { params: { token, hours: 1 } }).catch((e) => {
          console.error('Metrics fetch error:', e);
          return { data: {} };
        }),
        axios.get('/api/alerts', { params: { token } }).catch((e) => {
          console.error('Alerts fetch error:', e);
          return { data: { alerts: [] } };
        }),
        axios.get('/api/logs/stats', { params: { token } }).catch((e) => {
          console.error('Log stats fetch error:', e);
          return { data: { log_stats: {} } };
        }),
        axios.get('/api/logs/errors', { params: { token } }).catch((e) => {
          console.error('Error stats fetch error:', e);
          return { data: { error_stats: {} } };
        })
      ]);

      if (healthResponse.data?.health_status) {
        setHealthStatus(healthResponse.data.health_status);
      }
      if (metricsResponse.data?.metrics_summary) {
        setMetrics(metricsResponse.data.metrics_summary);
      }
      if (alertsResponse.data?.alerts) {
        setAlerts(alertsResponse.data.alerts);
      }
      if (logStatsResponse.data?.log_stats) {
        setLogStats(logStatsResponse.data.log_stats);
      }
      if (errorStatsResponse.data?.error_stats) {
        setErrorStats(errorStatsResponse.data.error_stats);
      }
    } catch (err) {
      console.error('Error fetching monitoring data:', err);
      setError('Failed to load monitoring data: ' + (err.message || 'Unknown error'));
    } finally {
      setLoading(false);
    }
  };

  const fetchMetricData = async () => {
    try {
      const response = await axios.get('/api/metrics', { 
        params: { token, metric_name: selectedMetric, limit: 100 } 
      });
      if (response.data.metrics) {
        setMetricData(response.data.metrics);
      }
    } catch (err) {
      console.error('Error fetching metric data:', err);
    }
  };

  const getStatusIcon = (status) => {
    switch (status) {
      case 'healthy': return <FiCheckCircle className="w-8 h-8 text-green-400" />;
      case 'warning': return <FiAlertCircle className="w-8 h-8 text-yellow-400" />;
      case 'critical': return <FiXCircle className="w-8 h-8 text-red-400" />;
      default: return <FiAlertCircle className="w-8 h-8 text-gray-400" />;
    }
  };

  if (loading) {
    return (
      <PageLayout>
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8 flex items-center justify-center">
        <div className="text-center">
            <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-cyan-400 mx-auto mb-4"></div>
            <div className="text-cyan-400 text-xl font-semibold">Loading Monitoring Dashboard...</div>
          </div>
        </div>
      </PageLayout>
    );
  }

  return (
    <PageLayout>
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        {/* Header */}
        <div className="mb-8">
          <h1 className="text-4xl md:text-5xl font-black mb-2 bg-gradient-to-r from-cyan-400 to-blue-400 bg-clip-text text-transparent flex items-center gap-3">
            <FiActivity className="w-10 h-10 text-cyan-400" />
            Monitoring Dashboard
          </h1>
          <p className="text-gray-400">
            Real-time system health, metrics, and alerts monitoring
          </p>
        </div>

        {/* Error */}
        {error && (
          <div className="mb-8 bg-red-500/20 border border-red-500/30 rounded-xl p-4 flex items-center gap-3">
            <FiAlertCircle className="w-5 h-5 text-red-400" />
            <p className="text-sm text-red-400">{error}</p>
          </div>
        )}

        {/* Health Status */}
        {healthStatus && (
          <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl mb-8">
            <div className="flex items-center justify-between mb-6">
              <h2 className="text-2xl font-bold text-white">System Health</h2>
              <button
                onClick={fetchData}
                className="p-2 bg-cyan-500/20 hover:bg-cyan-500/30 rounded-lg transition-colors"
              >
                <FiRefreshCw className="w-5 h-5 text-cyan-400" />
              </button>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
              <div className="bg-[#1a1f3a] rounded-xl p-6 border border-cyan-500/10">
            <div className="flex items-center justify-between mb-4">
                  <h3 className="text-lg font-semibold text-white">Overall Status</h3>
                  {getStatusIcon(healthStatus.overall_status || 'unknown')}
                </div>
                <p className="text-2xl font-bold text-white capitalize">
                  {healthStatus.overall_status || 'Unknown'}
                </p>
              </div>
              <div className="bg-[#1a1f3a] rounded-xl p-6 border border-cyan-500/10">
                <div className="flex items-center justify-between mb-4">
                  <h3 className="text-lg font-semibold text-white flex items-center gap-2">
                    <FiServer className="w-5 h-5" />
                    Services
                  </h3>
                </div>
                <p className="text-2xl font-bold text-white">
                  {healthStatus.services_healthy || 0} / {healthStatus.services_total || 0}
                </p>
              </div>
              <div className="bg-[#1a1f3a] rounded-xl p-6 border border-cyan-500/10">
                <div className="flex items-center justify-between mb-4">
                  <h3 className="text-lg font-semibold text-white flex items-center gap-2">
                    <FiClock className="w-5 h-5" />
                    Uptime
                  </h3>
                </div>
                <p className="text-2xl font-bold text-white">
                  {healthStatus.uptime ? `${Math.round(healthStatus.uptime / 3600)}h` : 'N/A'}
                </p>
              </div>
            </div>
          </div>
        )}

        {/* Metrics Summary */}
        {metrics && Object.keys(metrics).length > 0 && (
          <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl mb-8">
            <h2 className="text-2xl font-bold text-white mb-6 flex items-center gap-2">
              <FiBarChart2 className="w-6 h-6" />
              Metrics Summary
            </h2>
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              {Object.entries(metrics).map(([key, value]) => {
                const displayName = key.replace(/\./g, ' ').replace(/_/g, ' ').toUpperCase();
                const displayValue = typeof value === 'object' && value.latest !== undefined 
                  ? value.latest.toFixed(value.unit === '%' ? 1 : 0)
                  : (typeof value === 'number' ? value.toFixed(2) : value);
                const unit = typeof value === 'object' && value.unit ? value.unit : '';
                
                let icon = null;
                let colorClass = 'text-cyan-400';
                if (key.includes('cpu')) {
                  icon = <FiCpu className="w-5 h-5" />;
                  colorClass = 'text-blue-400';
                } else if (key.includes('memory')) {
                  icon = <FiDatabase className="w-5 h-5" />;
                  colorClass = 'text-purple-400';
                } else if (key.includes('disk')) {
                  icon = <FiHardDrive className="w-5 h-5" />;
                  colorClass = 'text-yellow-400';
                }
                
                return (
                  <div key={key} className="bg-[#1a1f3a] rounded-xl p-4 border border-cyan-500/10">
                    <div className="flex items-center justify-between mb-2">
                      <p className="text-sm text-gray-400">{displayName}</p>
                      {icon && <span className={colorClass}>{icon}</span>}
                    </div>
                    <p className={`text-2xl font-bold ${colorClass}`}>
                      {displayValue}{unit && ` ${unit}`}
                    </p>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* Alerts */}
        <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl mb-8">
          <h2 className="text-2xl font-bold text-white mb-6 flex items-center gap-2">
            <FiAlertCircle className="w-6 h-6" />
            Active Alerts ({alerts.length})
          </h2>
          {alerts.length > 0 ? (
            <div className="space-y-3">
              {alerts.map((alert, index) => (
                <div key={index} className="bg-[#1a1f3a] rounded-lg p-4 border border-cyan-500/10">
                  <div className="flex items-start justify-between">
                    <div className="flex items-start space-x-3">
                      {alert.severity === 'critical' ? (
                        <FiXCircle className="w-6 h-6 text-red-400 mt-0.5" />
                      ) : alert.severity === 'warning' ? (
                        <FiAlertCircle className="w-6 h-6 text-yellow-400 mt-0.5" />
                      ) : (
                        <FiCheckCircle className="w-6 h-6 text-blue-400 mt-0.5" />
                      )}
                      <div className="flex-1">
                        <h4 className="font-semibold text-white mb-1">{alert.message || alert.title}</h4>
                        <p className="text-sm text-gray-400">{alert.description || alert.details}</p>
                        {alert.timestamp && (
                          <p className="text-xs text-gray-500 mt-1">
                            {new Date(alert.timestamp).toLocaleString()}
                          </p>
                        )}
                  </div>
                  </div>
                    <span className={`px-2 py-1 rounded text-xs font-medium ${
                      alert.severity === 'critical' ? 'bg-red-500/20 text-red-400' :
                      alert.severity === 'warning' ? 'bg-yellow-500/20 text-yellow-400' :
                      'bg-blue-500/20 text-blue-400'
                    }`}>
                      {alert.severity?.toUpperCase()}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="text-center py-8">
              <FiCheckCircle className="w-16 h-16 mx-auto mb-4 text-green-400" />
              <p className="text-gray-400">No active alerts. System is healthy!</p>
            </div>
          )}
        </div>

        {/* Log Statistics */}
        {logStats && Object.keys(logStats).length > 0 && (
          <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl mb-8">
            <h2 className="text-2xl font-bold text-white mb-6 flex items-center gap-2">
              <FiDatabase className="w-6 h-6" />
              Log Statistics
            </h2>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              {Object.entries(logStats).map(([key, value]) => {
                const isObject = typeof value === 'object' && value !== null;
                const displayValue = isObject && value.size_mb !== undefined
                  ? `${value.size_mb.toFixed(2)} MB`
                  : (isObject ? JSON.stringify(value) : value);
                
                return (
                  <div key={key} className="bg-[#1a1f3a] rounded-xl p-4 border border-cyan-500/10">
                    <p className="text-sm text-gray-400 mb-2">{key.replace(/_/g, ' ').toUpperCase()}</p>
                    <p className="text-2xl font-bold text-cyan-400">{displayValue}</p>
                  </div>
                );
              })}
            </div>
              </div>
        )}

        {/* Error Statistics */}
        {errorStats && Object.keys(errorStats).length > 0 && (
          <div className="bg-[#0f1429]/50 border border-red-500/20 rounded-2xl p-8 backdrop-blur-xl">
            <h2 className="text-2xl font-bold text-white mb-6 flex items-center gap-2">
              <FiXCircle className="w-6 h-6 text-red-400" />
              Error Statistics
            </h2>
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
              {Object.entries(errorStats).map(([key, value]) => (
                <div key={key} className="bg-[#1a1f3a] rounded-xl p-4 border border-red-500/10">
                  <p className="text-sm text-gray-400 mb-2">{key.replace(/_/g, ' ').toUpperCase()}</p>
                  <p className="text-2xl font-bold text-red-400">{value}</p>
                      </div>
                    ))}
                  </div>
                </div>
            )}
      </div>
    </PageLayout>
  );
};

export default MonitoringDashboard;
