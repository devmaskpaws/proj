import React, { useState, useEffect } from 'react';
import { PageLayout } from '../components/layout';
import Modal from '../components/Modal';
import { 
  FiActivity, 
  FiPlay, 
  FiSquare, 
  FiLink, 
  FiPlus, 
  FiTrash2,
  FiFile,
  FiEdit3,
  FiMove,
  FiAlertCircle,
  FiCheckCircle,
  FiXCircle,
  FiClock,
  FiRefreshCw,
  FiInfo
} from 'react-icons/fi';
import { useTheme } from '../contexts/ThemeContext';
import axios from 'axios';

const RealTimeScanner = () => {
  const [status, setStatus] = useState(null);
  const [recentChanges, setRecentChanges] = useState([]);
  const [webhooks, setWebhooks] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [environment, setEnvironment] = useState(null);
  const [pathType, setPathType] = useState('host'); // 'host' or 'container'
  const [showWebhookModal, setShowWebhookModal] = useState(false);
  const [webhookForm, setWebhookForm] = useState({
    url: '',
    secret: '',
    events: ['file_changed', 'scan_completed'],
    timeout: 30,
    retry_count: 3,
    enabled: true
  });
  const [monitoringPaths, setMonitoringPaths] = useState(['']);
  const { isDark } = useTheme();
  const token = localStorage.getItem('token');

  useEffect(() => {
    fetchEnvironment();
    fetchData();
    const interval = setInterval(fetchData, 5000);
    return () => clearInterval(interval);
  }, []);

  const fetchEnvironment = async () => {
    try {
      const response = await axios.get('/api/realtime/environment', { params: { token } });
      if (response.data?.environment) {
        setEnvironment(response.data.environment);
        // Auto-select path type based on environment
        setPathType(response.data.environment.is_docker ? 'host' : 'host');
      }
    } catch (err) {
      console.error('Error fetching environment:', err);
    }
  };

  const fetchData = async () => {
    try {
      const [statusResponse, changesResponse, webhooksResponse] = await Promise.all([
        axios.get('/api/realtime/status', { params: { token } }).catch(() => ({ data: {} })),
        axios.get('/api/realtime/changes', { params: { token, limit: 50 } }).catch(() => ({ data: {} })),
        axios.get('/api/webhooks', { params: { token } }).catch(() => ({ data: {} }))
      ]);

      if (statusResponse.data.status) {
        setStatus(statusResponse.data.status);
      }
      if (changesResponse.data.changes) {
        setRecentChanges(changesResponse.data.changes);
      }
      if (webhooksResponse.data.webhooks) {
        setWebhooks(webhooksResponse.data.webhooks);
      }
    } catch (err) {
      console.error('Error fetching real-time data:', err);
      setError('Failed to load real-time scanner data');
    } finally {
      setLoading(false);
    }
  };

  const startMonitoring = async () => {
    try {
      setError(null);
      const validPaths = monitoringPaths.filter(path => path && path.trim());
      if (validPaths.length === 0) {
        setError('Please provide at least one monitoring path');
        return;
      }

      // Add timeout to prevent hanging
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 10000); // 10 second timeout

      try {
        const response = await axios.post('/api/realtime/start', validPaths, { 
          params: { token },
          signal: controller.signal,
          timeout: 10000
        });
        clearTimeout(timeoutId);

        console.log('Start monitoring response:', response.data);
        
      if (response.data.success) {
        setError(null);
          // Show resolved paths if available
          if (response.data.resolved_paths) {
            const mapping = Object.entries(response.data.resolved_paths)
              .map(([original, resolved]) => `${original} → ${resolved}`)
              .join('\n');
            console.log('Path resolution:', mapping);
          }
          // Show warnings if any
          if (response.data.warnings && response.data.warnings.length > 0) {
            setError(`Started with warnings: ${response.data.warnings.join('; ')}`);
            setTimeout(() => setError(null), 5000);
          }
        await fetchData();
      } else {
          const errorMsg = response.data.error || 'Failed to start monitoring';
          console.error('Start monitoring failed:', errorMsg);
          console.error('Response errors:', response.data.errors);
          setError(errorMsg);
          if (response.data.errors && response.data.errors.length > 0) {
            console.error('Path errors:', response.data.errors);
          }
        }
      } catch (err) {
        clearTimeout(timeoutId);
        if (err.name === 'AbortError' || err.code === 'ECONNABORTED') {
          setError('Request timeout - path resolution took too long. Check if the path is accessible.');
        } else {
          throw err;
        }
      }
    } catch (err) {
      console.error('Error starting monitoring:', err);
      let errorMessage = 'Failed to start monitoring';
      
      if (err.response?.data?.error) {
        errorMessage = err.response.data.error;
        // Format multi-line error messages
        if (typeof errorMessage === 'string' && errorMessage.includes('\n')) {
          errorMessage = errorMessage.split('\n').map((line, i) => (
            <span key={i}>{line}{i < errorMessage.split('\n').length - 1 ? <br /> : null}</span>
          ));
        }
      } else if (err.message) {
        errorMessage = err.message;
      }
      
      setError(errorMessage);
    }
  };

  const stopMonitoring = async () => {
    try {
      const response = await axios.post('/api/realtime/stop', {}, { params: { token } });
      if (response.data.success) {
        setError(null);
        await fetchData();
      } else {
        setError(response.data.error || 'Failed to stop monitoring');
      }
    } catch (err) {
      console.error('Error stopping monitoring:', err);
      setError(err.response?.data?.error || 'Failed to stop monitoring');
    }
  };

  const createWebhook = async (e) => {
    e.preventDefault();
    try {
      const response = await axios.post('/api/webhooks', webhookForm, { params: { token } });
      if (response.data.success) {
        setShowWebhookModal(false);
        setWebhookForm({
          url: '',
          secret: '',
          events: ['file_changed', 'scan_completed'],
          timeout: 30,
          retry_count: 3,
          enabled: true
        });
        await fetchData();
      } else {
        setError(response.data.error || 'Failed to create webhook');
      }
    } catch (err) {
      console.error('Error creating webhook:', err);
      setError(err.response?.data?.error || 'Failed to create webhook');
    }
  };

  const deleteWebhook = async (webhookId) => {
    if (!window.confirm('Are you sure you want to delete this webhook?')) {
      return;
    }

    try {
      const response = await axios.delete(`/api/webhooks/${webhookId}`, { params: { token } });
      if (response.data.success) {
        await fetchData();
      } else {
        setError(response.data.error || 'Failed to delete webhook');
      }
    } catch (err) {
      console.error('Error deleting webhook:', err);
      setError(err.response?.data?.error || 'Failed to delete webhook');
    }
  };

  const testWebhook = async (webhookId) => {
    try {
      const response = await axios.post(`/api/webhooks/${webhookId}/test`, {}, { params: { token } });
      if (response.data.success) {
        alert('Test webhook sent successfully!');
      } else {
        setError(response.data.error || 'Failed to test webhook');
      }
    } catch (err) {
      console.error('Error testing webhook:', err);
      setError(err.response?.data?.error || 'Failed to test webhook');
    }
  };

  const addMonitoringPath = () => {
    setMonitoringPaths([...monitoringPaths, '']);
  };

  const removeMonitoringPath = (index) => {
    setMonitoringPaths(monitoringPaths.filter((_, i) => i !== index));
  };

  const updateMonitoringPath = (index, value) => {
    const newPaths = [...monitoringPaths];
    newPaths[index] = value;
    setMonitoringPaths(newPaths);
  };

  const getEventIcon = (eventType) => {
    switch (eventType) {
      case 'created': return <FiFile className="w-5 h-5 text-green-400" />;
      case 'modified': return <FiEdit3 className="w-5 h-5 text-blue-400" />;
      case 'moved': return <FiMove className="w-5 h-5 text-yellow-400" />;
      case 'deleted': return <FiTrash2 className="w-5 h-5 text-red-400" />;
      default: return <FiFile className="w-5 h-5 text-gray-400" />;
    }
  };

  const formatTimestamp = (timestamp) => {
    return new Date(timestamp).toLocaleString();
  };

  if (loading) {
    return (
      <PageLayout>
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8 flex items-center justify-center">
        <div className="text-center">
            <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-cyan-400 mx-auto mb-4"></div>
            <div className="text-cyan-400 text-xl font-semibold">Loading Real-time Scanner...</div>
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
            Real-time Scanner
          </h1>
          <p className="text-gray-400">
            Monitor files and get instant security scans. <strong className="text-yellow-400">Note:</strong> Paths must be inside Docker container (e.g., /app/projects/your-project)
          </p>
        </div>

        {/* Info Alert */}
        {environment && (
          <div className={`mb-8 border rounded-xl p-4 backdrop-blur-xl ${
            environment.is_saas
              ? 'bg-purple-500/20 border-purple-500/30'
              : environment.is_docker 
                ? 'bg-blue-500/20 border-blue-500/30' 
                : 'bg-green-500/20 border-green-500/30'
          }`}>
            <div className="flex items-start gap-3">
              <FiInfo className={`w-5 h-5 mt-0.5 flex-shrink-0 ${
                environment.is_saas 
                  ? 'text-purple-400' 
                  : environment.is_docker 
                    ? 'text-blue-400' 
                    : 'text-green-400'
              }`} />
              <div className="flex-1">
                <h3 className={`font-semibold mb-1 ${
                  environment.is_saas
                    ? 'text-purple-300'
                    : environment.is_docker 
                      ? 'text-blue-300' 
                      : 'text-green-300'
                }`}>
                  {environment.is_saas 
                    ? 'SaaS Deployment Mode' 
                    : environment.is_docker 
                      ? 'Self-Hosted: Running in Docker Container' 
                      : 'Self-Hosted: Running on Host System'}
                </h3>
                <p className="text-sm text-gray-300 mb-2">
                  {environment.is_saas 
                    ? 'Real-time file monitoring is not available in SaaS mode. Use Git integrations or file uploads instead.'
                    : environment.is_docker 
                      ? 'For self-hosted deployments: Specify host paths and they will be resolved. Mount directories in docker-compose.yml for better performance, or use the instructions shown when adding paths.'
                      : 'Specify paths directly on your host system. They will be used as-is.'}
                </p>
                {environment.is_docker && environment.docker_socket_available && !environment.is_saas && (
                  <p className="text-xs text-cyan-400 mt-2">
                    🔧 Docker socket detected - advanced mounting features available
                  </p>
                )}
                {environment.is_docker && environment.projects_writable && !environment.is_saas && (
                  <p className="text-xs text-gray-400 mt-2">
                    ✅ Projects directory is writable - automatic symlink creation enabled
                  </p>
                )}
            </div>
            </div>
          </div>
        )}
        
        {/* Hide real-time scanner in SaaS mode */}
        {environment?.is_saas && (
          <div className="mb-8 bg-yellow-500/20 border border-yellow-500/30 rounded-xl p-6 text-center">
            <h3 className="text-xl font-bold text-yellow-300 mb-2">Real-time Scanner Unavailable</h3>
            <p className="text-gray-300 mb-4">
              Real-time file monitoring is designed for self-hosted deployments. In SaaS mode, use:
            </p>
            <div className="flex flex-wrap justify-center gap-4">
              <div className="bg-[#1a1f3a] rounded-lg p-4 border border-cyan-500/20">
                <h4 className="font-semibold text-white mb-1">📁 File Upload</h4>
                <p className="text-sm text-gray-400">Upload files or archives directly</p>
              </div>
              <div className="bg-[#1a1f3a] rounded-lg p-4 border border-cyan-500/20">
                <h4 className="font-semibold text-white mb-1">🔗 Git Integration</h4>
                <p className="text-sm text-gray-400">Connect GitHub/GitLab repositories</p>
              </div>
              <div className="bg-[#1a1f3a] rounded-lg p-4 border border-cyan-500/20">
                <h4 className="font-semibold text-white mb-1">🔔 Webhooks</h4>
                <p className="text-sm text-gray-400">Set up CI/CD integrations</p>
          </div>
        </div>
      </div>
        )}

        {/* Error Message */}
        {error && (
          <div className="mb-8 bg-red-500/20 border border-red-500/30 rounded-xl p-4">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-start gap-3 flex-1">
                <FiAlertCircle className="w-5 h-5 text-red-400 mt-0.5 flex-shrink-0" />
                <div className="flex-1">
                  <p className="text-red-400 font-semibold mb-1">Error</p>
                  <div className="text-red-300 text-sm whitespace-pre-wrap font-mono">
                    {typeof error === 'string' ? error : String(error)}
                  </div>
                </div>
              </div>
            <button
              onClick={() => setError(null)}
                className="text-red-400 hover:text-red-300 transition flex-shrink-0"
            >
                <FiXCircle className="w-5 h-5" />
            </button>
            </div>
          </div>
        )}

        {/* Status Card */}
        {status && (
          <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl mb-8">
            <h2 className="text-2xl font-bold text-white mb-6">
              Scanner Status
            </h2>
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
              <div className="text-center bg-[#1a1f3a] rounded-xl p-4 border border-cyan-500/10">
                {status.running ? (
                  <FiActivity className="w-8 h-8 mx-auto mb-2 text-green-400 animate-pulse" />
                ) : (
                  <FiSquare className="w-8 h-8 mx-auto mb-2 text-gray-400" />
                )}
                <p className="text-sm text-gray-400 mb-1">Status</p>
                <p className="font-semibold text-white">
                  {status.running ? 'Running' : 'Stopped'}
                </p>
              </div>
              <div className="text-center bg-[#1a1f3a] rounded-xl p-4 border border-cyan-500/10">
                <FiFile className="w-8 h-8 mx-auto mb-2 text-cyan-400" />
                <p className="text-sm text-gray-400 mb-1">Watched Paths</p>
                <p className="font-semibold text-white">{status.watched_paths?.length || 0}</p>
              </div>
              <div className="text-center bg-[#1a1f3a] rounded-xl p-4 border border-cyan-500/10">
                <FiClock className="w-8 h-8 mx-auto mb-2 text-yellow-400" />
                <p className="text-sm text-gray-400 mb-1">Pending Changes</p>
                <p className="font-semibold text-white">{status.pending_changes || 0}</p>
              </div>
              <div className="text-center bg-[#1a1f3a] rounded-xl p-4 border border-cyan-500/10">
                <FiLink className="w-8 h-8 mx-auto mb-2 text-blue-400" />
                <p className="text-sm text-gray-400 mb-1">Webhooks</p>
                <p className="font-semibold text-white">{status.webhooks || 0}</p>
              </div>
            </div>
          </div>
        )}

        {/* Control Panel - Hide in SaaS mode */}
        {!environment?.is_saas && (
        <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl mb-8">
          <h2 className="text-2xl font-bold text-white mb-6">
            Control Panel
          </h2>
          
          <div className="space-y-6">
            {/* Monitoring Paths */}
            <div>
              <label className="block text-sm font-medium text-gray-300 mb-2">
                Monitoring Paths
              </label>
              <div className="mb-3 flex items-center gap-4">
                <div className="flex items-center gap-2">
                  <input
                    type="radio"
                    id="path-host"
                    name="pathType"
                    checked={pathType === 'host'}
                    onChange={() => setPathType('host')}
                    className="text-cyan-500 focus:ring-cyan-500"
                  />
                  <label htmlFor="path-host" className="text-sm text-gray-300 cursor-pointer">
                    Host Path {environment?.is_docker && '(auto-resolved)'}
                  </label>
                </div>
                {environment?.is_docker && (
                  <div className="flex items-center gap-2">
                    <input
                      type="radio"
                      id="path-container"
                      name="pathType"
                      checked={pathType === 'container'}
                      onChange={() => setPathType('container')}
                      className="text-cyan-500 focus:ring-cyan-500"
                    />
                    <label htmlFor="path-container" className="text-sm text-gray-300 cursor-pointer">
                      Container Path
                    </label>
                  </div>
                )}
              </div>
              <p className="text-xs text-gray-500 mb-3">
                {pathType === 'host' 
                  ? environment?.is_docker
                    ? '💡 Enter host system paths (e.g., /Users/username/myproject or /home/user/project). System will resolve them automatically.'
                    : '💡 Enter paths on your host system directly (e.g., /Users/username/myproject or /home/user/project).'
                  : '💡 Enter container paths (e.g., /app/projects/myproject). Make sure the directory is mounted in docker-compose.yml.'}
              </p>
              <div className="space-y-2">
                {monitoringPaths.map((path, index) => (
                  <div key={index} className="flex items-center space-x-2">
                    <input
                      type="text"
                      value={path}
                      onChange={(e) => updateMonitoringPath(index, e.target.value)}
                      placeholder={
                        pathType === 'host'
                          ? environment?.is_docker
                            ? "/Users/username/myproject (host path, auto-resolved)"
                            : "/Users/username/myproject (host path)"
                          : "/app/projects/myproject (container path)"
                      }
                      className="flex-1 px-3 py-2 bg-[#1a1f3a] border border-cyan-500/20 rounded-lg text-white placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-cyan-500"
                    />
                    {monitoringPaths.length > 1 && (
                      <button
                        onClick={() => removeMonitoringPath(index)}
                        className="px-3 py-2 bg-red-500/20 hover:bg-red-500/30 text-red-400 rounded-lg transition-colors"
                      >
                        <FiXCircle className="w-5 h-5" />
                      </button>
                    )}
                  </div>
                ))}
                <button
                  onClick={addMonitoringPath}
                  className="inline-flex items-center gap-2 px-4 py-2 bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-400 rounded-lg transition-colors"
                >
                  <FiPlus className="w-4 h-4" />
                  Add Path
                </button>
              </div>
            </div>

            {/* Control Buttons */}
            <div className="flex flex-wrap gap-4">
              <button
                onClick={startMonitoring}
                disabled={status?.running}
                className="inline-flex items-center gap-2 px-6 py-3 bg-green-500 hover:bg-green-400 disabled:bg-gray-600 disabled:cursor-not-allowed text-white font-semibold rounded-lg shadow-lg transition-colors"
              >
                <FiPlay className="w-5 h-5" />
                Start Monitoring
              </button>
              <button
                onClick={stopMonitoring}
                disabled={!status?.running}
                className="inline-flex items-center gap-2 px-6 py-3 bg-red-500 hover:bg-red-400 disabled:bg-gray-600 disabled:cursor-not-allowed text-white font-semibold rounded-lg shadow-lg transition-colors"
              >
                <FiSquare className="w-5 h-5" />
                Stop Monitoring
              </button>
              <button
                onClick={() => setShowWebhookModal(true)}
                className="inline-flex items-center gap-2 px-6 py-3 bg-cyan-500 hover:bg-cyan-400 text-white font-semibold rounded-lg shadow-lg transition-colors"
              >
                <FiPlus className="w-5 h-5" />
                Add Webhook
              </button>
            </div>
          </div>
        </div>
        )}

        {/* Recent Changes - Hide in SaaS mode */}
        {!environment?.is_saas && (
        <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl mb-8">
          <h2 className="text-2xl font-bold text-white mb-6">
            Recent File Changes ({recentChanges.length})
          </h2>
          
          {recentChanges.length > 0 ? (
            <div className="space-y-3 max-h-96 overflow-y-auto">
              {recentChanges.map((change, index) => (
                <div key={index} className="flex items-center justify-between p-3 bg-[#1a1f3a] rounded-lg border border-cyan-500/10">
                  <div className="flex items-center space-x-3">
                    {getEventIcon(change.event_type)}
                    <div>
                      <p className="font-medium text-white">{change.file_path}</p>
                      <p className="text-sm text-gray-400">
                        {change.event_type} • {formatTimestamp(change.timestamp)}
                      </p>
                    </div>
                  </div>
                  {change.file_size !== null && change.file_size !== undefined && (
                    <span className="text-sm text-gray-400">
                      {change.file_size < 1024 
                        ? `${change.file_size} bytes` 
                        : `${(change.file_size / 1024).toFixed(2)} KB`}
                    </span>
                  )}
                </div>
              ))}
            </div>
          ) : (
            <div className="text-center py-8">
              <FiFile className="w-16 h-16 mx-auto mb-4 text-gray-400" />
              <p className="text-gray-400">No recent file changes detected.</p>
            </div>
          )}
        </div>
        )}

        {/* Webhooks - Always show, useful for both modes */}
        <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl">
          <h2 className="text-2xl font-bold text-white mb-6 flex items-center gap-2">
            <FiLink className="w-6 h-6" />
            Webhooks ({webhooks.length})
          </h2>
          
          {webhooks.length > 0 ? (
            <div className="space-y-4">
              {webhooks.map((webhook, index) => (
                <div key={index} className="p-4 bg-[#1a1f3a] rounded-lg border border-cyan-500/10">
                  <div className="flex items-center justify-between mb-2">
                    <h3 className="font-semibold text-white">{webhook.url}</h3>
                    <div className="flex space-x-2">
                      <button
                        onClick={() => testWebhook(webhook.id)}
                        className="px-3 py-1 bg-blue-500/20 hover:bg-blue-500/30 text-blue-400 text-sm rounded-lg transition-colors"
                      >
                        Test
                      </button>
                      <button
                        onClick={() => deleteWebhook(webhook.id)}
                        className="px-3 py-1 bg-red-500/20 hover:bg-red-500/30 text-red-400 text-sm rounded-lg transition-colors"
                      >
                        <FiTrash2 className="w-4 h-4" />
                      </button>
                    </div>
                  </div>
                  <div className="text-sm text-gray-400">
                    <p><span className="font-medium">Events:</span> {webhook.events?.join(', ')}</p>
                    <p><span className="font-medium">Timeout:</span> {webhook.timeout}s</p>
                    <p><span className="font-medium">Retry Count:</span> {webhook.retry_count}</p>
                    <p className="flex items-center gap-2">
                      <span className="font-medium">Status:</span>
                      {webhook.enabled ? (
                        <span className="flex items-center gap-1 text-green-400">
                          <FiCheckCircle className="w-4 h-4" />
                          Enabled
                        </span>
                      ) : (
                        <span className="flex items-center gap-1 text-red-400">
                          <FiXCircle className="w-4 h-4" />
                          Disabled
                      </span>
                      )}
                    </p>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="text-center py-8">
              <FiLink className="w-16 h-16 mx-auto mb-4 text-gray-400" />
              <p className="text-gray-400 mb-4">No webhooks configured.</p>
              <button
                onClick={() => setShowWebhookModal(true)}
                className="inline-flex items-center gap-2 px-4 py-2 bg-cyan-500 rounded-lg font-semibold text-white hover:bg-cyan-400 transition-colors"
              >
                <FiPlus className="w-5 h-5" />
                Add Your First Webhook
              </button>
            </div>
          )}
        </div>

        {/* Webhook Modal */}
        <Modal
          isOpen={showWebhookModal}
          onClose={() => setShowWebhookModal(false)}
          title="Create Webhook"
          size="md"
        >
          <form onSubmit={createWebhook} className="space-y-4">
            <div>
              <label className="block text-sm font-medium text-gray-300 mb-2">
                Webhook URL
              </label>
              <input
                type="url"
                value={webhookForm.url}
                onChange={(e) => setWebhookForm({...webhookForm, url: e.target.value})}
                placeholder="https://your-server.com/webhook"
                className="w-full px-3 py-2 bg-[#1a1f3a] border border-cyan-500/20 rounded-lg text-white placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-cyan-500"
                required
              />
            </div>
            
            <div>
              <label className="block text-sm font-medium text-gray-300 mb-2">
                Secret (optional)
              </label>
              <input
                type="text"
                value={webhookForm.secret}
                onChange={(e) => setWebhookForm({...webhookForm, secret: e.target.value})}
                placeholder="Your webhook secret for signature verification"
                className="w-full px-3 py-2 bg-[#1a1f3a] border border-cyan-500/20 rounded-lg text-white placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-cyan-500"
              />
            </div>
            
            <div>
              <label className="block text-sm font-medium text-gray-300 mb-2">
                Events to Subscribe
              </label>
              <div className="space-y-2">
                {['file_changed', 'scan_started', 'scan_completed', 'vulnerability_found'].map(event => (
                  <label key={event} className="flex items-center text-gray-300">
                    <input
                      type="checkbox"
                      checked={webhookForm.events.includes(event)}
                      onChange={(e) => {
                        if (e.target.checked) {
                          setWebhookForm({...webhookForm, events: [...webhookForm.events, event]});
                        } else {
                          setWebhookForm({...webhookForm, events: webhookForm.events.filter(ev => ev !== event)});
                        }
                      }}
                      className="mr-2"
                    />
                    <span className="text-sm">{event}</span>
                  </label>
                ))}
              </div>
            </div>
            
            <div className="grid grid-cols-2 gap-4">
              <div>
                <label className="block text-sm font-medium text-gray-300 mb-2">
                  Timeout (seconds)
                </label>
                <input
                  type="number"
                  value={webhookForm.timeout}
                  onChange={(e) => setWebhookForm({...webhookForm, timeout: parseInt(e.target.value)})}
                  min="1"
                  max="300"
                  className="w-full px-3 py-2 bg-[#1a1f3a] border border-cyan-500/20 rounded-lg text-white focus:outline-none focus:ring-2 focus:ring-cyan-500"
                />
              </div>
              <div>
                <label className="block text-sm font-medium text-gray-300 mb-2">
                  Retry Count
                </label>
                <input
                  type="number"
                  value={webhookForm.retry_count}
                  onChange={(e) => setWebhookForm({...webhookForm, retry_count: parseInt(e.target.value)})}
                  min="0"
                  max="10"
                  className="w-full px-3 py-2 bg-[#1a1f3a] border border-cyan-500/20 rounded-lg text-white focus:outline-none focus:ring-2 focus:ring-cyan-500"
                />
              </div>
            </div>
            
            <div className="flex justify-end space-x-3 pt-4">
              <button
                type="button"
                onClick={() => setShowWebhookModal(false)}
                className="px-4 py-2 bg-gray-600 hover:bg-gray-500 text-white font-semibold rounded-lg transition-colors"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="px-4 py-2 bg-cyan-500 hover:bg-cyan-400 text-white font-semibold rounded-lg transition-colors"
              >
                Create Webhook
              </button>
            </div>
          </form>
        </Modal>
      </div>
    </PageLayout>
  );
};

export default RealTimeScanner;
