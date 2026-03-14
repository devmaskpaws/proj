import React, { useState, useEffect } from 'react';
import { PageLayout } from '../components/layout';
import { 
  FiZap, 
  FiSettings, 
  FiHardDrive, 
  FiCheckCircle, 
  FiAlertCircle,
  FiDatabase,
  FiRefreshCw,
  FiCpu,
  FiActivity
} from 'react-icons/fi';
import { useTheme } from '../contexts/ThemeContext';

const PerformanceSettings = () => {
  const { isDark } = useTheme();
  const [config, setConfig] = useState({
    jobs: 4,
    ai_batch_size: 5
  });
  const [cacheStats, setCacheStats] = useState(null);
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState({ type: '', text: '' });

  useEffect(() => {
    fetchConfig();
    fetchCacheStats();
  }, []);

  const fetchConfig = async () => {
    try {
      const token = localStorage.getItem('token');
      const response = await fetch(`/api/performance/config?token=${token}`);
      if (response.ok) {
        const data = await response.json();
        setConfig({
          jobs: data.default_jobs || 4,
          ai_batch_size: data.default_ai_batch_size || 5
        });
      }
    } catch (error) {
      console.error('Failed to fetch config:', error);
    }
  };

  const fetchCacheStats = async () => {
    try {
      const token = localStorage.getItem('token');
      const response = await fetch(`/api/performance/cache/stats?token=${token}`);
      if (response.ok) {
        const data = await response.json();
        setCacheStats(data.cache_stats);
      }
    } catch (error) {
      console.error('Failed to fetch cache stats:', error);
    }
  };

  const updateConfig = async () => {
    setLoading(true);
    setMessage({ type: '', text: '' });
    
    try {
      const token = localStorage.getItem('token');
      const response = await fetch('/api/performance/config', {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${token}`
        },
        body: JSON.stringify(config)
      });
      
      if (response.ok) {
        setMessage({ type: 'success', text: 'Configuration updated successfully!' });
        setTimeout(() => setMessage({ type: '', text: '' }), 3000);
      } else {
        setMessage({ type: 'error', text: 'Failed to update configuration' });
      }
    } catch (error) {
      console.error('Failed to update config:', error);
      setMessage({ type: 'error', text: 'Failed to update configuration' });
    } finally {
      setLoading(false);
    }
  };

  const clearCache = async () => {
    setLoading(true);
    setMessage({ type: '', text: '' });
    
    try {
      const token = localStorage.getItem('token');
      const response = await fetch('/api/performance/cache/clear', {
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${token}`
        }
      });
      
      if (response.ok) {
        setMessage({ type: 'success', text: 'Cache cleared successfully!' });
        fetchCacheStats();
        setTimeout(() => setMessage({ type: '', text: '' }), 3000);
      } else {
        setMessage({ type: 'error', text: 'Failed to clear cache' });
      }
    } catch (error) {
      console.error('Failed to clear cache:', error);
      setMessage({ type: 'error', text: 'Failed to clear cache' });
    } finally {
      setLoading(false);
    }
  };

  const formatBytes = (bytes) => {
    if (!bytes || bytes === 0) return '0 Bytes';
    const k = 1024;
    const sizes = ['Bytes', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  };

  return (
    <PageLayout>
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
      {/* Header */}
        <div className="mb-8">
          <h1 className="text-4xl md:text-5xl font-black mb-2 bg-gradient-to-r from-cyan-400 to-blue-400 bg-clip-text text-transparent flex items-center gap-3">
            <FiZap className="w-10 h-10 text-cyan-400" />
            Performance Settings
              </h1>
          <p className="text-gray-400">
                Configure scan performance and cache settings
              </p>
      </div>

        {/* Message */}
        {message.text && (
          <div className={`mb-6 rounded-xl p-4 flex items-center gap-3 ${
            message.type === 'success'
              ? 'bg-green-500/20 border border-green-500/30' 
              : 'bg-red-500/20 border border-red-500/30'
          }`}>
            {message.type === 'success' ? (
              <FiCheckCircle className="w-5 h-5 text-green-400" />
            ) : (
              <FiAlertCircle className="w-5 h-5 text-red-400" />
            )}
                <p className={`text-sm ${
              message.type === 'success' ? 'text-green-400' : 'text-red-400'
                }`}>
              {message.text}
                </p>
          </div>
        )}

        {/* Performance Configuration */}
        <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl mb-8">
          <h2 className="text-2xl font-bold text-white mb-6 flex items-center gap-2">
            <FiSettings className="w-6 h-6" />
            Scan Configuration
            </h2>
          <p className="text-sm text-gray-400 mb-6">
              Adjust scan performance parameters
            </p>
          
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              <div>
              <label className="block text-sm font-medium text-gray-300 mb-2 flex items-center gap-2">
                <FiCpu className="w-4 h-4" />
                  Parallel Jobs
                </label>
                <input
                  type="number"
                  min="1"
                  max="16"
                  value={config.jobs}
                  onChange={(e) => setConfig({...config, jobs: parseInt(e.target.value)})}
                className="w-full px-3 py-2 bg-[#1a1f3a] border border-cyan-500/20 rounded-lg text-white focus:outline-none focus:ring-2 focus:ring-cyan-500"
                />
              <p className="text-xs text-gray-400 mt-1">
                Number of parallel scan jobs (1-16). Higher values = faster scans but more CPU usage.
                </p>
              </div>
              
              <div>
              <label className="block text-sm font-medium text-gray-300 mb-2 flex items-center gap-2">
                <FiActivity className="w-4 h-4" />
                  AI Batch Size
                </label>
                <input
                  type="number"
                  min="1"
                  max="20"
                  value={config.ai_batch_size}
                  onChange={(e) => setConfig({...config, ai_batch_size: parseInt(e.target.value)})}
                className="w-full px-3 py-2 bg-[#1a1f3a] border border-cyan-500/20 rounded-lg text-white focus:outline-none focus:ring-2 focus:ring-cyan-500"
                />
              <p className="text-xs text-gray-400 mt-1">
                Number of findings to process in one AI batch (1-20). Higher = faster but more memory.
                </p>
              </div>
            </div>
            
            <div className="mt-6 flex justify-end">
              <button
                onClick={updateConfig}
                disabled={loading}
              className="inline-flex items-center gap-2 px-6 py-3 bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 disabled:cursor-not-allowed text-white font-semibold rounded-lg transition-colors"
              >
                {loading ? (
                  <>
                  <div className="animate-spin rounded-full h-4 w-4 border-b-2 border-white"></div>
                    Updating...
                  </>
                ) : (
                <>
                  <FiCheckCircle className="w-5 h-5" />
                  Save Configuration
                </>
                )}
              </button>
          </div>
        </div>

        {/* Cache Statistics */}
        {cacheStats && (
          <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl mb-8">
            <h2 className="text-2xl font-bold text-white mb-6 flex items-center gap-2">
              <FiDatabase className="w-6 h-6" />
              Cache Statistics
            </h2>
          
              <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mb-6">
              <div className="bg-[#1a1f3a] rounded-xl p-6 border border-cyan-500/10">
                <div className="flex items-center justify-between mb-4">
                  <h3 className="text-lg font-semibold text-white flex items-center gap-2">
                    <FiHardDrive className="w-5 h-5" />
                    Cache Size
                  </h3>
                </div>
                <p className="text-3xl font-bold text-cyan-400">
                  {formatBytes(cacheStats.cache_size || 0)}
                </p>
              </div>
              
              <div className="bg-[#1a1f3a] rounded-xl p-6 border border-cyan-500/10">
                <div className="flex items-center justify-between mb-4">
                  <h3 className="text-lg font-semibold text-white flex items-center gap-2">
                    <FiDatabase className="w-5 h-5" />
                    Cache Entries
                </h3>
                </div>
                <p className="text-3xl font-bold text-cyan-400">
                  {cacheStats.cache_entries || 0}
                </p>
              </div>
              
              <div className="bg-[#1a1f3a] rounded-xl p-6 border border-cyan-500/10">
                <div className="flex items-center justify-between mb-4">
                  <h3 className="text-lg font-semibold text-white flex items-center gap-2">
                <FiDatabase className="w-5 h-5" />
                Hit Rate
                </h3>
                </div>
                <p className="text-3xl font-bold text-cyan-400">
                  {cacheStats.hit_rate ? `${(cacheStats.hit_rate * 100).toFixed(1)}%` : 'N/A'}
                </p>
              </div>
            </div>
            
            <button
              onClick={clearCache}
              disabled={loading}
              className="inline-flex items-center gap-2 px-6 py-3 bg-red-500 hover:bg-red-400 disabled:opacity-50 disabled:cursor-not-allowed text-white font-semibold rounded-lg transition-colors"
            >
              {loading ? (
                <>
                  <div className="animate-spin rounded-full h-4 w-4 border-b-2 border-white"></div>
                  Clearing...
                </>
              ) : (
                <>
                  <FiRefreshCw className="w-5 h-5" />
                  Clear Cache
                </>
              )}
            </button>
          </div>
        )}
      </div>
    </PageLayout>
  );
};

export default PerformanceSettings;
