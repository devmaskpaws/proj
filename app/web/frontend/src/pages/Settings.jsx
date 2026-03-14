import React, { useState, useEffect } from 'react';
import { PageLayout } from '../components/layout';
import { 
  FiSettings, 
  FiTrash2, 
  FiRefreshCw, 
  FiHardDrive,
  FiAlertCircle,
  FiCheckCircle,
  FiFile,
  FiX,
  FiDownload
} from 'react-icons/fi';
import { useTheme } from '../contexts/ThemeContext';
import axios from 'axios';

const Settings = () => {
  const { isDark } = useTheme();
  const [scans, setScans] = useState([]);
  const [loadingScans, setLoadingScans] = useState(false);
  const [error, setError] = useState(null);
  const [success, setSuccess] = useState(null);
  const [cacheStats, setCacheStats] = useState(null);
  const [loadingCache, setLoadingCache] = useState(false);

  useEffect(() => {
    loadScans();
    loadCacheStats();
  }, []);

  const loadScans = async () => {
    setLoadingScans(true);
    setError(null);
    try {
      const token = localStorage.getItem('token');
      const response = await axios.get('/api/history', {
        params: { token }
      });
      setScans(response.data.scans || []);
    } catch (err) {
      setError('Error loading scans: ' + (err.response?.data?.error || err.message));
    } finally {
      setLoadingScans(false);
    }
  };

  const loadCacheStats = async () => {
    setLoadingCache(true);
    try {
      const token = localStorage.getItem('token');
      const response = await axios.get('/api/performance/cache/stats', {
        headers: { 'Authorization': `Bearer ${token}` }
      });
      setCacheStats(response.data);
    } catch (err) {
      console.error('Error loading cache stats:', err);
    } finally {
      setLoadingCache(false);
    }
  };

  const deleteScan = async (scanId) => {
    if (!confirm('Are you sure you want to delete this scan?')) return;
    
    try {
      const token = localStorage.getItem('token');
      await axios.delete(`/api/scans/${scanId}`, {
        params: { token }
      });
      setScans(prev => prev.filter(scan => scan.id !== scanId));
      setSuccess('Scan deleted successfully');
      setTimeout(() => setSuccess(null), 3000);
    } catch (err) {
      setError('Error deleting scan: ' + (err.response?.data?.error || err.message));
    }
  };

  const clearAllScans = async () => {
    if (!confirm('Are you sure you want to delete ALL scans? This cannot be undone!')) return;
    
    setLoadingScans(true);
    setError(null);
    
    try {
      const token = localStorage.getItem('token');
      
      const historyResponse = await axios.get('/api/history', {
        params: { token }
      });
      
      const allScansToDelete = historyResponse.data.scans || [];
      
      if (allScansToDelete.length === 0) {
        setError('No scans found to delete');
        setLoadingScans(false);
        return;
      }
      
      const deletePromises = allScansToDelete.map(scan => 
        axios.delete(`/api/scans/${scan.id}`, {
          params: { token }
        }).then(() => ({ success: true, scanId: scan.id }))
        .catch(err => {
          console.error(`Error deleting scan ${scan.id}:`, err);
          return { success: false, scanId: scan.id, error: err.response?.data?.error || err.message };
        })
      );
      
      const results = await Promise.all(deletePromises);
      const successCount = results.filter(r => r.success).length;
      const failCount = results.filter(r => !r.success).length;
      
      await loadScans();
      
      if (failCount > 0) {
        setError(`Deleted ${successCount} scans, ${failCount} failed.`);
      } else {
        setSuccess(`Successfully deleted ${successCount} scan${successCount !== 1 ? 's' : ''}!`);
        setTimeout(() => setSuccess(null), 3000);
      }
    } catch (err) {
      console.error('Error in clearAllScans:', err);
      setError('Error deleting scans: ' + (err.response?.data?.error || err.message));
    } finally {
      setLoadingScans(false);
    }
  };

  const clearCache = async () => {
    if (!confirm('Are you sure you want to clear all cache? This will remove cached AI responses and may slow down future scans.')) return;
    
    setLoadingCache(true);
    setError(null);
    
    try {
      const token = localStorage.getItem('token');
      await axios.post('/api/performance/cache/clear', {}, {
        headers: { 'Authorization': `Bearer ${token}` }
      });
      setSuccess('Cache cleared successfully!');
      setTimeout(() => setSuccess(null), 3000);
      await loadCacheStats();
    } catch (err) {
      setError('Error clearing cache: ' + (err.response?.data?.error || err.message));
    } finally {
      setLoadingCache(false);
    }
  };

  const formatBytes = (bytes) => {
    if (!bytes) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return Math.round(bytes / Math.pow(k, i) * 100) / 100 + ' ' + sizes[i];
  };

  return (
    <PageLayout>
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        {/* Header */}
        <div className="mb-8">
          <h1 className="text-4xl md:text-5xl font-black mb-2 bg-gradient-to-r from-cyan-400 to-blue-400 bg-clip-text text-transparent flex items-center gap-3">
            <FiSettings className="w-10 h-10 text-cyan-400" />
            Settings
          </h1>
          <p className="text-gray-400">
            Manage scans, clear cache, and configure system settings
          </p>
        </div>

        {/* Messages */}
        {error && (
          <div className="mb-6 bg-red-500/20 border border-red-500/30 rounded-xl p-4 flex items-center gap-3">
            <FiAlertCircle className="w-5 h-5 text-red-400" />
            <p className="text-sm text-red-400">{error}</p>
            <button onClick={() => setError(null)} className="ml-auto">
              <FiX className="w-5 h-5 text-red-400" />
            </button>
          </div>
        )}

        {success && (
          <div className="mb-6 bg-green-500/20 border border-green-500/30 rounded-xl p-4 flex items-center gap-3">
            <FiCheckCircle className="w-5 h-5 text-green-400" />
            <p className="text-sm text-green-400">{success}</p>
            <button onClick={() => setSuccess(null)} className="ml-auto">
              <FiX className="w-5 h-5 text-green-400" />
            </button>
          </div>
        )}

        {/* Cache Management */}
        <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl mb-8">
          <h2 className="text-xl font-bold text-white mb-6 flex items-center gap-2">
            <FiHardDrive className="w-6 h-6" />
            Cache Management
          </h2>
          
          {cacheStats && (
            <div className="mb-6 p-4 bg-[#1a1f3a] rounded-lg border border-cyan-500/10">
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <p className="text-sm text-gray-400">Cache Entries</p>
                  <p className="text-2xl font-bold text-cyan-400">{cacheStats.total_entries || 0}</p>
                </div>
                <div>
                  <p className="text-sm text-gray-400">Cache Size</p>
                  <p className="text-2xl font-bold text-cyan-400">
                    {formatBytes(cacheStats.total_size_bytes || 0)}
                  </p>
                </div>
              </div>
            </div>
          )}

          <div className="flex gap-4">
            <button
              onClick={clearCache}
              disabled={loadingCache}
              className="inline-flex items-center gap-2 px-6 py-3 bg-red-500 rounded-lg font-medium text-white hover:bg-red-400 disabled:opacity-50 disabled:cursor-not-allowed transition"
            >
              {loadingCache ? (
                <>
                  <div className="animate-spin rounded-full h-4 w-4 border-b-2 border-white"></div>
                  Clearing...
                </>
              ) : (
                <>
                  <FiTrash2 className="w-5 h-5" />
                  Clear Cache
                </>
              )}
            </button>
            
            <button
              onClick={loadCacheStats}
              disabled={loadingCache}
              className="inline-flex items-center gap-2 px-6 py-3 bg-cyan-500 rounded-lg font-medium text-white hover:bg-cyan-400 disabled:opacity-50 disabled:cursor-not-allowed transition"
            >
              <FiRefreshCw className={`w-5 h-5 ${loadingCache ? 'animate-spin' : ''}`} />
              Refresh Stats
            </button>
          </div>
        </div>

        {/* Scan Management */}
        <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl mb-8">
          <div className="flex items-center justify-between mb-6">
            <h2 className="text-xl font-bold text-white flex items-center gap-2">
              <FiFile className="w-6 h-6" />
              Scan Management
            </h2>
            <div className="flex gap-3">
              <button
                onClick={loadScans}
                disabled={loadingScans}
                className="inline-flex items-center gap-2 px-4 py-2 bg-cyan-500 rounded-lg font-medium text-white hover:bg-cyan-400 disabled:opacity-50 disabled:cursor-not-allowed transition text-sm"
              >
                <FiRefreshCw className={`w-4 h-4 ${loadingScans ? 'animate-spin' : ''}`} />
                Refresh
              </button>
              <button
                onClick={clearAllScans}
                disabled={loadingScans || scans.length === 0}
                className="inline-flex items-center gap-2 px-4 py-2 bg-red-500 rounded-lg font-medium text-white hover:bg-red-400 disabled:opacity-50 disabled:cursor-not-allowed transition text-sm"
              >
                <FiTrash2 className="w-4 h-4" />
                Clear All
              </button>
            </div>
          </div>

          {loadingScans ? (
            <div className="text-center py-12">
              <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-cyan-400 mx-auto"></div>
              <p className="text-gray-400 mt-4">Loading scans...</p>
            </div>
          ) : scans.length === 0 ? (
            <div className="text-center py-12">
              <FiFile className="w-16 h-16 mx-auto mb-4 text-gray-400" />
              <p className="text-gray-400">No scans found</p>
            </div>
          ) : (
            <div className="space-y-2 max-h-96 overflow-y-auto">
              {scans.map((scan) => (
                <div key={scan.id} className="flex items-center justify-between p-4 bg-[#1a1f3a] rounded-lg border border-cyan-500/10">
                  <div className="flex items-center space-x-4 flex-1">
                    <FiFile className="w-5 h-5 text-gray-400" />
                    <div className="flex-1">
                      <p className="text-sm font-medium text-white">
                        {scan.filename || scan.path || scan.id}
                      </p>
                      <div className="flex items-center gap-4 mt-1">
                        <p className="text-xs text-gray-400">
                          {scan.timestamp ? new Date(scan.timestamp).toLocaleString() : 'Unknown date'}
                        </p>
                        <span className={`text-xs px-2 py-1 rounded-full ${
                          scan.status === 'completed' ? 'bg-green-500/20 text-green-400' :
                          scan.status === 'failed' ? 'bg-red-500/20 text-red-400' :
                          scan.status === 'running' ? 'bg-yellow-500/20 text-yellow-400' :
                          'bg-gray-500/20 text-gray-400'
                        }`}>
                          {scan.status || 'unknown'}
                        </span>
                        {scan.findings_count !== undefined && (
                          <span className="text-xs text-gray-400">
                            {scan.findings_count} findings
                          </span>
                        )}
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center space-x-2">
                    {scan.id && (
                      <a
                        href={`/results/${scan.id}`}
                        className="text-cyan-400 hover:text-cyan-300 transition"
                      >
                        <FiDownload className="w-5 h-5" />
                      </a>
                    )}
                    <button
                      onClick={() => deleteScan(scan.id)}
                      className="text-red-400 hover:text-red-300 transition"
                    >
                      <FiTrash2 className="w-5 h-5" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </PageLayout>
  );
};

export default Settings;



