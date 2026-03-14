import React, { useState, useEffect } from 'react';
import { PageLayout } from '../components/layout';
import { 
  FiPlug, 
  FiSearch, 
  FiSettings, 
  FiUpload, 
  FiBell, 
  FiLink,
  FiPlay,
  FiSquare,
  FiRefreshCw,
  FiCheckCircle,
  FiXCircle,
  FiAlertCircle,
  FiPackage
} from 'react-icons/fi';
import { useTheme } from '../contexts/ThemeContext';

const PluginManager = () => {
  const [plugins, setPlugins] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [selectedPlugin, setSelectedPlugin] = useState(null);
  const [pluginConfig, setPluginConfig] = useState({});
  const [actionLoading, setActionLoading] = useState({});

  useEffect(() => {
    fetchPlugins();
  }, []);

  const fetchPlugins = async () => {
    try {
      const token = localStorage.getItem('token');
      const response = await fetch('/api/plugins', {
        headers: {
          'Authorization': `Bearer ${token}`
        }
      });
      
      if (response.ok) {
        const data = await response.json();
        setPlugins(data.plugins || []);
      } else {
        setError('Failed to fetch plugins');
      }
    } catch (err) {
      setError('Error fetching plugins: ' + err.message);
    } finally {
      setLoading(false);
    }
  };

  const handlePluginAction = async (pluginName, action, config = null) => {
    setActionLoading(prev => ({ ...prev, [pluginName]: true }));
    
    try {
      const token = localStorage.getItem('token');
      const response = await fetch(`/api/plugins/${pluginName}/${action}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${token}`
        },
        body: config ? JSON.stringify(config) : null
      });
      
      if (response.ok) {
        const data = await response.json();
        if (data.success) {
          await fetchPlugins();
          setError(null);
        } else {
          setError(data.error || `Failed to ${action} plugin`);
        }
      } else {
        setError(`Failed to ${action} plugin`);
      }
    } catch (err) {
      setError(`Error ${action}ing plugin: ${err.message}`);
    } finally {
      setActionLoading(prev => ({ ...prev, [pluginName]: false }));
    }
  };

  const getTypeIcon = (type) => {
    switch (type) {
      case 'vulnerability_detector': return <FiSearch className="w-6 h-6 text-blue-400" />;
      case 'custom_rules': return <FiSettings className="w-6 h-6 text-purple-400" />;
      case 'export': return <FiUpload className="w-6 h-6 text-green-400" />;
      case 'notification': return <FiBell className="w-6 h-6 text-yellow-400" />;
      case 'integration': return <FiLink className="w-6 h-6 text-cyan-400" />;
      default: return <FiPlug className="w-6 h-6 text-gray-400" />;
    }
  };

  const getTypeName = (type) => {
    switch (type) {
      case 'vulnerability_detector': return 'Vulnerability Detector';
      case 'custom_rules': return 'Custom Rules';
      case 'export': return 'Export Plugin';
      case 'notification': return 'Notification Plugin';
      case 'integration': return 'Integration Plugin';
      default: return 'Unknown';
    }
  };

  if (loading) {
    return (
      <PageLayout>
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8 flex items-center justify-center">
        <div className="text-center">
            <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-cyan-400 mx-auto mb-4"></div>
            <p className="text-gray-400">Loading plugins...</p>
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
            <FiPlug className="w-10 h-10 text-cyan-400" />
            Plugin Manager
              </h1>
          <p className="text-gray-400 dark:text-gray-400">
                Manage SAST Scanner plugins and extensions
              </p>
      </div>

        {/* Error */}
        {error && (
          <div className="mb-8 bg-red-500/20 border border-red-500/30 rounded-xl p-4 flex items-center gap-3">
            <FiAlertCircle className="w-5 h-5 text-red-400" />
            <p className="text-sm text-red-400">{error}</p>
          </div>
        )}

        {/* Plugin Statistics */}
        <div className="grid grid-cols-1 md:grid-cols-5 gap-6 mb-8">
          <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-xl p-6 backdrop-blur-xl">
            <div className="flex items-center">
              <FiPlug className="w-8 h-8 text-cyan-400" />
              <div className="ml-4">
                <p className="text-sm font-medium text-gray-400">Total Plugins</p>
                <p className="text-2xl font-semibold text-white">{plugins.length}</p>
              </div>
            </div>
          </div>

          <div className="bg-[#0f1429]/50 border border-blue-500/20 rounded-xl p-6 backdrop-blur-xl">
            <div className="flex items-center">
              <FiSearch className="w-8 h-8 text-blue-400" />
              <div className="ml-4">
                <p className="text-sm font-medium text-gray-400">Detectors</p>
                <p className="text-2xl font-semibold text-white">
                  {plugins.filter(p => p.type === 'vulnerability_detector').length}
                </p>
              </div>
            </div>
          </div>

          <div className="bg-[#0f1429]/50 border border-purple-500/20 rounded-xl p-6 backdrop-blur-xl">
            <div className="flex items-center">
              <FiSettings className="w-8 h-8 text-purple-400" />
              <div className="ml-4">
                <p className="text-sm font-medium text-gray-400">Custom Rules</p>
                <p className="text-2xl font-semibold text-white">
                  {plugins.filter(p => p.type === 'custom_rules').length}
                </p>
              </div>
            </div>
          </div>

          <div className="bg-[#0f1429]/50 border border-green-500/20 rounded-xl p-6 backdrop-blur-xl">
            <div className="flex items-center">
              <FiUpload className="w-8 h-8 text-green-400" />
              <div className="ml-4">
                <p className="text-sm font-medium text-gray-400">Export Plugins</p>
                <p className="text-2xl font-semibold text-white">
                  {plugins.filter(p => p.type === 'export').length}
                </p>
              </div>
            </div>
          </div>

          <div className="bg-[#0f1429]/50 border border-yellow-500/20 rounded-xl p-6 backdrop-blur-xl">
            <div className="flex items-center">
              <FiBell className="w-8 h-8 text-yellow-400" />
              <div className="ml-4">
                <p className="text-sm font-medium text-gray-400">Notifications</p>
                <p className="text-2xl font-semibold text-white">
                  {plugins.filter(p => p.type === 'notification').length}
                </p>
              </div>
            </div>
          </div>
        </div>

        {/* Plugins List */}
        <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl">
          <h2 className="text-2xl font-bold text-white mb-6">Available Plugins</h2>
          
          <div className="space-y-4">
            {plugins.length === 0 ? (
              <div className="text-center py-12">
                <FiPlug className="w-16 h-16 mx-auto mb-4 text-gray-400" />
                <h3 className="text-lg font-medium text-white mb-2">No plugins found</h3>
                <p className="text-gray-400">No plugins are currently available.</p>
              </div>
            ) : (
              plugins.map((plugin) => (
                <div key={plugin.name} className="p-6 bg-[#1a1f3a] rounded-xl border border-cyan-500/10">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center space-x-4">
                      <div className="flex-shrink-0">
                        {getTypeIcon(plugin.type)}
                      </div>
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center space-x-3 mb-2">
                          <h3 className="text-lg font-medium text-white">
                            {plugin.name}
                          </h3>
                          <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium ${
                            plugin.status === 'loaded' ? 'bg-green-500/20 text-green-400' :
                            plugin.status === 'error' ? 'bg-red-500/20 text-red-400' :
                            plugin.status === 'disabled' ? 'bg-yellow-500/20 text-yellow-400' :
                            'bg-gray-500/20 text-gray-400'
                          }`}>
                            {plugin.status === 'loaded' ? (
                              <>
                                <FiCheckCircle className="w-3 h-3 mr-1" />
                                {plugin.status}
                              </>
                            ) : plugin.status === 'error' ? (
                              <>
                                <FiXCircle className="w-3 h-3 mr-1" />
                            {plugin.status}
                              </>
                            ) : (
                              plugin.status
                            )}
                          </span>
                        </div>
                        <p className="text-sm text-gray-400 mt-1">
                          {plugin.description}
                        </p>
                        <div className="flex items-center space-x-4 mt-2">
                          <span className="text-xs text-gray-500 flex items-center gap-1">
                            <FiPackage className="w-3 h-3" />
                            {getTypeName(plugin.type)}
                          </span>
                          <span className="text-xs text-gray-500">
                            Version: {plugin.version}
                          </span>
                          {plugin.author && (
                            <span className="text-xs text-gray-500">
                            Author: {plugin.author}
                          </span>
                          )}
                        </div>
                      </div>
                    </div>
                    
                    <div className="flex items-center space-x-2">
                      {plugin.status === 'loaded' ? (
                        <>
                          <button
                            onClick={() => handlePluginAction(plugin.name, 'reload')}
                            disabled={actionLoading[plugin.name]}
                            className="inline-flex items-center gap-2 px-3 py-1.5 border border-cyan-500/20 rounded-lg text-xs font-medium text-cyan-400 bg-cyan-500/10 hover:bg-cyan-500/20 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
                          >
                            {actionLoading[plugin.name] ? (
                              <div className="animate-spin rounded-full h-3 w-3 border-b-2 border-cyan-400"></div>
                            ) : (
                              <FiRefreshCw className="w-4 h-4" />
                            )}
                            Reload
                          </button>
                          <button
                            onClick={() => handlePluginAction(plugin.name, 'unload')}
                            disabled={actionLoading[plugin.name]}
                            className="inline-flex items-center gap-2 px-3 py-1.5 border border-red-500/20 rounded-lg text-xs font-medium text-red-400 bg-red-500/10 hover:bg-red-500/20 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
                          >
                            {actionLoading[plugin.name] ? (
                              <div className="animate-spin rounded-full h-3 w-3 border-b-2 border-red-400"></div>
                            ) : (
                              <FiSquare className="w-4 h-4" />
                            )}
                            Unload
                          </button>
                        </>
                      ) : (
                        <button
                          onClick={() => handlePluginAction(plugin.name, 'load')}
                          disabled={actionLoading[plugin.name]}
                          className="inline-flex items-center gap-2 px-3 py-1.5 border border-green-500/20 rounded-lg text-xs font-medium text-green-400 bg-green-500/10 hover:bg-green-500/20 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
                        >
                          {actionLoading[plugin.name] ? (
                            <div className="animate-spin rounded-full h-3 w-3 border-b-2 border-green-400"></div>
                          ) : (
                            <FiPlay className="w-4 h-4" />
                          )}
                          Load
                        </button>
                      )}
                    </div>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </PageLayout>
  );
};

export default PluginManager;
