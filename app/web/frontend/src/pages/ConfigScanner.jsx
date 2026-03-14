import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { PageLayout } from '../components/layout';
import { MarkdownRenderer, SeverityBadge, Tabs } from '../components/ui';
import { 
  FiCode, 
  FiUpload, 
  FiFile, 
  FiX, 
  FiSearch, 
  FiCheckCircle,
  FiAlertCircle
} from 'react-icons/fi';
import { SiKubernetes, SiTerraform, SiDocker } from 'react-icons/si';
import { useTheme } from '../contexts/ThemeContext';
import axios from 'axios';

const ConfigScanner = () => {
  const { isDark } = useTheme();
  const navigate = useNavigate();
  const [scanResults, setScanResults] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [selectedFiles, setSelectedFiles] = useState([]);
  const [scanType, setScanType] = useState('all');
  const [dragActive, setDragActive] = useState(false);

  const handleFileSelect = (files) => {
    const fileList = Array.from(files);
    setSelectedFiles(prev => [...prev, ...fileList]);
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

  const handleDrop = (e) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      handleFileSelect(e.dataTransfer.files);
    }
  };

  const removeFile = (index) => {
    setSelectedFiles(prev => prev.filter((_, i) => i !== index));
  };

  const startScan = async () => {
    if (selectedFiles.length === 0) {
      setError('Please select at least one file to scan');
      return;
    }

    setLoading(true);
    setError(null);
    setScanResults(null);

    try {
      const formData = new FormData();
      selectedFiles.forEach(file => {
        formData.append('files', file);
      });
      formData.append('scan_type', scanType);

      const token = localStorage.getItem('token');
      
      // Start scan (async) - use dependency endpoint with config files
      const response = await axios.post('/api/scan/dependencies', formData, {
        headers: {
          'Content-Type': 'multipart/form-data',
          'Authorization': `Bearer ${token}`
        },
        validateStatus: function (status) {
          // Accept all status codes to handle errors properly
          return status >= 200 && status < 600;
        }
      });

      console.log('[ConfigScanner] API Response status:', response.status);
      console.log('[ConfigScanner] API Response data:', response.data);

      // Check for errors first
      if (response.status >= 400) {
        const errorMsg = response.data?.error || response.data?.message || `HTTP ${response.status}: ${response.statusText}`;
        setError('Error starting scan: ' + errorMsg);
        setLoading(false);
        return;
      }

      // Check if response.data exists and has error field
      if (response.data && response.data.error) {
        setError(response.data.error);
        setLoading(false);
        return;
      }

      // Get scan ID and redirect immediately (like regular scan)
      const scanId = response.data?.scan_id || response.data?.scanId;
      console.log('[ConfigScanner] Scan ID:', scanId);
      
      if (scanId) {
        console.log('[ConfigScanner] Navigating to:', `/results/${scanId}`);
        // Reset loading state before navigation to allow UI to be responsive
        setLoading(false);
        // Navigate using React Router (same as regular scan)
        // Use a small delay to ensure state updates are processed
        requestAnimationFrame(() => {
          navigate(`/results/${scanId}`);
        });
      } else {
        console.error('[ConfigScanner] No scan_id in response:', response.data);
        setError('No scan ID received from server. Response: ' + JSON.stringify(response.data));
        setLoading(false);
      }
    } catch (err) {
      console.error('Config scan error:', err);
      console.error('Error response:', err.response);
      console.error('Error data:', err.response?.data);
      
      // Safely extract error message
      let errorMessage = 'Unknown error occurred';
      if (err.response) {
        if (err.response.data && typeof err.response.data === 'object') {
          errorMessage = err.response.data.error || err.response.data.message || err.response.statusText || 'Server error';
        } else if (err.response.statusText) {
          errorMessage = err.response.statusText;
        } else {
          errorMessage = `HTTP ${err.response.status}`;
        }
      } else if (err.message) {
        errorMessage = err.message;
      }
      
      setError('Error starting scan: ' + errorMessage);
      setLoading(false);
    }
  };


  const getFileIcon = (fileName) => {
    const ext = fileName.split('.').pop()?.toLowerCase();
    const name = fileName.toLowerCase();
    
    if (name.includes('dockerfile')) return <SiDocker className="w-6 h-6 text-blue-500" />;
    if (ext === 'yaml' || ext === 'yml') return <SiKubernetes className="w-6 h-6 text-blue-600" />;
    if (ext === 'tf' || ext === 'tfvars') return <SiTerraform className="w-6 h-6 text-purple-500" />;
    return <FiFile className="w-6 h-6 text-gray-400" />;
  };


  const scanTypes = [
    { value: 'all', label: 'All Types', icon: <FiFile /> },
    { value: 'docker', label: 'Docker', icon: <SiDocker /> },
    { value: 'kubernetes', label: 'Kubernetes', icon: <SiKubernetes /> },
    { value: 'terraform', label: 'Terraform', icon: <SiTerraform /> },
  ];

  return (
    <PageLayout>
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
      {/* Header */}
        <div className="mb-8">
          <h1 className="text-4xl md:text-5xl font-black mb-2 bg-gradient-to-r from-cyan-400 to-blue-400 bg-clip-text text-transparent flex items-center gap-3">
            <FiCode className="w-10 h-10 text-cyan-400" />
            Configuration Scanner
              </h1>
          <p className="text-gray-400 dark:text-gray-400">
                Scan Docker, Kubernetes, and Terraform files for security vulnerabilities
              </p>
      </div>

        {/* Error */}
        {error && (
          <div className="mb-6 bg-red-500/20 border border-red-500/30 rounded-xl p-4 flex items-center gap-3">
            <FiAlertCircle className="w-5 h-5 text-red-400" />
            <p className="text-sm text-red-400">{error}</p>
          </div>
        )}

        {/* Scan Type Selection */}
        <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl mb-8">
          <h2 className="text-xl font-bold text-white mb-6">Scan Type</h2>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            {scanTypes.map(type => (
              <button
                key={type.value}
                onClick={() => setScanType(type.value)}
                className={`p-4 rounded-xl border-2 transition-all ${
                  scanType === type.value
                    ? 'border-cyan-500 bg-cyan-500/20 shadow-lg shadow-cyan-500/20'
                    : 'border-cyan-500/20 hover:border-cyan-500/40'
                }`}
              >
                <div className="text-cyan-400 mb-2 flex justify-center">{type.icon}</div>
                <div className="font-bold text-white text-sm">{type.label}</div>
              </button>
            ))}
          </div>
        </div>

        {/* File Upload Area */}
        <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl mb-8">
          <h2 className="text-xl font-bold text-white mb-4">
              Upload Configuration Files
            </h2>
          <p className="text-sm text-gray-400 mb-6">
            Upload Dockerfile, Kubernetes YAML, Terraform files, etc.
          </p>
          
            {/* Drag and Drop Area */}
            <div
            className={`border-2 border-dashed rounded-xl p-12 text-center transition-colors ${
                dragActive
                ? 'border-cyan-400 bg-cyan-500/10'
                : 'border-cyan-500/30 hover:border-cyan-500/50'
              }`}
              onDragEnter={handleDrag}
              onDragLeave={handleDrag}
              onDragOver={handleDrag}
              onDrop={handleDrop}
            >
              <div className="space-y-4">
              <FiUpload className="w-16 h-16 mx-auto text-cyan-400" />
                <div>
                <p className="text-lg font-medium text-white mb-2">
                    Drag and drop your configuration files here
                  </p>
                <p className="text-sm text-gray-400">
                    or click to browse files
                  </p>
                </div>
                <div className="flex justify-center">
                  <label className="cursor-pointer">
                  <span className="inline-flex items-center gap-2 px-6 py-3 bg-cyan-500 rounded-lg font-medium text-white hover:bg-cyan-400 transition">
                    <FiFile className="w-5 h-5" />
                      Choose Files
                    </span>
                    <input
                      type="file"
                      multiple
                    accept="Dockerfile,*.dockerfile,*.yaml,*.yml,*.tf,*.tfvars"
                      className="hidden"
                      onChange={(e) => handleFileSelect(e.target.files)}
                    />
                  </label>
                </div>
              </div>
            </div>

            {/* Selected Files */}
            {selectedFiles.length > 0 && (
              <div className="mt-6">
              <h3 className="text-sm font-medium text-white mb-3">
                  Selected Files ({selectedFiles.length})
                </h3>
                <div className="space-y-2">
                  {selectedFiles.map((file, index) => (
                  <div key={index} className="flex items-center justify-between p-3 bg-[#1a1f3a] rounded-lg border border-cyan-500/10">
                      <div className="flex items-center space-x-3">
                      {getFileIcon(file.name)}
                        <div>
                        <p className="text-sm font-medium text-white">
                            {file.name}
                          </p>
                        <p className="text-xs text-gray-400">
                            {(file.size / 1024).toFixed(1)} KB
                          </p>
                        </div>
                      </div>
                      <button
                        onClick={() => removeFile(index)}
                      className="text-red-400 hover:text-red-300 transition"
                      >
                      <FiX className="w-5 h-5" />
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Scan Button */}
            <div className="mt-6 flex justify-end">
              <button
                onClick={startScan}
                disabled={loading || selectedFiles.length === 0}
              className="inline-flex items-center gap-2 px-6 py-3 bg-gradient-to-r from-cyan-500 to-blue-500 rounded-lg font-medium text-white hover:from-cyan-400 hover:to-blue-400 disabled:opacity-50 disabled:cursor-not-allowed transition shadow-lg shadow-cyan-500/50"
              >
                {loading ? (
                  <>
                  <div className="animate-spin rounded-full h-4 w-4 border-b-2 border-white"></div>
                    Starting Scan...
                  </>
                ) : (
                  <>
                  <FiSearch className="w-5 h-5" />
                  Start Config Scan
                  </>
                )}
              </button>
            </div>
            
          </div>

        {/* Results */}
        {scanResults && (
          <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl">
            <h2 className="text-2xl font-bold text-white mb-6">
              Scan Results
              </h2>
            
              {scanResults.findings && scanResults.findings.length > 0 ? (
                <div className="space-y-4">
                  {scanResults.findings.map((finding, index) => (
                  <div key={index} className="border border-cyan-500/20 rounded-xl p-6 bg-[#1a1f3a]">
                      <div className="flex items-start justify-between">
                        <div className="flex-1">
                        <div className="flex items-center space-x-3 mb-2">
                          <SeverityBadge severity={finding.severity} size="lg" />
                          <h4 className="text-lg font-bold text-white">
                            {finding.rule_name || finding.title || 'Security Issue'}
                            </h4>
                        </div>
                        
                        <div className="text-sm text-gray-400 mb-2">
                          <span className="font-mono">{finding.file}</span>
                          {finding.line && <span className="ml-4">Line {finding.line}</span>}
                          </div>
                          
                        {finding.description && (
                          <div className="text-gray-300 mb-3">
                            <MarkdownRenderer content={finding.description} />
                          </div>
                        )}
                        
                        {finding.recommendation && (
                          <div className="bg-blue-500/20 border border-blue-500/30 rounded-lg p-3 mt-2">
                            <p className="text-sm text-blue-300">
                              <span className="font-medium">Recommendation:</span> {finding.recommendation}
                            </p>
                          </div>
                        )}
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
              <div className="text-center py-12">
                <FiCheckCircle className="w-16 h-16 mx-auto mb-4 text-green-400" />
                <h3 className="text-lg font-medium text-white mb-2">
                    No Vulnerabilities Found
                  </h3>
                <p className="text-gray-400">
                  Your configuration files appear to be secure! 🎉
                  </p>
                </div>
              )}
          </div>
        )}
      </div>
    </PageLayout>
  );
};

export default ConfigScanner;
