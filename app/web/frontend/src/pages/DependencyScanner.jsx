import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { PageLayout } from '../components/layout';
import { MarkdownRenderer, SeverityBadge } from '../components/ui';
import { 
  FiPackage, 
  FiUpload, 
  FiFile, 
  FiX, 
  FiSearch, 
  FiFileText,
  FiCheckCircle,
  FiAlertCircle,
  FiBarChart2
} from 'react-icons/fi';
import { SiNpm, SiPython, SiComposer, SiGradle, SiGo, SiNuget, SiRust } from 'react-icons/si';
import { DiJava } from 'react-icons/di';
import { useTheme } from '../contexts/ThemeContext';
import axios from 'axios';

const DependencyScanner = () => {
  const { isDark } = useTheme();
  const navigate = useNavigate();
  const [scanResults, setScanResults] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [selectedFiles, setSelectedFiles] = useState([]);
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
      setError('Please select at least one dependency file to scan');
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

      const token = localStorage.getItem('token');
      
      // Start scan (async)
      const response = await axios.post('/api/scan/dependencies', formData, {
        headers: {
          'Content-Type': 'multipart/form-data',
          'Authorization': `Bearer ${token}`
        },
        validateStatus: function (status) {
          return status >= 200 && status < 600;
        }
      });

      // Check for errors
      if (response.status >= 400) {
        const errorMsg = response.data?.error || response.data?.message || `HTTP ${response.status}`;
        setError('Error starting scan: ' + errorMsg);
        setLoading(false);
        return;
      }

      if (response.data?.error) {
        setError(response.data.error);
        setLoading(false);
        return;
      }

      // Get scan ID and redirect to results page (like regular scan)
      const scanId = response.data?.scan_id || response.data?.scanId;
      if (scanId) {
        setLoading(false);
        // Navigate using React Router (same as regular scan)
        try {
          navigate(`/results/${scanId}`);
        } catch (navError) {
          console.error('[DependencyScanner] Navigate failed, using window.location:', navError);
          // Fallback to window.location if navigate fails
          window.location.href = `/results/${scanId}`;
        }
      } else {
        setError('No scan ID received from server');
        setLoading(false);
      }
    } catch (err) {
      console.error('Dependency scan error:', err);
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
    
    if (name === 'package.json' || name.includes('package')) return <SiNpm className="w-6 h-6 text-red-500" />;
    if (name === 'requirements.txt' || name === 'pipfile' || name === 'pyproject.toml') return <SiPython className="w-6 h-6 text-yellow-500" />;
    if (name === 'composer.json') return <SiComposer className="w-6 h-6 text-gray-400" />;
    if (name === 'pom.xml') return <DiJava className="w-6 h-6 text-orange-500" />;
    if (name.includes('build.gradle')) return <SiGradle className="w-6 h-6 text-blue-500" />;
    if (name === 'go.mod' || name === 'go.sum') return <SiGo className="w-6 h-6 text-cyan-500" />;
    if (name.includes('.csproj') || name === 'packages.config') return <SiNuget className="w-6 h-6 text-blue-600" />;
    if (name === 'cargo.toml' || name === 'cargo.lock') return <SiRust className="w-6 h-6 text-orange-600" />;
    return <FiFile className="w-6 h-6 text-gray-400" />;
  };

  const getPackageManagerIcon = (pm) => {
    const pmLower = pm?.toLowerCase();
    if (pmLower === 'npm') return <SiNpm className="w-5 h-5 text-red-500" />;
    if (pmLower === 'pip') return <SiPython className="w-5 h-5 text-yellow-500" />;
    if (pmLower === 'composer') return <SiComposer className="w-5 h-5 text-gray-400" />;
    if (pmLower === 'maven') return <DiJava className="w-5 h-5 text-orange-500" />;
    if (pmLower === 'gradle') return <SiGradle className="w-5 h-5 text-blue-500" />;
    if (pmLower === 'go') return <SiGo className="w-5 h-5 text-cyan-500" />;
    if (pmLower === 'nuget') return <SiNuget className="w-5 h-5 text-blue-600" />;
    if (pmLower === 'cargo') return <SiRust className="w-5 h-5 text-orange-600" />;
    return <FiPackage className="w-5 h-5 text-gray-400" />;
  };

  return (
    <PageLayout>
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
      {/* Header */}
        <div className="mb-8">
          <h1 className="text-4xl md:text-5xl font-black mb-2 bg-gradient-to-r from-cyan-400 to-blue-400 bg-clip-text text-transparent flex items-center gap-3">
            <FiPackage className="w-10 h-10 text-cyan-400" />
            Dependency Scanner
              </h1>
          <p className="text-gray-400">
                Scan package.json, requirements.txt, and other dependency files for security vulnerabilities
              </p>
      </div>

        {/* Error */}
        {error && (
          <div className="mb-6 bg-red-500/20 border border-red-500/30 rounded-xl p-4 flex items-center gap-3">
            <FiAlertCircle className="w-5 h-5 text-red-400" />
            <p className="text-sm text-red-400">{error}</p>
          </div>
        )}

        {/* File Upload Area */}
        <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl mb-8">
          <h2 className="text-xl font-bold text-white mb-4">
              Upload Dependency Files
            </h2>
          <p className="text-sm text-gray-400 mb-6">
              Upload package.json, requirements.txt, composer.json, pom.xml, go.mod, Cargo.toml, etc.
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
              <FiPackage className="w-16 h-16 mx-auto text-cyan-400" />
                <div>
                <p className="text-lg font-medium text-white mb-2">
                    Drag and drop your dependency files here
                  </p>
                <p className="text-sm text-gray-400">
                    or click to browse files
                  </p>
                </div>
                <div className="flex justify-center">
                  <label className="cursor-pointer">
                  <span className="inline-flex items-center gap-2 px-6 py-3 bg-cyan-500 rounded-lg font-medium text-white hover:bg-cyan-400 transition">
                    <FiUpload className="w-5 h-5" />
                      Choose Files
                    </span>
                    <input
                      type="file"
                      multiple
                      accept="package.json,requirements.txt,composer.json,pom.xml,build.gradle,go.mod,go.sum,Cargo.toml,Cargo.lock,*.json,*.txt,*.toml,*.xml"
                      className="hidden"
                      onChange={(e) => handleFileSelect(e.target.files)}
                    />
                  </label>
                </div>
              <div className="text-xs text-gray-500">
                  Supported: npm, pip, composer, maven, gradle, go, nuget, cargo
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
                  Start Dependency Scan
                  </>
                )}
              </button>
          </div>
        </div>

        {/* Results */}
        {scanResults && (
          <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl">
            <h2 className="text-2xl font-bold text-white mb-6 flex items-center gap-2">
              <FiBarChart2 className="w-6 h-6" />
              Scan Results
              </h2>
            
              {/* Statistics */}
            <div className="grid grid-cols-2 md:grid-cols-5 gap-4 mb-6">
              <div className="text-center bg-[#1a1f3a] rounded-xl p-4 border border-cyan-500/10">
                <div className="text-2xl font-bold text-cyan-400">
                    {scanResults.statistics?.files_scanned || 0}
                  </div>
                <div className="text-sm text-gray-400">
                    Files Scanned
                  </div>
                </div>
              <div className="text-center bg-[#1a1f3a] rounded-xl p-4 border border-red-500/20">
                <div className="text-2xl font-bold text-red-400">
                    {scanResults.statistics?.severity_counts?.CRITICAL || 0}
                  </div>
                <div className="text-sm text-gray-400">
                    Critical
                  </div>
                </div>
              <div className="text-center bg-[#1a1f3a] rounded-xl p-4 border border-orange-500/20">
                <div className="text-2xl font-bold text-orange-400">
                    {scanResults.statistics?.severity_counts?.HIGH || 0}
                  </div>
                <div className="text-sm text-gray-400">
                    High
                  </div>
                </div>
              <div className="text-center bg-[#1a1f3a] rounded-xl p-4 border border-yellow-500/20">
                <div className="text-2xl font-bold text-yellow-400">
                    {scanResults.statistics?.severity_counts?.MEDIUM || 0}
                  </div>
                <div className="text-sm text-gray-400">
                    Medium
                  </div>
                </div>
              <div className="text-center bg-[#1a1f3a] rounded-xl p-4 border border-blue-500/20">
                <div className="text-2xl font-bold text-blue-400">
                    {scanResults.statistics?.severity_counts?.LOW || 0}
                  </div>
                <div className="text-sm text-gray-400">
                    Low
                  </div>
                </div>
              </div>

              {/* Findings */}
              {scanResults.findings && scanResults.findings.length > 0 ? (
                <div className="space-y-4">
                  {scanResults.findings.map((finding, index) => (
                  <div key={index} className="border border-cyan-500/20 rounded-xl p-6 bg-[#1a1f3a]">
                      <div className="flex items-start justify-between">
                        <div className="flex-1">
                        <div className="flex items-center space-x-3 mb-2">
                          <h4 className="text-lg font-medium text-white">
                              {finding.package_name || finding.title}
                            </h4>
                          <SeverityBadge severity={finding.severity} size="sm" />
                            {finding.language && (
                            <div className="flex items-center gap-1 px-2 py-1 bg-gray-700 rounded text-xs">
                              {getPackageManagerIcon(finding.language)}
                              <span className="text-gray-300">{finding.language?.toUpperCase()}</span>
                            </div>
                            )}
                          </div>
                          
                          {finding.description && (
                          <div className="text-sm text-gray-400 mb-3">
                              <MarkdownRenderer content={finding.description} />
                            </div>
                          )}
                          
                        <div className="text-xs text-gray-500 mb-2 space-y-1">
                            {finding.package_version && (
                              <div>
                                <span className="font-medium">Version:</span> {finding.package_version}
                              </div>
                            )}
                            {finding.cve_id && (
                              <div>
                                <span className="font-medium">CVE:</span> {finding.cve_id}
                              </div>
                            )}
                            {finding.cvss_score && (
                              <div>
                                <span className="font-medium">CVSS Score:</span> {finding.cvss_score}
                              </div>
                            )}
                            {finding.fixed_version && (
                            <div className="text-green-400">
                                <span className="font-medium">Fixed Version:</span> {finding.fixed_version}
                              </div>
                            )}
                          </div>
                          
                          {finding.recommendation && (
                          <div className="bg-blue-500/20 border border-blue-500/30 rounded-lg p-3 mt-2">
                            <p className="text-xs text-blue-300">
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
                  Your dependencies appear to be secure! Great job!
                  </p>
                </div>
              )}
          </div>
        )}
      </div>
    </PageLayout>
  );
};

export default DependencyScanner;
