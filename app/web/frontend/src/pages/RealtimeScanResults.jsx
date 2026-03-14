import React, { useState, useEffect, useMemo } from 'react';
import { useParams, useNavigate, Link } from 'react-router-dom';
import { PageLayout } from '../components/layout';
import { SeverityBadge, FileTree, MarkdownRenderer } from '../components/ui';
import { 
  FiArrowLeft, 
  FiFileText, 
  FiCheckCircle, 
  FiClock,
  FiLoader,
  FiAlertCircle,
  FiCode,
  FiFilter,
  FiSearch
} from 'react-icons/fi';
import axios from 'axios';

function RealtimeScanResults() {
  const { path: encodedPath } = useParams();
  const navigate = useNavigate();
  const [filesStatus, setFilesStatus] = useState(null);
  const [selectedFile, setSelectedFile] = useState(null);
  const [fileFindings, setFileFindings] = useState([]);
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState('ALL'); // ALL, scanned, scanning, queued, not_scanned
  const [severityFilter, setSeverityFilter] = useState('ALL'); // ALL, CRITICAL, HIGH, MEDIUM, LOW
  const [search, setSearch] = useState('');
  const [expandedPaths, setExpandedPaths] = useState(() => {
    // Load expanded paths from localStorage
    try {
      const saved = localStorage.getItem(`expandedPaths_${encodedPath}`);
      if (saved) {
        return new Set(JSON.parse(saved));
      }
    } catch (e) {
      console.error('Error loading expanded paths:', e);
    }
    return new Set();
  });

  useEffect(() => {
    if (encodedPath) {
      loadFilesStatus();
      const interval = setInterval(loadFilesStatus, 3000); // Refresh every 3 seconds
      return () => clearInterval(interval);
    }
  }, [encodedPath]);

  const loadFilesStatus = async () => {
    try {
      const token = localStorage.getItem('token');
      const decodedPath = decodeURIComponent(encodedPath);
      const response = await axios.get(`/api/realtime/files-status/${encodeURIComponent(decodedPath)}`, {
        params: { token }
      });
      
      if (response.data.error) {
        console.error('Error loading files status:', response.data.error);
        setLoading(false);
        setFilesStatus(null);
        return;
      }
      
      if (response.data) {
        console.log('[RealtimeScanResults] Received data:', {
          total_files: response.data.total_files,
          file_tree_keys: response.data.file_tree ? Object.keys(response.data.file_tree).length : 0,
          file_tree_sample: response.data.file_tree ? Object.keys(response.data.file_tree).slice(0, 5) : [],
          files_list: response.data.files ? response.data.files.length : 0,
          scanned: response.data.scanned_files,
          scanning: response.data.scanning_files,
          queued: response.data.queued_files
        });
        console.log('[RealtimeScanResults] Full file_tree:', response.data.file_tree);
        setFilesStatus(response.data);
        setLoading(false);
      } else {
        console.warn('[RealtimeScanResults] No data in response');
        setLoading(false);
        setFilesStatus(null);
      }
    } catch (e) {
      console.error('Failed to load files status:', e);
      setLoading(false);
      setFilesStatus(null);
    }
  };

  const loadFileFindings = async (filePath, scanId = null) => {
    try {
      const token = localStorage.getItem('token');
      
      const allFindings = [];
      
      console.log('[RealtimeScanResults] Loading findings for file:', filePath, 'scanId:', scanId);
      
      // Try to load from all scans that might have findings for this file
      // First, try with provided scanId
      const scansToCheck = scanId ? [scanId] : [];
      
      // Also check all scans from filesStatus
      if (filesStatus?.scans) {
        for (const scan of filesStatus.scans) {
          if (scan.id && !scansToCheck.includes(scan.id)) {
            scansToCheck.push(scan.id);
          }
        }
      }
      
      console.log('[RealtimeScanResults] Checking scans:', scansToCheck.length);
      
      // Check all scans
      for (const sid of scansToCheck) {
        try {
          const scanRes = await axios.get(`/api/scans/${sid}?token=${token}`);
          if (scanRes.data?.findings && Array.isArray(scanRes.data.findings)) {
            // Try exact match first
            let fileFindings = scanRes.data.findings.filter(f => {
              const fFile = f.file || '';
              // Exact match
              if (fFile === filePath) return true;
              // Check if file path ends with the target (for relative paths)
              if (fFile.endsWith(filePath) || filePath.endsWith(fFile)) return true;
              // Check if basenames match
              const fBase = fFile.split('/').pop();
              const targetBase = filePath.split('/').pop();
              if (fBase === targetBase) return true;
              return false;
            });
            
            if (fileFindings.length > 0) {
              console.log(`[RealtimeScanResults] Found ${fileFindings.length} findings in scan ${sid.substring(0, 12)}...`);
              allFindings.push(...fileFindings);
            }
          }
        } catch (e) {
          console.error(`Failed to load findings for scan ${sid}:`, e);
        }
      }
      
      // Remove duplicates (same file, line, rule_id)
      const uniqueFindings = [];
      const seen = new Set();
      for (const f of allFindings) {
        const key = `${f.file || ''}-${f.line || 0}-${f.rule_id || ''}`;
        if (!seen.has(key)) {
          seen.add(key);
          uniqueFindings.push(f);
        }
      }
      
      console.log('[RealtimeScanResults] Total unique findings:', uniqueFindings.length);
      
      // If no findings found but file is marked as scanned, log for debugging
      if (uniqueFindings.length === 0) {
        console.log('[RealtimeScanResults] No findings found for:', filePath);
        console.log('[RealtimeScanResults] Available scans:', filesStatus?.scans?.map(s => ({ id: s.id, status: s.status, findings_count: s.findings_count })));
      }
      
      setFileFindings(uniqueFindings);
      setSelectedFile(filePath);
    } catch (e) {
      console.error('Failed to load file findings:', e);
      setFileFindings([]);
    }
  };

  // Recursively filter file tree based on search and filter
  const filterTree = (tree, searchTerm, statusFilter) => {
    if (!tree || typeof tree !== 'object') {
      console.log('[filterTree] Empty or invalid tree:', tree);
      return null;
    }
    
    const filtered = {};
    
    for (const [name, node] of Object.entries(tree)) {
      // Check if current node matches filter
      let nodeMatches = true;
      if (node.type === 'file') {
        // For files, check status and search term
        if (statusFilter !== 'ALL') {
          // Support both "scanned" and "completed" for backward compatibility
          const fileStatus = node.status === 'completed' ? 'scanned' : node.status;
          if (fileStatus !== statusFilter) {
            nodeMatches = false;
          }
        }
        if (searchTerm && !node.path.toLowerCase().includes(searchTerm.toLowerCase())) {
          nodeMatches = false;
        }
      } else if (node.type === 'directory') {
        // For directories, recursively check children
        const filteredChildren = filterTree(node.children, searchTerm, statusFilter);
        if (filteredChildren && Object.keys(filteredChildren).length > 0) {
          // Directory has matching children
          filtered[name] = {
            ...node,
            children: filteredChildren
          };
        }
        nodeMatches = false; // Don't include directory itself, only if it has matching children
      }
      
      if (nodeMatches) {
        filtered[name] = node;
      }
    }
    
    const result = Object.keys(filtered).length > 0 ? filtered : null;
    console.log('[filterTree] Result:', result ? `${Object.keys(result).length} items` : 'null', 'filter:', statusFilter, 'search:', searchTerm);
    return result;
  };
  
  const filteredTree = useMemo(() => {
    if (!filesStatus?.file_tree) {
      console.log('[RealtimeScanResults] No file_tree in filesStatus');
      return null;
    }
    const result = filterTree(filesStatus.file_tree, search, filter);
    return result;
  }, [filesStatus?.file_tree, search, filter]);

  const getStatusIcon = (status) => {
    switch (status) {
      case 'scanned':
      case 'completed': // Support both for backward compatibility
        return <FiCheckCircle className="w-5 h-5 text-green-400" />;
      case 'scanning':
        return <FiLoader className="w-5 h-5 text-blue-400 animate-spin" />;
      case 'queued':
        return <FiClock className="w-5 h-5 text-yellow-400" />;
      case 'not_scanned':
        return <FiFileText className="w-5 h-5 text-gray-400" />;
      default:
        return <FiFileText className="w-5 h-5 text-gray-400" />;
    }
  };

  const getStatusBadge = (status) => {
    const badges = {
      scanned: 'bg-green-500/20 text-green-400',
      completed: 'bg-green-500/20 text-green-400', // Support both
      scanning: 'bg-blue-500/20 text-blue-400',
      queued: 'bg-yellow-500/20 text-yellow-400',
      not_scanned: 'bg-gray-500/20 text-gray-400'
    };
    return badges[status] || badges.not_scanned;
  };

  if (loading) {
    return (
      <PageLayout>
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
          <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-lg shadow p-8">
            <div className="flex items-center justify-center">
              <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-cyan-400"></div>
            </div>
            <p className="text-center mt-4 text-gray-400">
              Loading files status...
            </p>
          </div>
        </div>
      </PageLayout>
    );
  }

  if (!filesStatus) {
    return (
      <PageLayout>
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
          <div className="bg-red-500/20 border border-red-500/30 rounded-xl p-4 flex items-center gap-3">
            <FiAlertCircle className="w-5 h-5 text-red-400" />
            <p className="text-sm text-red-400">Failed to load files status</p>
          </div>
        </div>
      </PageLayout>
    );
  }

  return (
    <PageLayout>
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        {/* Header */}
        <div className="mb-6 flex items-center justify-between">
          <div>
            <button
              onClick={() => navigate('/profile')}
              className="flex items-center gap-2 text-gray-400 hover:text-cyan-400 transition-colors mb-4"
            >
              <FiArrowLeft className="w-5 h-5" />
              Back to Profile
            </button>
            <h1 className="text-4xl md:text-5xl font-black mb-2 bg-gradient-to-r from-cyan-400 to-blue-400 bg-clip-text text-transparent flex items-center gap-3">
              <FiCode className="w-10 h-10 text-cyan-400" />
              Real-time Scan Results
            </h1>
            <p className="text-gray-400 break-all">
              {filesStatus.path}
            </p>
          </div>
        </div>

        {/* Statistics */}
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4 mb-6">
          <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-xl p-4">
            <div className="text-sm text-gray-400 mb-1">Total Files</div>
            <div className="text-2xl font-bold text-white">{filesStatus.total_files}</div>
          </div>
          <div className="bg-[#0f1429]/50 border border-green-500/20 rounded-xl p-4">
            <div className="text-sm text-gray-400 mb-1">Scanned</div>
            <div className="text-2xl font-bold text-green-400">{filesStatus.scanned_files}</div>
          </div>
          <div className="bg-[#0f1429]/50 border border-blue-500/20 rounded-xl p-4">
            <div className="text-sm text-gray-400 mb-1">Scanning</div>
            <div className="text-2xl font-bold text-blue-400">{filesStatus.scanning_files}</div>
          </div>
          <div className="bg-[#0f1429]/50 border border-yellow-500/20 rounded-xl p-4">
            <div className="text-sm text-gray-400 mb-1">Queued</div>
            <div className="text-2xl font-bold text-yellow-400">{filesStatus.queued_files}</div>
          </div>
        </div>

        {/* Filters */}
        <div className="mb-6 flex flex-wrap gap-4">
          <div className="flex items-center gap-2 flex-1 min-w-[200px]">
            <FiSearch className="w-5 h-5 text-gray-400" />
            <input
              type="text"
              placeholder="Search files..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="flex-1 px-4 py-2 bg-[#1a1f3a] border border-cyan-500/20 rounded-lg text-white placeholder-gray-500 focus:outline-none focus:border-cyan-500/50"
            />
          </div>
          <div className="flex items-center gap-2">
            <FiFilter className="w-5 h-5 text-gray-400" />
            <select
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              className="px-4 py-2 bg-[#1a1f3a] border border-cyan-500/20 rounded-lg text-white focus:outline-none focus:border-cyan-500/50"
            >
              <option value="ALL">All Files</option>
              <option value="scanned">Scanned</option>
              <option value="scanning">Scanning</option>
              <option value="queued">Queued</option>
              <option value="not_scanned">Not Scanned</option>
            </select>
          </div>
        </div>

        {/* Files List */}
        {selectedFile ? (
          <div>
            <button
              onClick={() => {
                setSelectedFile(null);
                setFileFindings([]);
              }}
              className="mb-4 flex items-center gap-2 text-cyan-400 hover:text-cyan-300 transition-colors"
            >
              <FiArrowLeft className="w-5 h-5" />
              Back to Files List
            </button>
            
            <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-xl p-6 mb-6">
              <h2 className="text-2xl font-bold text-white mb-4 flex items-center gap-2">
                <FiCode className="w-6 h-6" />
                {selectedFile}
              </h2>
              
              {/* Show progress for scanning/queued files */}
              {(() => {
                // Find file status from filesStatus
                const fileStatus = filesStatus?.files?.find(f => f.file === selectedFile);
                if (fileStatus && (fileStatus.status === 'scanning' || fileStatus.status === 'queued') && fileStatus.total_rules > 0) {
                  const progress = ((fileStatus.checked_rules || 0) / fileStatus.total_rules * 100).toFixed(0);
                  return (
                    <div className="mb-4 p-4 bg-[#1a1f3a] border border-blue-500/20 rounded-lg">
                      <div className="flex items-center justify-between mb-2">
                        <span className="text-sm font-medium text-white">
                          {fileStatus.status === 'scanning' ? 'Scanning in progress...' : 'Queued for scanning...'}
                        </span>
                        <span className="text-sm text-gray-400">
                          {fileStatus.checked_rules || 0}/{fileStatus.total_rules} rules
                        </span>
                      </div>
                      <div className="w-full bg-gray-700 rounded-full h-3">
                        <div 
                          className={`h-3 rounded-full transition-all ${fileStatus.status === 'scanning' ? 'bg-blue-500' : 'bg-yellow-500'}`}
                          style={{ width: `${progress}%` }}
                        />
                      </div>
                      <p className="text-xs text-gray-400 mt-2">
                        Progress: {progress}%
                      </p>
                    </div>
                  );
                }
                return null;
              })()}
              
              {/* Severity Filter for Findings */}
              {fileFindings.length > 0 && (
                <div className="mb-4 flex items-center gap-4">
                  <div className="flex items-center gap-2">
                    <FiFilter className="w-5 h-5 text-gray-400" />
                    <span className="text-sm text-gray-400">Filter by Severity:</span>
                  </div>
                  <div className="flex gap-2">
                    {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(sev => (
                      <button
                        key={sev}
                        onClick={() => setSeverityFilter(sev)}
                        className={`px-3 py-1.5 rounded-lg text-sm font-medium transition-colors ${
                          severityFilter === sev
                            ? sev === 'CRITICAL' ? 'bg-red-500/30 text-red-400 border border-red-500/50' :
                              sev === 'HIGH' ? 'bg-orange-500/30 text-orange-400 border border-orange-500/50' :
                              sev === 'MEDIUM' ? 'bg-yellow-500/30 text-yellow-400 border border-yellow-500/50' :
                              sev === 'LOW' ? 'bg-blue-500/30 text-blue-400 border border-blue-500/50' :
                              'bg-cyan-500/30 text-cyan-400 border border-cyan-500/50'
                            : 'bg-[#1a1f3a] text-gray-400 border border-cyan-500/20 hover:border-cyan-500/40'
                        }`}
                      >
                        {sev}
                      </button>
                    ))}
                  </div>
                  <div className="ml-auto text-sm text-gray-400">
                    Showing {fileFindings.filter(f => severityFilter === 'ALL' || (f.severity || '').toUpperCase() === severityFilter).length} of {fileFindings.length} findings
                  </div>
                </div>
              )}
              
              {fileFindings.filter(f => severityFilter === 'ALL' || (f.severity || '').toUpperCase() === severityFilter).length > 0 ? (
                <div className="space-y-4">
                  {fileFindings
                    .filter(f => severityFilter === 'ALL' || (f.severity || '').toUpperCase() === severityFilter)
                    .map((finding, idx) => (
                    <div key={idx} className="bg-[#1a1f3a] border border-cyan-500/10 rounded-lg p-4">
                      <div className="flex items-start justify-between mb-2">
                        <SeverityBadge severity={finding.severity} />
                        <span className="text-sm text-gray-400">Line {finding.line}</span>
                      </div>
                      <h3 className="text-white font-medium mb-2">{finding.rule_id}</h3>
                      {finding.description && (
                        <div className="text-gray-300 text-sm mb-2">
                          <MarkdownRenderer content={finding.description} />
                        </div>
                      )}
                      {finding.code_snippet && (
                        <pre className="bg-[#0f1429] p-3 rounded text-sm text-gray-300 overflow-x-auto">
                          {finding.code_snippet}
                        </pre>
                      )}
                      {finding.recommendation && (
                        <div className="mt-3 p-3 bg-green-500/10 border border-green-500/20 rounded">
                          <p className="text-green-400 text-sm font-medium mb-1">Recommendation:</p>
                          <div className="text-gray-300 text-sm">
                            <MarkdownRenderer content={finding.recommendation} />
                          </div>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              ) : (
                <div className="text-center py-8">
                  <FiCheckCircle className="w-16 h-16 mx-auto mb-4 text-green-400" />
                  <h3 className="text-lg font-medium text-white mb-2">No Findings</h3>
                  <p className="text-gray-400">This file has been scanned and no issues were found.</p>
                </div>
              )}
            </div>
          </div>
        ) : (
          <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-xl p-6">
            <h2 className="text-2xl font-bold text-white mb-4 flex items-center gap-2">
              <FiFileText className="w-6 h-6" />
              File Tree
            </h2>
            
            {(() => {
              const treeToShow = filteredTree || filesStatus?.file_tree;
              console.log('[RealtimeScanResults] Rendering FileTree:', {
                hasFilteredTree: !!filteredTree,
                hasFileTree: !!filesStatus?.file_tree,
                treeToShowKeys: treeToShow ? Object.keys(treeToShow).length : 0,
                filter,
                search
              });
              
              if (!treeToShow || Object.keys(treeToShow).length === 0) {
                return (
                  <div className="text-center py-8">
                    <FiFileText className="w-16 h-16 mx-auto mb-4 text-gray-400" />
                    <h3 className="text-lg font-medium text-white mb-2">No Files Found</h3>
                    <p className="text-gray-400">
                      {filter && filter !== 'ALL' ? `No files match filter: ${filter}` : 'Files are being scanned or no files match the selected filter'}
                    </p>
                  </div>
                );
              }
              
              return (
                <FileTree
                  tree={treeToShow}
                  initialExpandedPaths={expandedPaths}
                  onFileClick={(node) => {
                    // Allow clicking on scanned, scanning, and queued files to view progress/findings
                    if (node.status === 'scanned' || node.status === 'completed' || node.status === 'scanning' || node.status === 'queued') {
                      loadFileFindings(node.path, node.scan_id);
                    }
                  }}
                  onDirectoryClick={(node) => {
                    // Directory click - could navigate deeper in future
                  }}
                  onExpandedChange={(paths) => {
                    // Save expanded paths to localStorage
                    setExpandedPaths(paths);
                    try {
                      localStorage.setItem(`expandedPaths_${encodedPath}`, JSON.stringify(Array.from(paths)));
                    } catch (e) {
                      console.error('Error saving expanded paths:', e);
                    }
                  }}
                />
              );
            })()}
          </div>
        )}
      </div>
    </PageLayout>
  );
}

export default RealtimeScanResults;

