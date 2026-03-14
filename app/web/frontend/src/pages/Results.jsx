import React, { useState, useEffect, useMemo } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { PageLayout } from '../components/layout';
import { MarkdownRenderer, SeverityBadge, Tabs } from '../components/ui';
import { 
  FiArrowLeft, 
  FiSearch, 
  FiFileText, 
  FiCheckCircle, 
  FiClock, 
  FiXCircle,
  FiAlertTriangle,
  FiFilter,
  FiChevronDown,
  FiDownload,
  FiCopy,
  FiCode,
  FiMapPin,
  FiInfo
} from 'react-icons/fi';
import { BiErrorAlt } from 'react-icons/bi';
import axios from 'axios';

function Results() {
  const { scanId } = useParams();
  const navigate = useNavigate();
  const [scan, setScan] = useState(null);
  const [loading, setLoading] = useState(true);
  const [scanProgress, setScanProgress] = useState(null);
  const [filter, setFilter] = useState('ALL');
  const [search, setSearch] = useState('');
  const [sortBy, setSortBy] = useState('severity'); // severity, file, line
  const [expandedFinding, setExpandedFinding] = useState(null);
  const [viewMode, setViewMode] = useState('list'); // list, grid, byFile
  const [expandedFiles, setExpandedFiles] = useState(new Set());
  const [exportMenuOpen, setExportMenuOpen] = useState(false);
  const [fpMap, setFpMap] = useState({}); // { findingIndex: true/false }
  const [fpLoading, setFpLoading] = useState(null);
  const [autofixData, setAutofixData] = useState({}); // { idx: {fixed_code, explanation} }
  const [autofixLoading, setAutofixLoading] = useState(null);
  const [minExploitability, setMinExploitability] = useState(0);
  const [baselineId, setBaselineId] = useState(null);
  const [diffMode, setDiffMode] = useState(false);
  const [diffFindings, setDiffFindings] = useState(null);

  useEffect(() => {
    if (!scanId) {
      setLoading(false);
      return;
    }
    loadData();
    const interval = setInterval(loadData, 1500);
    // Fetch current baseline once
    const token = localStorage.getItem('token');
    axios.get(`/api/scans/baseline?token=${token}`)
      .then(res => { if (res.data?.baseline_id) setBaselineId(res.data.baseline_id); })
      .catch(() => {});
    return () => clearInterval(interval);
  }, [scanId]);

  const loadData = async () => {
    try {
      const token = localStorage.getItem('token');
      const [scanRes, progressRes] = await Promise.all([
        axios.get(`/api/scans/${scanId}?token=${token}`).catch((err) => {
          console.error('[Results] Error loading scan:', err.response?.data || err.message);
          return { data: null };
        }),
        axios.get(`/api/scan/${scanId}/progress?token=${token}`).catch((err) => {
          console.error('[Results] Error loading progress:', err.response?.data || err.message);
          return { data: null };
        })
      ]);
      
      console.log('[Results] Scan response:', scanRes.data);
      console.log('[Results] Progress response:', progressRes.data);
      
      if (scanRes.data && !scanRes.data.error) {
        const findings = scanRes.data.findings || [];
        console.log('[Results] Received scan data:', {
          id: scanRes.data.id,
          findings_count: findings.length,
          status: scanRes.data.status,
          findings_sample: findings[0] || null,
          findings_keys: findings.length > 0 ? Object.keys(findings[0]) : []
        });
        console.log('[Results] All findings:', JSON.stringify(findings, null, 2));
        console.log('[Results] Full scan object:', JSON.stringify(scanRes.data, null, 2));
        console.log('[Results] Setting scan in state, findings count:', findings.length);
        setScan(scanRes.data);
        // Force a re-render check
        setTimeout(() => {
          console.log('[Results] After setScan, checking state...');
        }, 100);
      } else if (scanRes.data?.error) {
        console.error('[Results] Scan error:', scanRes.data.error);
        // Still set scan to show error state
        setScan({ id: scanId, status: 'error', error: scanRes.data.error });
      }
      
      if (progressRes.data && !progressRes.data.error) {
        setScanProgress(progressRes.data);
        // If we don't have scan data yet but have progress, create minimal scan object
        // BUT only if we haven't already set scan from scanRes.data
        if (!scanRes.data && !scan && progressRes.data.status) {
          setScan({ 
            id: scanId, 
            status: progressRes.data.status,
            findings: [],
            findings_count: 0
          });
        }
      }
      
      setLoading(false);
    } catch (e) {
      console.error('[Results] Exception loading data:', e);
      setLoading(false);
    }
  };

  const findings = scan?.findings || [];

  // Initialize fpMap from server data on load
  React.useEffect(() => {
    if (findings.length > 0) {
      const init = {};
      findings.forEach((f, i) => { if (f.is_false_positive) init[i] = true; });
      setFpMap(init);
    }
  }, [scan?.id]);

  const toggleFP = async (findingGlobalIdx, reason = '') => {
    setFpLoading(findingGlobalIdx);
    try {
      const token = localStorage.getItem('token');
      const res = await axios.post(
        `/api/findings/${scanId}/${findingGlobalIdx}/false-positive?token=${token}`,
        { reason }
      );
      setFpMap(prev => ({ ...prev, [findingGlobalIdx]: res.data.is_false_positive }));
    } catch (e) {
      console.error('FP toggle failed:', e);
    } finally {
      setFpLoading(null);
    }
  };
  
  const requestAutofix = async (idx) => {
    setAutofixLoading(idx);
    try {
      const token = localStorage.getItem('token');
      const res = await axios.post(`/api/ai/autofix?token=${token}`, { scan_id: scanId, finding_index: idx });
      setAutofixData(prev => ({ ...prev, [idx]: res.data }));
    } catch (e) {
      console.error('Autofix failed:', e);
    } finally {
      setAutofixLoading(null);
    }
  };

  // Debug logging
  useEffect(() => {
    if (scan) {
      console.log('[Results] Current scan findings:', {
        findings_count: findings.length,
        findings: findings,
        scan_findings: scan.findings,
        scan_findings_count: scan.findings?.length || 0,
        scan_object_keys: Object.keys(scan),
        has_findings_key: 'findings' in scan,
        findings_type: typeof scan.findings,
        findings_is_array: Array.isArray(scan.findings)
      });
    }
  }, [scan, findings]);
  
  const filteredFindings = useMemo(() => {
    console.log('[Results] Filtering findings:', {
      total_findings: findings.length,
      findings: findings,
      filter: filter,
      search: search,
      sortBy: sortBy
    });
    
    let filtered = [...findings];
    
    // Filter by severity
    if (filter !== 'ALL') {
      const before = filtered.length;
      filtered = filtered.filter(f => (f.severity || '').toUpperCase() === filter);
      console.log('[Results] After severity filter:', { before, after: filtered.length, filter });
    }

    // Filter by exploitability threshold
    if (minExploitability > 0) {
      filtered = filtered.filter(f => (f.exploitability_score ?? 0) >= minExploitability);
    }
    
    // Search filter
    if (search) {
      const before = filtered.length;
      const q = search.toLowerCase();
      filtered = filtered.filter(f => {
        const file = f.file || f.file_path || '';
        return file.toLowerCase().includes(q) ||
        (f.rule_id || '').toLowerCase().includes(q) ||
        (f.rule_name || '').toLowerCase().includes(q) ||
        (f.description || '').toLowerCase().includes(q) ||
        (f.vulnerability_type || '').toLowerCase().includes(q) ||
        (f.cwe_id || '').toLowerCase().includes(q);
      });
      console.log('[Results] After search filter:', { before, after: filtered.length, search: q });
    }
    
    // Sort
    filtered.sort((a, b) => {
      const severityOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
      const aSev = (a.severity || 'LOW').toUpperCase();
      const bSev = (b.severity || 'LOW').toUpperCase();
      
      if (sortBy === 'severity') {
        return (severityOrder[aSev] || 999) - (severityOrder[bSev] || 999);
      } else if (sortBy === 'file') {
        const aFile = a.file || a.file_path || '';
        const bFile = b.file || b.file_path || '';
        return aFile.localeCompare(bFile);
      } else if (sortBy === 'line') {
        const aLine = a.line || a.line_number || 0;
        const bLine = b.line || b.line_number || 0;
        return aLine - bLine;
      } else if (sortBy === 'exploitability') {
        return (b.exploitability_score ?? 0) - (a.exploitability_score ?? 0);
      }
      return 0;
    });

    console.log('[Results] Final filtered findings:', { count: filtered.length, findings: filtered });

    return filtered;
  }, [findings, filter, search, sortBy, minExploitability]);

  const stats = useMemo(() => {
    const s = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    findings.forEach(f => {
      const sev = (f.severity || 'LOW').toUpperCase();
      if (s[sev] !== undefined) s[sev]++;
    });
    return s;
  }, [findings]);

  // Group findings by file
  const findingsByFile = useMemo(() => {
    const grouped = {};
    filteredFindings.forEach(f => {
      const file = f.file || f.file_path || 'Unknown';
      if (!grouped[file]) {
        grouped[file] = [];
      }
      grouped[file].push(f);
    });
    return grouped;
  }, [filteredFindings]);

  const toggleFile = (file) => {
    const newExpanded = new Set(expandedFiles);
    if (newExpanded.has(file)) {
      newExpanded.delete(file);
    } else {
      newExpanded.add(file);
    }
    setExpandedFiles(newExpanded);
  };

  if (loading) {
    return (
      <PageLayout>
        <div className="min-h-screen flex items-center justify-center">
        <div className="w-12 h-12 border-3 border-cyan-400 border-t-transparent rounded-full animate-spin"></div>
      </div>
      </PageLayout>
    );
  }

  const isRunning = scan?.status === 'running' || scan?.status === 'queued';
  
  // Show loading if scan is not loaded yet
  if (!scan && !loading) {
    return (
      <PageLayout>
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
          <div className="text-center py-12">
            <FiClock className="w-12 h-12 mx-auto mb-4 text-cyan-400 animate-spin" />
            <p className="text-gray-400">Loading scan data...</p>
          </div>
        </div>
      </PageLayout>
    );
  }

  const setAsBaseline = async () => {
    try {
      const token = localStorage.getItem('token');
      await axios.post(`/api/scans/${scanId}/baseline?token=${token}`);
      setBaselineId(scanId);
    } catch (e) {
      console.error('Set baseline failed:', e);
    }
  };

  const showDiff = async () => {
    try {
      const token = localStorage.getItem('token');
      const res = await axios.get(`/api/scans/${scanId}/diff/${baselineId}?token=${token}`);
      const newVulns = res.data?.comparison?.new_vulnerabilities || res.data?.new_vulnerabilities || [];
      setDiffFindings(newVulns);
      setDiffMode(true);
    } catch (e) {
      console.error('Diff failed:', e);
    }
  };

  const exportResults = async (format = 'json') => {
    try {
      const token = localStorage.getItem('token');
      const response = await axios.get(`/api/scans/${scanId}/export/${format}?token=${token}`, {
        responseType: format === 'pdf' ? 'blob' : 'blob'
      });
      
      const blob = new Blob([response.data], {
        type: format === 'json' ? 'application/json' : 
              format === 'csv' ? 'text/csv' : 
              'application/pdf'
      });
      
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `scan-${scanId}.${format}`;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);
    } catch (error) {
      console.error('[Results] Export error:', error);
      alert(`Failed to export: ${error.response?.data?.error || error.message}`);
    }
  };

  return (
    <PageLayout>
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        {/* Header */}
        <div className="mb-8">
          <button 
            onClick={() => navigate('/dashboard')} 
            className="inline-flex items-center gap-2 text-cyan-400 hover:text-cyan-300 mb-4 transition-colors"
          >
            <FiArrowLeft className="w-4 h-4" />
            Back to Dashboard
          </button>
          <div className="flex items-center justify-between">
            <div>
              <h1 className="text-4xl md:text-5xl font-black mb-2 bg-gradient-to-r from-cyan-400 to-blue-400 bg-clip-text text-transparent">
            Scan Results
          </h1>
          <p className="text-gray-400 font-mono text-sm">{scanId}</p>
            </div>
            {scan?.status === 'completed' && (
              <div className="flex items-center gap-2">
                <button
                  onClick={setAsBaseline}
                  className="inline-flex items-center gap-2 px-4 py-2 bg-indigo-500/20 border border-indigo-500/30 rounded-lg hover:bg-indigo-500/30 transition text-sm text-indigo-300"
                  title="Mark this scan as the baseline for future comparisons"
                >
                  Set as Baseline{baselineId === scanId ? ' ✓' : ''}
                </button>
                {baselineId && baselineId !== scanId && !diffMode && (
                  <button
                    onClick={showDiff}
                    className="inline-flex items-center gap-2 px-4 py-2 bg-yellow-500/20 border border-yellow-500/30 rounded-lg hover:bg-yellow-500/30 transition text-sm text-yellow-300"
                  >
                    Show New Only
                  </button>
                )}
                {diffMode && (
                  <button
                    onClick={() => { setDiffMode(false); setDiffFindings(null); }}
                    className="inline-flex items-center gap-2 px-4 py-2 bg-yellow-500/20 border border-yellow-500/30 rounded-lg hover:bg-yellow-500/30 transition text-sm text-yellow-300"
                  >
                    Show All
                  </button>
                )}
              <div className="relative">
                <button
                  onClick={() => setExportMenuOpen(!exportMenuOpen)}
                  className="inline-flex items-center gap-2 px-4 py-2 bg-cyan-500/20 border border-cyan-500/30 rounded-lg hover:bg-cyan-500/30 transition"
                >
                  <FiDownload className="w-4 h-4" />
                  Export
                </button>
                {exportMenuOpen && (
                  <>
                    <div 
                      className="fixed inset-0 z-40" 
                      onClick={() => setExportMenuOpen(false)}
                    ></div>
                    <div className="absolute right-0 top-full mt-2 bg-[#1a1f3a] border border-cyan-500/30 rounded-lg shadow-xl z-50 min-w-[150px]">
                      <button
                        onClick={() => exportResults('json')}
                        className="w-full text-left px-4 py-2 hover:bg-cyan-500/20 rounded-t-lg transition text-sm text-white"
                      >
                        Export JSON
                      </button>
                      <button
                        onClick={() => exportResults('csv')}
                        className="w-full text-left px-4 py-2 hover:bg-cyan-500/20 transition text-sm text-white"
                      >
                        Export CSV
                      </button>
                      <button
                        onClick={() => exportResults('pdf')}
                        className="w-full text-left px-4 py-2 hover:bg-cyan-500/20 rounded-b-lg transition text-sm text-white"
                      >
                        Export PDF
                      </button>
                    </div>
                  </>
                )}
              </div>
              </div>
            )}
          </div>
        </div>

        {/* Status Banner */}
        {scan ? (
          <div className={`mb-8 p-6 rounded-2xl backdrop-blur-xl ${
            scan?.status === 'completed' ? 'bg-gradient-to-r from-green-600/20 to-emerald-600/20 border border-green-500/30' :
            scan?.status === 'running' || scan?.status === 'queued' ? 'bg-gradient-to-r from-blue-600/20 to-cyan-600/20 border border-blue-500/30' :
            'bg-gradient-to-r from-red-600/20 to-orange-600/20 border border-red-500/30'
          }`}>
            <div className="flex items-center justify-between">
              <div className="flex items-center space-x-4">
                {scan?.status === 'completed' ? (
                  <FiCheckCircle className="w-12 h-12 text-green-400" />
                ) : scan?.status === 'running' || scan?.status === 'queued' ? (
                  <FiClock className="w-12 h-12 text-blue-400 animate-spin" />
                ) : (
                  <FiXCircle className="w-12 h-12 text-red-400" />
                )}
                <div>
                  <h3 className="text-xl font-bold text-white">{scan?.status?.toUpperCase() || 'LOADING'}</h3>
                  {isRunning && scanProgress && (
                    <p className="text-sm text-gray-300">{scanProgress.checked_rules || 0} / {scanProgress.total_rules || 0} rules</p>
                  )}
                  {scan?.error && (
                    <p className="text-sm text-red-300 mt-1">{scan.error}</p>
                  )}
                </div>
              </div>
              {isRunning && scanProgress && (
                <div className="w-64 h-3 bg-gray-800 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-gradient-to-r from-cyan-500 to-blue-500 rounded-full transition-all"
                    style={{ width: `${Math.min(100, ((scanProgress.checked_rules || 0) / (scanProgress.total_rules || 1)) * 100)}%` }}
                  ></div>
                </div>
              )}
            </div>
          </div>
        ) : (
          <div className="mb-8 p-6 rounded-2xl backdrop-blur-xl bg-gradient-to-r from-blue-600/20 to-cyan-600/20 border border-blue-500/30">
            <div className="flex items-center space-x-4">
              <FiClock className="w-12 h-12 text-blue-400 animate-spin" />
              <div>
                <h3 className="text-xl font-bold text-white">LOADING</h3>
                <p className="text-sm text-gray-300">Loading scan data...</p>
              </div>
            </div>
          </div>
        )}

        {/* Diff Mode Banner */}
        {diffMode && diffFindings && (
          <div className="mb-4 px-4 py-3 rounded-xl bg-yellow-500/10 border border-yellow-500/30 flex items-center justify-between">
            <span className="text-yellow-300 text-sm font-medium">
              Showing {diffFindings.length} new finding{diffFindings.length !== 1 ? 's' : ''} vs baseline
            </span>
            <button
              onClick={() => { setDiffMode(false); setDiffFindings(null); }}
              className="text-xs text-yellow-400 underline hover:text-yellow-300"
            >
              Show All
            </button>
          </div>
        )}

        {/* Stats */}
        <div className="grid grid-cols-2 md:grid-cols-5 gap-4 mb-8">
          <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-xl p-4 text-center backdrop-blur-xl">
            <div className="flex items-center justify-center gap-2 mb-2">
              <FiFileText className="w-4 h-4 text-cyan-400" />
              <div className="text-sm text-gray-400">Files</div>
            </div>
            <div className="text-3xl font-black text-cyan-400">{scan?.statistics?.total_files || new Set(findings.map(f => f.file || f.file_path)).size}</div>
          </div>
          {['CRITICAL','HIGH','MEDIUM','LOW'].map(sev => (
            <div key={sev} className={`bg-[#0f1429]/50 border rounded-xl p-4 text-center backdrop-blur-xl ${
              sev === 'CRITICAL' ? 'border-red-500/20' :
              sev === 'HIGH' ? 'border-orange-500/20' :
              sev === 'MEDIUM' ? 'border-yellow-500/20' :
              'border-blue-500/20'
            }`}>
              <div className="flex items-center justify-center gap-2 mb-2">
                {sev === 'CRITICAL' ? <BiErrorAlt className="w-4 h-4 text-red-400" /> :
                 sev === 'HIGH' ? <FiAlertTriangle className="w-4 h-4 text-orange-400" /> :
                 sev === 'MEDIUM' ? <FiAlertTriangle className="w-4 h-4 text-yellow-400" /> :
                 <FiInfo className="w-4 h-4 text-blue-400" />}
                <div className="text-xs text-gray-400">{sev}</div>
              </div>
              <div className={`text-3xl font-black ${
                sev === 'CRITICAL' ? 'text-red-400' :
                sev === 'HIGH' ? 'text-orange-400' :
                sev === 'MEDIUM' ? 'text-yellow-400' :
                'text-blue-400'
              }`}>
                {stats[sev] || 0}
              </div>
            </div>
          ))}
        </div>

        {/* Filters and Search */}
        <div className="mb-6 bg-[#0f1429]/50 border border-cyan-500/20 rounded-xl p-4 backdrop-blur-xl">
          <div className="flex flex-col md:flex-row gap-4">
            <div className="flex-1 relative">
              <FiSearch className="absolute left-3 top-1/2 transform -translate-y-1/2 w-5 h-5 text-gray-400" />
            <input
              type="text"
                placeholder="Search findings by file, rule, description..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
                className="w-full pl-10 pr-4 py-2 bg-[#1a1f3a] border border-cyan-500/20 rounded-lg focus:outline-none focus:border-cyan-500/50 text-white placeholder-gray-500"
            />
            </div>
            <div className="flex items-center gap-2">
              <FiFilter className="w-5 h-5 text-gray-400" />
              <select
                value={sortBy}
                onChange={(e) => setSortBy(e.target.value)}
                className="px-4 py-2 bg-[#1a1f3a] border border-cyan-500/20 rounded-lg focus:outline-none focus:border-cyan-500/50 text-white"
              >
                <option value="severity">Sort by Severity</option>
                <option value="file">Sort by File</option>
                <option value="line">Sort by Line</option>
                <option value="exploitability">Sort by Exploitability</option>
              </select>
            </div>
          </div>
          {/* Exploitability threshold slider */}
          <div className="mt-3 flex items-center gap-3">
            <span className="text-xs text-gray-400 whitespace-nowrap">Min Exploitability:</span>
            <input
              type="range"
              min={0} max={1} step={0.05}
              value={minExploitability}
              onChange={e => setMinExploitability(parseFloat(e.target.value))}
              className="flex-1 accent-purple-500"
            />
            <span className="text-xs font-mono text-purple-300 w-8 text-right">{minExploitability.toFixed(2)}</span>
          </div>
          
          {/* Severity Filter Tabs */}
          <div className="mt-4">
            <Tabs
              tabs={[
                { value: 'ALL', label: 'All', badge: findings.length },
                { value: 'CRITICAL', label: 'Critical', badge: stats.CRITICAL },
                { value: 'HIGH', label: 'High', badge: stats.HIGH },
                { value: 'MEDIUM', label: 'Medium', badge: stats.MEDIUM },
                { value: 'LOW', label: 'Low', badge: stats.LOW },
              ]}
              activeTab={filter}
              onChange={setFilter}
              variant="pills"
            />
          </div>
        </div>

        {/* View Mode Toggle */}
        <div className="mb-6 bg-[#0f1429]/50 border border-cyan-500/20 rounded-xl p-4 backdrop-blur-xl">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <span className="text-gray-400 text-sm">View:</span>
              <button
                onClick={() => setViewMode('list')}
                className={`px-4 py-2 rounded-lg transition ${
                  viewMode === 'list'
                    ? 'bg-cyan-500/20 border border-cyan-500/50 text-cyan-400'
                    : 'bg-[#1a1f3a] border border-cyan-500/20 text-gray-400 hover:border-cyan-500/40'
                }`}
              >
                List
              </button>
                <button
                onClick={() => setViewMode('byFile')}
                className={`px-4 py-2 rounded-lg transition ${
                  viewMode === 'byFile'
                    ? 'bg-cyan-500/20 border border-cyan-500/50 text-cyan-400'
                    : 'bg-[#1a1f3a] border border-cyan-500/20 text-gray-400 hover:border-cyan-500/40'
                  }`}
                >
                Group by File
                </button>
            </div>
          </div>
        </div>

        {/* Findings */}
        {!scan ? (
          <div className="text-center py-12">
            <FiClock className="w-12 h-12 mx-auto mb-4 text-cyan-400 animate-spin" />
            <p className="text-gray-400">Loading scan data...</p>
          </div>
        ) : isRunning ? (
          <div className="text-center py-12">
            <FiClock className="w-12 h-12 mx-auto mb-4 text-cyan-400 animate-spin" />
            <p className="text-gray-400">Scanning in progress...</p>
            {scanProgress && (
              <p className="text-sm text-gray-500 mt-2">
                {scanProgress.checked_rules || 0} / {scanProgress.total_rules || 0} steps completed
              </p>
            )}
          </div>
        ) : (diffMode ? diffFindings : filteredFindings).length > 0 ? (
          viewMode === 'byFile' ? (
            // Grouped by File View
            <div className="space-y-4">
              {Object.entries(findingsByFile).map(([file, fileFindings]) => {
                const isExpanded = expandedFiles.has(file);
                const fileStats = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
                fileFindings.forEach(f => {
                  const sev = (f.severity || 'LOW').toUpperCase();
                  if (fileStats[sev] !== undefined) fileStats[sev]++;
                });
                
                return (
                  <div
                    key={file}
                    className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-xl overflow-hidden backdrop-blur-xl"
                  >
                    {/* File Header */}
                    <button
                      onClick={() => toggleFile(file)}
                      className="w-full p-4 bg-[#1a1f3a]/50 hover:bg-[#1a1f3a] transition flex items-center justify-between"
                    >
                      <div className="flex items-center gap-4 flex-1 text-left">
                        <FiChevronDown
                          className={`w-5 h-5 text-cyan-400 transition-transform ${isExpanded ? '' : '-rotate-90'}`}
                        />
                        <FiFileText className="w-5 h-5 text-cyan-400" />
                        <div className="flex-1">
                          <div className="font-bold text-white text-lg">{file.split('/').pop() || file}</div>
                          <div className="text-xs text-gray-400 font-mono mt-1">{file}</div>
                        </div>
                        <div className="flex items-center gap-3">
                          <span className="text-sm text-gray-400">{fileFindings.length} finding{fileFindings.length !== 1 ? 's' : ''}</span>
                          <div className="flex gap-1">
                            {fileStats.CRITICAL > 0 && (
                              <span className="px-2 py-1 bg-red-500/20 text-red-400 rounded text-xs font-bold">
                                {fileStats.CRITICAL}
                              </span>
                            )}
                            {fileStats.HIGH > 0 && (
                              <span className="px-2 py-1 bg-orange-500/20 text-orange-400 rounded text-xs font-bold">
                                {fileStats.HIGH}
                              </span>
                            )}
                            {fileStats.MEDIUM > 0 && (
                              <span className="px-2 py-1 bg-yellow-500/20 text-yellow-400 rounded text-xs font-bold">
                                {fileStats.MEDIUM}
                              </span>
                            )}
                          </div>
                        </div>
                      </div>
                    </button>

                    {/* File Findings */}
                    {isExpanded && (
                      <div className="p-4 pt-0 space-y-3">
                        {fileFindings.map((finding, idx) => {
                          const findingIdx = filteredFindings.indexOf(finding);
                          const isFindingExpanded = expandedFinding === findingIdx;
                          return (
                            <div
                              key={idx}
                              className="bg-[#1a1f3a]/50 border border-cyan-500/10 rounded-lg p-4 hover:border-cyan-500/30 transition"
                            >
                              <div className="flex items-start justify-between mb-3">
                                <div className="flex-1">
                                  <div className="flex items-center space-x-3 mb-2">
                                    <SeverityBadge severity={finding.severity} size="md" />
                                    {finding.exploitability_score != null && (
                                      <span className="text-xs px-2 py-0.5 rounded-full bg-purple-500/20 text-purple-300 font-mono">
                                        ⚡ {finding.exploitability_score}
                                      </span>
                                    )}
                                    <h4 className="text-base font-bold text-white">
                                      {finding.rule_name || finding.rule_id || finding.vulnerability_type || finding.tool_name || 'Security Issue'}
                                    </h4>
                                    {finding.cwe_id && (
                                      <span className="px-2 py-1 bg-cyan-500/10 text-cyan-300 rounded text-xs font-bold">
                                        {finding.cwe_id}
                                      </span>
                                    )}
                                  </div>
                                  {(finding.line || finding.line_number) && (
                                    <span className="flex items-center gap-2 text-sm text-gray-400">
                                      <FiMapPin className="w-3 h-3" />
                                      Line {finding.line || finding.line_number}
                                    </span>
                                  )}
                                </div>
                                <button
                                  onClick={() => setExpandedFinding(isFindingExpanded ? null : findingIdx)}
                                  className="text-cyan-400 hover:text-cyan-300 transition"
                                >
                                  <FiChevronDown className={`w-4 h-4 transition-transform ${isFindingExpanded ? '' : '-rotate-90'}`} />
                                </button>
                              </div>

                              {isFindingExpanded && (
                                <div className="mt-3 space-y-3 pt-3 border-t border-cyan-500/10">
                                  {finding.description && (
                                    <div className="text-gray-300 text-sm leading-relaxed">
                                      <MarkdownRenderer content={finding.description} />
                                    </div>
                                  )}
                                  {finding.code_snippet && (
                                    <div className="bg-[#0f1429] border border-cyan-500/10 rounded-lg p-3">
                                      <div className="flex items-center justify-between mb-2">
                                        <span className="text-xs text-gray-400 font-mono">Code Snippet</span>
                                        <button
                                          onClick={() => navigator.clipboard.writeText(finding.code_snippet)}
                                          className="text-gray-400 hover:text-cyan-400 transition"
                                        >
                                          <FiCopy className="w-3 h-3" />
                                        </button>
                                      </div>
                                      <pre className="text-xs text-gray-300 overflow-x-auto">
                                        <code>{finding.code_snippet}</code>
                                      </pre>
                                    </div>
                                  )}
                                  {finding.recommendation && (
                                    <div className="bg-gradient-to-r from-blue-900/20 to-indigo-900/20 border-l-4 border-blue-500 p-3 rounded-lg">
                                      <p className="text-sm font-bold text-blue-300 mb-1">Recommendation</p>
                                      <p className="text-blue-200 text-sm">{finding.recommendation}</p>
                                    </div>
                                  )}
                                </div>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          ) : (
          // List View
          <div className="space-y-4">
            {(diffMode ? diffFindings : filteredFindings).map((finding, idx) => {
              const isExpanded = expandedFinding === idx;
              return (
              <div
                key={idx}
                className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-xl p-6 backdrop-blur-xl hover:border-cyan-500/40 transition"
              >
                <div className="flex items-start justify-between mb-4">
                  <div className="flex-1">
                      <div className="flex items-center space-x-3 mb-3">
                        <SeverityBadge severity={finding.severity} size="lg" />
                        {finding.exploitability_score != null && (
                          <span className="text-xs px-2 py-0.5 rounded-full bg-purple-500/20 text-purple-300 font-mono">
                            ⚡ {finding.exploitability_score}
                          </span>
                        )}
                        <h4 className="text-lg font-bold text-white">
                          {finding.rule_name || finding.rule_id || finding.vulnerability_type || finding.tool_name || 'Security Issue'}
                        </h4>
                        {finding.cwe_id && (
                          <span className="px-2 py-1 bg-cyan-500/10 text-cyan-300 rounded text-xs font-bold">
                            {finding.cwe_id}
                          </span>
                        )}
                      </div>
                      
                      <div className="flex flex-wrap items-center gap-4 text-sm text-gray-400 mb-4">
                        <span className="flex items-center gap-2">
                          <FiFileText className="w-4 h-4" />
                          <span className="font-medium">{(finding.file || finding.file_path)?.split('/').pop() || 'Unknown'}</span>
                        </span>
                        {(finding.line || finding.line_number) && (
                          <span className="flex items-center gap-2">
                            <FiMapPin className="w-4 h-4" />
                            <span className="font-medium">Line {finding.line || finding.line_number}</span>
                          </span>
                        )}
                        {finding.match_type && (
                          <span className="flex items-center gap-2">
                            <FiCode className="w-4 h-4" />
                            <span className="font-medium">{finding.match_type}</span>
                      </span>
                        )}
                        {finding.cwe_id && (
                          <span className="flex items-center gap-2">
                            <FiInfo className="w-4 h-4" />
                            <span className="font-medium">{finding.cwe_id}</span>
                          </span>
                        )}
                      </div>
                    </div>
                    </div>

                    {finding.description && (
                    <div className="mb-4">
                      <div className="text-gray-300 leading-relaxed bg-[#1a1f3a] rounded-lg p-4 border-l-4 border-purple-500">
                        <span className="font-semibold text-purple-400 block mb-2 flex items-center gap-2">
                          <FiInfo className="w-4 h-4" />
                          Description
                        </span>
                        <MarkdownRenderer content={finding.description} />
                      </div>
                      </div>
                    )}

                    {finding.code_snippet && (
                    <div className="bg-[#1a1f3a] border border-cyan-500/10 rounded-lg p-4 mb-4">
                      <div className="flex items-center justify-between mb-2">
                        <span className="text-xs text-gray-400 font-mono">Code Snippet</span>
                        <button
                          onClick={() => {
                            navigator.clipboard.writeText(finding.code_snippet);
                          }}
                          className="text-gray-400 hover:text-cyan-400 transition"
                          title="Copy code"
                        >
                          <FiCopy className="w-4 h-4" />
                        </button>
                      </div>
                      <pre className="text-sm text-cyan-300 font-mono overflow-x-auto">
                        <code>{finding.code_snippet}</code>
                      </pre>
                      </div>
                    )}

                  {finding.recommendation && (
                    <div className="bg-gradient-to-r from-blue-900/20 to-indigo-900/20 border-l-4 border-blue-500 p-4 rounded-lg">
                      <p className="text-sm font-bold text-blue-300 mb-2 flex items-center gap-2">
                        <FiInfo className="w-4 h-4" />
                        Recommendation
                      </p>
                      <p className="text-blue-200 text-sm leading-relaxed">{finding.recommendation}</p>
                  </div>
                  )}

                  {/* False-positive toggle */}
                  <div className="flex items-center gap-3 mt-3 pt-3 border-t border-cyan-500/10">
                    {fpMap[idx] && (
                      <span className="text-xs px-2 py-0.5 bg-gray-700 text-gray-300 rounded-full">
                        Marked as False Positive
                      </span>
                    )}
                    <button
                      onClick={() => toggleFP(idx)}
                      disabled={fpLoading === idx}
                      className={`text-xs px-3 py-1 rounded-full border transition-colors ${
                        fpMap[idx]
                          ? 'border-gray-500 text-gray-400 hover:border-red-400 hover:text-red-400'
                          : 'border-yellow-500/50 text-yellow-400 hover:border-yellow-400 hover:bg-yellow-400/10'
                      } disabled:opacity-50`}
                    >
                      {fpLoading === idx ? '…' : fpMap[idx] ? 'Unmark FP' : 'Mark as False Positive'}
                    </button>
                    <button
                      onClick={() => requestAutofix(idx)}
                      disabled={autofixLoading === idx}
                      className="text-xs px-3 py-1 rounded-full border border-purple-500/50 text-purple-400 hover:border-purple-400 hover:bg-purple-400/10 transition-colors disabled:opacity-50"
                    >
                      {autofixLoading === idx ? '…' : 'Get AI Fix'}
                    </button>
                  </div>

                  {/* AI Autofix result */}
                  {autofixData[idx] && (
                    <div className="mt-3 pt-3 border-t border-purple-500/20">
                      <p className="text-xs font-semibold text-purple-300 mb-2">AI Suggested Fix</p>
                      {autofixData[idx].fixed_code && (
                        <div className="relative mb-2">
                          <pre className="text-xs bg-[#0a0f1e] border border-purple-500/20 rounded p-3 overflow-x-auto text-green-300 whitespace-pre-wrap">{autofixData[idx].fixed_code}</pre>
                          <button
                            onClick={() => navigator.clipboard.writeText(autofixData[idx].fixed_code)}
                            className="absolute top-2 right-2 text-xs px-2 py-0.5 bg-gray-700 text-gray-300 rounded hover:bg-gray-600"
                          >Copy</button>
                        </div>
                      )}
                      {autofixData[idx].explanation && (
                        <p className="text-xs text-gray-300 leading-relaxed">{autofixData[idx].explanation}</p>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
          )
        ) : (
          <div className="text-center py-12 bg-[#0f1429]/50 border border-cyan-500/20 rounded-xl backdrop-blur-xl">
            <FiCheckCircle className="w-16 h-16 mx-auto mb-4 text-green-400" />
            <h3 className="text-2xl font-bold mb-2 text-white">No Vulnerabilities Found</h3>
            <p className="text-gray-400">Your code is secure!</p>
          </div>
        )}
    </div>
    </PageLayout>
  );
}

export default Results;
