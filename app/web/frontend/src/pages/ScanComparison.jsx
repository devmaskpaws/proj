import React, { useState, useEffect } from 'react';
import { PageLayout } from '../components/layout';
import { MarkdownRenderer, SeverityBadge } from '../components/ui';
import {
  FiGitMerge,
  FiTrendingUp,
  FiTrendingDown,
  FiMinus,
  FiPlus,
  FiAlertCircle,
  FiCheckCircle,
  FiFileText,
  FiSearch,
  FiCode
} from 'react-icons/fi';
import { useTheme } from '../contexts/ThemeContext';
import axios from 'axios';

/** Minimal syntax highlighter — applies colour to common tokens without deps. */
function CodeSnippet({ code, language }) {
  if (!code) return null;

  // Map common keywords by language family
  const keywords = {
    python: ['def', 'class', 'import', 'from', 'return', 'if', 'else', 'elif',
             'for', 'while', 'try', 'except', 'with', 'as', 'pass', 'raise',
             'True', 'False', 'None', 'and', 'or', 'not', 'in', 'is', 'lambda'],
    javascript: ['function', 'const', 'let', 'var', 'return', 'if', 'else',
                 'for', 'while', 'class', 'import', 'export', 'from', 'new',
                 'try', 'catch', 'throw', 'async', 'await', 'typeof', 'null',
                 'undefined', 'true', 'false'],
    java: ['public', 'private', 'protected', 'class', 'interface', 'extends',
           'implements', 'return', 'if', 'else', 'for', 'while', 'new',
           'import', 'package', 'try', 'catch', 'throw', 'null', 'true', 'false'],
  };

  const lang = (language || '').toLowerCase();
  const kws = keywords[lang] || keywords.javascript;
  const kwSet = new Set(kws);

  // Tokenise line by line
  const highlighted = code.split('\n').map((line, li) => {
    const tokens = line.split(/(\s+|[()[\]{},;.]|"[^"]*"|'[^']*'|`[^`]*`|\/\/.*|#.*)/).filter(Boolean);
    return (
      <div key={li} className="leading-relaxed">
        {tokens.map((tok, ti) => {
          if (kwSet.has(tok)) return <span key={ti} className="text-purple-400 font-semibold">{tok}</span>;
          if (/^["'`]/.test(tok)) return <span key={ti} className="text-green-400">{tok}</span>;
          if (/^[0-9]+$/.test(tok)) return <span key={ti} className="text-yellow-400">{tok}</span>;
          if (/^(\/\/|#)/.test(tok)) return <span key={ti} className="text-gray-500 italic">{tok}</span>;
          return <span key={ti}>{tok}</span>;
        })}
      </div>
    );
  });

  return (
    <div className="mt-3 rounded-lg overflow-hidden border border-cyan-500/10">
      <div className="flex items-center gap-2 px-3 py-1.5 bg-[#0d1128] border-b border-cyan-500/10 text-xs text-gray-500">
        <FiCode className="w-3 h-3" />
        <span>{lang || 'code'}</span>
      </div>
      <pre className="px-4 py-3 bg-[#0a0f22] text-sm font-mono text-gray-200 overflow-x-auto whitespace-pre-wrap break-words">
        {highlighted}
      </pre>
    </div>
  );
}

const ScanComparison = () => {
  const { isDark } = useTheme();
  const [scans, setScans] = useState([]);
  const [selectedScan1, setSelectedScan1] = useState('');
  const [selectedScan2, setSelectedScan2] = useState('');
  const [comparison, setComparison] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    fetchScans();
  }, []);

  const fetchScans = async () => {
    try {
      const token = localStorage.getItem('token');
      if (!token) {
        setError('Not authenticated');
        return;
      }

      const response = await axios.get(`/api/history`, { params: { token } });
      const completedScans = (response.data.scans || []).filter(scan => scan.status === 'completed');
      setScans(completedScans);
    } catch (err) {
      setError('Failed to load scans');
      console.error('Scans error:', err);
    }
  };

  const compareScans = async () => {
    if (!selectedScan1 || !selectedScan2) {
      setError('Please select both scans to compare');
      return;
    }

    if (selectedScan1 === selectedScan2) {
      setError('Please select different scans to compare');
      return;
    }

    setLoading(true);
    setError(null);

    try {
      const token = localStorage.getItem('token');
      const response = await axios.get(`/api/scans/${selectedScan1}/compare-detailed/${selectedScan2}`, {
        params: { token },
        headers: {
          'Accept': 'application/json',
        },
        validateStatus: () => true
      });
      
      if (response.headers['content-type'] && !response.headers['content-type'].includes('application/json')) {
        setError('Server returned non-JSON response. Please try again.');
        return;
      }
      
      if (response.status >= 200 && response.status < 300) {
        if (response.data && response.data.detailed_comparison) {
          setComparison(response.data.detailed_comparison);
        } else {
          setError(response.data?.error || 'Failed to compare scans: Invalid response format');
        }
      } else {
        const errorData = response.data || {};
        setError(errorData.error || `Server error (${response.status}): ${errorData.message || 'Unknown error'}`);
      }
    } catch (err) {
      console.error('Compare error:', err);
      if (err.response) {
        const errorData = err.response.data;
        if (typeof errorData === 'string') {
          setError('Server error: Please check console for details');
        } else {
          setError(errorData.error || errorData.message || `Error ${err.response.status}`);
        }
      } else if (err.request) {
        setError('Network error: Could not reach server');
      } else {
        setError(err.message || 'Failed to compare scans');
      }
    } finally {
      setLoading(false);
    }
  };

  const formatDate = (timestamp) => {
    return new Date(timestamp).toLocaleDateString('en-US', {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit'
    });
  };

  const getImprovementIcon = (score) => {
    if (score > 0) return <FiTrendingUp className="w-5 h-5 text-green-400" />;
    if (score < 0) return <FiTrendingDown className="w-5 h-5 text-red-400" />;
    return <FiMinus className="w-5 h-5 text-gray-400" />;
  };

  return (
    <PageLayout>
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
      {/* Header */}
        <div className="mb-8">
          <h1 className="text-4xl md:text-5xl font-black mb-2 bg-gradient-to-r from-cyan-400 to-blue-400 bg-clip-text text-transparent flex items-center gap-3">
            <FiGitMerge className="w-10 h-10 text-cyan-400" />
            Scan Comparison
          </h1>
          <p className="text-gray-400 dark:text-gray-400">
            Compare security scans and track improvements
          </p>
            </div>

        {/* Error */}
        {error && (
          <div className="mb-8 bg-red-500/20 border border-red-500/30 rounded-xl p-4 flex items-center gap-3">
            <FiAlertCircle className="w-5 h-5 text-red-400" />
            <p className="text-sm text-red-400">{error}</p>
          </div>
        )}

        {/* Scan Selection */}
        <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl mb-8">
          <h2 className="text-xl font-bold text-white mb-6">Select Scans to Compare</h2>
          
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div>
              <label className="block text-sm font-medium text-gray-300 mb-2">
                First Scan (Baseline)
              </label>
              <select
                value={selectedScan1}
                onChange={(e) => setSelectedScan1(e.target.value)}
                className="w-full px-3 py-2 bg-[#1a1f3a] border border-cyan-500/20 rounded-lg text-white focus:outline-none focus:ring-2 focus:ring-cyan-500"
              >
                <option value="">Select a scan...</option>
                {scans.map((scan) => (
                  <option key={scan.id} value={scan.id}>
                    {formatDate(scan.timestamp)} - {scan.findings_count || 0} findings
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="block text-sm font-medium text-gray-300 mb-2">
                Second Scan (Compare)
              </label>
              <select
                value={selectedScan2}
                onChange={(e) => setSelectedScan2(e.target.value)}
                className="w-full px-3 py-2 bg-[#1a1f3a] border border-cyan-500/20 rounded-lg text-white focus:outline-none focus:ring-2 focus:ring-cyan-500"
              >
                <option value="">Select a scan...</option>
                {scans.map((scan) => (
                  <option key={scan.id} value={scan.id}>
                    {formatDate(scan.timestamp)} - {scan.findings_count || 0} findings
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="mt-6">
            <button
              onClick={compareScans}
              disabled={loading || !selectedScan1 || !selectedScan2}
              className="inline-flex items-center gap-2 px-6 py-3 bg-gradient-to-r from-cyan-500 to-blue-500 rounded-lg font-medium text-white hover:from-cyan-400 hover:to-blue-400 disabled:opacity-50 disabled:cursor-not-allowed transition-colors shadow-lg shadow-cyan-500/50"
            >
              {loading ? (
                <>
                  <div className="animate-spin rounded-full h-4 w-4 border-b-2 border-white"></div>
                  Comparing...
                </>
              ) : (
                <>
                  <FiSearch className="w-5 h-5" />
                  Compare Scans
                </>
              )}
            </button>
          </div>
        </div>

        {/* Comparison Results */}
        {comparison && (
          <div className="space-y-6">
            {/* Summary */}
            <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl">
              <h2 className="text-2xl font-bold text-white mb-6">Comparison Summary</h2>
              
              <div className="grid grid-cols-1 md:grid-cols-4 gap-6">
                <div className="bg-[#1a1f3a] rounded-xl p-4 border border-cyan-500/10">
                  <p className="text-sm text-gray-400 mb-2">Total Findings Change</p>
                  <div className="flex items-center gap-2">
                    {getImprovementIcon(comparison.findings_change || 0)}
                    <p className="text-2xl font-bold text-white">
                      {comparison.findings_change > 0 ? '+' : ''}{comparison.findings_change || 0}
                    </p>
                  </div>
                </div>

                <div className="bg-[#1a1f3a] rounded-xl p-4 border border-cyan-500/10">
                  <p className="text-sm text-gray-400 mb-2">New Findings</p>
                  <p className="text-2xl font-bold text-red-400">{comparison.new_findings?.length || 0}</p>
                </div>

                <div className="bg-[#1a1f3a] rounded-xl p-4 border border-cyan-500/10">
                  <p className="text-sm text-gray-400 mb-2">Fixed Findings</p>
                  <p className="text-2xl font-bold text-green-400">{comparison.fixed_findings?.length || 0}</p>
            </div>

                <div className="bg-[#1a1f3a] rounded-xl p-4 border border-cyan-500/10">
                  <p className="text-sm text-gray-400 mb-2">Still Open</p>
                  <p className="text-2xl font-bold text-yellow-400">{comparison.still_open?.length || 0}</p>
                </div>
              </div>
            </div>

            {/* New Findings */}
            {comparison.new_findings && comparison.new_findings.length > 0 && (
              <div className="bg-[#0f1429]/50 border border-red-500/20 rounded-2xl p-8 backdrop-blur-xl">
                <h2 className="text-2xl font-bold text-white mb-6 flex items-center gap-2">
                  <FiPlus className="w-6 h-6 text-red-400" />
                  New Findings ({comparison.new_findings.length})
                </h2>
                <div className="space-y-4">
                  {comparison.new_findings.map((finding, index) => (
                    <div key={index} className="bg-[#1a1f3a] rounded-xl p-6 border border-red-500/10">
                      <div className="flex items-center space-x-3 mb-2">
                        <SeverityBadge severity={finding.severity} size="lg" />
                        <h4 className="text-lg font-bold text-white">
                          {finding.rule_name || finding.rule_id || finding.title || 'Security Issue'}
                        </h4>
                      </div>
                      <p className="text-sm text-gray-400 font-mono mb-2">
                        {finding.file}{finding.line && `:${finding.line}`}
                      </p>
                      {(finding.code_snippet || finding.snippet) && (
                        <CodeSnippet code={finding.code_snippet || finding.snippet} language={finding.language} />
                      )}
                      {finding.description && (
                        <div className="mt-3 text-gray-300 text-sm">
                          <MarkdownRenderer content={finding.description} />
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Fixed Findings */}
            {comparison.fixed_findings && comparison.fixed_findings.length > 0 && (
              <div className="bg-[#0f1429]/50 border border-green-500/20 rounded-2xl p-8 backdrop-blur-xl">
                <h2 className="text-2xl font-bold text-white mb-6 flex items-center gap-2">
                  <FiCheckCircle className="w-6 h-6 text-green-400" />
                  Fixed Findings ({comparison.fixed_findings.length})
                </h2>
                <div className="space-y-4">
                  {comparison.fixed_findings.map((finding, index) => (
                    <div key={index} className="bg-[#1a1f3a] rounded-xl p-6 border border-green-500/10">
                      <div className="flex items-center space-x-3 mb-2">
                        <SeverityBadge severity={finding.severity} size="lg" />
                        <h4 className="text-lg font-bold text-white">
                          {finding.rule_name || finding.rule_id || finding.title || 'Security Issue'}
                        </h4>
                      </div>
                      <p className="text-sm text-gray-400 font-mono mb-2">
                        {finding.file}{finding.line && `:${finding.line}`}
                      </p>
                      {(finding.code_snippet || finding.snippet) && (
                        <CodeSnippet code={finding.code_snippet || finding.snippet} language={finding.language} />
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Still Open */}
            {comparison.still_open && comparison.still_open.length > 0 && (
              <div className="bg-[#0f1429]/50 border border-yellow-500/20 rounded-2xl p-8 backdrop-blur-xl">
                <h2 className="text-2xl font-bold text-white mb-6 flex items-center gap-2">
                  <FiFileText className="w-6 h-6 text-yellow-400" />
                  Still Open ({comparison.still_open.length})
                </h2>
                <div className="space-y-4">
                  {comparison.still_open.map((finding, index) => (
                    <div key={index} className="bg-[#1a1f3a] rounded-xl p-6 border border-yellow-500/10">
                      <div className="flex items-start justify-between mb-4">
                        <div className="flex-1">
                          <div className="flex items-center space-x-3 mb-2">
                            <SeverityBadge severity={finding.severity} size="lg" />
                            <h4 className="text-lg font-bold text-white">
                              {finding.rule_name || finding.title || 'Security Issue'}
                            </h4>
                          </div>
                          <p className="text-sm text-gray-400 font-mono">
                            {finding.file}
                            {finding.line && `:${finding.line}`}
                          </p>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}

        {!comparison && !error && scans.length < 2 && (
          <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl text-center">
              <FiGitMerge className="w-16 h-16 mx-auto mb-4 text-gray-400" />
            <h3 className="text-lg font-medium text-white mb-2">
              Need More Scans
            </h3>
            <p className="text-gray-400">
              You need at least 2 completed scans to compare.
            </p>
          </div>
        )}
      </div>
    </PageLayout>
  );
};

export default ScanComparison;
