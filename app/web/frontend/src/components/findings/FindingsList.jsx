import React, { useState, useMemo } from 'react';
import { Card, SeverityBadge, CodeSnippet, Badge, Button, MarkdownRenderer } from '../ui';

const FindingsList = ({ findings = [], loading = false }) => {
  const [selectedSeverity, setSelectedSeverity] = useState('ALL');
  const [selectedFile, setSelectedFile] = useState('ALL');
  const [sortBy, setSortBy] = useState('severity');
  const [expandedFinding, setExpandedFinding] = useState(null);
  const [searchQuery, setSearchQuery] = useState('');

  // Get unique files
  const uniqueFiles = useMemo(() => {
    const files = new Set(findings.map(f => f.file || f.file_path).filter(Boolean));
    return Array.from(files).sort();
  }, [findings]);

  // Filter and sort findings
  const filteredFindings = useMemo(() => {
    let filtered = findings.filter(finding => {
      // Severity filter
      if (selectedSeverity !== 'ALL') {
        const findingSeverity = (finding.severity || 'UNKNOWN').toUpperCase();
        if (findingSeverity !== selectedSeverity) return false;
      }
      
      // File filter
      if (selectedFile !== 'ALL') {
        const file = finding.file || finding.file_path || '';
        if (file !== selectedFile) return false;
      }
      
      // Search filter
      if (searchQuery) {
        const query = searchQuery.toLowerCase();
        const searchableText = [
          finding.rule_id,
          finding.tool_name,
          finding.description,
          finding.file,
          finding.code_snippet,
          finding.cwe_id,
        ].filter(Boolean).join(' ').toLowerCase();
        if (!searchableText.includes(query)) return false;
      }
      
      return true;
    });

    // Sort findings
    filtered.sort((a, b) => {
      if (sortBy === 'severity') {
        const severityOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
        const aSev = severityOrder[(a.severity || 'INFO').toUpperCase()] ?? 4;
        const bSev = severityOrder[(b.severity || 'INFO').toUpperCase()] ?? 4;
        if (aSev !== bSev) return aSev - bSev;
        return (a.line || 0) - (b.line || 0);
      } else if (sortBy === 'file') {
        const aFile = (a.file || a.file_path || '').toLowerCase();
        const bFile = (b.file || b.file_path || '').toLowerCase();
        if (aFile !== bFile) return aFile.localeCompare(bFile);
        return (a.line || 0) - (b.line || 0);
      } else if (sortBy === 'line') {
        return (a.line || 0) - (b.line || 0);
      }
      return 0;
    });

    return filtered;
  }, [findings, selectedSeverity, selectedFile, sortBy, searchQuery]);

  // Severity counts
  const severityCounts = useMemo(() => {
    const counts = { ALL: findings.length, CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
    findings.forEach(f => {
      const sev = (f.severity || 'INFO').toUpperCase();
      if (counts[sev] !== undefined) counts[sev]++;
    });
    return counts;
  }, [findings]);

  if (loading) {
    return (
      <div className="text-center py-12">
        <div className="inline-block animate-spin rounded-full h-8 w-8 border-4 border-indigo-600 border-t-transparent"></div>
        <p className="mt-4 text-gray-600 dark:text-gray-400">Loading findings...</p>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Filters and Search */}
      <Card variant="elevated">
        <Card.Body>
          <div className="space-y-4">
            {/* Search */}
            <div>
              <input
                type="text"
                placeholder="Search findings..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="w-full px-4 py-2.5 rounded-lg border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-800 text-gray-900 dark:text-gray-100 placeholder-gray-400 dark:placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-indigo-500"
              />
            </div>

            {/* Filters Row */}
            <div className="flex flex-wrap items-center gap-4">
              {/* Severity Filter */}
              <div className="flex items-center space-x-2">
                <span className="text-sm font-medium text-gray-700 dark:text-gray-300">Severity:</span>
                <div className="flex flex-wrap gap-2">
                  {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(sev => (
                    <button
                      key={sev}
                      onClick={() => setSelectedSeverity(sev)}
                      className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors ${
                        selectedSeverity === sev
                          ? 'bg-indigo-600 text-white'
                          : 'bg-gray-100 dark:bg-gray-700 text-gray-700 dark:text-gray-300 hover:bg-gray-200 dark:hover:bg-gray-600'
                      }`}
                    >
                      {sev} ({severityCounts[sev] || 0})
                    </button>
                  ))}
                </div>
              </div>

              {/* File Filter */}
              {uniqueFiles.length > 0 && (
                <div className="flex items-center space-x-2">
                  <span className="text-sm font-medium text-gray-700 dark:text-gray-300">File:</span>
                  <select
                    value={selectedFile}
                    onChange={(e) => setSelectedFile(e.target.value)}
                    className="px-3 py-1.5 rounded-md border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-800 text-sm text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-indigo-500"
                  >
                    <option value="ALL">All Files ({uniqueFiles.length})</option>
                    {uniqueFiles.map(file => (
                      <option key={file} value={file}>
                        {file.split('/').pop()}
                      </option>
                    ))}
                  </select>
                </div>
              )}

              {/* Sort */}
              <div className="flex items-center space-x-2 ml-auto">
                <span className="text-sm font-medium text-gray-700 dark:text-gray-300">Sort by:</span>
                <select
                  value={sortBy}
                  onChange={(e) => setSortBy(e.target.value)}
                  className="px-3 py-1.5 rounded-md border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-800 text-sm text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-indigo-500"
                >
                  <option value="severity">Severity</option>
                  <option value="file">File</option>
                  <option value="line">Line Number</option>
                </select>
              </div>
            </div>

            {/* Results Count */}
            <div className="text-sm text-gray-600 dark:text-gray-400">
              Showing <span className="font-semibold text-gray-900 dark:text-white">{filteredFindings.length}</span> of{' '}
              <span className="font-semibold text-gray-900 dark:text-white">{findings.length}</span> findings
            </div>
          </div>
        </Card.Body>
      </Card>

      {/* Findings List */}
      {filteredFindings.length === 0 ? (
        <Card variant="elevated">
          <Card.Body>
            <div className="text-center py-12">
              <div className="w-16 h-16 mx-auto mb-4 rounded-full bg-gray-100 dark:bg-gray-800 flex items-center justify-center">
                <span className="text-3xl">✅</span>
              </div>
              <p className="text-gray-900 dark:text-white font-medium mb-1">No findings match your filters</p>
              <p className="text-sm text-gray-600 dark:text-gray-400">
                Try adjusting your search or filter criteria
              </p>
            </div>
          </Card.Body>
        </Card>
      ) : (
        <div className="space-y-4">
          {filteredFindings.map((finding, index) => {
            const isExpanded = expandedFinding === index;
            return (
              <Card key={index} variant="elevated" hover>
                <Card.Body>
                  <div className="space-y-4">
                    {/* Header */}
                    <div className="flex items-start justify-between">
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center space-x-3 mb-2">
                          <SeverityBadge severity={finding.severity} size="md" />
                          <h3 className="text-lg font-semibold text-gray-900 dark:text-white truncate">
                            {finding.rule_id || finding.tool_name || finding.title || 'Security Finding'}
                          </h3>
                          {finding.tool_name && (
                            <Badge variant="primary" size="sm">
                              {finding.tool_name}
                            </Badge>
                          )}
                          {finding.cwe_id && (
                            <Badge variant="default" size="sm">
                              {finding.cwe_id}
                            </Badge>
                          )}
                        </div>
                        <div className="flex flex-wrap items-center gap-4 text-sm text-gray-600 dark:text-gray-400">
                          <span className="flex items-center space-x-1">
                            <span>📁</span>
                            <span className="font-mono text-xs">{finding.file || finding.file_path || 'Unknown'}</span>
                          </span>
                          {(finding.line || finding.line_number) && (
                            <span className="flex items-center space-x-1">
                              <span>📍</span>
                              <span>Line {finding.line || finding.line_number}</span>
                            </span>
                          )}
                          {finding.language && (
                            <Badge variant="default" size="sm">
                              {finding.language}
                            </Badge>
                          )}
                        </div>
                      </div>
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => setExpandedFinding(isExpanded ? null : index)}
                      >
                        {isExpanded ? '▼' : '▶'}
                      </Button>
                    </div>

                    {/* Description */}
                    {(finding.description || finding.match_type) && (
                      <div className="text-sm leading-relaxed">
                        <MarkdownRenderer content={finding.description || finding.match_type} />
                      </div>
                    )}

                    {/* Expanded Content */}
                    {isExpanded && (
                      <div className="space-y-4 pt-4 border-t border-gray-200 dark:border-gray-700">
                        {/* Code Snippet */}
                        {finding.code_snippet && (
                          <div>
                            <h4 className="text-sm font-semibold text-gray-900 dark:text-white mb-2">
                              Code Snippet
                            </h4>
                            <CodeSnippet
                              code={finding.code_snippet}
                              language={finding.language || 'text'}
                              lineNumbers
                              highlightLine={finding.line || finding.line_number}
                              maxHeight="300px"
                            />
                          </div>
                        )}

                        {/* AI Explanation */}
                        {finding.description && finding.description.length > 100 && (
                          <div className="bg-blue-50 dark:bg-blue-950/20 border border-blue-200 dark:border-blue-800 rounded-lg p-4">
                            <h4 className="text-sm font-semibold text-blue-900 dark:text-blue-300 mb-2 flex items-center space-x-2">
                              <span>🤖</span>
                              <span>AI Explanation</span>
                            </h4>
                            <div className="text-sm text-blue-800 dark:text-blue-200 leading-relaxed">
                              <MarkdownRenderer content={finding.description} />
                            </div>
                          </div>
                        )}

                        {/* Recommendation */}
                        {(finding.recommendation || finding.remediation || finding.fix) && (
                          <div className="bg-green-50 dark:bg-green-950/20 border border-green-200 dark:border-green-800 rounded-lg p-4">
                            <h4 className="text-sm font-semibold text-green-900 dark:text-green-300 mb-2 flex items-center space-x-2">
                              <span>💡</span>
                              <span>Recommendation</span>
                            </h4>
                            <div className="text-sm text-green-800 dark:text-green-200 leading-relaxed">
                              <MarkdownRenderer content={finding.recommendation || finding.remediation || finding.fix} />
                            </div>
                          </div>
                        )}

                        {/* Taint Path */}
                        {finding.taint_path && (
                          <div className="bg-purple-50 dark:bg-purple-950/20 border border-purple-200 dark:border-purple-800 rounded-lg p-4">
                            <h4 className="text-sm font-semibold text-purple-900 dark:text-purple-300 mb-2">
                              Taint Flow Path
                            </h4>
                            <div className="text-sm text-purple-800 dark:text-purple-200 font-mono">
                              {finding.taint_path.map((step, i) => (
                                <div key={i} className="flex items-center space-x-2">
                                  {i > 0 && <span>→</span>}
                                  <span>{step}</span>
                                </div>
                              ))}
                            </div>
                          </div>
                        )}

                        {/* Metadata */}
                        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-xs">
                          {finding.cwe_id && (
                            <div>
                              <span className="text-gray-500 dark:text-gray-400">CWE:</span>
                              <span className="ml-2 font-semibold text-gray-900 dark:text-white">
                                {finding.cwe_id}
                              </span>
                            </div>
                          )}
                          {finding.confidence && (
                            <div>
                              <span className="text-gray-500 dark:text-gray-400">Confidence:</span>
                              <span className="ml-2 font-semibold text-gray-900 dark:text-white">
                                {(finding.confidence * 100).toFixed(0)}%
                              </span>
                            </div>
                          )}
                          {finding.match_type && (
                            <div>
                              <span className="text-gray-500 dark:text-gray-400">Type:</span>
                              <span className="ml-2 font-semibold text-gray-900 dark:text-white">
                                {finding.match_type}
                              </span>
                            </div>
                          )}
                        </div>
                      </div>
                    )}
                  </div>
                </Card.Body>
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
};

export default FindingsList;
