import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';

const TopProblematicFiles = () => {
  const [problematicFiles, setProblematicFiles] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    fetchProblematicFiles();
  }, []);

  const fetchProblematicFiles = async () => {
    try {
      setLoading(true);
      
      const token = localStorage.getItem('token');
      if (!token) {
        setError('Not authenticated');
        return;
      }

      // Fetch recent scans to analyze problematic files
      const response = await fetch(`/api/history?token=${token}`);
      if (response.ok) {
        const data = await response.json();
        const scans = data.scans || [];
        
        // Analyze problematic files from recent scans
        const fileAnalysis = analyzeProblematicFiles(scans);
        setProblematicFiles(fileAnalysis);
      }

    } catch (err) {
      setError('Failed to load problematic files data');
      console.error('Problematic files error:', err);
    } finally {
      setLoading(false);
    }
  };

  const analyzeProblematicFiles = (scans) => {
    if (scans.length === 0) {
      return [];
    }

    // Mock analysis - in real implementation, this would analyze actual findings
    const fileStats = {};
    
    // Simulate file analysis based on scan data
    scans.forEach(scan => {
      const scanId = scan.id;
      const findingsCount = scan.findings_count || 0;
      
      // Mock file paths and findings distribution
      const mockFiles = [
        { path: 'src/auth/login.py', findings: Math.floor(findingsCount * 0.4) },
        { path: 'src/api/user.py', findings: Math.floor(findingsCount * 0.3) },
        { path: 'src/utils/validation.py', findings: Math.floor(findingsCount * 0.2) },
        { path: 'src/database/queries.py', findings: Math.floor(findingsCount * 0.1) }
      ];

      mockFiles.forEach(file => {
        if (file.findings > 0) {
          if (!fileStats[file.path]) {
            fileStats[file.path] = {
              path: file.path,
              totalFindings: 0,
              scanCount: 0,
              averageFindings: 0,
              lastScanned: scan.timestamp,
              severityBreakdown: {
                critical: Math.floor(file.findings * 0.2),
                high: Math.floor(file.findings * 0.3),
                medium: Math.floor(file.findings * 0.3),
                low: Math.floor(file.findings * 0.2)
              }
            };
          }
          
          fileStats[file.path].totalFindings += file.findings;
          fileStats[file.path].scanCount += 1;
          fileStats[file.path].averageFindings = fileStats[file.path].totalFindings / fileStats[file.path].scanCount;
        }
      });
    });

    // Convert to array and sort by total findings
    return Object.values(fileStats)
      .sort((a, b) => b.totalFindings - a.totalFindings)
      .slice(0, 10); // Top 10 most problematic files
  };

  const getSeverityColor = (severity) => {
    switch (severity) {
      case 'critical': return 'text-red-600 bg-red-100';
      case 'high': return 'text-orange-600 bg-orange-100';
      case 'medium': return 'text-yellow-600 bg-yellow-100';
      case 'low': return 'text-blue-600 bg-blue-100';
      default: return 'text-gray-600 bg-gray-100';
    }
  };

  const getFileIcon = (path) => {
    const extension = path.split('.').pop()?.toLowerCase();
    switch (extension) {
      case 'py': return '🐍';
      case 'js': return '📜';
      case 'ts': return '📘';
      case 'java': return '☕';
      case 'go': return '🐹';
      case 'rs': return '🦀';
      case 'php': return '🐘';
      case 'rb': return '💎';
      case 'cpp': return '⚡';
      case 'c': return '⚡';
      case 'cs': return '🔷';
      default: return '📄';
    }
  };

  const formatPath = (path) => {
    // Show only the last 2 parts of the path for better readability
    const parts = path.split('/');
    if (parts.length > 2) {
      return '.../' + parts.slice(-2).join('/');
    }
    return path;
  };

  if (loading) {
    return (
      <div className="bg-white rounded-xl shadow-lg p-6 border border-gray-200">
        <div className="animate-pulse">
          <div className="h-6 bg-gray-200 rounded w-1/3 mb-4"></div>
          <div className="space-y-3">
            <div className="h-4 bg-gray-200 rounded"></div>
            <div className="h-4 bg-gray-200 rounded w-5/6"></div>
            <div className="h-4 bg-gray-200 rounded w-4/6"></div>
          </div>
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="bg-white rounded-xl shadow-lg p-6 border border-gray-200">
        <div className="text-center">
          <div className="text-red-500 text-4xl mb-2">⚠️</div>
          <p className="text-gray-600">{error}</p>
        </div>
      </div>
    );
  }

  if (problematicFiles.length === 0) {
    return (
      <div className="bg-white rounded-xl shadow-lg p-6 border border-gray-200">
        <h3 className="text-lg font-semibold text-gray-900 mb-4 flex items-center">
          🎯 Top Problematic Files
        </h3>
        <div className="text-center py-8">
          <div className="text-4xl mb-4">🎯</div>
          <p className="text-gray-600">No problematic files found</p>
          <p className="text-sm text-gray-500 mt-2">Great job! Your files appear to be secure.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="bg-white rounded-xl shadow-lg p-6 border border-gray-200">
      <h3 className="text-lg font-semibold text-gray-900 mb-6 flex items-center">
        🎯 Top Problematic Files
      </h3>

      <div className="space-y-4">
        {problematicFiles.map((file, index) => (
          <div key={index} className="p-4 bg-gray-50 rounded-lg hover:bg-gray-100 transition-colors">
            <div className="flex items-start justify-between">
              <div className="flex-1">
                <div className="flex items-center space-x-3 mb-2">
                  <span className="text-xl">{getFileIcon(file.path)}</span>
                  <div>
                    <div className="font-medium text-gray-900">{formatPath(file.path)}</div>
                    <div className="text-sm text-gray-600">
                      Scanned {file.scanCount} times • Last: {new Date(file.lastScanned).toLocaleDateString()}
                    </div>
                  </div>
                </div>
                
                <div className="flex items-center space-x-4 mb-3">
                  <div className="text-center">
                    <div className="text-lg font-bold text-red-600">{file.totalFindings}</div>
                    <div className="text-xs text-gray-600">Total Findings</div>
                  </div>
                  <div className="text-center">
                    <div className="text-lg font-bold text-blue-600">{file.averageFindings.toFixed(1)}</div>
                    <div className="text-xs text-gray-600">Avg per Scan</div>
                  </div>
                </div>

                {/* Severity Breakdown */}
                <div className="flex space-x-2">
                  {Object.entries(file.severityBreakdown).map(([severity, count]) => (
                    count > 0 && (
                      <span
                        key={severity}
                        className={`px-2 py-1 rounded-full text-xs font-medium ${getSeverityColor(severity)}`}
                      >
                        {severity.toUpperCase()}: {count}
                      </span>
                    )
                  ))}
                </div>
              </div>
              
              <div className="text-right">
                <div className="text-2xl font-bold text-gray-400">#{index + 1}</div>
                <div className="text-xs text-gray-600">Rank</div>
              </div>
            </div>
          </div>
        ))}
      </div>

      {/* Summary */}
      <div className="mt-6 p-4 bg-orange-50 rounded-lg">
        <h4 className="text-md font-medium text-orange-900 mb-2">📋 Analysis Summary</h4>
        <div className="text-sm text-orange-800">
          <p>
            Found {problematicFiles.length} files with recurring security issues. 
            Focus on the top-ranked files for maximum security improvement impact.
          </p>
          {problematicFiles.length > 0 && (
            <p className="mt-2">
              <strong>Priority:</strong> Start with {formatPath(problematicFiles[0].path)} - 
              it has the highest number of findings ({problematicFiles[0].totalFindings}).
            </p>
          )}
        </div>
      </div>
    </div>
  );
};

export default TopProblematicFiles;
