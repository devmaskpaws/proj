import React, { useState } from 'react';

const ExportButton = ({ scanId, scanData }) => {
  const [isExporting, setIsExporting] = useState(false);
  const [exportFormat, setExportFormat] = useState('');
  const [showDropdown, setShowDropdown] = useState(false);

  const handleExport = async (format) => {
    setIsExporting(true);
    setExportFormat(format);
    
    try {
      const token = localStorage.getItem('token');
      if (!token) {
        alert('Not authenticated');
        return;
      }

      const response = await fetch(`/api/scans/${scanId}/export/${format}?token=${token}`);
      
      if (response.ok) {
        // Get filename from Content-Disposition header
        const contentDisposition = response.headers.get('Content-Disposition');
        let filename = `scan_${scanId}.${format}`;
        if (contentDisposition) {
          const filenameMatch = contentDisposition.match(/filename="(.+)"/);
          if (filenameMatch) {
            filename = filenameMatch[1];
          }
        }

        // Create blob and download
        const blob = await response.blob();
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        window.URL.revokeObjectURL(url);
        document.body.removeChild(a);
      } else {
        const errorData = await response.json();
        alert(`Export failed: ${errorData.error || 'Unknown error'}`);
      }
    } catch (error) {
      console.error('Export error:', error);
      alert('Export failed: ' + error.message);
    } finally {
      setIsExporting(false);
      setExportFormat('');
      setShowDropdown(false);
    }
  };

  const exportOptions = [
    {
      format: 'json',
      label: 'JSON',
      icon: '📄',
      description: 'Machine-readable format'
    },
    {
      format: 'csv',
      label: 'CSV',
      icon: '📊',
      description: 'Spreadsheet format'
    },
    {
      format: 'sarif',
      label: 'SARIF',
      icon: '🔍',
      description: 'Static Analysis Results Interchange Format'
    },
    {
      format: 'pdf',
      label: 'PDF',
      icon: '📋',
      description: 'Human-readable report'
    }
  ];

  return (
    <div className="relative">
      <button
        onClick={() => setShowDropdown(!showDropdown)}
        disabled={isExporting}
        className="bg-indigo-600 text-white px-4 py-2 rounded-lg hover:bg-indigo-700 transition-colors disabled:opacity-50 disabled:cursor-not-allowed flex items-center space-x-2"
      >
        {isExporting ? (
          <>
            <div className="animate-spin rounded-full h-4 w-4 border-b-2 border-white"></div>
            <span>Exporting {exportFormat.toUpperCase()}...</span>
          </>
        ) : (
          <>
            <span>📥</span>
            <span>Export Results</span>
            <span className="text-sm">▼</span>
          </>
        )}
      </button>

      {showDropdown && !isExporting && (
        <div className="absolute right-0 mt-2 w-64 bg-white rounded-lg shadow-lg border border-gray-200 z-50">
          <div className="p-2">
            <div className="text-sm font-medium text-gray-700 mb-2 px-2">Choose export format:</div>
            {exportOptions.map((option) => (
              <button
                key={option.format}
                onClick={() => handleExport(option.format)}
                className="w-full text-left px-3 py-2 rounded-lg hover:bg-gray-100 transition-colors flex items-center space-x-3"
              >
                <span className="text-lg">{option.icon}</span>
                <div>
                  <div className="font-medium text-gray-900">{option.label}</div>
                  <div className="text-xs text-gray-600">{option.description}</div>
                </div>
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Click outside to close dropdown */}
      {showDropdown && (
        <div
          className="fixed inset-0 z-40"
          onClick={() => setShowDropdown(false)}
        ></div>
      )}
    </div>
  );
};

export default ExportButton;
