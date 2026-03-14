import React, { useState, useEffect } from 'react';
import { FiFolder, FiFile, FiChevronRight, FiChevronDown, FiCheckCircle, FiLoader, FiClock } from 'react-icons/fi';

const FileTreeNode = ({ node, name, path, level = 0, onFileClick, onDirectoryClick, expandedPaths = new Set(), toggleExpanded }) => {
  const isExpanded = expandedPaths.has(path);
  const isFile = node.type === 'file';
  const isDirectory = node.type === 'directory';
  
  const handleClick = () => {
    if (isFile) {
      onFileClick && onFileClick(node);
    } else if (isDirectory) {
      toggleExpanded(path);
      onDirectoryClick && onDirectoryClick(node);
    }
  };

  const getStatusIcon = (status) => {
    switch (status) {
      case 'scanned':
      case 'completed': // Support both
        return <FiCheckCircle className="w-4 h-4 text-green-400" />;
      case 'scanning':
        return <FiLoader className="w-4 h-4 text-blue-400 animate-spin" />;
      case 'queued':
        return <FiClock className="w-4 h-4 text-yellow-400" />;
      default:
        return null; // No icon for not_scanned, just show file icon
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

  if (isFile) {
    const progress = node.total_rules > 0 ? ((node.checked_rules || 0) / node.total_rules * 100).toFixed(0) : 0;
    const severity_counts = node.severity_counts || {};
    const hasFindings = node.findings_count > 0;
    
    return (
      <div
        className="flex items-center gap-2 py-1.5 px-2 hover:bg-[#1a1f3a] rounded cursor-pointer group"
        style={{ paddingLeft: `${level * 20 + 8}px` }}
        onClick={handleClick}
      >
        <div className="w-4 flex-shrink-0" />
        {getStatusIcon(node.status) || <FiFile className="w-4 h-4 text-gray-400 flex-shrink-0" />}
        <span className="text-sm text-white flex-1 truncate">{name}</span>
        {node.status === 'scanning' && node.total_rules > 0 && node.checked_rules > 0 && (
          <div className="flex items-center gap-2 flex-shrink-0">
            <div className="w-24 bg-gray-700 rounded-full h-2">
              <div 
                className="bg-blue-500 h-2 rounded-full transition-all"
                style={{ width: `${progress}%` }}
              />
            </div>
            <span className="text-xs text-gray-400">{node.checked_rules || 0}/{node.total_rules}</span>
          </div>
        )}
        {hasFindings && (
          <div className="flex items-center gap-1 flex-shrink-0">
            <span className="text-xs px-2 py-0.5 bg-red-500/20 text-red-400 rounded font-medium">
              {node.findings_count}
            </span>
            {severity_counts.CRITICAL > 0 && (
              <span className="text-xs px-1.5 py-0.5 bg-red-600/30 text-red-300 rounded" title="Critical">
                C:{severity_counts.CRITICAL}
              </span>
            )}
            {severity_counts.HIGH > 0 && (
              <span className="text-xs px-1.5 py-0.5 bg-orange-600/30 text-orange-300 rounded" title="High">
                H:{severity_counts.HIGH}
              </span>
            )}
            {severity_counts.MEDIUM > 0 && (
              <span className="text-xs px-1.5 py-0.5 bg-yellow-600/30 text-yellow-300 rounded" title="Medium">
                M:{severity_counts.MEDIUM}
              </span>
            )}
            {severity_counts.LOW > 0 && (
              <span className="text-xs px-1.5 py-0.5 bg-blue-600/30 text-blue-300 rounded" title="Low">
                L:{severity_counts.LOW}
              </span>
            )}
          </div>
        )}
        <span className={`text-xs px-2 py-0.5 rounded ${getStatusBadge(node.status)}`}>
          {node.status === 'completed' ? 'scanned' : node.status.replace('_', ' ')}
        </span>
      </div>
    );
  }

  if (isDirectory) {
    const children = Object.entries(node.children || {});
    const hasChildren = children.length > 0;

    return (
      <div>
        <div
          className="flex items-center gap-2 py-1.5 px-2 hover:bg-[#1a1f3a] rounded cursor-pointer group"
          style={{ paddingLeft: `${level * 20 + 8}px` }}
          onClick={handleClick}
        >
          {hasChildren ? (
            isExpanded ? (
              <FiChevronDown className="w-4 h-4 text-gray-400 flex-shrink-0" />
            ) : (
              <FiChevronRight className="w-4 h-4 text-gray-400 flex-shrink-0" />
            )
          ) : (
            <div className="w-4 flex-shrink-0" />
          )}
          <FiFolder className={`w-4 h-4 flex-shrink-0 ${isExpanded ? 'text-blue-300' : 'text-blue-400'}`} />
          <span className="text-sm text-white font-medium flex-1 truncate">{name}</span>
          <span className="text-xs text-gray-400">{children.length}</span>
        </div>
        {isExpanded && hasChildren && (
          <div>
            {children.map(([childName, childNode]) => (
              <FileTreeNode
                key={childName}
                node={childNode}
                name={childName}
                path={childNode.path || `${path}/${childName}`}
                level={level + 1}
                onFileClick={onFileClick}
                onDirectoryClick={onDirectoryClick}
                expandedPaths={expandedPaths}
                toggleExpanded={toggleExpanded}
              />
            ))}
          </div>
        )}
      </div>
    );
  }

  return null;
};

const FileTree = ({ tree, onFileClick, onDirectoryClick, className = "", initialExpandedPaths = new Set(), onExpandedChange }) => {
  const [expandedPaths, setExpandedPaths] = useState(initialExpandedPaths);

  // Sync with parent when initialExpandedPaths changes
  useEffect(() => {
    if (initialExpandedPaths && initialExpandedPaths.size > 0) {
      setExpandedPaths(initialExpandedPaths);
    }
  }, [initialExpandedPaths]);

  const toggleExpanded = (path) => {
    setExpandedPaths(prev => {
      const newSet = new Set(prev);
      if (newSet.has(path)) {
        newSet.delete(path);
      } else {
        newSet.add(path);
      }
      // Notify parent of changes
      if (onExpandedChange) {
        onExpandedChange(newSet);
      }
      return newSet;
    });
  };

  if (!tree || Object.keys(tree).length === 0) {
    return (
      <div className="text-center py-8 text-gray-400">
        <p>No files found</p>
      </div>
    );
  }

  return (
    <div className={`bg-[#0f1429]/50 border border-cyan-500/20 rounded-xl p-4 ${className}`}>
      <div className="space-y-1">
        {Object.entries(tree).map(([name, node]) => (
          <FileTreeNode
            key={name}
            node={node}
            name={name}
            path={node.path || name}
            level={0}
            onFileClick={onFileClick}
            onDirectoryClick={onDirectoryClick}
            expandedPaths={expandedPaths}
            toggleExpanded={toggleExpanded}
          />
        ))}
      </div>
    </div>
  );
};

export default FileTree;

