import React, { useState } from 'react';
import { FiCopy, FiCheck } from 'react-icons/fi';

/**
 * Code Snippet component with syntax highlighting and copy functionality
 */
const CodeSnippet = ({ 
  code, 
  language = 'text',
  lineNumbers = false,
  highlightLine,
  maxHeight = 'none',
  className = '',
  ...props 
}) => {
  const [copied, setCopied] = useState(false);
  
  const handleCopy = () => {
    navigator.clipboard.writeText(code);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };
  
  const lines = code.split('\n');
  
  return (
    <div className={`relative rounded-lg border border-cyan-500/20 bg-[#1a1f3a] overflow-hidden shadow-lg ${className}`} {...props}>
      {/* Header */}
      <div className="flex items-center justify-between px-4 py-2 bg-[#0f1429] border-b border-cyan-500/10">
        <div className="flex items-center space-x-2">
          <span className="text-xs font-medium text-cyan-400 uppercase">{language}</span>
          <span className="text-xs text-gray-500">•</span>
          <span className="text-xs text-gray-400">{lines.length} lines</span>
        </div>
        <button
          onClick={handleCopy}
          className={`flex items-center space-x-1.5 px-3 py-1.5 text-xs font-medium rounded transition-all ${
            copied 
              ? 'text-green-400 bg-green-500/10 border border-green-500/20' 
              : 'text-gray-400 hover:text-cyan-400 hover:bg-cyan-500/10 border border-cyan-500/10 hover:border-cyan-500/20'
          }`}
        >
          {copied ? (
            <>
              <FiCheck className="w-4 h-4" />
              <span>Copied!</span>
            </>
          ) : (
            <>
              <FiCopy className="w-4 h-4" />
              <span>Copy</span>
            </>
          )}
        </button>
      </div>
      
      {/* Code Content */}
      <div 
        className="overflow-x-auto bg-[#1a1f3a]"
        style={{ maxHeight: maxHeight !== 'none' ? maxHeight : 'none' }}
      >
        <pre className="p-4 text-sm font-mono">
          <code className="text-cyan-300">
            {lineNumbers ? (
              <div className="flex">
                <div className="flex-shrink-0 pr-4 text-gray-500 select-none">
                  {lines.map((_, i) => (
                    <div 
                      key={i} 
                      className={`${highlightLine === i + 1 ? 'text-yellow-400 font-semibold' : ''}`}
                    >
                      {i + 1}
                    </div>
                  ))}
                </div>
                <div className="flex-1">
                  {lines.map((line, i) => (
                    <div 
                      key={i}
                      className={highlightLine === i + 1 ? 'bg-yellow-500/20 -mx-4 px-4 py-0.5 border-l-2 border-yellow-400' : ''}
                    >
                      {line || '\u00A0'}
                    </div>
                  ))}
                </div>
              </div>
            ) : (
              code
            )}
          </code>
        </pre>
      </div>
    </div>
  );
};

export default CodeSnippet;
