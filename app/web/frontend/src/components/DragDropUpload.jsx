import React, { useState, useRef, useCallback } from 'react';

const DragDropUpload = ({ 
  onFilesSelected, 
  accept = '*/*', 
  multiple = true, 
  maxFiles = 10,
  className = '',
  children 
}) => {
  const [isDragOver, setIsDragOver] = useState(false);
  const [isUploading, setIsUploading] = useState(false);
  const fileInputRef = useRef(null);

  const handleDragOver = useCallback((e) => {
    e.preventDefault();
    setIsDragOver(true);
  }, []);

  const handleDragLeave = useCallback((e) => {
    e.preventDefault();
    setIsDragOver(false);
  }, []);

  const handleDrop = useCallback((e) => {
    e.preventDefault();
    setIsDragOver(false);
    
    const files = Array.from(e.dataTransfer.files);
    if (files.length > maxFiles) {
      alert(`Maximum ${maxFiles} files allowed`);
      return;
    }
    
    setIsUploading(true);
    onFilesSelected(files);
    
    // Reset uploading state after a short delay
    setTimeout(() => setIsUploading(false), 1000);
  }, [onFilesSelected, maxFiles]);

  const handleFileInput = useCallback((e) => {
    const files = Array.from(e.target.files);
    if (files.length > maxFiles) {
      alert(`Maximum ${maxFiles} files allowed`);
      return;
    }
    
    setIsUploading(true);
    onFilesSelected(files);
    
    // Reset uploading state after a short delay
    setTimeout(() => setIsUploading(false), 1000);
  }, [onFilesSelected, maxFiles]);

  const openFileDialog = () => {
    fileInputRef.current?.click();
  };

  return (
    <div
      className={`relative border-2 border-dashed rounded-xl transition-all duration-300 ${
        isDragOver 
          ? 'border-indigo-500 bg-indigo-50 dark:bg-indigo-900/20' 
          : 'border-gray-300 dark:border-gray-600 hover:border-indigo-400'
      } ${className}`}
      onDragOver={handleDragOver}
      onDragLeave={handleDragLeave}
      onDrop={handleDrop}
      onClick={openFileDialog}
    >
      <input
        ref={fileInputRef}
        type="file"
        accept={accept}
        multiple={multiple}
        onChange={handleFileInput}
        className="hidden"
      />
      
      <div className="p-8 text-center">
        {isUploading ? (
          <div className="space-y-4">
            <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-indigo-600 mx-auto"></div>
            <p className="text-gray-600 dark:text-gray-400">Processing files...</p>
          </div>
        ) : (
          <div className="space-y-4">
            <div className="text-6xl">
              {isDragOver ? '📁' : '📂'}
            </div>
            <div>
              <p className="text-lg font-semibold text-gray-900 dark:text-gray-100">
                {isDragOver ? 'Drop files here' : 'Drag & drop files here'}
              </p>
              <p className="text-gray-600 dark:text-gray-400 mt-2">
                or <span className="text-indigo-600 dark:text-indigo-400 font-medium">click to browse</span>
              </p>
              <p className="text-sm text-gray-500 dark:text-gray-500 mt-2">
                Maximum {maxFiles} files • {accept === '*/*' ? 'All file types' : accept}
              </p>
            </div>
          </div>
        )}
        
        {children}
      </div>
    </div>
  );
};

export default DragDropUpload;
