import React from 'react';

/**
 * Loading Spinner component
 */
const LoadingSpinner = ({ 
  size = 'md',
  variant = 'primary',
  className = '',
  ...props 
}) => {
  const sizes = {
    sm: 'w-4 h-4',
    md: 'w-8 h-8',
    lg: 'w-12 h-12',
    xl: 'w-16 h-16',
  };
  
  const variants = {
    primary: 'border-cyan-500',
    white: 'border-white',
    gray: 'border-gray-400',
    blue: 'border-blue-500',
  };
  
  return (
    <div className={`inline-block ${className}`} {...props}>
      <div
        className={`${sizes[size]} animate-spin rounded-full border-4 border-t-transparent ${variants[variant]}`}
        role="status"
        aria-label="Loading"
      >
        <span className="sr-only">Loading...</span>
      </div>
    </div>
  );
};

export default LoadingSpinner;
