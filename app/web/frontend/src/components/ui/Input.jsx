import React from 'react';

/**
 * Modern Input component
 */
const Input = ({ 
  label,
  error,
  helperText,
  icon,
  iconPosition = 'left',
  className = '',
  ...props 
}) => {
  const baseStyles = 'w-full px-4 py-2.5 text-sm rounded-lg border transition-all duration-200 focus:outline-none focus:ring-2 focus:ring-offset-0';
  const defaultStyles = 'bg-white dark:bg-gray-800 border-gray-300 dark:border-gray-600 text-gray-900 dark:text-gray-100 placeholder-gray-400 dark:placeholder-gray-500 focus:border-indigo-500 focus:ring-indigo-500';
  const errorStyles = 'border-red-300 dark:border-red-600 focus:border-red-500 focus:ring-red-500';
  
  const hasIcon = icon && iconPosition === 'left';
  const hasIconRight = icon && iconPosition === 'right';
  
  return (
    <div className="w-full">
      {label && (
        <label className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1.5">
          {label}
        </label>
      )}
      <div className="relative">
        {hasIcon && (
          <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none">
            <span className="text-gray-400 dark:text-gray-500">{icon}</span>
          </div>
        )}
        <input
          className={`${baseStyles} ${error ? errorStyles : defaultStyles} ${hasIcon ? 'pl-10' : ''} ${hasIconRight ? 'pr-10' : ''} ${className}`}
          {...props}
        />
        {hasIconRight && (
          <div className="absolute inset-y-0 right-0 pr-3 flex items-center pointer-events-none">
            <span className="text-gray-400 dark:text-gray-500">{icon}</span>
          </div>
        )}
      </div>
      {error && (
        <p className="mt-1.5 text-sm text-red-600 dark:text-red-400">{error}</p>
      )}
      {helperText && !error && (
        <p className="mt-1.5 text-sm text-gray-500 dark:text-gray-400">{helperText}</p>
      )}
    </div>
  );
};

export default Input;







