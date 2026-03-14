import React from 'react';

const AnimatedProgressBar = ({ 
  progress = 0, 
  total = 100, 
  showPercentage = true,
  color = 'indigo',
  size = 'md',
  className = '',
  animated = true 
}) => {
  const percentage = Math.min(Math.max((progress / total) * 100, 0), 100);
  
  const getSizeClass = () => {
    switch (size) {
      case 'sm': return 'h-2';
      case 'lg': return 'h-6';
      case 'xl': return 'h-8';
      default: return 'h-4';
    }
  };
  
  const getColorClass = () => {
    switch (color) {
      case 'red': return 'bg-red-500';
      case 'green': return 'bg-green-500';
      case 'yellow': return 'bg-yellow-500';
      case 'blue': return 'bg-blue-500';
      case 'purple': return 'bg-purple-500';
      default: return 'bg-indigo-500';
    }
  };
  
  const getBackgroundColorClass = () => {
    switch (color) {
      case 'red': return 'bg-red-100 dark:bg-red-900/20';
      case 'green': return 'bg-green-100 dark:bg-green-900/20';
      case 'yellow': return 'bg-yellow-100 dark:bg-yellow-900/20';
      case 'blue': return 'bg-blue-100 dark:bg-blue-900/20';
      case 'purple': return 'bg-purple-100 dark:bg-purple-900/20';
      default: return 'bg-indigo-100 dark:bg-indigo-900/20';
    }
  };

  return (
    <div className={`w-full ${className}`}>
      <div className={`flex justify-between items-center mb-2`}>
        <span className="text-sm font-medium text-gray-700 dark:text-gray-300">
          Progress
        </span>
        {showPercentage && (
          <span className="text-sm font-medium text-gray-700 dark:text-gray-300">
            {Math.round(percentage)}%
          </span>
        )}
      </div>
      
      <div className={`w-full ${getSizeClass()} ${getBackgroundColorClass()} rounded-full overflow-hidden`}>
        <div
          className={`h-full ${getColorClass()} transition-all duration-500 ease-out ${
            animated ? 'animate-progress' : ''
          }`}
          style={{ 
            width: `${percentage}%`,
            transition: animated ? 'width 0.5s ease-out' : 'none'
          }}
        />
      </div>
      
      <div className="flex justify-between text-xs text-gray-500 dark:text-gray-400 mt-1">
        <span>{progress}</span>
        <span>{total}</span>
      </div>
    </div>
  );
};

export default AnimatedProgressBar;
