import React from 'react';
import { 
  FiAlertCircle, 
  FiAlertTriangle, 
  FiInfo, 
  FiCheckCircle,
  FiXCircle
} from 'react-icons/fi';
import { 
  BiError, 
  BiErrorAlt 
} from 'react-icons/bi';

/**
 * Security Severity Badge with industry-standard colors and icons
 */
const SeverityBadge = ({ 
  severity, 
  size = 'md',
  showIcon = true,
  className = '',
  ...props 
}) => {
  const severityUpper = (severity || 'UNKNOWN').toUpperCase();
  
  const config = {
    CRITICAL: {
      bg: 'bg-red-50 dark:bg-red-950/30',
      text: 'text-red-700 dark:text-red-400',
      border: 'border-red-200 dark:border-red-800',
      Icon: FiXCircle,
      label: 'CRITICAL',
      glow: 'shadow-red-500/20',
    },
    HIGH: {
      bg: 'bg-orange-50 dark:bg-orange-950/30',
      text: 'text-orange-700 dark:text-orange-400',
      border: 'border-orange-200 dark:border-orange-800',
      Icon: BiErrorAlt,
      label: 'HIGH',
      glow: 'shadow-orange-500/20',
    },
    MEDIUM: {
      bg: 'bg-yellow-50 dark:bg-yellow-950/30',
      text: 'text-yellow-700 dark:text-yellow-400',
      border: 'border-yellow-200 dark:border-yellow-800',
      Icon: FiAlertTriangle,
      label: 'MEDIUM',
      glow: 'shadow-yellow-500/20',
    },
    LOW: {
      bg: 'bg-blue-50 dark:bg-blue-950/30',
      text: 'text-blue-700 dark:text-blue-400',
      border: 'border-blue-200 dark:border-blue-800',
      Icon: FiInfo,
      label: 'LOW',
      glow: 'shadow-blue-500/20',
    },
    INFO: {
      bg: 'bg-gray-50 dark:bg-gray-800',
      text: 'text-gray-700 dark:text-gray-300',
      border: 'border-gray-200 dark:border-gray-700',
      Icon: FiCheckCircle,
      label: 'INFO',
      glow: 'shadow-gray-500/20',
    },
  };
  
  const severityConfig = config[severityUpper] || config.INFO;
  const IconComponent = severityConfig.Icon;
  
  const sizes = {
    sm: 'px-2 py-0.5 text-xs',
    md: 'px-2.5 py-1 text-xs',
    lg: 'px-3 py-1.5 text-sm',
  };
  
  const iconSizes = {
    sm: 'w-3 h-3',
    md: 'w-4 h-4',
    lg: 'w-5 h-5',
  };
  
  return (
    <span
      className={`inline-flex items-center font-semibold rounded-md border ${severityConfig.bg} ${severityConfig.text} ${severityConfig.border} ${sizes[size]} ${severityConfig.glow} shadow-sm ${className}`}
      {...props}
    >
      {showIcon && IconComponent && (
        <IconComponent className={`${iconSizes[size]} mr-1.5`} />
      )}
      {severityConfig.label}
    </span>
  );
};

export default SeverityBadge;

