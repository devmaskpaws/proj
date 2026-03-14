import React from 'react';
import Card from './Card';

/**
 * Modern Stat Card with icon, value, and trend
 */
const StatCard = ({ 
  title,
  value,
  icon,
  trend,
  trendLabel,
  color = 'indigo',
  className = '',
  ...props 
}) => {
  const colorClasses = {
    indigo: {
      bg: 'from-indigo-500 to-purple-600',
      iconBg: 'bg-indigo-100 dark:bg-indigo-900/30',
      text: 'text-indigo-600 dark:text-indigo-400',
      border: 'border-indigo-200 dark:border-indigo-800',
    },
    red: {
      bg: 'from-red-500 to-orange-600',
      iconBg: 'bg-red-100 dark:bg-red-900/30',
      text: 'text-red-600 dark:text-red-400',
      border: 'border-red-200 dark:border-red-800',
    },
    green: {
      bg: 'from-green-500 to-emerald-600',
      iconBg: 'bg-green-100 dark:bg-green-900/30',
      text: 'text-green-600 dark:text-green-400',
      border: 'border-green-200 dark:border-green-800',
    },
    blue: {
      bg: 'from-blue-500 to-cyan-600',
      iconBg: 'bg-blue-100 dark:bg-blue-900/30',
      text: 'text-blue-600 dark:text-blue-400',
      border: 'border-blue-200 dark:border-blue-800',
    },
    purple: {
      bg: 'from-purple-500 to-pink-600',
      iconBg: 'bg-purple-100 dark:bg-purple-900/30',
      text: 'text-purple-600 dark:text-purple-400',
      border: 'border-purple-200 dark:border-purple-800',
    },
  };
  
  const colors = colorClasses[color] || colorClasses.indigo;
  
  return (
    <Card 
      variant="elevated" 
      hover 
      className={`bg-gradient-to-br ${colors.bg} border ${colors.border} ${className}`}
      {...props}
    >
      <Card.Body>
        <div className="flex items-center justify-between">
          <div className="flex-1">
            <p className="text-sm font-medium text-white/90 mb-1">{title}</p>
            <p className="text-3xl font-bold text-white mb-2">{value}</p>
            {trend && (
              <div className="flex items-center space-x-1">
                <span className={`text-xs font-medium ${trend > 0 ? 'text-red-200' : 'text-green-200'}`}>
                  {trend > 0 ? '↑' : '↓'} {Math.abs(trend)}%
                </span>
                {trendLabel && (
                  <span className="text-xs text-white/70">{trendLabel}</span>
                )}
              </div>
            )}
          </div>
          <div className={`w-16 h-16 rounded-xl ${colors.iconBg} flex items-center justify-center backdrop-blur-sm`}>
            <span className="text-3xl">{icon}</span>
          </div>
        </div>
      </Card.Body>
    </Card>
  );
};

export default StatCard;







