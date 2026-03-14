import React from 'react';

/**
 * Modern Tabs component with smooth animations
 */
const Tabs = ({ 
  tabs, 
  activeTab, 
  onChange, 
  variant = 'default',
  className = '',
  ...props 
}) => {
  const variants = {
    default: 'border-b border-cyan-500/20',
    pills: '',
    underline: 'border-b-2 border-cyan-500/20',
  };

  const tabVariants = {
    default: {
      base: 'px-4 py-2 text-sm font-medium transition-all duration-200 border-b-2 border-transparent',
      active: 'border-cyan-500 text-cyan-400',
      inactive: 'text-gray-400 hover:text-gray-300 hover:border-cyan-500/50',
    },
    pills: {
      base: 'px-4 py-2 text-sm font-medium transition-all duration-200 rounded-lg',
      active: 'bg-gradient-to-r from-cyan-500 to-blue-500 text-white shadow-lg shadow-cyan-500/50',
      inactive: 'text-gray-400 hover:bg-[#1a1f3a] hover:text-white border border-cyan-500/20',
    },
    underline: {
      base: 'px-4 py-2 text-sm font-medium transition-all duration-200 border-b-2 border-transparent',
      active: 'border-cyan-500 text-cyan-400',
      inactive: 'text-gray-400 hover:text-gray-300 hover:border-cyan-500/50',
    },
  };

  const config = tabVariants[variant] || tabVariants.default;

  return (
    <div className={`${variants[variant]} ${className}`} {...props}>
      <div className="flex space-x-2" role="tablist">
        {tabs.map((tab) => {
          const isActive = activeTab === tab.value;
          return (
            <button
              key={tab.value}
              onClick={() => onChange(tab.value)}
              role="tab"
              aria-selected={isActive}
              className={`
                ${config.base}
                ${isActive ? config.active : config.inactive}
                flex items-center gap-2
              `}
            >
              {tab.icon && <span className="text-base">{tab.icon}</span>}
              {tab.label}
              {tab.badge !== undefined && (
                <span className={`
                  ml-1 px-2 py-0.5 text-xs font-medium rounded-full
                  ${isActive 
                    ? 'bg-white/20 text-white' 
                    : 'bg-[#1a1f3a] text-gray-400 border border-cyan-500/20'
                  }
                `}>
                  {tab.badge}
                </span>
              )}
            </button>
          );
        })}
      </div>
    </div>
  );
};

export default Tabs;
