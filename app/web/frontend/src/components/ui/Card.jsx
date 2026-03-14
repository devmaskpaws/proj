import React from 'react';

/**
 * Modern Card component with variants and animations
 */
const Card = ({ 
  children, 
  variant = 'default',
  hover = false,
  glow = false,
  className = '',
  ...props 
}) => {
  const baseStyles = 'rounded-xl transition-all duration-300';
  
  const variants = {
    default: 'bg-[#0f1429]/50 border border-cyan-500/20 backdrop-blur-xl',
    elevated: 'bg-[#0f1429]/50 border border-cyan-500/30 backdrop-blur-xl shadow-lg shadow-cyan-500/10',
    outlined: 'bg-transparent border-2 border-cyan-500/30',
    flat: 'bg-[#1a1f3a] border border-cyan-500/10',
    glass: 'bg-[#0f1429]/50 backdrop-blur-xl border border-white/20',
    gradient: 'bg-gradient-to-br from-cyan-500/10 via-blue-500/10 to-purple-500/10 border border-cyan-500/20 backdrop-blur-xl',
  };
  
  const hoverStyles = hover ? 'hover:shadow-xl hover:shadow-cyan-500/20 hover:border-cyan-500/40 hover:-translate-y-1' : '';
  const glowStyles = glow ? 'animate-pulse shadow-lg shadow-cyan-500/30' : '';
  
  return (
    <div
      className={`${baseStyles} ${variants[variant]} ${hoverStyles} ${glowStyles} ${className}`}
      {...props}
    >
      {children}
    </div>
  );
};

Card.Header = ({ children, className = '', ...props }) => (
  <div className={`px-6 py-4 border-b border-cyan-500/20 ${className}`} {...props}>
    {children}
  </div>
);

Card.Body = ({ children, className = '', ...props }) => (
  <div className={`px-6 py-4 ${className}`} {...props}>
    {children}
  </div>
);

Card.Footer = ({ children, className = '', ...props }) => (
  <div className={`px-6 py-4 border-t border-cyan-500/20 ${className}`} {...props}>
    {children}
  </div>
);

export default Card;
