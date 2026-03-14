import React from 'react';

const AnimatedCard = ({ 
  children, 
  className = '', 
  hover = true, 
  delay = 0,
  animation = 'fadeInUp',
  ...props 
}) => {
  const getAnimationClass = () => {
    const baseClass = 'transition-all duration-300 ease-out';
    
    if (animation === 'fadeInUp') {
      return `${baseClass} animate-fade-in-up`;
    } else if (animation === 'fadeIn') {
      return `${baseClass} animate-fade-in`;
    } else if (animation === 'slideIn') {
      return `${baseClass} animate-slide-in`;
    } else if (animation === 'scaleIn') {
      return `${baseClass} animate-scale-in`;
    }
    
    return baseClass;
  };

  const getHoverClass = () => {
    if (!hover) return '';
    return 'hover:shadow-xl hover:-translate-y-1 hover:scale-105';
  };

  const style = {
    animationDelay: `${delay}ms`,
    animationFillMode: 'both'
  };

  return (
    <div
      className={`${getAnimationClass()} ${getHoverClass()} ${className}`}
      style={style}
      {...props}
    >
      {children}
    </div>
  );
};

export default AnimatedCard;
