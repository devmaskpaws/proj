import React, { useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { 
  FiHome, 
  FiSearch, 
  FiUser, 
  FiSettings, 
  FiLogOut,
  FiMenu,
  FiX,
  FiFolder,
  FiShield,
  FiBarChart2,
  FiCode,
  FiPackage,
  FiActivity,
  FiLayers,
  FiList
} from 'react-icons/fi';
import { useTheme } from '../../contexts/ThemeContext';
import ThemeToggle from '../ThemeToggle';

/**
 * Modern Page Layout with Sidebar Navigation
 */
export default function PageLayout({ children }) {
  const location = useLocation();
  const navigate = useNavigate();
  const { isDark } = useTheme();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const token = localStorage.getItem('token');

  const handleLogout = (e) => {
    if (e) {
      e.preventDefault();
      e.stopPropagation();
    }
    
    try {
      console.log('[Logout] Starting logout...');
      
      // Remove token
      localStorage.removeItem('token');
      console.log('[Logout] Token removed from localStorage');
      
      // Clear any other auth-related data
      localStorage.removeItem('user');
      
      // Use window.location for reliable navigation
      // This ensures the page fully reloads and clears React state
      window.location.href = '/login';
      
      // Fallback to navigate if window.location doesn't work immediately
      setTimeout(() => {
        try {
          navigate('/login', { replace: true });
        } catch (err) {
          console.error('[Logout] Navigate fallback failed:', err);
        }
      }, 100);
      
    } catch (error) {
      console.error('[Logout] Error during logout:', error);
      // Final fallback: clear everything and force reload
      localStorage.clear();
      window.location.href = '/login';
    }
  };

  const navigation = [
    { name: 'Dashboard', href: '/dashboard', icon: FiHome },
    { name: 'Scan', href: '/scan', icon: FiSearch },
    { name: 'Dependencies', href: '/dependencies', icon: FiPackage },
    { name: 'Config Scanner', href: '/config-scanner', icon: FiCode },
    { name: 'Custom Rules', href: '/rules', icon: FiShield },
    { name: 'Real-Time Scanner', href: '/realtime', icon: FiActivity },
    { name: 'Monitoring', href: '/monitoring', icon: FiActivity },
    { name: 'Performance', href: '/performance', icon: FiBarChart2 },
    { name: 'Analytics', href: '/analytics', icon: FiBarChart2 },
    { name: 'CI/CD & Integrations', href: '/cicd', icon: FiLayers },
    { name: 'Settings', href: '/settings', icon: FiSettings },
    { name: 'Profile', href: '/profile', icon: FiUser },
  ];

  const isActive = (path) => {
    return location.pathname === path || location.pathname.startsWith(path + '/');
  };

  return (
    <div className="min-h-screen bg-[#0a0e27]">
      {/* Mobile sidebar backdrop */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 bg-black/50 z-40 lg:hidden"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside
        className={`
          fixed inset-y-0 left-0 z-50 w-64 transform transition-transform duration-300 ease-in-out
          bg-[#0f1429] border-r border-cyan-500/20
          ${sidebarOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'}
        `}
      >
        <div className="flex flex-col h-full">
          {/* Logo */}
          <div className="flex items-center justify-between px-6 py-4 border-b border-cyan-500/20">
            <div className="flex items-center space-x-3">
              <div className="w-10 h-10 bg-gradient-to-br from-cyan-400 to-blue-500 rounded-lg flex items-center justify-center">
                <FiShield className="w-6 h-6 text-white" />
              </div>
              <span className="text-xl font-bold text-white">
                SAST
              </span>
            </div>
            <button
              onClick={() => setSidebarOpen(false)}
              className="lg:hidden text-gray-400 hover:text-white"
            >
              <FiX className="w-6 h-6" />
            </button>
          </div>

          {/* Navigation */}
          <nav className="flex-1 px-4 py-6 space-y-1 overflow-y-auto">
            {navigation.map((item) => {
              const Icon = item.icon;
              const active = isActive(item.href);
              return (
                <Link
                  key={item.name}
                  to={item.href}
                  onClick={() => setSidebarOpen(false)}
                  className={`
                    flex items-center space-x-3 px-4 py-3 rounded-lg transition-all duration-200
                    ${
                      active
                        ? 'bg-cyan-500/20 text-cyan-400 border border-cyan-500/30'
                        : 'text-gray-400 hover:bg-gray-800 hover:text-white'
                    }
                  `}
                >
                  <Icon className="w-5 h-5" />
                  <span className="font-medium">{item.name}</span>
                </Link>
              );
            })}
          </nav>

          {/* Footer */}
          <div className="px-4 py-4 border-t border-cyan-500/20">
            <div className="flex items-center justify-between mb-3">
              <span className="text-sm text-gray-400">Theme</span>
              <ThemeToggle />
            </div>
            <button
              onClick={handleLogout}
              className="w-full flex items-center space-x-3 px-4 py-3 rounded-lg transition-all duration-200 text-red-400 hover:bg-red-900/20"
            >
              <FiLogOut className="w-5 h-5" />
              <span className="font-medium">Logout</span>
            </button>
          </div>
        </div>
      </aside>

      {/* Main content */}
      <div className="lg:pl-64">
        {/* Top bar */}
        <header className="sticky top-0 z-30 border-b bg-[#0f1429]/50 backdrop-blur-xl border-cyan-500/20">
          <div className="flex items-center justify-between px-4 sm:px-6 lg:px-8 py-4">
            <button
              onClick={() => setSidebarOpen(true)}
              className="lg:hidden text-gray-400 hover:text-white"
            >
              <FiMenu className="w-6 h-6" />
            </button>
            
            <div className="flex-1 flex items-center justify-end space-x-4">
              <div className="px-4 py-2 rounded-lg bg-gray-800">
                <span className="text-sm text-gray-300">
                  {new Date().toLocaleDateString('en-US', { 
                    weekday: 'short', 
                    month: 'short', 
                    day: 'numeric' 
                  })}
                </span>
              </div>
            </div>
          </div>
        </header>

        {/* Page content */}
        <main className="text-white">
          {children}
        </main>
      </div>
    </div>
  );
}
