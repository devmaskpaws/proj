import React from 'react';
import axios from 'axios';
import { useTheme } from '../contexts/ThemeContext';
import ThemeToggle from '../components/ThemeToggle';
import { 
  FiShield, 
  FiLogIn, 
  FiUserPlus, 
  FiLock, 
  FiMail, 
  FiUser,
  FiSearch,
  FiBarChart2,
  FiPackage,
  FiZap,
  FiTrendingUp,
  FiActivity,
  FiCheckCircle
} from 'react-icons/fi';

function Login({ setToken, setUser, setPage }) {
  const [authMode, setAuthMode] = React.useState('login');
  const [authData, setAuthData] = React.useState({ username: '', email: '', password: '' });
  const [error, setError] = React.useState(null);
  const [loading, setLoading] = React.useState(false);
  const { isDark } = useTheme();

  const handleRegister = async (e) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const response = await axios.post('/api/auth/register', authData);
      if (response.data.success) {
        setToken(response.data.token);
        localStorage.setItem('token', response.data.token);
        setUser({ username: authData.username });
        window.location.href = '/dashboard';
      } else {
        setError(response.data.error);
      }
    } catch (e) {
      setError(e.response?.data?.error || 'Registration failed');
    } finally {
      setLoading(false);
    }
  };

  const handleLogin = async (e) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const response = await axios.post('/api/auth/login', authData);
      if (response.data.success) {
        setToken(response.data.token);
        localStorage.setItem('token', response.data.token);
        setUser({ username: authData.username });
        window.location.href = '/dashboard';
      } else {
        setError(response.data.error);
      }
    } catch (e) {
      setError(e.response?.data?.error || 'Login failed');
    } finally {
      setLoading(false);
    }
  };

  const handleInputChange = (e) => {
    setAuthData({ ...authData, [e.target.name]: e.target.value });
  };

  return (
    <div className="min-h-screen bg-[#0a0e27] flex items-center justify-center py-12 px-4 sm:px-6 lg:px-8 relative overflow-hidden">
      {/* Animated background gradient */}
      <div className="absolute inset-0 bg-gradient-to-br from-cyan-500/10 via-blue-500/10 to-purple-500/10 animate-pulse"></div>
      <div className="absolute inset-0 bg-[radial-gradient(circle_at_50%_50%,rgba(6,182,212,0.1),transparent_50%)]"></div>
      
      <div className="max-w-lg w-full relative z-10 space-y-8">
        {/* Header */}
        <div className="text-center animate-fadeInUp">
          <div className="flex justify-center mb-6">
            <div className="w-24 h-24 bg-gradient-to-br from-cyan-400 via-blue-500 to-purple-500 rounded-3xl flex items-center justify-center shadow-2xl shadow-cyan-500/50 transform hover:scale-105 transition-transform duration-300">
              <FiShield className="w-12 h-12 text-white" />
            </div>
          </div>
          <h1 className="text-5xl md:text-6xl font-black mb-4 bg-gradient-to-r from-cyan-400 via-blue-400 to-purple-400 bg-clip-text text-transparent">
            SAST Security
            </h1>
          <p className="text-xl text-gray-400">
              Advanced vulnerability detection and analysis
            </p>
        </div>

        {/* Theme Toggle */}
        <div className="flex justify-center animate-fadeIn">
          <div className="flex items-center space-x-3 bg-[#0f1429]/50 backdrop-blur-xl border border-cyan-500/20 rounded-xl px-6 py-3 shadow-lg">
              <ThemeToggle />
            </div>
        </div>

        {/* Auth Form */}
        <div className="bg-[#0f1429]/50 backdrop-blur-xl border border-cyan-500/20 rounded-2xl shadow-2xl p-8 animate-scaleIn">
          {/* Mode Toggle */}
          <div className="flex mb-8 rounded-xl overflow-hidden bg-[#1a1f3a] p-1">
            <button
              onClick={() => {
                setAuthMode('login');
                setError(null);
              }}
              className={`flex-1 flex items-center justify-center gap-2 py-3 px-4 text-sm font-bold rounded-lg transition-all duration-200 ${
                authMode === 'login'
                  ? 'bg-gradient-to-r from-cyan-500 to-blue-500 text-white shadow-lg shadow-cyan-500/50'
                  : 'text-gray-400 hover:text-white hover:bg-[#1f2445]'
              }`}
            >
              <FiLogIn className="w-5 h-5" />
              Login
            </button>
            <button
              onClick={() => {
                setAuthMode('register');
                setError(null);
              }}
              className={`flex-1 flex items-center justify-center gap-2 py-3 px-4 text-sm font-bold rounded-lg transition-all duration-200 ${
                authMode === 'register'
                  ? 'bg-gradient-to-r from-cyan-500 to-blue-500 text-white shadow-lg shadow-cyan-500/50'
                  : 'text-gray-400 hover:text-white hover:bg-[#1f2445]'
              }`}
            >
              <FiUserPlus className="w-5 h-5" />
              Register
            </button>
          </div>

          {/* Error Message */}
          {error && (
            <div className="mb-6 p-4 bg-gradient-to-r from-red-600/20 to-orange-600/20 border border-red-500/30 rounded-xl backdrop-blur-xl animate-shake">
              <p className="text-red-300 text-sm font-medium flex items-center gap-2">
                <FiShield className="w-4 h-4" />
                {error}
              </p>
            </div>
          )}

          {/* Form */}
          <form onSubmit={authMode === 'login' ? handleLogin : handleRegister} className="space-y-6">
            {authMode === 'register' && (
              <div>
                <label htmlFor="email" className="block text-sm font-bold text-cyan-400 mb-2 flex items-center gap-2">
                  <FiMail className="w-4 h-4" />
                  Email Address
                </label>
                <input
                  id="email"
                  name="email"
                  type="email"
                  required={authMode === 'register'}
                  value={authData.email}
                  onChange={handleInputChange}
                  className="w-full px-4 py-3 bg-[#1a1f3a] border border-cyan-500/20 rounded-xl text-white placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-cyan-500/50 focus:border-cyan-500/50 transition-all"
                  placeholder="Enter your email"
                />
              </div>
            )}

            <div>
              <label htmlFor="username" className="block text-sm font-bold text-cyan-400 mb-2 flex items-center gap-2">
                <FiUser className="w-4 h-4" />
                Username
              </label>
              <input
                id="username"
                name="username"
                type="text"
                required
                value={authData.username}
                onChange={handleInputChange}
                className="w-full px-4 py-3 bg-[#1a1f3a] border border-cyan-500/20 rounded-xl text-white placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-cyan-500/50 focus:border-cyan-500/50 transition-all"
                placeholder="Enter your username"
              />
            </div>

            <div>
              <label htmlFor="password" className="block text-sm font-bold text-cyan-400 mb-2 flex items-center gap-2">
                <FiLock className="w-4 h-4" />
                Password
              </label>
              <input
                id="password"
                name="password"
                type="password"
                required
                value={authData.password}
                onChange={handleInputChange}
                className="w-full px-4 py-3 bg-[#1a1f3a] border border-cyan-500/20 rounded-xl text-white placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-cyan-500/50 focus:border-cyan-500/50 transition-all"
                placeholder="Enter your password"
              />
            </div>

            <button
              type="submit"
              disabled={loading}
              className="w-full mt-8 flex justify-center items-center gap-3 py-4 px-6 bg-gradient-to-r from-cyan-500 to-blue-500 rounded-xl font-bold text-lg text-white hover:from-cyan-400 hover:to-blue-400 focus:outline-none focus:ring-2 focus:ring-cyan-500/50 focus:ring-offset-2 focus:ring-offset-[#0a0e27] disabled:opacity-50 disabled:cursor-not-allowed transition-all duration-200 shadow-lg shadow-cyan-500/50 hover:shadow-xl hover:shadow-cyan-500/50 transform hover:scale-[1.02] active:scale-[0.98]"
            >
              {loading ? (
                <>
                  <div className="animate-spin rounded-full h-5 w-5 border-2 border-white border-t-transparent"></div>
                  <span>{authMode === 'login' ? 'Signing in...' : 'Creating account...'}</span>
                </>
              ) : (
                <>
                  {authMode === 'login' ? (
                    <>
                      <FiLogIn className="w-5 h-5" />
                      Sign In
                    </>
                  ) : (
                    <>
                      <FiUserPlus className="w-5 h-5" />
                      Create Account
                    </>
                  )}
                </>
              )}
            </button>
          </form>

          {/* Features */}
          <div className="mt-8 pt-6 border-t border-cyan-500/20">
            <h3 className="text-sm font-bold text-cyan-400 mb-4 flex items-center gap-2">
              <FiZap className="w-4 h-4" />
              Key Features
            </h3>
            <div className="grid grid-cols-2 gap-3">
              {[
                { icon: FiSearch, text: 'AI-Powered Scanning' },
                { icon: FiBarChart2, text: 'Detailed Analytics' },
                { icon: FiPackage, text: 'Dependency Analysis' },
                { icon: FiShield, text: 'Custom Rules' },
                { icon: FiActivity, text: 'Real-Time Monitoring' },
                { icon: FiTrendingUp, text: 'Progress Tracking' },
              ].map((feature, idx) => {
                const Icon = feature.icon;
                return (
                  <div key={idx} className="flex items-center gap-2 text-sm text-gray-400 hover:text-cyan-400 transition-colors">
                    <Icon className="w-4 h-4 flex-shrink-0" />
                    <span>{feature.text}</span>
              </div>
                );
              })}
            </div>
          </div>
        </div>

        {/* Footer */}
        <div className="text-center animate-fadeIn">
          <p className="text-sm text-gray-500 flex items-center justify-center gap-2">
            <FiCheckCircle className="w-4 h-4 text-green-400" />
            Secure • Fast • Reliable Security Analysis
          </p>
        </div>
      </div>

    </div>
  );
}

export default Login;