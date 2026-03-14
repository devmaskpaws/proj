import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { PageLayout } from '../components/layout';
import { 
  FiSearch, 
  FiFileText, 
  FiAlertTriangle, 
  FiCheckCircle,
  FiClock,
  FiChevronRight,
  FiPlus,
  FiShield,
  FiBarChart2,
  FiPackage,
  FiTrendingUp
} from 'react-icons/fi';
import { 
  BiError, 
  BiErrorAlt 
} from 'react-icons/bi';
import axios from 'axios';

const Dashboard = () => {
  const [overview, setOverview] = useState(null);
  const [recentScans, setRecentScans] = useState([]);
  const [loading, setLoading] = useState(true);
  const [user, setUser] = useState(null);
  const navigate = useNavigate();
  const token = localStorage.getItem('token');

  useEffect(() => {
    fetchData();
  }, []);

  const fetchData = async () => {
    try {
      const [overviewRes, scansRes, userRes] = await Promise.all([
        axios.get('/api/statistics/overview', { params: { token } }).catch((e) => {
          console.error('Statistics fetch error:', e);
          return { data: { overview: {} } };
        }),
        axios.get('/api/history', { params: { token, limit: 5 } }).catch((e) => {
          console.error('History fetch error:', e);
          return { data: { scans: [] } };
        }),
        axios.get('/api/rbac/permissions', { params: { token } }).catch((e) => {
          console.error('User fetch error:', e);
          return { data: {} };
        })
      ]);
      console.log('Dashboard overview data:', overviewRes.data);
      setOverview(overviewRes.data?.overview || {});
      setRecentScans(scansRes.data?.scans || []);
      setUser(userRes.data?.user);
    } catch (err) {
      console.error('Dashboard fetch error:', err);
    } finally {
      setLoading(false);
    }
  };

  if (loading) {
    return (
      <PageLayout>
        <div className="min-h-screen flex items-center justify-center">
        <div className="text-center">
          <div className="w-12 h-12 border-3 border-cyan-400 border-t-transparent rounded-full animate-spin"></div>
        </div>
      </div>
      </PageLayout>
    );
  }

  const critical = overview?.severity_counts?.CRITICAL || 0;
  const high = overview?.severity_counts?.HIGH || 0;
  const total = (overview?.severity_counts?.CRITICAL || 0) + 
                (overview?.severity_counts?.HIGH || 0) + 
                (overview?.severity_counts?.MEDIUM || 0) + 
                (overview?.severity_counts?.LOW || 0);

  return (
    <PageLayout>
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        {/* Hero Section */}
        <div className="mb-12">
          <h1 className="text-5xl md:text-6xl font-black mb-4 bg-gradient-to-r from-cyan-400 via-blue-400 to-purple-400 bg-clip-text text-transparent">
            Security Dashboard
          </h1>
          <p className="text-xl text-gray-400 mb-6">Welcome back, {user?.username || 'User'}</p>
          <button
            onClick={() => navigate('/scan')}
            className="inline-flex items-center gap-2 px-8 py-4 bg-gradient-to-r from-cyan-500 to-blue-500 rounded-xl font-bold text-lg hover:from-cyan-400 hover:to-blue-400 transition shadow-lg shadow-cyan-500/50"
          >
            <FiPlus className="w-5 h-5" />
            New Scan
          </button>
        </div>

        {/* Critical Alert */}
        {(critical > 0 || high > 0) && (
          <div className="mb-8 p-6 bg-gradient-to-r from-red-600/20 to-orange-600/20 border border-red-500/30 rounded-2xl backdrop-blur-xl">
            <div className="flex items-center space-x-4">
              <FiAlertTriangle className="w-12 h-12 text-red-400 flex-shrink-0" />
              <div>
                <h3 className="text-2xl font-bold mb-1 text-white">Critical Issues Detected</h3>
                <p className="text-gray-300">{critical} Critical, {high} High severity vulnerabilities</p>
              </div>
            </div>
          </div>
        )}

        {/* Stats Grid */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6 mb-12">
          <div className="bg-gradient-to-br from-cyan-500/10 to-blue-500/10 border border-cyan-500/20 rounded-2xl p-6 backdrop-blur-xl hover:shadow-lg hover:shadow-cyan-500/20 transition-all">
            <div className="flex items-center justify-between mb-4">
              <div className="text-cyan-400 text-sm font-medium">Total Scans</div>
              <FiSearch className="w-6 h-6 text-cyan-400" />
            </div>
            <div className="text-5xl font-black text-cyan-400">{overview?.total_scans || 0}</div>
          </div>
          <div className="bg-gradient-to-br from-red-500/10 to-orange-500/10 border border-red-500/20 rounded-2xl p-6 backdrop-blur-xl hover:shadow-lg hover:shadow-red-500/20 transition-all">
            <div className="flex items-center justify-between mb-4">
              <div className="text-red-400 text-sm font-medium">Critical & High</div>
              <BiErrorAlt className="w-6 h-6 text-red-400" />
            </div>
            <div className="text-5xl font-black text-red-400">{critical + high}</div>
          </div>
          <div className="bg-gradient-to-br from-green-500/10 to-emerald-500/10 border border-green-500/20 rounded-2xl p-6 backdrop-blur-xl hover:shadow-lg hover:shadow-green-500/20 transition-all">
            <div className="flex items-center justify-between mb-4">
              <div className="text-green-400 text-sm font-medium">Files Scanned</div>
              <FiFileText className="w-6 h-6 text-green-400" />
            </div>
            <div className="text-5xl font-black text-green-400">{overview?.total_files_scanned || overview?.files_scanned || 0}</div>
          </div>
          <div className="bg-gradient-to-br from-purple-500/10 to-pink-500/10 border border-purple-500/20 rounded-2xl p-6 backdrop-blur-xl hover:shadow-lg hover:shadow-purple-500/20 transition-all">
            <div className="flex items-center justify-between mb-4">
              <div className="text-purple-400 text-sm font-medium">Total Findings</div>
              <FiBarChart2 className="w-6 h-6 text-purple-400" />
            </div>
            <div className="text-5xl font-black text-purple-400">{total}</div>
          </div>
        </div>

        {/* Main Content */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">
          {/* Severity Chart */}
          <div className="lg:col-span-2 bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl">
            <h2 className="text-2xl font-bold mb-6">Severity Distribution</h2>
            <div className="space-y-6">
              {[
                { name: 'CRITICAL', count: critical, color: 'from-red-500 to-red-600' },
                { name: 'HIGH', count: high, color: 'from-orange-500 to-orange-600' },
                { name: 'MEDIUM', count: overview?.severity_counts?.MEDIUM || 0, color: 'from-yellow-500 to-yellow-600' },
                { name: 'LOW', count: overview?.severity_counts?.LOW || 0, color: 'from-blue-500 to-blue-600' },
              ].map(({ name, count, color }) => {
                const pct = total > 0 ? (count / total) * 100 : 0;
                return (
                  <div key={name}>
                    <div className="flex justify-between mb-2">
                      <span className="font-bold">{name}</span>
                      <span className="text-2xl font-black">{count}</span>
                    </div>
                    <div className="w-full h-4 bg-gray-800 rounded-full overflow-hidden">
                      <div className={`h-full bg-gradient-to-r ${color} rounded-full transition-all duration-1000`} style={{ width: `${pct}%` }}></div>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Quick Actions */}
          <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl">
            <h2 className="text-2xl font-bold mb-6 text-white">Quick Actions</h2>
            <div className="space-y-3">
              <button
                onClick={() => navigate('/scan')}
                className="w-full flex items-center gap-3 p-4 bg-gradient-to-r from-cyan-500 to-blue-500 rounded-xl font-bold hover:from-cyan-400 hover:to-blue-400 transition text-left"
              >
                <FiSearch className="w-5 h-5" />
                New Scan
              </button>
              <button
                onClick={() => navigate('/rules')}
                className="w-full flex items-center gap-3 p-4 bg-[#1a1f3a] border border-cyan-500/20 rounded-xl font-bold hover:bg-[#1f2445] transition text-left text-white"
              >
                <FiShield className="w-5 h-5" />
                Manage Rules
              </button>
              <button
                onClick={() => navigate('/dependencies')}
                className="w-full flex items-center gap-3 p-4 bg-[#1a1f3a] border border-cyan-500/20 rounded-xl font-bold hover:bg-[#1f2445] transition text-left text-white"
              >
                <FiPackage className="w-5 h-5" />
                Dependencies
              </button>
            </div>
          </div>
        </div>

        {/* Recent Scans */}
        <div className="mt-8 bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl">
          <h2 className="text-2xl font-bold mb-6 text-white">Recent Scans</h2>
          {recentScans.length === 0 ? (
            <div className="text-center py-12">
              <FiFileText className="w-16 h-16 mx-auto mb-4 text-gray-400" />
              <p className="text-gray-400 mb-4">No scans yet</p>
              <button
                onClick={() => navigate('/scan')}
                className="inline-flex items-center gap-2 px-6 py-3 bg-cyan-500 rounded-xl font-bold hover:bg-cyan-400 transition"
              >
                <FiPlus className="w-5 h-5" />
                Start First Scan
              </button>
            </div>
          ) : (
            <div className="space-y-3">
              {recentScans.map((scan) => (
                <div
                  key={scan.id}
                  onClick={() => navigate(`/results/${scan.id}`)}
                  className="p-4 bg-[#1a1f3a] border border-cyan-500/10 rounded-xl hover:border-cyan-500/30 cursor-pointer transition"
                >
                  <div className="flex items-center justify-between">
                    <div className="flex-1">
                      <div className="flex items-center space-x-3 mb-2">
                        {scan.status === 'completed' ? (
                          <FiCheckCircle className="w-5 h-5 text-green-400" />
                        ) : scan.status === 'running' ? (
                          <FiClock className="w-5 h-5 text-blue-400 animate-spin" />
                        ) : (
                          <FiAlertTriangle className="w-5 h-5 text-yellow-400" />
                        )}
                        <span className={`px-3 py-1 rounded-lg text-xs font-bold ${
                          scan.status === 'completed' ? 'bg-green-500/20 text-green-400' :
                          scan.status === 'running' ? 'bg-blue-500/20 text-blue-400' :
                          'bg-yellow-500/20 text-yellow-400'
                        }`}>
                          {scan.status}
                        </span>
                        <span className="text-sm text-gray-400 font-mono">{scan.id.substring(0, 12)}...</span>
                      </div>
                      <p className="text-sm text-gray-500 ml-8">{new Date(scan.timestamp).toLocaleString()}</p>
                    </div>
                    <FiChevronRight className="w-5 h-5 text-cyan-400" />
                  </div>
                </div>
              ))}
            </div>
          )}
      </div>
    </div>
    </PageLayout>
  );
};

export default Dashboard;
