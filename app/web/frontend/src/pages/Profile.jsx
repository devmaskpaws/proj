import React, { useState, useEffect } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { PageLayout } from '../components/layout';
import { useTheme } from '../contexts/ThemeContext';
import { 
  FiUser, 
  FiMail, 
  FiShield, 
  FiCheckCircle, 
  FiXCircle, 
  FiBarChart2,
  FiSearch,
  FiFileText,
  FiUsers,
  FiSettings,
  FiCode,
  FiShield as FiShieldIcon,
  FiAlertCircle
} from 'react-icons/fi';
import axios from 'axios';

function Profile() {
  const { isDark } = useTheme();
  const navigate = useNavigate();
  const [user, setUser] = useState(null);
  const [history, setHistory] = useState([]);
  const [users, setUsers] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const token = localStorage.getItem('token');

  useEffect(() => {
    loadProfileData();
  }, []);

  const loadProfileData = async () => {
    try {
      // Load user profile
      const profileResponse = await axios.get('/api/rbac/permissions', { params: { token } });
      if (profileResponse.data.user) {
        setUser(profileResponse.data.user);
      }

      // Load scan history
      const historyResponse = await axios.get(`/api/history?token=${token}`);
      const allScans = historyResponse.data.scans || [];
      
      // Get monitored paths from real-time scanner
      let monitoredPaths = [];
      try {
        const monitoredResponse = await axios.get(`/api/realtime/monitored-paths?token=${token}`);
        monitoredPaths = monitoredResponse.data.monitored_paths || [];
      } catch (err) {
        console.error('Error fetching monitored paths:', err);
      }
      
      // Group real-time scans by monitored path
      const realtimeScansByPath = {};
      const regularScans = [];
      
      // First, collect all real-time scans
      const allRealtimeScans = allScans.filter(scan => scan.user_id === null || scan.user_id === undefined);
      const regularScansList = allScans.filter(scan => scan.user_id !== null && scan.user_id !== undefined);
      
      // Group real-time scans by monitored path or common base path
      if (allRealtimeScans.length > 0) {
        // If we have monitored paths, group by them
        if (monitoredPaths.length > 0) {
          // Group monitored paths and their real-time scans
          monitoredPaths.forEach(monitoredPath => {
            const scansForPath = allRealtimeScans.filter(scan => {
              const scanPath = scan.path || '';
              // Match if scan path starts with monitored path (or equals it)
              return scanPath.startsWith(monitoredPath + '/') || scanPath === monitoredPath;
            });
            
            if (scansForPath.length > 0) {
              realtimeScansByPath[monitoredPath] = {
                path: monitoredPath,
                scans: scansForPath,
                totalFindings: scansForPath.reduce((sum, s) => sum + (s.findings_count || 0), 0),
                totalFiles: scansForPath.reduce((sum, s) => sum + (s.files_scanned || 0), 0),
                status: scansForPath.some(s => s.status === 'running') ? 'running' : 'completed',
                lastScanTime: scansForPath.reduce((latest, s) => {
                  if (!latest || s.timestamp > latest) return s.timestamp;
                  return latest;
                }, null)
              };
            }
          });
          
          // Handle any remaining real-time scans that don't match monitored paths
          const unmatchedScans = allRealtimeScans.filter(scan => {
            const scanPath = scan.path || '';
            return !monitoredPaths.some(mp => scanPath.startsWith(mp + '/') || scanPath === mp);
          });
          
          if (unmatchedScans.length > 0) {
            // Group unmatched scans by common base path
            const scanPaths = unmatchedScans.map(s => s.path || '').filter(p => p);
            if (scanPaths.length > 0) {
              // Find common base path
              const parts = scanPaths[0].split('/').filter(p => p);
              let commonPath = '';
              
              for (let i = 0; i < parts.length; i++) {
                const testPath = '/' + parts.slice(0, i + 1).join('/');
                if (scanPaths.every(p => p.startsWith(testPath + '/') || p === testPath)) {
                  commonPath = testPath;
                } else {
                  break;
                }
              }
              
              if (!commonPath || commonPath === '/') {
                // Fallback: use directory of first path
                const firstPath = scanPaths[0];
                const pathParts = firstPath.split('/').filter(p => p);
                if (pathParts.length > 1) {
                  commonPath = '/' + pathParts.slice(0, -1).join('/');
                } else {
                  commonPath = firstPath;
                }
              }
              
              realtimeScansByPath[commonPath] = {
                path: commonPath,
                scans: unmatchedScans,
                totalFindings: unmatchedScans.reduce((sum, s) => sum + (s.findings_count || 0), 0),
                totalFiles: unmatchedScans.reduce((sum, s) => sum + (s.files_scanned || 0), 0),
                status: unmatchedScans.some(s => s.status === 'running') ? 'running' : 'completed',
                lastScanTime: unmatchedScans.reduce((latest, s) => {
                  if (!latest || s.timestamp > latest) return s.timestamp;
                  return latest;
                }, null)
              };
            }
          }
        } else {
          // No monitored paths - find common base path for all real-time scans
          const scanPaths = allRealtimeScans.map(s => s.path || '').filter(p => p);
          if (scanPaths.length > 0) {
            // Find common base path
            const parts = scanPaths[0].split('/').filter(p => p);
            let commonPath = '';
            
            for (let i = 0; i < parts.length; i++) {
              const testPath = '/' + parts.slice(0, i + 1).join('/');
              if (scanPaths.every(p => p.startsWith(testPath + '/') || p === testPath)) {
                commonPath = testPath;
              } else {
                break;
              }
            }
            
            if (!commonPath || commonPath === '/') {
              // Fallback: use directory of first path
              const firstPath = scanPaths[0];
              const pathParts = firstPath.split('/').filter(p => p);
              if (pathParts.length > 1) {
                commonPath = '/' + pathParts.slice(0, -1).join('/');
              } else {
                commonPath = firstPath;
              }
            }
            
            realtimeScansByPath[commonPath] = {
              path: commonPath,
              scans: allRealtimeScans,
              totalFindings: allRealtimeScans.reduce((sum, s) => sum + (s.findings_count || 0), 0),
              totalFiles: allRealtimeScans.reduce((sum, s) => sum + (s.files_scanned || 0), 0),
              status: allRealtimeScans.some(s => s.status === 'running') ? 'running' : 'completed',
              lastScanTime: allRealtimeScans.reduce((latest, s) => {
                if (!latest || s.timestamp > latest) return s.timestamp;
                return latest;
              }, null)
            };
          }
        }
      }
      
      // Add regular scans
      regularScans.push(...regularScansList);
      
      // Convert grouped real-time scans to single entries
      const realtimeScans = Object.values(realtimeScansByPath).map(group => ({
        id: `realtime-${group.path.replace(/[^a-zA-Z0-9]/g, '-')}`,
        path: group.path,
        isRealtime: true,
        scans: group.scans,
        findings_count: group.totalFindings,
        files_scanned: group.totalFiles,
        status: group.status,
        timestamp: group.lastScanTime
      }));
      
      // Combine: real-time scans first, then regular scans
      setHistory([...realtimeScans, ...regularScans]);

      // Load users if admin
      if (profileResponse.data.user?.role === 'admin') {
        try {
          const usersResponse = await axios.get('/api/users', { 
            headers: { 'Authorization': `Bearer ${token}` }
          });
          setUsers(usersResponse.data.users || []);
        } catch (err) {
          console.log('Not admin or users endpoint not available');
        }
      }
    } catch (err) {
      console.error('Failed to load profile data:', err);
      setError('Failed to load profile data');
    } finally {
      setLoading(false);
    }
  };

  const handleLogout = () => {
    localStorage.removeItem('token');
    window.location.href = '/login';
  };

  const updateUserRole = async (userId, newRole) => {
    try {
      await axios.put(`/api/users/${userId}/role`, 
        { role: newRole },
        { headers: { 'Authorization': `Bearer ${token}` } }
      );
      loadProfileData(); // Reload data
    } catch (err) {
      console.error('Failed to update user role:', err);
    }
  };

  const toggleUserStatus = async (userId, isActive) => {
    try {
      await axios.put(`/api/users/${userId}/status`, 
        { is_active: !isActive },
        { headers: { 'Authorization': `Bearer ${token}` } }
      );
      loadProfileData(); // Reload data
    } catch (err) {
      console.error('Failed to toggle user status:', err);
    }
  };

  if (loading) {
    return (
      <PageLayout>
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
          <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-lg shadow p-8">
            <div className="flex items-center justify-center">
              <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-cyan-400"></div>
            </div>
            <p className="text-center mt-4 text-gray-400">
              Loading profile data...
            </p>
          </div>
        </div>
      </PageLayout>
    );
  }

  return (
    <PageLayout>
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
      {/* Header */}
        <div className="mb-8">
          <h1 className="text-4xl md:text-5xl font-black mb-2 bg-gradient-to-r from-cyan-400 to-blue-400 bg-clip-text text-transparent flex items-center gap-3">
            <FiUser className="w-10 h-10 text-cyan-400" />
            Profile
              </h1>
          <p className="text-gray-400">
                Welcome back, {user?.username || 'User'}! Manage your account and view activity.
              </p>
        </div>
        {error && (
          <div className="mb-6 bg-red-500/20 border border-red-500/30 rounded-xl p-4 flex items-center gap-3">
            <FiAlertCircle className="w-5 h-5 text-red-400" />
            <p className="text-sm text-red-400">{error}</p>
          </div>
        )}

        {/* User Statistics - Full Width */}
        {user && (
          <div className="mb-8 bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl">
            <h2 className="text-2xl font-bold text-white mb-6 flex items-center gap-2">
              <FiBarChart2 className="w-6 h-6" />
              Account Statistics
                </h2>
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
              <div className="text-center bg-[#1a1f3a] rounded-xl p-4 border border-cyan-500/10">
                <FiSearch className="w-8 h-8 mx-auto mb-2 text-cyan-400" />
                <div className="text-3xl font-bold text-cyan-400">
                      {history.length}
                    </div>
                <div className="text-sm text-gray-400 mt-1">
                      Total Scans
                    </div>
                  </div>
                  
              <div className="text-center bg-[#1a1f3a] rounded-xl p-4 border border-green-500/10">
                <FiCheckCircle className="w-8 h-8 mx-auto mb-2 text-green-400" />
                <div className="text-3xl font-bold text-green-400">
                      {history.filter(scan => scan.status === 'completed').length}
                    </div>
                <div className="text-sm text-gray-400 mt-1">
                      Completed Scans
                    </div>
                  </div>
                  
              <div className="text-center bg-[#1a1f3a] rounded-xl p-4 border border-purple-500/10">
                <FiShield className="w-8 h-8 mx-auto mb-2 text-purple-400" />
                <div className="text-3xl font-bold text-purple-400">
                      {user.role?.toUpperCase()}
                    </div>
                <div className="text-sm text-gray-400 mt-1">
                      User Role
                    </div>
                  </div>
                  
              <div className="text-center bg-[#1a1f3a] rounded-xl p-4 border border-orange-500/10">
                {user.is_active ? (
                  <FiCheckCircle className="w-8 h-8 mx-auto mb-2 text-green-400" />
                ) : (
                  <FiXCircle className="w-8 h-8 mx-auto mb-2 text-red-400" />
                )}
                <div className={`text-2xl font-bold ${user.is_active ? 'text-green-400' : 'text-red-400'}`}>
                      {user.is_active ? 'ACTIVE' : 'INACTIVE'}
                    </div>
                <div className="text-sm text-gray-400 mt-1">
                      Account Status
                </div>
              </div>
            </div>
          </div>
        )}

        {/* User Information */}
        {user && (
          <div className="mb-8 bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl">
            <h2 className="text-2xl font-bold text-white mb-6 flex items-center gap-2">
              <FiUser className="w-6 h-6" />
              User Information
                </h2>
              
                <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                  <div>
                <label className="block text-sm font-medium text-gray-300 mb-2 flex items-center gap-2">
                  <FiUser className="w-4 h-4" />
                      Username
                    </label>
                <div className="px-3 py-2 bg-[#1a1f3a] text-white rounded-md border border-cyan-500/10">
                      {user.username}
                    </div>
                  </div>
                  
                  <div>
                <label className="block text-sm font-medium text-gray-300 mb-2 flex items-center gap-2">
                  <FiMail className="w-4 h-4" />
                      Email
                    </label>
                <div className="px-3 py-2 bg-[#1a1f3a] text-white rounded-md border border-cyan-500/10">
                      {user.email}
                    </div>
                  </div>
                  
                  <div>
                <label className="block text-sm font-medium text-gray-300 mb-2 flex items-center gap-2">
                  <FiShield className="w-4 h-4" />
                      Role
                    </label>
                <div className="px-3 py-2 bg-[#1a1f3a] text-white rounded-md border border-cyan-500/10">
                      <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium ${
                    user.role === 'admin' ? 'bg-purple-500/20 text-purple-400' :
                    user.role === 'developer' ? 'bg-blue-500/20 text-blue-400' :
                    'bg-gray-500/20 text-gray-400'
                      }`}>
                        {user.role?.toUpperCase()}
                      </span>
                    </div>
                  </div>
                  
                  <div>
                <label className="block text-sm font-medium text-gray-300 mb-2">
                      Status
                    </label>
                <div className="px-3 py-2 bg-[#1a1f3a] text-white rounded-md border border-cyan-500/10">
                      <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium ${
                    user.is_active ? 'bg-green-500/20 text-green-400' :
                    'bg-red-500/20 text-red-400'
                      }`}>
                        {user.is_active ? 'ACTIVE' : 'INACTIVE'}
                      </span>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* User Management (Admin Only) */}
        {user?.role === 'admin' && (
          <div className="mb-8 bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl">
            <h2 className="text-2xl font-bold text-white mb-2 flex items-center gap-2">
              <FiUsers className="w-6 h-6" />
              User Management
                </h2>
            <p className="text-sm text-gray-400 mb-6">
                  Manage user roles and permissions (Admin only)
                </p>
              
                {users.length > 0 ? (
                  <div className="overflow-x-auto">
                <table className="min-w-full divide-y divide-cyan-500/10">
                  <thead className="bg-[#1a1f3a]">
                        <tr>
                      <th className="px-6 py-3 text-left text-xs font-medium text-gray-300 uppercase tracking-wider">
                            User
                          </th>
                      <th className="px-6 py-3 text-left text-xs font-medium text-gray-300 uppercase tracking-wider">
                            Role
                          </th>
                      <th className="px-6 py-3 text-left text-xs font-medium text-gray-300 uppercase tracking-wider">
                            Status
                          </th>
                      <th className="px-6 py-3 text-left text-xs font-medium text-gray-300 uppercase tracking-wider">
                            Actions
                          </th>
                        </tr>
                      </thead>
                  <tbody className="bg-[#0f1429]/50 divide-y divide-cyan-500/10">
                        {users.map((u) => (
                          <tr key={u.id}>
                        <td className="px-6 py-4 whitespace-nowrap text-sm text-white">
                              <div>
                                <div className="font-medium">{u.username}</div>
                            <div className="text-gray-400">{u.email}</div>
                              </div>
                            </td>
                        <td className="px-6 py-4 whitespace-nowrap text-sm text-white">
                              <select
                                value={u.role}
                                onChange={(e) => updateUserRole(u.id, e.target.value)}
                            className="text-sm rounded-md border bg-[#1a1f3a] border-cyan-500/20 text-white px-2 py-1"
                              >
                                <option value="viewer">Viewer</option>
                                <option value="developer">Developer</option>
                                <option value="admin">Admin</option>
                              </select>
                            </td>
                        <td className="px-6 py-4 whitespace-nowrap text-sm text-white">
                              <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium ${
                            u.is_active ? 'bg-green-500/20 text-green-400' :
                            'bg-red-500/20 text-red-400'
                              }`}>
                                {u.is_active ? 'ACTIVE' : 'INACTIVE'}
                              </span>
                            </td>
                        <td className="px-6 py-4 whitespace-nowrap text-sm text-white">
                              <button
                                onClick={() => toggleUserStatus(u.id, u.is_active)}
                                className={`px-3 py-1 text-xs rounded-md transition-colors ${
                                  u.is_active 
                                ? 'bg-red-500/20 text-red-400 hover:bg-red-500/30'
                                : 'bg-green-500/20 text-green-400 hover:bg-green-500/30'
                                }`}
                              >
                                {u.is_active ? 'Deactivate' : 'Activate'}
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <div className="text-center py-8">
                <FiUsers className="w-16 h-16 mx-auto mb-4 text-gray-400" />
                <h3 className="text-lg font-medium text-white mb-2">
                      No Users Found
                    </h3>
                <p className="text-gray-400">
                      No other users are registered in the system yet.
                    </p>
                  </div>
                )}
          </div>
        )}

        {/* Scan History */}
        <div className="mb-8 bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl">
          <h2 className="text-2xl font-bold text-white mb-2 flex items-center gap-2">
            <FiFileText className="w-6 h-6" />
            Scan History
              </h2>
          <p className="text-sm text-gray-400 mb-6">
                Your recent security scans
              </p>
              {history.length > 0 ? (
                <div className="space-y-4">
                  {history.map((scan) => (
                <div key={scan.id} className="p-4 rounded-lg border border-cyan-500/20 bg-[#1a1f3a]">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center space-x-4 flex-1">
                      {scan.status === 'completed' ? (
                        <FiCheckCircle className="w-5 h-5 text-green-400" />
                      ) : scan.status === 'running' ? (
                        <div className="w-5 h-5 border-2 border-blue-400 border-t-transparent rounded-full animate-spin"></div>
                      ) : scan.status === 'failed' ? (
                        <FiXCircle className="w-5 h-5 text-red-400" />
                      ) : (
                        <div className="w-5 h-5 border-2 border-yellow-400 border-t-transparent rounded-full animate-spin"></div>
                      )}
                          <div className="flex-1">
                        <h3 className="font-medium text-white">
                          {scan.isRealtime ? (
                            <>
                              <span className="inline-flex items-center px-2 py-0.5 mr-2 bg-purple-500/20 text-purple-400 rounded text-xs font-medium">
                                Real-time
                              </span>
                              {scan.path || scan.id.substring(0, 12)}...
                            </>
                          ) : (
                            scan.id.substring(0, 12) + '...'
                          )}
                            </h3>
                        <p className="text-sm text-gray-400">
                              {scan.isRealtime ? (
                                <>
                                  {scan.files_scanned || scan.scans?.reduce((sum, s) => sum + (s.files_scanned || 0), 0) || scan.scans?.length || 0} file scan{(scan.files_scanned || scan.scans?.reduce((sum, s) => sum + (s.files_scanned || 0), 0) || scan.scans?.length || 0) !== 1 ? 's' : ''} • 
                                  {scan.findings_count || 0} finding{(scan.findings_count || 0) !== 1 ? 's' : ''}
                                </>
                              ) : (
                                new Date(scan.timestamp).toLocaleString()
                              )}
                            </p>
                            {scan.timestamp && !scan.isRealtime && (
                              <p className="text-xs text-gray-500 mt-1">
                              {new Date(scan.timestamp).toLocaleString()}
                            </p>
                            )}
                          </div>
                        </div>
                        <div className="flex items-center space-x-4">
                          <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium ${
                        scan.status === 'completed' ? 'bg-green-500/20 text-green-400' :
                        scan.status === 'running' ? 'bg-blue-500/20 text-blue-400' :
                        scan.status === 'failed' ? 'bg-red-500/20 text-red-400' :
                        'bg-yellow-500/20 text-yellow-400'
                          }`}>
                            {scan.status?.toUpperCase()}
                          </span>
                          
                          <Link
                            to={scan.isRealtime ? `/realtime-results/${encodeURIComponent(scan.path)}` : `/results/${scan.id}`}
                        className="inline-flex items-center px-3 py-1 bg-cyan-500/20 text-cyan-400 border border-cyan-500/30 rounded-md text-xs font-medium hover:bg-cyan-500/30 transition-colors"
                          >
                            {scan.isRealtime ? 'View Files' :
                             scan.status === 'completed' ? 'View Results' : 
                             scan.status === 'running' ? 'View Progress' :
                             scan.status === 'failed' ? 'View Details' : 'View Status'}
                          </Link>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="text-center py-8">
              <FiFileText className="w-16 h-16 mx-auto mb-4 text-gray-400" />
              <h3 className="text-lg font-medium text-white mb-2">
                    No Scan History
                  </h3>
              <p className="text-gray-400 mb-4">
                    You haven't performed any scans yet.
                  </p>
                  <Link
                    to="/scan"
                className="inline-flex items-center gap-2 px-4 py-2 bg-cyan-500 rounded-lg font-medium text-white hover:bg-cyan-400 transition"
                  >
                <FiSearch className="w-5 h-5" />
                Start Your First Scan
                  </Link>
                </div>
              )}
        </div>

        {/* Quick Actions */}
        <div className="mb-8 bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl">
          <h2 className="text-2xl font-bold text-white mb-6 flex items-center gap-2">
            <FiSettings className="w-6 h-6" />
            Quick Actions
              </h2>
            
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                <Link
                  to="/scan"
              className="p-4 rounded-lg border-2 border-dashed border-cyan-500/30 hover:border-cyan-500/50 hover:bg-cyan-500/10 transition-colors"
                >
                  <div className="text-center">
                <FiSearch className="w-8 h-8 mx-auto mb-2 text-cyan-400" />
                <h3 className="font-medium text-white">
                      New Security Scan
                    </h3>
                <p className="text-sm text-gray-400 mt-1">
                      Scan your code for vulnerabilities
                    </p>
                  </div>
                </Link>

                <Link
                  to="/config-scanner"
              className="p-4 rounded-lg border-2 border-dashed border-cyan-500/30 hover:border-cyan-500/50 hover:bg-cyan-500/10 transition-colors"
                >
                  <div className="text-center">
                <FiCode className="w-8 h-8 mx-auto mb-2 text-green-400" />
                <h3 className="font-medium text-white">
                      Config Scanner
                    </h3>
                <p className="text-sm text-gray-400 mt-1">
                      Scan Docker, K8s, Terraform files
                    </p>
                  </div>
                </Link>

                <Link
                  to="/rules"
              className="p-4 rounded-lg border-2 border-dashed border-cyan-500/30 hover:border-cyan-500/50 hover:bg-cyan-500/10 transition-colors"
                >
                  <div className="text-center">
                <FiShieldIcon className="w-8 h-8 mx-auto mb-2 text-purple-400" />
                <h3 className="font-medium text-white">
                      Custom Rules
                    </h3>
                <p className="text-sm text-gray-400 mt-1">
                      Manage security rules
                    </p>
                  </div>
                </Link>
              </div>
            </div>
          </div>
    </PageLayout>
  );
}

export default Profile;