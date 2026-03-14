import React from 'react';
import axios from 'axios';
import { MarkdownRenderer } from './components/ui';

function App() {
  const [page, setPage] = React.useState('login'); // login, scan, history, scan-detail
  const [user, setUser] = React.useState(null);
  const [token, setToken] = React.useState(localStorage.getItem('token') || '');
  
  const [files, setFiles] = React.useState([]);
  const [scanning, setScanning] = React.useState(false);
  const [results, setResults] = React.useState(null);
  const [error, setError] = React.useState(null);
  const [progress, setProgress] = React.useState({ checked: 0, total: 0, status: 'Idle' });
  
  // Auth state
  const [authMode, setAuthMode] = React.useState('login'); // login or register
  const [authData, setAuthData] = React.useState({ username: '', email: '', password: '' });
  
  // History state
  const [history, setHistory] = React.useState([]);
  const [selectedScan, setSelectedScan] = React.useState(null);
  const [viewingScanId, setViewingScanId] = React.useState(null);
  
  // Active scan tracking
  const [activeScanId, setActiveScanId] = React.useState(null);
  const [activeScanProgress, setActiveScanProgress] = React.useState(null);

  // Check auth on mount
  React.useEffect(() => {
    console.log('=== APP MOUNT ===');
    console.log('Token on mount:', token);
    if (token) {
      console.log('Verifying auth...');
      verifyAuth();
    } else {
      console.log('No token, staying on login page');
    }
  }, []);

  const verifyAuth = async () => {
    try {
      console.log('=== VERIFYING AUTH ===');
      console.log('Token:', token);
      const response = await axios.post('/api/auth/verify', { token });
      console.log('Auth response:', response.data);
      if (response.data.valid) {
        setUser(response.data.user);
        setPage('scan');
        console.log('Auth valid, going to scan page');
      } else {
        setToken('');
        localStorage.removeItem('token');
        setPage('login');
        console.log('Auth invalid, going to login page');
      }
    } catch (e) {
      console.error('=== AUTH ERROR ===');
      console.error('Auth verification failed:', e);
      setToken('');
      localStorage.removeItem('token');
      setPage('login');
    }
  };

  const handleRegister = async (e) => {
    e.preventDefault();
    setError(null);
    try {
      console.log('=== REGISTER ATTEMPT ===');
      console.log('Username:', authData.username);
      const response = await axios.post('/api/auth/register', authData);
      console.log('Register response:', response.data);
      if (response.data.success) {
        setToken(response.data.token);
        localStorage.setItem('token', response.data.token);
        setUser({ username: authData.username });
        setPage('scan');
        console.log('Registration successful, going to scan page');
      } else {
        setError(response.data.error);
        console.log('Registration failed:', response.data.error);
      }
    } catch (e) {
      console.error('=== REGISTER ERROR ===');
      console.error('Registration error:', e);
      setError(e.response?.data?.error || 'Registration failed');
    }
  };

  const handleLogin = async (e) => {
    e.preventDefault();
    setError(null);
    try {
      console.log('=== LOGIN ATTEMPT ===');
      console.log('Username:', authData.username);
      const response = await axios.post('/api/auth/login', {
        username: authData.username,
        password: authData.password
      });
      console.log('Login response:', response.data);
      if (response.data.success) {
        setToken(response.data.token);
        localStorage.setItem('token', response.data.token);
        setUser(response.data.user);
        setPage('scan');
        console.log('Login successful, going to scan page');
      } else {
        setError(response.data.error);
        console.log('Login failed:', response.data.error);
      }
    } catch (e) {
      console.error('=== LOGIN ERROR ===');
      console.error('Login error:', e);
      setError(e.response?.data?.error || 'Login failed');
    }
  };

  const handleLogout = () => {
    console.log('=== LOGOUT ===');
    setToken('');
    localStorage.removeItem('token');
    setUser(null);
    setPage('login');
    console.log('Logged out, going to login page');
  };

  const handleFileChange = (e) => {
    console.log('=== FILE CHANGE ===');
    console.log('Files selected:', e.target.files);
    const fileList = Array.from(e.target.files);
    console.log('File list:', fileList);
    setFiles(fileList);
    console.log('Files state set:', fileList);
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    console.log('=== FORM SUBMITTED ===');
    console.log('Event:', e);
    console.log('Files length:', files.length);
    
    if (files.length === 0) {
      console.log('No files selected, returning');
      return;
    }
    
    console.log('=== SCAN SUBMIT STARTED ===');
    console.log('Files:', files);
    console.log('Token:', token);
    
    setScanning(true);
    setResults(null);
    setError(null);
    setProgress({ checked: 0, total: 0, status: 'Starting scan...' });
    
    console.log('Starting scan with', files.length, 'files');
    
    try {
      // Use simple HTTP API instead of WebSocket for now
      const formData = new FormData();
      files.forEach(file => {
        console.log('Adding file to FormData:', file.name, file.size);
        formData.append('files', file);
      });
      formData.append('language', 'auto');
      
      console.log('Sending files to API...');
      console.log('FormData entries:', Array.from(formData.entries()));
      
      const response = await axios.post('/api/scan', formData, {
        headers: {
          'Content-Type': 'multipart/form-data',
          'Authorization': `Bearer ${token}`
        },
        timeout: 30000 // 30 second timeout
      });
      
      console.log('=== SCAN RESPONSE ===');
      console.log('Response status:', response.status);
      console.log('Response data:', response.data);
      
      if (response.data.scan_id) {
        console.log('Scan ID received:', response.data.scan_id);
        setActiveScanId(response.data.scan_id);
        setActiveScanProgress({ status: 'queued', progress: 0 });
        setScanning(false);
        
        // Show success message
        setProgress({ checked: 0, total: 100, status: 'Scan queued successfully! Starting...' });
        
        // Start polling for this scan
        console.log('Starting polling for scan:', response.data.scan_id);
        pollActiveScan(response.data.scan_id);
        
        // Refresh history immediately
        console.log('Refreshing history...');
        loadHistory();
      } else {
        console.error('No scan ID in response:', response.data);
        setError('No scan ID returned from server');
        setScanning(false);
      }
      
    } catch (err) {
      console.error('=== SCAN ERROR ===');
      console.error('Error details:', err);
      console.error('Error response:', err.response);
      console.error('Error message:', err.message);
      setError('Scan failed: ' + (err.response?.data?.error || err.message));
      setScanning(false);
    }
  };

  const loadHistory = async () => {
    try {
      console.log('=== LOADING HISTORY ===');
      console.log('Token:', token);
      const response = await axios.get(`/api/history?token=${token}`);
      console.log('History response:', response.data);
      setHistory(response.data.scans || []);
      console.log('History set:', response.data.scans || []);
    } catch (e) {
      console.error('=== HISTORY ERROR ===');
      console.error('Failed to load history:', e);
    }
  };
  
  const pollActiveScan = (scanId) => {
    console.log('=== POLLING STARTED ===');
    console.log('Polling for scan:', scanId);
    const interval = setInterval(async () => {
      try {
        console.log('Polling scan status for:', scanId);
        const statusResponse = await axios.get(`/api/scan/${scanId}/status?token=${token}`);
        const data = statusResponse.data;
        console.log('=== POLLING RESPONSE ===');
        console.log('Scan ID:', scanId);
        console.log('Status data:', data);
        
        if (data.status === 'queued' || data.status === 'running') {
          console.log('Scan is active:', data.status);
          setActiveScanProgress({
            status: data.status,
            progress: data.progress || 0,
            checked_rules: data.checked_rules || 0,
            total_rules: data.total_rules || 100,
            message: data.message || 'Scanning...'
          });
          
          // Update progress bar
          setProgress({
            checked: data.checked_rules || 0,
            total: data.total_rules || 100,
            status: data.message || 'Scanning...'
          });
        } else if (data.status === 'completed') {
          console.log('=== SCAN COMPLETED ===');
          console.log('Scan ID:', scanId);
          setActiveScanProgress(null);
          setActiveScanId(null);
          clearInterval(interval);
          
          // Show completion message
          setProgress({ checked: 100, total: 100, status: 'Scan completed!' });
          
          // Refresh history and load results
          console.log('Refreshing history after completion...');
          loadHistory();
          
          // Load results
          try {
            console.log('Loading results for scan:', scanId);
            const resultsResponse = await axios.get(`/api/scans/${scanId}/findings?token=${token}`);
            console.log('Results loaded:', resultsResponse.data);
            setResults(resultsResponse.data);
          } catch (err) {
            console.error('Error loading results:', err);
          }
        } else if (data.status === 'failed') {
          console.log('=== SCAN FAILED ===');
          console.log('Scan ID:', scanId);
          console.log('Error:', data.error);
          setActiveScanProgress(null);
          setActiveScanId(null);
          clearInterval(interval);
          setError('Scan failed: ' + (data.error || 'Unknown error'));
        }
      } catch (err) {
        console.error('=== POLLING ERROR ===');
        console.error('Error polling scan status:', err);
        console.error('Error response:', err.response);
        // Don't clear interval on network errors, keep trying
        if (err.response?.status === 404) {
          // Scan not found, stop polling
          console.log('Scan not found (404), stopping polling');
          clearInterval(interval);
          setActiveScanProgress(null);
          setActiveScanId(null);
        }
      }
    }, 1000); // Poll every 1 second for better responsiveness
    
    return interval;
  };

  const viewScanDetails = async (scanId) => {
    setViewingScanId(scanId);
    setPage('scan-detail');
    setSelectedScan(null);
    
    let pollInterval = null;
    
    // Start polling for scan status
    const checkScanStatus = async () => {
      try {
        const statusResponse = await axios.get(`/api/scan/${scanId}/status?token=${token}`);
        
        if (statusResponse.data.status === 'queued' || statusResponse.data.status === 'running') {
          // Show progress
          setSelectedScan({
            status: statusResponse.data.status,
            progress: statusResponse.data.progress,
            checked_rules: statusResponse.data.checked_rules,
            total_rules: statusResponse.data.total_rules,
            _polling: true // Flag to indicate we're polling
          });
          
          // Continue polling if still running
          pollInterval = setTimeout(checkScanStatus, 2000);
        } else if (statusResponse.data.status === 'completed') {
          // Clear interval
          if (pollInterval) clearTimeout(pollInterval);
          
          // Load completed scan results
          const response = await axios.get(`/api/history/${scanId}?token=${token}`);
          setSelectedScan({...response.data, _polling: false});
        } else if (statusResponse.data.status === 'failed') {
          if (pollInterval) clearTimeout(pollInterval);
          setSelectedScan({
            status: 'failed',
            _polling: false
          });
        }
      } catch (e) {
        console.error('Failed to check scan status:', e);
        if (pollInterval) clearTimeout(pollInterval);
      }
    };
    
    checkScanStatus();
    
    // Cleanup on unmount
    return () => {
      if (pollInterval) clearTimeout(pollInterval);
    };
  };

  const getSeverityColor = (severity) => {
    switch(severity?.toUpperCase()) {
      case 'CRITICAL': 
      case 'HIGH':
        return 'bg-red-100 text-red-800 border-red-200';
      case 'MEDIUM':
        return 'bg-yellow-100 text-yellow-800 border-yellow-200';
      case 'LOW':
        return 'bg-green-100 text-green-800 border-green-200';
      default:
        return 'bg-gray-100 text-gray-800 border-gray-200';
    }
  };

  const getSeverityIcon = (severity) => {
    switch(severity?.toUpperCase()) {
      case 'CRITICAL':
      case 'HIGH':
        return '🔴';
      case 'MEDIUM':
        return '🟡';
      case 'LOW':
        return '🟢';
      default:
        return '⚪';
    }
  };

  const progressPercentage = progress.total > 0 ? Math.round((progress.checked / progress.total) * 100) : 0;

  // Login/Register Page
  if (page === 'login') {
    return (
      <div className="min-h-screen bg-gradient-to-br from-blue-50 via-indigo-50 to-purple-50 flex items-center justify-center">
        <div className="bg-white rounded-2xl shadow-xl p-8 w-full max-w-md">
          <h1 className="text-3xl font-bold text-center mb-6 bg-gradient-to-r from-blue-600 to-purple-600 bg-clip-text text-transparent">
            🔒 SAST Scanner
          </h1>
          
          <div className="flex gap-2 mb-6 border-b">
            <button
              onClick={() => setAuthMode('login')}
              className={`flex-1 py-2 font-medium ${authMode === 'login' ? 'border-b-2 border-blue-600 text-blue-600' : 'text-gray-500'}`}
            >
              Login
            </button>
            <button
              onClick={() => setAuthMode('register')}
              className={`flex-1 py-2 font-medium ${authMode === 'register' ? 'border-b-2 border-blue-600 text-blue-600' : 'text-gray-500'}`}
            >
              Register
            </button>
          </div>

          <form onSubmit={authMode === 'register' ? handleRegister : handleLogin} className="space-y-4">
            <input
              type="text"
              placeholder="Username"
              value={authData.username}
              onChange={(e) => setAuthData({...authData, username: e.target.value})}
              className="w-full px-4 py-3 border border-gray-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500"
              required
            />
            
            {authMode === 'register' && (
              <input
                type="email"
                placeholder="Email"
                value={authData.email}
                onChange={(e) => setAuthData({...authData, email: e.target.value})}
                className="w-full px-4 py-3 border border-gray-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500"
                required
              />
            )}
            
            <input
              type="password"
              placeholder="Password"
              value={authData.password}
              onChange={(e) => setAuthData({...authData, password: e.target.value})}
              className="w-full px-4 py-3 border border-gray-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500"
              required
            />
            
            {error && (
              <div className="bg-red-50 border border-red-200 text-red-600 px-4 py-3 rounded-lg">
                {error}
              </div>
            )}
            
            <button
              type="submit"
              className="w-full bg-gradient-to-r from-blue-600 to-purple-600 text-white py-3 rounded-lg font-semibold hover:from-blue-700 hover:to-purple-700 transition-colors"
            >
              {authMode === 'register' ? 'Register' : 'Login'}
            </button>
          </form>
        </div>
      </div>
    );
  }

  // Scan Detail Page
  if (page === 'scan-detail') {
    return (
      <div className="min-h-screen bg-gradient-to-br from-blue-50 via-indigo-50 to-purple-50">
        {/* Header */}
        <header className="bg-white shadow-sm border-b border-gray-200 sticky top-0 z-10">
          <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-4">
            <div className="flex items-center justify-between">
              <div>
                <button
                  onClick={() => { setPage('profile'); loadHistory(); }}
                  className="text-blue-600 hover:text-blue-800 mb-2"
                >
                  ← Back to Profile
                </button>
                <h1 className="text-3xl font-bold bg-gradient-to-r from-blue-600 to-purple-600 bg-clip-text text-transparent">
                  Scan Details
                </h1>
              </div>
              
              <button
                onClick={handleLogout}
                className="px-4 py-2 text-red-600 hover:bg-red-50 rounded-lg font-medium"
              >
                Logout
              </button>
            </div>
          </div>
        </header>

        <main className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
          {!selectedScan ? (
            <div className="bg-white rounded-2xl shadow-xl p-8 text-center">
              <div className="animate-spin h-12 w-12 mx-auto mb-4 border-4 border-blue-600 border-t-transparent rounded-full"></div>
              <p>Loading scan details...</p>
            </div>
          ) : selectedScan.status === 'queued' || selectedScan.status === 'running' ? (
            <div className="bg-white rounded-2xl shadow-xl p-8">
              <h2 className="text-2xl font-bold text-gray-900 mb-6">Scan Progress</h2>
              
              {selectedScan.status === 'queued' && (
                <div className="text-center py-12">
                  <div className="animate-spin h-12 w-12 mx-auto mb-4 border-4 border-blue-600 border-t-transparent rounded-full"></div>
                  <p className="text-xl font-semibold text-gray-700">Waiting in queue...</p>
                  <p className="text-sm text-gray-500 mt-2">Your scan will start shortly</p>
                </div>
              )}
              
              {selectedScan.status === 'running' && (
                <div>
                  <div className="w-full bg-gray-200 rounded-full h-6 mb-4">
                    <div
                      className="bg-blue-600 h-6 rounded-full transition-all duration-500"
                      style={{ width: `${selectedScan.progress || 0}%` }}
                    />
                  </div>
                  <div className="flex justify-between text-sm text-gray-600 mb-2">
                    <span>Progress: {selectedScan.progress || 0}%</span>
                    <span>{selectedScan.checked_rules || 0} / {selectedScan.total_rules || 0} rules</span>
                  </div>
                  <p className="text-center text-gray-700 font-medium mt-4">
                    Scanning in progress...
                  </p>
                </div>
              )}
            </div>
          ) : selectedScan.findings ? (
            renderResults(selectedScan)
          ) : (
            <div className="bg-white rounded-2xl shadow-xl p-8 text-center">
              <p>No scan data available</p>
            </div>
          )}
        </main>
      </div>
    );
  }

  // Scan Page
  return (
    <div className="min-h-screen bg-gradient-to-br from-blue-50 via-indigo-50 to-purple-50">
      {/* Header */}
      <header className="bg-white shadow-sm border-b border-gray-200 sticky top-0 z-10">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-4">
          <div className="flex items-center justify-between">
            <div>
              <h1 className="text-3xl font-bold bg-gradient-to-r from-blue-600 to-purple-600 bg-clip-text text-transparent">
                🔒 SAST Scanner
              </h1>
              <p className="text-sm text-gray-600 mt-1">Welcome, {user?.username}!</p>
            </div>
            
            <div className="flex gap-4">
              <button
                onClick={() => { setPage('scan'); setResults(null); }}
                className="px-4 py-2 text-blue-600 hover:bg-blue-50 rounded-lg font-medium"
              >
                Scan
              </button>
              <button
                onClick={() => { setPage('profile'); loadHistory(); }}
                className="px-4 py-2 text-purple-600 hover:bg-purple-50 rounded-lg font-medium"
              >
                Profile
              </button>
              <button
                onClick={handleLogout}
                className="px-4 py-2 text-red-600 hover:bg-red-50 rounded-lg font-medium"
              >
                Logout
              </button>
            </div>
          </div>
        </div>
      </header>

      {/* Main Content */}
      {page === 'scan' ? (
        <main className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
          {/* Upload Section */}
          <div className="bg-white rounded-2xl shadow-xl p-8 mb-8">
            <h2 className="text-2xl font-bold text-gray-900 mb-2">Upload Source Files</h2>
            <p className="text-gray-600 mb-6">Select Python, JavaScript, Java, or Go files for security analysis</p>

            <form onSubmit={handleSubmit}>
              <div className="border-2 border-dashed border-gray-300 rounded-xl p-12 text-center hover:border-blue-400 transition-colors">
                <div className="space-y-4">
                  <div className="text-6xl">📁</div>
                  <div>
                    <p className="text-lg font-medium text-gray-700 mb-2">
                      Drop files here or click to browse
                    </p>
                    <p className="text-sm text-gray-500">Support: .py, .js, .java, .go</p>
                  </div>
                  <label className="inline-block">
                    <input
                      type="file"
                      multiple
                      onChange={handleFileChange}
                      accept=".py,.js,.java,.go,.jsx,.ts,.tsx"
                      className="hidden"
                    />
                    <span className="inline-block px-8 py-3 bg-gradient-to-r from-blue-600 to-purple-600 text-white rounded-lg cursor-pointer hover:from-blue-700 hover:to-purple-700 font-medium shadow-lg hover:shadow-xl transition-all">
                      Choose Files
                    </span>
                  </label>
                </div>
              </div>

              {files.length > 0 && (
                <div className="mt-6">
                  <p className="text-sm font-medium text-gray-700 mb-3">
                    Selected Files ({files.length}):
                  </p>
                  <div className="grid grid-cols-1 gap-2 max-h-48 overflow-y-auto">
                    {files.map((file, index) => (
                      <div key={index} className="flex items-center justify-between bg-gray-50 px-4 py-3 rounded-lg border border-gray-200">
                        <span className="text-sm text-gray-700 flex items-center gap-2">
                          <span className="text-xl">📄</span>
                          {file.name}
                        </span>
                        <span className="text-xs text-gray-500">
                          {(file.size / 1024).toFixed(2)} KB
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Active Scan Status */}
              {activeScanId && activeScanProgress && (
                <div className={`mt-6 rounded-lg p-4 border ${
                  isDark 
                    ? 'bg-blue-900/20 border-blue-700' 
                    : 'bg-blue-50 border-blue-200'
                }`}>
                  <div className="flex items-center gap-3">
                    <div className="animate-spin h-5 w-5 border-2 border-blue-600 border-t-transparent rounded-full"></div>
                    <div>
                      <p className={`text-sm font-medium ${
                        isDark ? 'text-blue-300' : 'text-blue-800'
                      }`}>
                        Scan {activeScanProgress.status === 'queued' ? 'Queued' : 'Running'}
                      </p>
                      <p className={`text-xs ${
                        isDark ? 'text-blue-400' : 'text-blue-600'
                      }`}>
                        {activeScanProgress.message || 'Processing...'}
                      </p>
                    </div>
                  </div>
                  {(activeScanProgress.status === 'running' || activeScanProgress.status === 'queued') && (
                    <div className="mt-3">
                      <div className={`flex justify-between text-xs mb-1 ${
                        isDark ? 'text-blue-400' : 'text-blue-600'
                      }`}>
                        <span>Progress</span>
                        <span>{activeScanProgress.checked_rules || 0}/{activeScanProgress.total_rules || 0}</span>
                      </div>
                      <div className={`w-full rounded-full h-2 ${
                        isDark ? 'bg-blue-800' : 'bg-blue-200'
                      }`}>
                        <div 
                          className="bg-blue-600 h-2 rounded-full transition-all duration-300"
                          style={{ 
                            width: `${Math.min(100, ((activeScanProgress.checked_rules || 0) / (activeScanProgress.total_rules || 1)) * 100)}%` 
                          }}
                        ></div>
                      </div>
                    </div>
                  )}
                </div>
              )}

              <div className="mt-8">
                <button
                  type="submit"
                  disabled={files.length === 0 || scanning}
                  className="w-full bg-gradient-to-r from-blue-600 to-purple-600 text-white py-4 rounded-lg font-semibold text-lg hover:from-blue-700 hover:to-purple-700 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:ring-offset-2 disabled:opacity-50 disabled:cursor-not-allowed shadow-lg hover:shadow-xl transition-all"
                >
                  {scanning ? (
                    <span className="flex items-center justify-center gap-2">
                      <svg className="animate-spin h-5 w-5" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24">
                        <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
                        <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z" />
                      </svg>
                      Scanning... ({progress.checked}/{progress.total} rules)
                    </span>
                  ) : (
                    `Start Security Scan (${files.length} files)`
                  )}
                </button>
                
                {/* Debug button */}
                <button
                  type="button"
                  onClick={() => {
                    console.log('=== DEBUG BUTTON CLICKED ===');
                    console.log('Files:', files);
                    console.log('Token:', token);
                    console.log('Scanning:', scanning);
                    console.log('Active scan ID:', activeScanId);
                    console.log('Active scan progress:', activeScanProgress);
                  }}
                  className="w-full mt-2 bg-gray-500 text-white py-2 rounded-lg font-medium hover:bg-gray-600"
                >
                  Debug Info (Check Console)
                </button>
              </div>
            </form>
          </div>

          {/* Progress Section */}
          {scanning && (
            <div className="bg-white rounded-2xl shadow-xl p-8 mb-8">
              <h2 className="text-2xl font-bold text-gray-900 mb-4">Scan Progress</h2>
              <div className="w-full bg-gray-200 rounded-full h-4 mb-4">
                <div
                  className="bg-blue-600 h-4 rounded-full transition-all duration-500 ease-out"
                  style={{ width: `${progressPercentage}%` }}
                />
              </div>
              <p className="text-center text-gray-700 font-medium">
                {progress.status} ({progress.checked}/{progress.total} rules)
              </p>
            </div>
          )}
          
          {/* Active Scan Progress */}
          {activeScanProgress && (
            <div className="bg-white rounded-2xl shadow-xl p-8 mb-8">
              <h2 className="text-2xl font-bold text-gray-900 mb-4">Current Scan Progress</h2>
              
              {activeScanProgress.status === 'queued' && (
                <div className="text-center py-8">
                  <div className="animate-spin h-12 w-12 mx-auto mb-4 border-4 border-blue-600 border-t-transparent rounded-full"></div>
                  <p className="text-xl font-semibold text-gray-700">Waiting in queue...</p>
                  <p className="text-sm text-gray-500 mt-2">Your scan will start shortly</p>
                </div>
              )}
              
              {activeScanProgress.status === 'running' && (
                <div>
                  <div className="w-full bg-gray-200 rounded-full h-6 mb-4">
                    <div
                      className="bg-blue-600 h-6 rounded-full transition-all duration-500"
                      style={{ width: `${activeScanProgress.progress || 0}%` }}
                    />
                  </div>
                  <div className="flex justify-between text-sm text-gray-600 mb-2">
                    <span>Progress: {activeScanProgress.progress || 0}%</span>
                    <span>{activeScanProgress.checked_rules || 0} / {activeScanProgress.total_rules || 0} rules</span>
                  </div>
                  <p className="text-center text-gray-700 font-medium">
                    Scanning in progress...
                  </p>
                </div>
              )}
            </div>
          )}

          {/* Results Section */}
          {results && renderResults(results)}
        </main>
      ) : page === 'profile' ? (
        // Profile Page
        <main className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
          <div className="bg-white rounded-2xl shadow-xl p-8 mb-8">
            <h2 className="text-3xl font-bold text-gray-900 mb-2">Profile</h2>
            <p className="text-gray-600 mb-6">Welcome back, {user?.username}! Manage your scans and view history.</p>
          </div>

          <div className="bg-white rounded-2xl shadow-xl p-8">
            <h2 className="text-2xl font-bold text-gray-900 mb-6">Scan History</h2>
            
            {history.length === 0 ? (
              <div className="text-center py-12">
                <span className="text-6xl mb-4 block">📜</span>
                <p className="text-gray-600">No previous scans found</p>
              </div>
            ) : (
              <div className="space-y-4">
                {history.map((scan) => (
                  <div key={scan.id} className="border border-gray-200 rounded-lg p-4 hover:bg-gray-50 transition-colors">
                    <div className="flex items-center justify-between">
                      <div className="flex-1">
                        <p className="font-medium text-gray-900">{new Date(scan.timestamp).toLocaleString()}</p>
                        <p className="text-sm text-gray-600">{scan.path}</p>
                        {scan.status && (
                          <div className="mt-2 flex items-center gap-2">
                            {scan.status === 'completed' && (
                              <span className="text-xs bg-green-100 text-green-800 px-2 py-1 rounded">✓ Completed</span>
                            )}
                            {scan.status === 'running' && (
                              <span className="text-xs bg-blue-100 text-blue-800 px-2 py-1 rounded">⟳ Running</span>
                            )}
                            {scan.status === 'queued' && (
                              <span className="text-xs bg-yellow-100 text-yellow-800 px-2 py-1 rounded">⏳ Queued</span>
                            )}
                            {scan.progress !== undefined && (
                              <div className="flex-1 max-w-xs bg-gray-200 rounded-full h-2">
                                <div className="bg-blue-600 h-2 rounded-full transition-all" style={{width: `${scan.progress}%`}}></div>
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                      <div className="flex items-center gap-4">
                        <span className="text-sm font-medium text-gray-700">
                          {scan.status === 'completed' ? `${scan.findings_count} findings` : ''}
                        </span>
                        <button
                          onClick={() => viewScanDetails(scan.id)}
                          className="px-4 py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-700 transition-colors"
                        >
                          {scan.status === 'completed' ? 'View Details' : 'View Progress'}
                        </button>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </main>
      ) : null}
    </div>
  );

  function renderResults(data) {
    const findings = data.findings || [];
    return (
      <div className="space-y-6">
        {/* Summary Cards */}
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          <div className="bg-gradient-to-br from-blue-500 to-blue-600 text-white rounded-xl shadow-lg p-6">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-blue-100 text-sm font-medium">Files Scanned</p>
                <p className="text-3xl font-bold mt-2">{data.total_files || 0}</p>
              </div>
              <span className="text-4xl">📊</span>
            </div>
          </div>

          <div className="bg-gradient-to-br from-red-500 to-red-600 text-white rounded-xl shadow-lg p-6">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-red-100 text-sm font-medium">High/Critical</p>
                <p className="text-3xl font-bold mt-2">
                  {findings.filter(f => ['HIGH', 'CRITICAL'].includes(f.severity?.toUpperCase())).length}
                </p>
              </div>
              <span className="text-4xl">🔴</span>
            </div>
          </div>

          <div className="bg-gradient-to-br from-yellow-500 to-yellow-600 text-white rounded-xl shadow-lg p-6">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-yellow-100 text-sm font-medium">Medium</p>
                <p className="text-3xl font-bold mt-2">
                  {findings.filter(f => f.severity?.toUpperCase() === 'MEDIUM').length}
                </p>
              </div>
              <span className="text-4xl">🟡</span>
            </div>
          </div>

          <div className="bg-gradient-to-br from-green-500 to-green-600 text-white rounded-xl shadow-lg p-6">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-green-100 text-sm font-medium">Total Findings</p>
                <p className="text-3xl font-bold mt-2">{findings.length}</p>
              </div>
              <span className="text-4xl">🔍</span>
            </div>
          </div>
        </div>

        {/* Findings List */}
        <div className="bg-white rounded-2xl shadow-xl overflow-hidden">
          <div className="bg-gradient-to-r from-gray-50 to-gray-100 px-8 py-6 border-b border-gray-200">
            <h3 className="text-2xl font-bold text-gray-900 flex items-center gap-3">
              <span>🔍</span>
              Security Findings ({findings.length})
            </h3>
          </div>

          {findings.length > 0 ? (
            <div className="divide-y divide-gray-200 min-h-[200px]">
              {findings.map((finding, index) => (
                <div key={index} className="p-6 hover:bg-blue-50 transition-all duration-300 border-l-4 border-transparent hover:border-blue-500">
                  <div className="flex items-start justify-between mb-4">
                    <div className="flex-1">
                      <div className="flex items-center gap-3 mb-2">
                        <span className="text-2xl">{getSeverityIcon(finding.severity)}</span>
                        <h4 className="text-lg font-bold text-gray-900">
                          {finding.rule_name || finding.vulnerability_type || finding.tool_name || 'Security Issue'}
                        </h4>
                      </div>
                      <div className="flex flex-wrap gap-4 text-sm text-gray-600">
                        <span className="flex items-center gap-1">
                          <span className="font-semibold">📁</span>
                          <span className="font-medium">{finding.file?.split('/').pop() || 'Unknown'}</span>
                        </span>
                        <span className="flex items-center gap-1">
                          <span className="font-semibold">📍</span>
                          <span className="font-medium">Line {finding.line || 'N/A'}</span>
                        </span>
                        <span className="flex items-center gap-1">
                          <span className="font-semibold">🔧</span>
                          <span className="font-medium">{finding.match_type || 'Unknown'}</span>
                        </span>
                      </div>
                    </div>
                    <div className={`ml-4 px-4 py-2 rounded-lg shadow-md font-bold text-sm ${getSeverityColor(finding.severity)}`}>
                      {finding.severity || 'UNKNOWN'}
                    </div>
                  </div>

                  {finding.code_snippet && (
                    <div className="bg-gradient-to-br from-gray-800 to-gray-900 rounded-lg p-5 mb-4 overflow-x-auto shadow-inner">
                      <div className="flex items-center justify-between mb-2">
                        <span className="text-xs text-gray-400 font-mono">Code Snippet</span>
                        <span className="text-xs text-gray-500">🔍</span>
                      </div>
                      <pre className="text-sm text-green-400 font-mono">
                        <code>{finding.code_snippet}</code>
                      </pre>
                    </div>
                  )}

                  {finding.description && (
                    <div className="mb-4">
                    <div className="text-gray-700 leading-relaxed bg-gray-50 rounded-lg p-4 border-l-4 border-purple-500">
                      <span className="font-semibold text-purple-700 block mb-1">📋 Description:</span>
                      <MarkdownRenderer content={finding.description} />
                    </div>
                    </div>
                  )}

                  {finding.recommendation && (
                    <div className="bg-gradient-to-r from-blue-50 to-indigo-50 border-l-4 border-blue-500 p-4 rounded-lg shadow-sm">
                      <p className="text-sm font-bold text-blue-900 mb-2 flex items-center gap-2">
                        <span className="text-xl">💡</span>
                        Recommendation
                      </p>
                      <p className="text-blue-800 text-sm leading-relaxed">{finding.recommendation}</p>
                    </div>
                  )}
                </div>
              ))}
            </div>
          ) : (
            <div className="p-12 text-center">
              <span className="text-6xl mb-4 block">✅</span>
              <h3 className="text-2xl font-bold text-gray-900 mb-2">No Vulnerabilities Found!</h3>
              <p className="text-gray-600">Your code looks secure.</p>
            </div>
          )}
        </div>
      </div>
    );
  }
}

export default App;
