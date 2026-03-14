import React from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { ThemeProvider } from './contexts/ThemeContext';
import axios from 'axios';

const Login = React.lazy(() => import('./pages/Login'));
const Scan = React.lazy(() => import('./pages/Scan'));
const Profile = React.lazy(() => import('./pages/Profile'));
const Results = React.lazy(() => import('./pages/Results'));
const Dashboard = React.lazy(() => import('./pages/Dashboard'));
const ScanComparison = React.lazy(() => import('./pages/ScanComparison'));
const PerformanceSettings = React.lazy(() => import('./pages/PerformanceSettings'));
const CustomRules = React.lazy(() => import('./pages/CustomRules'));
const DependencyScanner = React.lazy(() => import('./pages/DependencyScanner'));
const RealTimeScanner = React.lazy(() => import('./pages/RealTimeScanner'));
const MonitoringDashboard = React.lazy(() => import('./pages/MonitoringDashboard'));
const ConfigScanner = React.lazy(() => import('./pages/ConfigScanner'));
const RealtimeScanResults = React.lazy(() => import('./pages/RealtimeScanResults'));
const Settings = React.lazy(() => import('./pages/Settings'));
const Analytics = React.lazy(() => import('./pages/Analytics'));
const CICDSettings = React.lazy(() => import('./pages/CICDSettings'));

function RouteSkeleton() {
  return (
    <div className="min-h-screen bg-[#0a0e27] text-white flex items-center justify-center">
      <div className="rounded-2xl border border-cyan-400/20 bg-white/5 px-6 py-4 text-sm text-cyan-100 shadow-2xl backdrop-blur-xl">
        Loading interface...
      </div>
    </div>
  );
}

function Main() {
  const [token, setToken] = React.useState(localStorage.getItem('token') || '');
  const [user, setUser] = React.useState(null);

  React.useEffect(() => {
    if (token) {
      verifyAuth();
    }
  }, [token]);

  const verifyAuth = async () => {
    try {
      const response = await axios.post('/api/auth/verify', { token });
      if (response.data.valid) {
        setUser(response.data.user);
      } else {
        setToken('');
        localStorage.removeItem('token');
      }
    } catch (e) {
      setToken('');
      localStorage.removeItem('token');
    }
  };

  return (
    <ThemeProvider>
      <BrowserRouter>
        <React.Suspense fallback={<RouteSkeleton />}>
          <Routes>
            <Route path="/login" element={!token ? <Login setToken={setToken} setUser={setUser} /> : <Navigate to="/dashboard" />} />
            <Route path="/register" element={!token ? <Login setToken={setToken} setUser={setUser} /> : <Navigate to="/dashboard" />} />
            <Route path="/dashboard" element={token ? <Dashboard /> : <Navigate to="/login" />} />
            <Route path="/scan" element={token ? <Scan /> : <Navigate to="/login" />} />
            <Route path="/profile" element={token ? <Profile /> : <Navigate to="/login" />} />
            <Route path="/results/:scanId" element={token ? <Results /> : <Navigate to="/login" />} />
            <Route path="/compare" element={token ? <ScanComparison /> : <Navigate to="/login" />} />
            <Route path="/performance" element={token ? <PerformanceSettings /> : <Navigate to="/login" />} />
            <Route path="/rules" element={token ? <CustomRules /> : <Navigate to="/login" />} />
            <Route path="/dependencies" element={token ? <DependencyScanner /> : <Navigate to="/login" />} />
            <Route path="/realtime" element={token ? <RealTimeScanner /> : <Navigate to="/login" />} />
            <Route path="/realtime-results/:path" element={token ? <RealtimeScanResults /> : <Navigate to="/login" />} />
            <Route path="/monitoring" element={token ? <MonitoringDashboard /> : <Navigate to="/login" />} />
            <Route path="/config-scanner" element={token ? <ConfigScanner /> : <Navigate to="/login" />} />
            <Route path="/settings" element={token ? <Settings /> : <Navigate to="/login" />} />
            <Route path="/analytics" element={token ? <Analytics /> : <Navigate to="/login" />} />
            <Route path="/cicd" element={token ? <CICDSettings /> : <Navigate to="/login" />} />
            <Route path="/" element={<Navigate to={token ? "/dashboard" : "/login"} />} />
          </Routes>
        </React.Suspense>
      </BrowserRouter>
    </ThemeProvider>
  );
}

export default Main;
