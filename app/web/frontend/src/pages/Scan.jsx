import React, { useState, useRef, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import { PageLayout } from '../components/layout';
import {
  FiArrowLeft,
  FiUpload,
  FiFile,
  FiX,
  FiSearch,
  FiPackage,
  FiPlay,
  FiLoader
} from 'react-icons/fi';
import { SiPython, SiJavascript, SiGo } from 'react-icons/si';
import { DiJava } from 'react-icons/di';
import { HiOutlineSparkles } from 'react-icons/hi';
import axios from 'axios';

/** Build a WebSocket URL from the current page origin. */
function buildWsUrl(path) {
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${proto}//${window.location.host}${path}`;
}

function Scan() {
  const navigate = useNavigate();
  const [files, setFiles] = useState([]);
  const [scanning, setScanning] = useState(false);
  const [lang, setLang] = useState('auto');
  const [error, setError] = useState(null);
  const [ai, setAi] = useState(true);
  const [deps, setDeps] = useState(false);
  const [progress, setProgress] = useState(null); // {checked, total, status}
  const wsRef = useRef(null);

  const languages = [
    { value: 'auto', label: 'Auto', Icon: FiSearch },
    { value: 'python', label: 'Python', Icon: SiPython },
    { value: 'javascript', label: 'JavaScript', Icon: SiJavascript },
    { value: 'java', label: 'Java', Icon: DiJava },
    { value: 'go', label: 'Go', Icon: SiGo },
  ];

  const handleFiles = (e) => {
    setFiles(Array.from(e.target.files || []));
    setError(null);
  };

  const handleDrop = (e) => {
    e.preventDefault();
    setFiles(Array.from(e.dataTransfer.files || []));
  };

  const connectProgressWs = useCallback((scanId) => {
    if (wsRef.current) wsRef.current.close();
    const ws = new WebSocket(buildWsUrl(`/ws/scan/${scanId}/progress`));
    wsRef.current = ws;

    ws.onmessage = (evt) => {
      try {
        const data = JSON.parse(evt.data);
        setProgress({ checked: data.checked_rules, total: data.total_rules, status: data.status });
        if (data.status === 'completed' || data.status === 'failed') {
          ws.close();
          navigate(`/results/${scanId}`);
        }
      } catch (_) {}
    };

    ws.onerror = () => {
      // Fallback: just navigate (backend polling still works)
      navigate(`/results/${scanId}`);
    };
  }, [navigate]);

  const startScan = async () => {
    if (files.length === 0) {
      setError('Please select files');
      return;
    }
    setScanning(true);
    setError(null);
    setProgress(null);
    try {
      const formData = new FormData();
      files.forEach(f => formData.append('files', f));
      formData.append('language', lang);
      if (ai) formData.append('ai', 'true');
      if (deps) formData.append('dependencies', 'true');
      const token = localStorage.getItem('token');
      const res = await axios.post('/api/scan', formData, {
        headers: { 'Content-Type': 'multipart/form-data', 'Authorization': `Bearer ${token}` }
      });
      if (res.data.scan_id) {
        // If already completed (cache hit) — navigate immediately
        if (res.data.status === 'completed') {
          navigate(`/results/${res.data.scan_id}`);
        } else {
          // Connect WebSocket for real-time progress
          connectProgressWs(res.data.scan_id);
        }
      }
    } catch (err) {
      setError(err.response?.data?.error || err.message);
      setScanning(false);
    }
  };

  return (
    <PageLayout>
      <div className="max-w-4xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        <div className="mb-12">
          <button 
            onClick={() => navigate('/dashboard')} 
            className="inline-flex items-center gap-2 text-cyan-400 hover:text-cyan-300 mb-4 transition-colors"
          >
            <FiArrowLeft className="w-4 h-4" />
            Back to Dashboard
          </button>
          <h1 className="text-5xl md:text-6xl font-black mb-4 bg-gradient-to-r from-cyan-400 via-blue-400 to-purple-400 bg-clip-text text-transparent">
            New Security Scan
          </h1>
          <p className="text-xl text-gray-400 dark:text-gray-400">Upload your code files for security analysis</p>
        </div>

        {error && (
          <div className="mb-6 p-4 bg-red-500/20 border border-red-500/30 rounded-xl text-red-400 flex items-center gap-2">
            <FiX className="w-5 h-5" />
            {error}
          </div>
        )}

        <div className="space-y-8">
          {/* Language Selection */}
          <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl">
            <h2 className="text-2xl font-bold mb-6 text-white dark:text-white">Programming Language</h2>
            <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
              {languages.map(l => {
                const IconComponent = l.Icon;
                return (
                <button
                  key={l.value}
                  onClick={() => setLang(l.value)}
                    className={`p-6 rounded-xl border-2 transition-all ${
                    lang === l.value
                        ? 'border-cyan-500 bg-cyan-500/20 shadow-lg shadow-cyan-500/20'
                      : 'border-cyan-500/20 hover:border-cyan-500/40'
                  }`}
                >
                    <IconComponent className={`w-8 h-8 mx-auto mb-2 ${
                      lang === l.value ? 'text-cyan-400' : 'text-gray-400'
                    }`} />
                    <div className="font-bold text-white dark:text-white">{l.label}</div>
                </button>
                );
              })}
            </div>
          </div>

          {/* File Upload */}
          <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl">
            <h2 className="text-2xl font-bold mb-6 text-white dark:text-white">Upload Files</h2>
            <div
              onDrop={handleDrop}
              onDragOver={(e) => e.preventDefault()}
              className="border-2 border-dashed border-cyan-500/30 rounded-xl p-12 text-center hover:border-cyan-500/50 transition cursor-pointer"
            >
              <FiUpload className="w-16 h-16 mx-auto mb-4 text-cyan-400" />
              <p className="text-xl font-bold mb-2 text-white dark:text-white">Drag & drop files here</p>
              <p className="text-gray-400 mb-4">or click to browse</p>
              <label className="inline-flex items-center gap-2 px-6 py-3 bg-cyan-500 rounded-xl font-bold hover:bg-cyan-400 transition cursor-pointer text-white">
                <FiFile className="w-5 h-5" />
                Choose Files
                <input type="file" multiple onChange={handleFiles} className="hidden" accept=".py,.js,.java,.go,.jsx,.ts,.tsx" />
              </label>
            </div>
            {files.length > 0 && (
              <div className="mt-6 space-y-2">
                <p className="text-sm text-gray-400 mb-2">Selected Files ({files.length}):</p>
                {files.map((f, i) => (
                  <div key={i} className="flex items-center justify-between p-3 bg-[#1a1f3a] rounded-lg">
                    <div className="flex items-center gap-2">
                      <FiFile className="w-4 h-4 text-gray-400" />
                      <span className="text-sm text-white">{f.name}</span>
                      <span className="text-xs text-gray-500">({(f.size / 1024).toFixed(2)} KB)</span>
                    </div>
                    <button 
                      onClick={() => setFiles(files.filter((_, idx) => idx !== i))} 
                      className="text-red-400 hover:text-red-300 transition"
                    >
                      <FiX className="w-5 h-5" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Options */}
          <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl">
            <h2 className="text-2xl font-bold mb-6 text-white dark:text-white">Scan Options</h2>
            <div className="space-y-4">
              <label className="flex items-center justify-between cursor-pointer p-4 bg-[#1a1f3a] rounded-xl hover:bg-[#1f2445] transition">
                <div className="flex items-center gap-3">
                  <HiOutlineSparkles className={`w-6 h-6 ${ai ? 'text-cyan-400' : 'text-gray-400'}`} />
                <div>
                    <div className="font-bold mb-1 text-white dark:text-white">AI Explanations</div>
                  <div className="text-sm text-gray-400">Get detailed AI-powered vulnerability explanations</div>
                  </div>
                </div>
                <input type="checkbox" checked={ai} onChange={(e) => setAi(e.target.checked)} className="w-6 h-6 rounded" />
              </label>
              <label className="flex items-center justify-between cursor-pointer p-4 bg-[#1a1f3a] rounded-xl hover:bg-[#1f2445] transition">
                <div className="flex items-center gap-3">
                  <FiPackage className={`w-6 h-6 ${deps ? 'text-cyan-400' : 'text-gray-400'}`} />
                <div>
                    <div className="font-bold mb-1 text-white dark:text-white">Dependency Scan</div>
                  <div className="text-sm text-gray-400">Check for vulnerable dependencies</div>
                  </div>
                </div>
                <input type="checkbox" checked={deps} onChange={(e) => setDeps(e.target.checked)} className="w-6 h-6 rounded" />
              </label>
            </div>
          </div>

          {/* Real-time progress bar (shown after scan starts) */}
          {scanning && progress && (
            <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-6 backdrop-blur-xl">
              <div className="flex justify-between text-sm text-gray-400 mb-2">
                <span>Scanning… {progress.status}</span>
                <span>{progress.checked} / {progress.total || '?'} rules</span>
              </div>
              <div className="w-full bg-[#1a1f3a] rounded-full h-3 overflow-hidden">
                <div
                  className="h-3 rounded-full bg-gradient-to-r from-cyan-500 to-blue-500 transition-all duration-300"
                  style={{ width: progress.total ? `${Math.min(100, (progress.checked / progress.total) * 100)}%` : '5%' }}
                />
              </div>
            </div>
          )}

          {/* Start Button */}
          <button
            onClick={startScan}
            disabled={scanning || files.length === 0}
            className="w-full flex items-center justify-center gap-3 py-6 bg-gradient-to-r from-cyan-500 to-blue-500 rounded-xl font-black text-xl hover:from-cyan-400 hover:to-blue-400 transition disabled:opacity-50 disabled:cursor-not-allowed shadow-lg shadow-cyan-500/50 text-white"
          >
            {scanning ? (
              <>
                <FiLoader className="w-6 h-6 animate-spin" />
                {progress ? `Scanning (${progress.checked}/${progress.total || '?'})…` : 'Starting Scan…'}
              </>
            ) : (
              <>
                <FiPlay className="w-6 h-6" />
                Start Security Scan ({files.length} {files.length === 1 ? 'file' : 'files'})
              </>
            )}
          </button>
      </div>
    </div>
    </PageLayout>
  );
}

export default Scan;
