import React, { useState, useEffect } from 'react';
import { PageLayout } from '../components/layout';
import { Tabs, SeverityBadge } from '../components/ui';
import { 
  FiShield, 
  FiPlus, 
  FiTrash2, 
  FiFileText, 
  FiCheckCircle, 
  FiXCircle, 
  FiList,
  FiCode,
  FiInfo,
  FiAlertCircle
} from 'react-icons/fi';
import { useTheme } from '../contexts/ThemeContext';

const CustomRules = () => {
  const { isDark } = useTheme();
  const [activeTab, setActiveTab] = useState('rules');
  const [rules, setRules] = useState([]);
  const [whitelist, setWhitelist] = useState([]);
  const [blacklist, setBlacklist] = useState([]);
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState({ type: '', text: '' });
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [editingRule, setEditingRule] = useState(null);

  // Form states
  const [ruleForm, setRuleForm] = useState({
    name: '',
    description: '',
    language: 'python',
    pattern: '',
    severity: 'MEDIUM'
  });

  useEffect(() => {
    fetchData();
  }, []);

  const fetchData = async () => {
    setLoading(true);
    try {
      const token = localStorage.getItem('token');
      
      // Fetch all data in parallel
      const [rulesRes, whitelistRes, blacklistRes] = await Promise.all([
        fetch(`/api/rules/custom?token=${token}`),
        fetch(`/api/whitelist?token=${token}`),
        fetch(`/api/blacklist?token=${token}`)
      ]);

      if (rulesRes.ok) {
        const rulesData = await rulesRes.json();
        setRules(rulesData.rules || []);
      }

      if (whitelistRes.ok) {
        const whitelistData = await whitelistRes.json();
        setWhitelist(whitelistData.whitelist || []);
      }

      if (blacklistRes.ok) {
        const blacklistData = await blacklistRes.json();
        setBlacklist(blacklistData.blacklist || []);
      }
    } catch (error) {
      console.error('Failed to fetch data:', error);
      setMessage({ type: 'error', text: 'Failed to load data' });
    } finally {
      setLoading(false);
    }
  };

  const createRule = async () => {
    setLoading(true);
    setMessage({ type: '', text: '' });
    
    try {
      const token = localStorage.getItem('token');
      const response = await fetch('/api/rules/custom', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${token}`
        },
        body: JSON.stringify(ruleForm)
      });
      
      if (response.ok) {
        setMessage({ type: 'success', text: 'Rule created successfully!' });
        setShowCreateForm(false);
        setRuleForm({ name: '', description: '', language: 'python', pattern: '', severity: 'MEDIUM' });
        fetchData();
        setTimeout(() => setMessage({ type: '', text: '' }), 3000);
      } else {
        setMessage({ type: 'error', text: 'Failed to create rule' });
      }
    } catch (error) {
      console.error('Failed to create rule:', error);
      setMessage({ type: 'error', text: 'Failed to create rule' });
    } finally {
      setLoading(false);
    }
  };

  const deleteRule = async (ruleId) => {
    if (!confirm('Are you sure you want to delete this rule?')) return;
    
    setLoading(true);
    setMessage({ type: '', text: '' });
    
    try {
      const token = localStorage.getItem('token');
      const response = await fetch(`/api/rules/custom/${ruleId}`, {
        method: 'DELETE',
        headers: {
          'Authorization': `Bearer ${token}`
        }
      });
      
      if (response.ok) {
        setMessage({ type: 'success', text: 'Rule deleted successfully!' });
        fetchData();
        setTimeout(() => setMessage({ type: '', text: '' }), 3000);
      } else {
        setMessage({ type: 'error', text: 'Failed to delete rule' });
      }
    } catch (error) {
      console.error('Failed to delete rule:', error);
      setMessage({ type: 'error', text: 'Failed to delete rule' });
    } finally {
      setLoading(false);
    }
  };

  const exampleRules = [
    {
      name: 'Hardcoded Password Detection',
      description: 'Detects hardcoded passwords in code',
      language: 'python',
      pattern: 'password\\s*=\\s*["\'][^"\']+["\']',
      severity: 'HIGH'
    },
    {
      name: 'SQL Injection Risk',
      description: 'Detects potential SQL injection vulnerabilities',
      language: 'python',
      pattern: 'execute\\s*\\(\\s*["\'][^"\']*%[^"\']*["\']',
      severity: 'CRITICAL'
    },
    {
      name: 'Debug Code Detection',
      description: 'Detects debug statements left in production code',
      language: 'javascript',
      pattern: 'console\\.log\\s*\\(',
      severity: 'LOW'
    }
  ];

  const tabs = [
    { value: 'rules', label: 'Custom Rules', icon: <FiShield />, badge: rules.length },
    { value: 'whitelist', label: 'Whitelist', icon: <FiCheckCircle />, badge: whitelist.length },
    { value: 'blacklist', label: 'Blacklist', icon: <FiXCircle />, badge: blacklist.length },
    { value: 'examples', label: 'Examples', icon: <FiInfo /> }
  ];

  return (
    <PageLayout>
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
      {/* Header */}
        <div className="mb-8">
          <h1 className="text-4xl md:text-5xl font-black mb-2 bg-gradient-to-r from-cyan-400 to-blue-400 bg-clip-text text-transparent flex items-center gap-3">
            <FiShield className="w-10 h-10 text-cyan-400" />
            Security Rules
              </h1>
          <p className="text-gray-400">
                Manage custom security rules, whitelist, and blacklist
              </p>
      </div>

        {/* Message */}
        {message.text && (
          <div className={`mb-6 rounded-xl p-4 flex items-center gap-3 ${
            message.type === 'success'
              ? 'bg-green-500/20 border border-green-500/30' 
              : 'bg-red-500/20 border border-red-500/30'
          }`}>
            {message.type === 'success' ? (
              <FiCheckCircle className="w-5 h-5 text-green-400" />
            ) : (
              <FiAlertCircle className="w-5 h-5 text-red-400" />
            )}
                <p className={`text-sm ${
              message.type === 'success' 
                ? 'text-green-400' 
                : 'text-red-400'
                }`}>
              {message.text}
                </p>
          </div>
        )}

        {/* Tabs */}
        <div className="mb-6">
          <Tabs
            tabs={tabs}
            activeTab={activeTab}
            onChange={setActiveTab}
            variant="pills"
          />
          </div>

        {/* Content */}
        <div className="bg-[#0f1429]/50 border border-cyan-500/20 rounded-2xl p-8 backdrop-blur-xl">
            {/* Custom Rules Tab */}
            {activeTab === 'rules' && (
              <div>
                <div className="flex justify-between items-center mb-6">
                <h2 className="text-2xl font-bold text-white">
                    Custom Security Rules
                  </h2>
                  <button
                    onClick={() => setShowCreateForm(true)}
                  className="inline-flex items-center gap-2 px-4 py-2 bg-gradient-to-r from-cyan-500 to-blue-500 rounded-lg font-medium text-white hover:from-cyan-400 hover:to-blue-400 transition"
                  >
                  <FiPlus className="w-5 h-5" />
                  Create Rule
                  </button>
                </div>

                {/* Create Rule Form */}
                {showCreateForm && (
                <div className="mb-6 p-6 border border-cyan-500/20 rounded-xl bg-[#1a1f3a]">
                  <h3 className="text-lg font-medium text-white mb-4">
                      Create New Rule
                    </h3>
                    
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      <div>
                      <label className="block text-sm font-medium text-gray-300 mb-2">
                          Rule Name
                        </label>
                        <input
                          type="text"
                          value={ruleForm.name}
                          onChange={(e) => setRuleForm({...ruleForm, name: e.target.value})}
                        className="w-full px-3 py-2 bg-[#0f1429] border border-cyan-500/20 rounded-lg text-white focus:outline-none focus:ring-2 focus:ring-cyan-500"
                          placeholder="e.g., Hardcoded Password Detection"
                        />
                      </div>
                      
                      <div>
                      <label className="block text-sm font-medium text-gray-300 mb-2">
                          Language
                        </label>
                        <select
                          value={ruleForm.language}
                          onChange={(e) => setRuleForm({...ruleForm, language: e.target.value})}
                        className="w-full px-3 py-2 bg-[#0f1429] border border-cyan-500/20 rounded-lg text-white focus:outline-none focus:ring-2 focus:ring-cyan-500"
                        >
                          <option value="python">Python</option>
                          <option value="javascript">JavaScript</option>
                          <option value="java">Java</option>
                          <option value="cpp">C/C++</option>
                          <option value="php">PHP</option>
                        </select>
                      </div>
                      
                      <div>
                      <label className="block text-sm font-medium text-gray-300 mb-2">
                          Severity
                        </label>
                        <select
                          value={ruleForm.severity}
                          onChange={(e) => setRuleForm({...ruleForm, severity: e.target.value})}
                        className="w-full px-3 py-2 bg-[#0f1429] border border-cyan-500/20 rounded-lg text-white focus:outline-none focus:ring-2 focus:ring-cyan-500"
                        >
                          <option value="LOW">Low</option>
                          <option value="MEDIUM">Medium</option>
                          <option value="HIGH">High</option>
                          <option value="CRITICAL">Critical</option>
                        </select>
                      </div>
                      
                      <div>
                      <label className="block text-sm font-medium text-gray-300 mb-2">
                          Pattern (Regex)
                        </label>
                        <input
                          type="text"
                          value={ruleForm.pattern}
                          onChange={(e) => setRuleForm({...ruleForm, pattern: e.target.value})}
                        className="w-full px-3 py-2 bg-[#0f1429] border border-cyan-500/20 rounded-lg text-white focus:outline-none focus:ring-2 focus:ring-cyan-500 font-mono text-sm"
                          placeholder="e.g., password\\s*=\\s*[&quot;'][^&quot;']+[&quot;']"
                        />
                      </div>
                    </div>
                    
                    <div className="mt-4">
                    <label className="block text-sm font-medium text-gray-300 mb-2">
                        Description
                      </label>
                      <textarea
                        value={ruleForm.description}
                        onChange={(e) => setRuleForm({...ruleForm, description: e.target.value})}
                        rows={3}
                      className="w-full px-3 py-2 bg-[#0f1429] border border-cyan-500/20 rounded-lg text-white focus:outline-none focus:ring-2 focus:ring-cyan-500"
                        placeholder="Describe what this rule detects..."
                      />
                    </div>
                    
                    <div className="mt-4 flex justify-end space-x-3">
                      <button
                        onClick={() => setShowCreateForm(false)}
                      className="px-4 py-2 border border-cyan-500/20 text-gray-300 rounded-lg hover:bg-[#0f1429] transition"
                      >
                        Cancel
                      </button>
                      <button
                        onClick={createRule}
                        disabled={loading || !ruleForm.name || !ruleForm.pattern}
                      className="px-4 py-2 bg-cyan-500 text-white rounded-lg hover:bg-cyan-400 disabled:opacity-50 disabled:cursor-not-allowed transition"
                      >
                        {loading ? 'Creating...' : 'Create Rule'}
                      </button>
                    </div>
                  </div>
                )}

                {/* Rules List */}
                <div className="space-y-4">
                  {rules.map((rule) => (
                  <div key={rule.id} className="p-4 border border-cyan-500/20 rounded-xl bg-[#1a1f3a]">
                      <div className="flex items-start justify-between">
                        <div className="flex-1">
                        <div className="flex items-center space-x-3 mb-2">
                          <h3 className="font-medium text-white">
                              {rule.name}
                            </h3>
                          <SeverityBadge severity={rule.severity} size="sm" />
                          <span className="px-2 py-1 bg-gray-700 text-gray-300 rounded text-xs">
                              {rule.language}
                            </span>
                          </div>
                        <p className="text-sm text-gray-400 mb-2">
                            {rule.description}
                          </p>
                        <div className="text-xs font-mono text-cyan-300 bg-[#0f1429] p-2 rounded">
                            {rule.pattern}
                          </div>
                        </div>
                        <button
                          onClick={() => deleteRule(rule.id)}
                        className="text-red-400 hover:text-red-300 ml-4 transition"
                        >
                        <FiTrash2 className="w-5 h-5" />
                        </button>
                      </div>
                    </div>
                  ))}
                  
                  {rules.length === 0 && (
                  <div className="text-center py-12">
                    <FiFileText className="w-16 h-16 mx-auto mb-4 text-gray-400" />
                    <h3 className="text-lg font-medium text-white mb-2">
                        No Custom Rules
                      </h3>
                    <p className="text-gray-400 mb-4">
                        Create your first custom security rule to get started.
                      </p>
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* Examples Tab */}
            {activeTab === 'examples' && (
              <div>
              <h2 className="text-2xl font-bold text-white mb-6">
                  Rule Examples
                </h2>
                
                <div className="space-y-6">
                  {exampleRules.map((example, index) => (
                  <div key={index} className="p-6 border border-cyan-500/20 rounded-xl bg-[#1a1f3a]">
                      <div className="flex items-start justify-between mb-4">
                        <div>
                        <h3 className="text-lg font-medium text-white">
                            {example.name}
                          </h3>
                        <p className="text-sm text-gray-400 mt-1">
                            {example.description}
                          </p>
                        </div>
                        <div className="flex space-x-2">
                        <SeverityBadge severity={example.severity} size="sm" />
                        <span className="px-2 py-1 bg-gray-700 text-gray-300 rounded text-xs">
                            {example.language}
                          </span>
                        </div>
                      </div>
                      
                    <div className="bg-[#0f1429] rounded p-4 mb-4">
                      <h4 className="font-medium text-gray-300 mb-2">
                          Regex Pattern:
                        </h4>
                      <code className="text-sm font-mono text-cyan-300">
                          {example.pattern}
                        </code>
                      </div>
                      
                    <div>
                      <h4 className="font-medium text-gray-300 mb-2">
                          How to use:
                        </h4>
                      <ol className="text-sm text-gray-400 list-decimal list-inside space-y-1">
                          <li>Copy the pattern above</li>
                          <li>Go to Custom Rules tab</li>
                          <li>Click "Create Rule"</li>
                          <li>Paste the pattern and fill other details</li>
                          <li>Save the rule</li>
                        </ol>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

          {/* Whitelist Tab */}
            {activeTab === 'whitelist' && (
            <div className="text-center py-12">
              <FiCheckCircle className="w-16 h-16 mx-auto mb-4 text-green-400" />
              <h3 className="text-lg font-medium text-white mb-2">
                  Whitelist Management
                </h3>
              <p className="text-gray-400">
                  Whitelist functionality coming soon...
                </p>
              </div>
            )}

          {/* Blacklist Tab */}
            {activeTab === 'blacklist' && (
            <div className="text-center py-12">
              <FiXCircle className="w-16 h-16 mx-auto mb-4 text-red-400" />
              <h3 className="text-lg font-medium text-white mb-2">
                  Blacklist Management
                </h3>
              <p className="text-gray-400">
                  Blacklist functionality coming soon...
                </p>
              </div>
            )}
          </div>
        </div>
    </PageLayout>
  );
};

export default CustomRules;
