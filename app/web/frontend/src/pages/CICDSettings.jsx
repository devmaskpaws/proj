import React, { useState, useEffect } from 'react';
import { PageLayout } from '../components/layout';
import axios from 'axios';

const Section = ({ title, children }) => (
  <div className="bg-white dark:bg-gray-800 rounded-2xl shadow p-6 space-y-4">
    <h2 className="text-lg font-semibold text-gray-800 dark:text-white border-b dark:border-gray-700 pb-2">{title}</h2>
    {children}
  </div>
);

const StatusBadge = ({ ok, label }) => (
  <span className={`inline-block px-2 py-0.5 rounded text-xs font-medium ${ok ? 'bg-green-100 text-green-800' : 'bg-gray-100 text-gray-600'}`}>
    {label}
  </span>
);

export default function CICDSettings() {
  const [slackUrl, setSlackUrl] = useState('');
  const [slackConfigured, setSlackConfigured] = useState(false);
  const [slackStatus, setSlackStatus] = useState(null);
  const [slackLoading, setSlackLoading] = useState(false);

  const [jiraUrl, setJiraUrl] = useState('');
  const [jiraEmail, setJiraEmail] = useState('');
  const [jiraToken, setJiraToken] = useState('');
  const [jiraProject, setJiraProject] = useState('');

  const [repoUrl, setRepoUrl] = useState('');
  const [repoBranch, setRepoBranch] = useState('');
  const [repoToken, setRepoToken] = useState('');
  const [repoScanId, setRepoScanId] = useState(null);
  const [repoLoading, setRepoLoading] = useState(false);

  const [msg, setMsg] = useState(null);

  useEffect(() => {
    checkSlackConfig();
  }, []);

  const token = localStorage.getItem('token');

  const checkSlackConfig = async () => {
    try {
      const res = await axios.get(`/api/notifications/slack?token=${token}`);
      setSlackConfigured(res.data.configured);
    } catch (e) {}
  };

  const saveSlack = async (e) => {
    e.preventDefault();
    setSlackLoading(true);
    setMsg(null);
    try {
      await axios.post(`/api/notifications/slack?token=${token}`, { webhook_url: slackUrl });
      setSlackConfigured(true);
      setSlackUrl('');
      setMsg({ ok: true, text: 'Slack webhook saved.' });
    } catch (err) {
      setMsg({ ok: false, text: err.response?.data?.error || 'Failed to save.' });
    } finally {
      setSlackLoading(false);
    }
  };

  const testSlack = async () => {
    setSlackLoading(true);
    setMsg(null);
    try {
      await axios.post(`/api/notifications/slack/test?token=${token}`);
      setMsg({ ok: true, text: 'Test notification sent to Slack!' });
    } catch (err) {
      setMsg({ ok: false, text: err.response?.data?.error || 'Test failed.' });
    } finally {
      setSlackLoading(false);
    }
  };

  const downloadHook = (file) => {
    window.open(`/api/cicd/pre-commit-hook?file=${file}&token=${token}`, '_blank');
  };

  const scanRepo = async (e) => {
    e.preventDefault();
    setRepoLoading(true);
    setMsg(null);
    try {
      const res = await axios.post('/api/scan/repo', {
        url: repoUrl,
        branch: repoBranch || undefined,
        token: repoToken || undefined,
        auth_token: token,
      });
      setRepoScanId(res.data.scan_id);
      setMsg({ ok: true, text: `Scan queued: ${res.data.scan_id}` });
    } catch (err) {
      setMsg({ ok: false, text: err.response?.data?.error || 'Failed to start scan.' });
    } finally {
      setRepoLoading(false);
    }
  };

  return (
    <PageLayout title="CI/CD & Integrations">
      <div className="max-w-3xl mx-auto py-8 px-4 space-y-8">
        <h1 className="text-2xl font-bold text-gray-900 dark:text-white">CI/CD & Integrations</h1>

        {msg && (
          <div className={`rounded-lg p-3 text-sm font-medium ${msg.ok ? 'bg-green-50 text-green-700 border border-green-200' : 'bg-red-50 text-red-700 border border-red-200'}`}>
            {msg.text}
          </div>
        )}

        {/* Slack */}
        <Section title="Slack Notifications">
          <div className="flex items-center gap-3">
            <StatusBadge ok={slackConfigured} label={slackConfigured ? 'Configured' : 'Not configured'} />
            {slackConfigured && (
              <button
                onClick={testSlack}
                disabled={slackLoading}
                className="text-sm text-blue-600 hover:underline disabled:opacity-50"
              >
                Send test notification
              </button>
            )}
          </div>
          <form onSubmit={saveSlack} className="space-y-3">
            <label className="block text-sm font-medium text-gray-700 dark:text-gray-300">
              Slack Incoming Webhook URL
            </label>
            <input
              type="url"
              value={slackUrl}
              onChange={(e) => setSlackUrl(e.target.value)}
              placeholder="https://hooks.slack.com/services/..."
              className="w-full border dark:border-gray-600 rounded-lg px-3 py-2 text-sm bg-white dark:bg-gray-700 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-500"
              required
            />
            <button
              type="submit"
              disabled={slackLoading}
              className="px-4 py-2 bg-blue-600 text-white rounded-lg text-sm font-medium hover:bg-blue-700 disabled:opacity-50"
            >
              {slackLoading ? 'Saving…' : 'Save Webhook'}
            </button>
          </form>
        </Section>

        {/* GitHub Webhook info */}
        <Section title="GitHub Webhook">
          <p className="text-sm text-gray-600 dark:text-gray-400">
            Configure a GitHub repository webhook to automatically trigger scans on push/PR events.
          </p>
          <div className="bg-gray-50 dark:bg-gray-700 rounded-lg p-4 space-y-2 text-sm">
            <p><strong>Payload URL:</strong> <code className="bg-gray-200 dark:bg-gray-600 px-1 rounded">{window.location.origin}/api/cicd/github/webhook</code></p>
            <p><strong>Content type:</strong> <code className="bg-gray-200 dark:bg-gray-600 px-1 rounded">application/json</code></p>
            <p><strong>Events:</strong> Push, Pull requests</p>
            <p className="text-gray-500">Set <code>GITHUB_WEBHOOK_SECRET</code> env var on the server to enable signature verification.</p>
          </div>
        </Section>

        {/* Pre-commit hook */}
        <Section title="Pre-commit Hook">
          <p className="text-sm text-gray-600 dark:text-gray-400">
            Add SAST scanning to your local git workflow with a pre-commit hook.
          </p>
          <div className="flex gap-3">
            <button
              onClick={() => downloadHook('yaml')}
              className="px-4 py-2 bg-gray-700 text-white rounded-lg text-sm font-medium hover:bg-gray-900"
            >
              Download .pre-commit-hooks.yaml
            </button>
            <button
              onClick={() => downloadHook('sh')}
              className="px-4 py-2 bg-gray-700 text-white rounded-lg text-sm font-medium hover:bg-gray-900"
            >
              Download install.sh
            </button>
          </div>
          <div className="bg-gray-50 dark:bg-gray-700 rounded-lg p-3 text-xs text-gray-600 dark:text-gray-300 font-mono">
            <p># Quick install:</p>
            <p>curl -sSL {window.location.origin}/api/cicd/pre-commit-hook?file=sh | bash</p>
          </div>
        </Section>

        {/* Git repo scan */}
        <Section title="Scan a Git Repository">
          <p className="text-sm text-gray-600 dark:text-gray-400">
            Clone and scan a remote Git repository directly.
          </p>
          <form onSubmit={scanRepo} className="space-y-3">
            <div>
              <label className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">Repository URL *</label>
              <input
                type="url"
                value={repoUrl}
                onChange={(e) => setRepoUrl(e.target.value)}
                placeholder="https://github.com/owner/repo.git"
                className="w-full border dark:border-gray-600 rounded-lg px-3 py-2 text-sm bg-white dark:bg-gray-700 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-500"
                required
              />
            </div>
            <div className="flex gap-3">
              <div className="flex-1">
                <label className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">Branch (optional)</label>
                <input
                  type="text"
                  value={repoBranch}
                  onChange={(e) => setRepoBranch(e.target.value)}
                  placeholder="main"
                  className="w-full border dark:border-gray-600 rounded-lg px-3 py-2 text-sm bg-white dark:bg-gray-700 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </div>
              <div className="flex-1">
                <label className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">GitHub Token (private repos)</label>
                <input
                  type="password"
                  value={repoToken}
                  onChange={(e) => setRepoToken(e.target.value)}
                  placeholder="ghp_..."
                  className="w-full border dark:border-gray-600 rounded-lg px-3 py-2 text-sm bg-white dark:bg-gray-700 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </div>
            </div>
            <button
              type="submit"
              disabled={repoLoading}
              className="px-4 py-2 bg-blue-600 text-white rounded-lg text-sm font-medium hover:bg-blue-700 disabled:opacity-50"
            >
              {repoLoading ? 'Cloning & scanning…' : 'Scan Repository'}
            </button>
            {repoScanId && (
              <p className="text-sm text-green-700 dark:text-green-400">
                Scan started: <strong>{repoScanId}</strong> — check the Dashboard for results.
              </p>
            )}
          </form>
        </Section>

        {/* SARIF export info */}
        <Section title="Export Formats">
          <p className="text-sm text-gray-600 dark:text-gray-400">
            Export scan results in multiple formats from any scan's detail page or via the API.
          </p>
          <div className="grid grid-cols-2 gap-3 text-sm">
            {[
              { fmt: 'json', label: 'JSON', desc: 'Full raw scan data' },
              { fmt: 'csv', label: 'CSV', desc: 'Spreadsheet-compatible' },
              { fmt: 'pdf', label: 'PDF', desc: 'Formatted report' },
              { fmt: 'sarif', label: 'SARIF 2.1.0', desc: 'GitHub / VS Code compatible' },
              { fmt: 'html', label: 'HTML', desc: 'Self-contained report' },
            ].map(({ fmt, label, desc }) => (
              <div key={fmt} className="border dark:border-gray-600 rounded-lg p-3">
                <p className="font-semibold text-gray-800 dark:text-gray-200">{label}</p>
                <p className="text-gray-500 dark:text-gray-400 text-xs mt-0.5">{desc}</p>
                <code className="text-xs text-blue-600 dark:text-blue-400">GET /api/scans/&#123;id&#125;/export/{fmt}</code>
              </div>
            ))}
          </div>
        </Section>
      </div>
    </PageLayout>
  );
}
