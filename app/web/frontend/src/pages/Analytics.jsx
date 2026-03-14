import React, { useState, useEffect } from 'react';
import { PageLayout } from '../components/layout';
import axios from 'axios';

const SEVERITY_COLORS = {
  critical: '#7c0000',
  high: '#c0392b',
  medium: '#e67e22',
  low: '#27ae60',
};

function BarGroup({ date, critical, high, medium, low, maxVal }) {
  const scale = maxVal > 0 ? 80 / maxVal : 0;
  const bars = [
    { key: 'critical', value: critical, color: SEVERITY_COLORS.critical },
    { key: 'high', value: high, color: SEVERITY_COLORS.high },
    { key: 'medium', value: medium, color: SEVERITY_COLORS.medium },
    { key: 'low', value: low, color: SEVERITY_COLORS.low },
  ];
  return (
    <div className="flex flex-col items-center gap-1 min-w-[48px]">
      <div className="flex items-end gap-[2px] h-24">
        {bars.map(({ key, value, color }) => (
          value > 0 ? (
            <div
              key={key}
              title={`${key}: ${value}`}
              style={{ height: `${value * scale}px`, backgroundColor: color, width: '10px', borderRadius: '2px 2px 0 0' }}
            />
          ) : null
        ))}
      </div>
      <span className="text-[10px] text-gray-500 rotate-45 origin-left whitespace-nowrap">
        {date.slice(5)}
      </span>
    </div>
  );
}

export default function Analytics() {
  const [trends, setTrends] = useState(null);
  const [days, setDays] = useState(30);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    loadTrends();
  }, [days]);

  const loadTrends = async () => {
    setLoading(true);
    setError(null);
    try {
      const token = localStorage.getItem('token');
      const res = await axios.get(`/api/analytics/trends?days=${days}&token=${token}`);
      setTrends(res.data);
    } catch (e) {
      if (e.response?.status === 501) {
        setError('Trends feature requires a DB migration. Restart the server to apply.');
      } else {
        setError(e.response?.data?.error || e.message);
      }
    } finally {
      setLoading(false);
    }
  };

  const totalBySev = trends
    ? {
        critical: trends.critical.reduce((a, b) => a + b, 0),
        high: trends.high.reduce((a, b) => a + b, 0),
        medium: trends.medium.reduce((a, b) => a + b, 0),
        low: trends.low.reduce((a, b) => a + b, 0),
      }
    : null;

  const maxVal = trends
    ? Math.max(
        ...trends.dates.map((_, i) =>
          (trends.critical[i] || 0) + (trends.high[i] || 0) + (trends.medium[i] || 0) + (trends.low[i] || 0)
        ),
        1
      )
    : 1;

  return (
    <PageLayout title="Analytics & Trends">
      <div className="max-w-5xl mx-auto py-8 px-4 space-y-8">
        {/* Header controls */}
        <div className="flex items-center justify-between">
          <h1 className="text-2xl font-bold text-gray-900 dark:text-white">Vulnerability Trends</h1>
          <div className="flex gap-2">
            {[7, 14, 30, 90].map((d) => (
              <button
                key={d}
                onClick={() => setDays(d)}
                className={`px-3 py-1 rounded text-sm font-medium transition-colors ${
                  days === d
                    ? 'bg-blue-600 text-white'
                    : 'bg-gray-100 dark:bg-gray-700 text-gray-700 dark:text-gray-300 hover:bg-gray-200'
                }`}
              >
                {d}d
              </button>
            ))}
          </div>
        </div>

        {/* Legend */}
        <div className="flex gap-4 flex-wrap">
          {Object.entries(SEVERITY_COLORS).map(([sev, color]) => (
            <div key={sev} className="flex items-center gap-1.5">
              <div className="w-3 h-3 rounded-sm" style={{ backgroundColor: color }} />
              <span className="text-xs text-gray-600 dark:text-gray-400 capitalize">{sev}</span>
            </div>
          ))}
        </div>

        {/* Summary cards */}
        {totalBySev && (
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
            {Object.entries(totalBySev).map(([sev, count]) => (
              <div
                key={sev}
                className="rounded-xl p-4 text-white shadow"
                style={{ backgroundColor: SEVERITY_COLORS[sev] }}
              >
                <p className="text-xs opacity-80 uppercase tracking-wide">{sev}</p>
                <p className="text-3xl font-bold mt-1">{count}</p>
              </div>
            ))}
          </div>
        )}

        {/* Chart */}
        <div className="bg-white dark:bg-gray-800 rounded-2xl shadow p-6">
          <h2 className="text-lg font-semibold text-gray-800 dark:text-white mb-6">
            Daily Findings (last {days} days)
          </h2>

          {loading && (
            <div className="flex items-center justify-center h-32">
              <div className="animate-spin h-8 w-8 border-4 border-blue-500 border-t-transparent rounded-full" />
            </div>
          )}

          {error && (
            <div className="bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 rounded-lg p-4 text-red-700 dark:text-red-400">
              {error}
            </div>
          )}

          {!loading && !error && trends && (
            <>
              {trends.dates.length === 0 ? (
                <p className="text-gray-500 text-center py-12">
                  No scan data found for the last {days} days.
                </p>
              ) : (
                <div className="overflow-x-auto pb-4">
                  <div className="flex items-end gap-2 min-w-max">
                    {trends.dates.map((date, i) => (
                      <BarGroup
                        key={date}
                        date={date}
                        critical={trends.critical[i] || 0}
                        high={trends.high[i] || 0}
                        medium={trends.medium[i] || 0}
                        low={trends.low[i] || 0}
                        maxVal={maxVal}
                      />
                    ))}
                  </div>
                </div>
              )}
            </>
          )}
        </div>

        {/* Data table */}
        {!loading && !error && trends && trends.dates.length > 0 && (
          <div className="bg-white dark:bg-gray-800 rounded-2xl shadow overflow-hidden">
            <div className="px-6 py-4 border-b dark:border-gray-700">
              <h2 className="text-lg font-semibold text-gray-800 dark:text-white">Findings by Date</h2>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="bg-gray-50 dark:bg-gray-700">
                    <th className="px-4 py-3 text-left text-gray-600 dark:text-gray-300 font-medium">Date</th>
                    <th className="px-4 py-3 text-center text-red-700 font-medium">Critical</th>
                    <th className="px-4 py-3 text-center text-red-600 font-medium">High</th>
                    <th className="px-4 py-3 text-center text-yellow-600 font-medium">Medium</th>
                    <th className="px-4 py-3 text-center text-green-600 font-medium">Low</th>
                    <th className="px-4 py-3 text-center text-gray-600 dark:text-gray-300 font-medium">Total</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-gray-100 dark:divide-gray-700">
                  {[...trends.dates].reverse().map((date, _i) => {
                    const i = trends.dates.length - 1 - _i;
                    const total = (trends.critical[i] || 0) + (trends.high[i] || 0) + (trends.medium[i] || 0) + (trends.low[i] || 0);
                    return (
                      <tr key={date} className="hover:bg-gray-50 dark:hover:bg-gray-700/50">
                        <td className="px-4 py-3 text-gray-700 dark:text-gray-300">{date}</td>
                        <td className="px-4 py-3 text-center text-red-700 font-medium">{trends.critical[i] || 0}</td>
                        <td className="px-4 py-3 text-center text-red-600 font-medium">{trends.high[i] || 0}</td>
                        <td className="px-4 py-3 text-center text-yellow-600 font-medium">{trends.medium[i] || 0}</td>
                        <td className="px-4 py-3 text-center text-green-600 font-medium">{trends.low[i] || 0}</td>
                        <td className="px-4 py-3 text-center text-gray-700 dark:text-gray-300 font-semibold">{total}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>
    </PageLayout>
  );
}
