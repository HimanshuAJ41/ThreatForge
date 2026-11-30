import React, { useState, useEffect } from 'react';
import { Network, Users, Search } from 'lucide-react';

const Campaigns = () => {
  const [campaigns, setCampaigns] = useState([]);
  const [loading, setLoading] = useState(false);

  const fetchCampaigns = async () => {
    setLoading(true);
    try {
      const response = await fetch('/api/analytics/correlate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ samples: [] }), // Mock data request
      });
      const data = await response.json();
      setCampaigns(Object.entries(data.clusters || {}));
    } catch (err) {
      console.error("Failed to fetch campaigns", err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { fetchCampaigns(); }, []);

  return (
    <div className="p-6 bg-slate-900 text-white min-h-screen">
      <div className="flex items-center gap-3 mb-6">
        <Network className="text-blue-400" />
        <h1 className="text-2xl font-bold">Campaign Correlation</h1>
      </div>

      <div className="grid grid-cols-1 gap-6">
        <div className="p-4 bg-slate-800 rounded-lg border border-slate-700">
          <div className="flex justify-between items-center mb-4">
            <h2 className="text-lg font-semibold">Active Clusters</h2>
            <button
              onClick={fetchCampaigns}
              disabled={loading}
              className="px-4 py-1 bg-blue-600 hover:bg-blue-700 rounded text-sm font-medium disabled:opacity-50"
            >
              {loading ? "Updating..." : "Refresh Analysis"}
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {campaigns.length > 0 ? campaigns.map(([id, iocs]) => (
              <div key={id} className="p-3 bg-slate-900 rounded border border-slate-700">
                <div className="text-blue-400 font-bold mb-2">{id}</div>
                <div className="text-xs text-slate-400 flex flex-wrap gap-2">
                  {Array.from(iocs).slice(0, 5).map(ioc => (
                    <span key={ioc} className="px-2 py-1 bg-slate-800 rounded border border-slate-600">{ioc}</span>
                  ))}
                </div>
              </div>
            )) : (
              <div className="col-span-full h-48 flex items-center justify-center text-slate-500 italic">
                No correlated campaigns found.
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};

export default Campaigns;
