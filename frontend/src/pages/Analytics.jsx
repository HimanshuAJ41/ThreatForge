import React from 'react';
import { BarChart, PieChart, TrendingUp, ShieldAlert } from 'lucide-react';

const Analytics = () => {
  return (
    <div className="p-6 bg-slate-900 text-white min-h-screen">
      <div className="flex items-center gap-3 mb-6">
        <TrendingUp className="text-purple-400" />
        <h1 className="text-2xl font-bold">Advanced Analytics</h1>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="p-4 bg-slate-800 rounded-lg border border-slate-700">
          <h2 className="text-lg font-semibold mb-4 flex items-center gap-2">
            <BarChart size={18} /> Risk Scoring per Asset
          </h2>
          <div className="space-y-3">
            {['Critical Server', 'Workstation 01', 'VPN Gateway'].map((asset, i) => (
              <div key={asset} className="flex items-center justify-between p-2 bg-slate-900 rounded border border-slate-700">
                <span>{asset}</span>
                <span className={`font-bold ${i === 0 ? 'text-red-500' : 'text-yellow-500'}`}>
                  {i === 0 ? 'High (9.2)' : 'Medium (4.5)'}
                </span>
              </div>
            ))}
          </div>
        </div>

        <div className="p-4 bg-slate-800 rounded-lg border border-slate-700">
          <h2 className="text-lg font-semibold mb-4 flex items-center gap-2">
            <PieChart size={18} /> Attribution Overview
          </h2>
          <div className="flex flex-col items-center justify-center h-48 text-slate-500 italic">
            Chart visualization would go here.
          </div>
        </div>
      </div>
    </div>
  );
};

export default Analytics;
