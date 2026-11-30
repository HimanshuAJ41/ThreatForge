import React from 'react';
import { FileText, Clock, CheckCircle } from 'lucide-react';

const Audit = () => {
  const logs = [
    { id: 1, timestamp: '2026-08-03 08:00', event: 'Case created in TheHive', status: 'Success', actor: 'System' },
    { id: 2, timestamp: '2026-08-03 08:05', event: 'Playbook "ip-blocker" executed', status: 'Success', actor: 'Shuffle' },
    { id: 3, timestamp: '2026-08-03 08:10', event: 'Host isolation triggered', status: 'Pending', actor: 'Admin' },
  ];

  return (
    <div className="p-6 bg-slate-900 text-white min-h-screen">
      <div className="flex items-center gap-3 mb-6">
        <FileText className="text-slate-400" />
        <h1 className="text-2xl font-bold">Audit Logs</h1>
      </div>

      <div className="bg-slate-800 rounded-lg border border-slate-700 overflow-hidden">
        <table className="w-full text-left text-sm">
          <thead className="bg-slate-700 text-slate-300 uppercase text-xs">
            <tr>
              <th className="p-4">Timestamp</th>
              <th className="p-4">Event</th>
              <th className="p-4">Actor</th>
              <th className="p-4">Status</th>
            </tr>
          </thead>
          <tbody>
            {logs.map(log => (
              <tr key={log.id} className="border-b border-slate-700 hover:bg-slate-700/50 transition-colors">
                <td className="p-4 text-slate-400">{log.timestamp}</td>
                <td className="p-4 font-medium">{log.event}</td>
                <td className="p-4 text-slate-400">{log.actor}</td>
                <td className="p-4">
                  <span className={`px-2 py-1 rounded text-xs font-bold ${log.status === 'Success' ? 'bg-emerald-500/20 text-emerald-400' : 'bg-yellow-500/20 text-yellow-400'}`}>
                    {log.status}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};

export default Audit;
