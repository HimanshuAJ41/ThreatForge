import React, { useState } from 'react';
import { Upload, Play, Activity, Shield } from 'lucide-react';

const Sandbox = () => {
  const [file, setFile] = useState(null);
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);

  const handleUpload = async () => {
    setLoading(true);
    const formData = new FormData();
    formData.append('file', file);

    try {
      const response = await fetch('/api/sandbox/detonate', {
        method: 'POST',
        body: formData,
      });
      const data = await response.json();
      setResult(data);
    } catch (err) {
      console.error("Detonation failed", err);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="p-6 bg-slate-900 text-white min-h-screen">
      <div className="flex items-center gap-3 mb-6">
        <Play className="text-emerald-400" />
        <h1 className="text-2xl font-bold">Sandbox Detonation</h1>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        <div className="p-4 bg-slate-800 rounded-lg border border-slate-700">
          <h2 className="text-lg font-semibold mb-4 flex items-center gap-2">
            <Upload size={18} /> Submit Sample
          </h2>
          <input
            type="file"
            onChange={(e) => setFile(e.target.files[0])}
            className="block w-full text-sm text-slate-400 file:mr-4 file:py-2 file:px-4 file:rounded-full file:border-0 file:text-sm file:font-semibold file:bg-emerald-500 file:text-white hover:file:bg-emerald-600"
          />
          <button
            onClick={handleUpload}
            disabled={!file || loading}
            className="mt-4 w-full py-2 bg-emerald-600 hover:bg-emerald-700 rounded-lg font-medium disabled:opacity-50"
          >
            {loading ? "Analyzing..." : "Start Detonation"}
          </button>
        </div>

        <div className="md:col-span-2 p-4 bg-slate-800 rounded-lg border border-slate-700">
          <h2 className="text-lg font-semibold mb-4 flex items-center gap-2">
            <Activity size={18} /> Analysis Results
          </h2>
          {result ? (
            <div className="space-y-4">
              <div className="p-3 bg-slate-900 rounded border border-slate-700">
                <div className="text-sm text-slate-400">Behavioral Score</div>
                <div className="text-2xl font-bold text-emerald-400">{result.score || 0} / 10</div>
              </div>
              <div className="grid grid-cols-2 gap-4">
                <div className="p-3 bg-slate-900 rounded border border-slate-700">
                  <div className="text-sm text-slate-400">Process Tree</div>
                  <pre className="text-xs overflow-auto max-h-40">{JSON.stringify(result.process_tree, null, 2)}</pre>
                </div>
                <div className="p-3 bg-slate-900 rounded border border-slate-700">
                  <div className="text-sm text-slate-400">Network Flows</div>
                  <div className="text-xl font-bold">{result.network?.length || 0} flows</div>
                </div>
              </div>
            </div>
          ) : (
            <div className="h-64 flex items-center justify-center text-slate-500 italic">
              No sample analyzed yet.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

export default Sandbox;
