import React from 'react'
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom'
import { Layout } from './components/Layout'
import { Landing } from './pages/Landing'
import { Dashboard } from './pages/Dashboard'
import { Upload } from './pages/Upload'
import { Report } from './pages/Report'
import { Reports } from './pages/Reports'
import { Graph } from './pages/Graph'
import { MISP } from './pages/MISP'
import Sandbox from './pages/Sandbox'
import Analytics from './pages/Analytics'
import Audit from './pages/Audit'
import Campaigns from './pages/Campaigns'
import { Settings } from './pages/Settings'

function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<Navigate to="/landing" replace />} />
        <Route path="/landing" element={<Landing />} />
        <Route element={<Layout />}>
          <Route path="/dashboard" element={<Dashboard />} />
          <Route path="/upload" element={<Upload />} />
          <Route path="/report/:fileId" element={<Report />} />
          <Route path="/report" element={<Reports />} />
          <Route path="/graph" element={<Graph />} />
          <Route path="/misp" element={<MISP />} />
          <Route path="/sandbox" element={<Sandbox />} />
          <Route path="/analytics" element={<Analytics />} />
          <Route path="/audit" element={<Audit />} />
          <Route path="/campaigns" element={<Campaigns />} />
          <Route path="/settings" element={<Settings />} />
        </Route>
      </Routes>
    </BrowserRouter>
  )
}

export default App