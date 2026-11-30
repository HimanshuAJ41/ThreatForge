import axios from 'axios'

const API_BASE = import.meta.env.VITE_API_URL || '/api'

const api = axios.create({
  baseURL: API_BASE,
  headers: {
    'Content-Type': 'application/json',
  },
  timeout: 60000,
})

// Request interceptor for auth if needed
api.interceptors.request.use(
  (config) => {
    // Add auth token if available
    const token = localStorage.getItem('auth_token')
    if (token) {
      config.headers.Authorization = `Bearer ${token}`
    }
    return config
  },
  (error) => Promise.reject(error)
)

// Response interceptor for error handling
api.interceptors.response.use(
  (response) => response,
  async (error) => {
    const config = error.config;
    if (error.response?.status === 401) {
      // Handle unauthorized
      localStorage.removeItem('auth_token')
      window.location.href = '/login'
    }
    
    // Basic retry logic removed to ensure UI loads in 10-60ms
    return Promise.reject(error)
  }
)

export const uploadFile = (file) => {
  const formData = new FormData()
  formData.append('file', file)
  return api.post('/upload', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
}

export const startAnalysis = (fileId) => api.post(`/analyze/${fileId}`)
export const getStatus = (taskId) => api.get(`/status/${taskId}`)
export const getReport = (fileId) => api.get(`/report/${fileId}`)
export const listReports = (page = 1, perPage = 20) => api.get('/reports', { params: { page, per_page: perPage } })
export const getReportIOCs = (fileId) => api.get(`/report/${fileId}/iocs`)

export const getGraph = (limit = 1000, fileId = null) => api.get('/graph/iocs', { params: { limit, ...(fileId && { file_id: fileId }) } })
export const queryGraph = (cypher, params = {}) => api.post('/graph/query', { query: cypher, params })
export const getNeighbors = (nodeId) => api.get(`/graph/neighbors/${nodeId}`)

export const getDashboardStats = () => api.get('/dashboard/stats')
export const getRecentScans = (limit = 20) => api.get('/dashboard/recent', { params: { limit } })
export const getTopIOCs = () => api.get('/dashboard/top_iocs')

export const blockIP = (ip, reason) => api.post('/soar/block', { ip, reason })
export const isolateHost = (host, reason) => api.post('/soar/isolate', { host, reason })
export const getSOARActions = () => api.get('/soar/actions')

export const shareToMISP = (iocs, eventInfo, tlp) => api.post('/misp/share', { iocs, event_info: eventInfo, tlp })
export const getMISPFeed = () => api.get('/misp/feed')
export const getMISPEvent = (eventId) => api.get(`/misp/event/${eventId}`)

export default api