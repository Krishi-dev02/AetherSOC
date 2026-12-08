import { useState, useEffect, useRef } from 'react'
import axios from 'axios'
import {
  Shield, AlertTriangle, Activity, Zap,
  RefreshCw, Brain, Search, Play, Square, Plus, Trash2
} from 'lucide-react'
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip } from 'recharts'

const API = 'http://localhost:8000/api'

const SEVERITY_COLORS = {
  Critical: '#ef4444',
  High: '#f97316',
  Medium: '#eab308',
  Low: '#22c55e',
  Unknown: '#6b7280'
}

function App() {
  const [alerts, setAlerts] = useState([])
  const [stats, setStats] = useState({})
  const [loading, setLoading] = useState(false)
  const [filter, setFilter] = useState('all')
  const [search, setSearch] = useState('')

  // demo mode
  const [demo, setDemo] = useState({ running: false, created: 0 })
  const [demoBusy, setDemoBusy] = useState(false)
  const [confirmClear, setConfirmClear] = useState(false)
  const lastCreated = useRef(0)

  const fetchData = async () => {
    try {
      const [a, s] = await Promise.all([
        axios.get(`${API}/alerts`),
        axios.get(`${API}/stats`)
      ])
      setAlerts(a.data)
      setStats(s.data)
    } catch (e) {
      console.error(e)
    }
  }

  useEffect(() => {
    fetchData()
    const interval = setInterval(fetchData, 12000)
    return () => clearInterval(interval)
  }, [])

  // Check demo status every 3 seconds. While demo mode runs, refresh the alerts as soon as a new one is added.
  useEffect(() => {
    const poll = async () => {
      try {
        const { data } = await axios.get(`${API}/demo/status`)
        setDemo(data)
        if (data.created !== lastCreated.current) {
          lastCreated.current = data.created
          fetchData()
        }
      } catch (e) {
        // backend offline: the main refresh already logs the error
      }
    }
    poll()
    const interval = setInterval(poll, 3000)
    return () => clearInterval(interval)
  }, [])

  const triageAlert = async (id) => {
    setLoading(true)
    try {
      await axios.post(`${API}/alerts/${id}/triage`)
      await fetchData()
    } catch (e) {
      alert('Triage failed. Make sure Ollama is running.')
    }
    setLoading(false)
  }

  const simulate = async () => {
    try {
      await axios.post(`${API}/simulate`)
      fetchData()
    } catch (e) {
      alert('Could not reach the backend. Is it running on port 8000?')
    }
  }

  const demoAction = async (path) => {
    setDemoBusy(true)
    try {
      const { data } = await axios.post(`${API}${path}`)
      if (data && 'running' in data) setDemo(data)
      await fetchData()
    } catch (e) {
      alert('Demo action failed. Is the backend running on port 8000?')
    }
    setDemoBusy(false)
  }

  const triageAll = async () => {
    setLoading(true)
    try {
      const { data } = await axios.post(`${API}/alerts/triage-all?limit=10`)
      await fetchData()
      if (data.failed > 0) alert(`${data.failed} alert(s) could not be triaged. Make sure Ollama is running.`)
    } catch (e) {
      alert('Triage failed. Make sure Ollama is running.')
    }
    setLoading(false)
  }

  const clearAll = async () => {
    if (!confirmClear) {
      setConfirmClear(true)
      setTimeout(() => setConfirmClear(false), 4000)
      return
    }
    setConfirmClear(false)
    await demoAction('/demo/clear?confirm=true')
  }

  const filtered = alerts.filter(a => {
    const matchFilter = filter === 'all' || a.severity === filter || a.status === filter
    const matchSearch = !search ||
      a.signature?.toLowerCase().includes(search.toLowerCase()) ||
      a.source_ip?.includes(search)
    return matchFilter && matchSearch
  })

  const pieData = [
    { name: 'Critical', value: stats.critical || 0 },
    { name: 'High', value: stats.high || 0 },
    { name: 'Medium', value: stats.medium || 0 },
    { name: 'Low', value: stats.low || 0 },
  ].filter(d => d.value > 0)

  return (
    <div className="min-h-screen bg-[#0a0e17] text-gray-100">
      <header className="glass sticky top-0 z-50 border-b border-white/5">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 py-4 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-xl bg-indigo-500/20">
              <Shield className="w-6 h-6 text-indigo-400" />
            </div>
            <div>
              <h1 className="text-xl font-bold">AetherSOC</h1>
              <p className="text-xs text-gray-400">Apple Silicon • Local AI Triage</p>
            </div>
          </div>
          <div className="flex items-center gap-3">
            <button onClick={simulate} className="flex items-center gap-2 px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 transition text-sm font-medium">
              <Zap className="w-4 h-4" /> Simulate Alert
            </button>
            <button onClick={fetchData} aria-label="Refresh" className="p-2 rounded-lg glass hover:bg-white/5 transition">
              <RefreshCw className={`w-5 h-5 ${loading ? 'animate-spin' : ''}`} />
            </button>
          </div>
        </div>
      </header>

      <main className="max-w-7xl mx-auto px-4 sm:px-6 py-8 space-y-8">
        <section className="glass rounded-2xl p-4" aria-label="Demo mode">
          <div className="flex flex-wrap items-center gap-3">
            <h2 className="mr-2 flex items-center gap-2 text-sm font-semibold uppercase tracking-wide text-gray-300">
              Demo mode
              <span className={`inline-block w-2 h-2 rounded-full ${demo.running ? 'bg-emerald-400 animate-pulse' : 'bg-gray-600'}`} />
            </h2>

            {demo.running ? (
              <button
                onClick={() => demoAction('/demo/stop')}
                disabled={demoBusy}
                className="flex items-center gap-2 px-4 py-2 rounded-lg bg-red-600/80 hover:bg-red-500 transition text-sm font-medium disabled:opacity-50"
              >
                <Square className="w-4 h-4" /> Stop demo
              </button>
            ) : (
              <button
                onClick={() => demoAction('/demo/start?interval=4&auto_triage=true')}
                disabled={demoBusy}
                className="flex items-center gap-2 px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 transition text-sm font-medium disabled:opacity-50"
              >
                <Play className="w-4 h-4" /> Start demo
              </button>
            )}

            <button
              onClick={() => demoAction('/demo/burst?count=5')}
              disabled={demoBusy}
              className="flex items-center gap-2 px-4 py-2 rounded-lg glass hover:bg-white/5 transition text-sm font-medium disabled:opacity-50"
            >
              <Plus className="w-4 h-4" /> Add 5 alerts
            </button>
            <button
              onClick={triageAll}
              disabled={loading}
              className="flex items-center gap-2 px-4 py-2 rounded-lg glass hover:bg-white/5 transition text-sm font-medium disabled:opacity-50"
            >
              <Brain className="w-4 h-4" /> {loading ? 'Working...' : 'Triage all new'}
            </button>
            <button
              onClick={clearAll}
              disabled={demoBusy}
              className={`flex items-center gap-2 px-4 py-2 rounded-lg transition text-sm font-medium disabled:opacity-50 ${confirmClear ? 'bg-red-600 hover:bg-red-500' : 'glass hover:bg-white/5'}`}
            >
              <Trash2 className="w-4 h-4" /> {confirmClear ? 'Click again to delete all' : 'Clear all'}
            </button>

            {demo.running && (
              <span className="text-xs text-gray-400">{demo.created} alerts added this run</span>
            )}
          </div>
        </section>

        <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
          {[
            { label: 'Total Alerts', value: stats.total || 0, icon: Activity, color: 'text-blue-400' },
            { label: 'New', value: stats.new || 0, icon: AlertTriangle, color: 'text-yellow-400' },
            { label: 'Critical', value: stats.critical || 0, icon: Shield, color: 'text-red-400' },
            { label: 'High', value: stats.high || 0, icon: AlertTriangle, color: 'text-orange-400' },
            { label: 'Medium', value: stats.medium || 0, icon: Activity, color: 'text-yellow-400' },
            { label: 'Low', value: stats.low || 0, icon: Shield, color: 'text-green-400' },
          ].map((s, i) => (
            <div key={i} className="glass rounded-2xl p-4">
              <s.icon className={`w-5 h-5 ${s.color} mb-2`} />
              <p className="text-2xl font-bold">{s.value}</p>
              <p className="text-xs text-gray-400 mt-1">{s.label}</p>
            </div>
          ))}
        </div>

        <div className="grid lg:grid-cols-3 gap-6">
          <div className="glass rounded-2xl p-6">
            <h2 className="text-lg font-semibold mb-4 flex items-center gap-2">
              <Activity className="w-5 h-5 text-indigo-400" /> Severity Distribution
            </h2>
            {pieData.length > 0 ? (
              <ResponsiveContainer width="100%" height={220}>
                <PieChart>
                  <Pie data={pieData} dataKey="value" nameKey="name" cx="50%" cy="50%" outerRadius={80} label>
                    {pieData.map((entry, index) => (
                      <Cell key={index} fill={SEVERITY_COLORS[entry.name]} />
                    ))}
                  </Pie>
                  <Tooltip />
                </PieChart>
              </ResponsiveContainer>
            ) : (
              <p className="text-gray-500 text-center py-16">No triaged alerts yet</p>
            )}
          </div>

          <div className="lg:col-span-2 glass rounded-2xl p-6">
            <div className="flex flex-col sm:flex-row gap-4 mb-6">
              <div className="relative flex-1">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-gray-400" />
                <input
                  type="text"
                  placeholder="Search signature or IP..."
                  value={search}
                  onChange={e => setSearch(e.target.value)}
                  className="w-full pl-10 pr-4 py-2.5 rounded-xl bg-gray-900 border border-white/10 focus:outline-none focus:border-indigo-500"
                />
              </div>
              <select
                value={filter}
                onChange={e => setFilter(e.target.value)}
                className="px-4 py-2.5 rounded-xl bg-gray-900 border border-white/10"
              >
                <option value="all">All Alerts</option>
                <option value="New">New Only</option>
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
              </select>
            </div>

            <div className="space-y-3 max-h-[480px] overflow-y-auto pr-2">
              {filtered.length === 0 && (
                <p className="text-center text-gray-500 py-12">No alerts match your filters</p>
              )}
              {filtered.map(alert => (
                <div key={alert.id} className="p-4 rounded-xl bg-gray-900/80 border border-white/5">
                  <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2 mb-1 flex-wrap">
                        <span className="px-2 py-0.5 rounded-md text-xs font-medium"
                          style={{ backgroundColor: SEVERITY_COLORS[alert.severity] + '22', color: SEVERITY_COLORS[alert.severity] }}>
                          {alert.severity}
                        </span>
                        <span className="text-xs text-gray-500">{alert.status}</span>
                        {alert.mitre_technique && (
                          <span className="text-xs px-2 py-0.5 rounded bg-indigo-500/20 text-indigo-300">
                            {alert.mitre_technique}
                          </span>
                        )}
                      </div>
                      <p className="font-medium text-sm truncate">{alert.signature}</p>
                      <p className="text-xs text-gray-400 mt-1">
                        {alert.source_ip} → {alert.dest_ip} • {new Date(alert.timestamp).toLocaleString()}
                      </p>
                      {alert.ai_analysis && (
                        <p className="text-sm text-gray-300 mt-2 leading-relaxed">{alert.ai_analysis}</p>
                      )}
                    </div>
                    {alert.status === 'New' && (
                      <button
                        onClick={() => triageAlert(alert.id)}
                        disabled={loading}
                        className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-indigo-600/80 hover:bg-indigo-500 text-sm font-medium disabled:opacity-50"
                      >
                        <Brain className="w-4 h-4" />
                        AI Triage
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </main>
    </div>
  )
}

export default App
