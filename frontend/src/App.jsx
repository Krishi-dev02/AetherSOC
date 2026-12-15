import { useState, useEffect, useRef } from 'react'
import axios from 'axios'
import {
  Shield, AlertTriangle, Activity, Zap,
  RefreshCw, Brain, Search, Play, Square, Plus, Trash2, FileText, Eye, X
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

  // blind review: rate the severity yourself first, then Llama's verdict is revealed
  const [review, setReview] = useState({
    open: false, phase: 'loading', alert: null, choice: null, note: '', result: null,
    error: '', tab: 'review', stats: null, log: []
  })
  const patchReview = (p) => setReview(r => ({ ...r, ...p }))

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

  const loadReviewStats = async () => {
    try {
      const { data } = await axios.get(`${API}/review/stats`)
      patchReview({ stats: data })
    } catch (e) { /* ignore */ }
  }

  const loadReviewLog = async () => {
    try {
      const { data } = await axios.get(`${API}/review/disagreements`)
      patchReview({ log: data })
    } catch (e) { /* ignore */ }
  }

  const loadNextReview = async () => {
    patchReview({ phase: 'loading', choice: null, note: '', result: null, error: '' })
    try {
      const { data } = await axios.get(`${API}/review/next`)
      patchReview({ phase: 'guess', alert: data })
    } catch (e) {
      if (e.response?.status === 404) patchReview({ phase: 'empty' })
      else patchReview({ phase: 'error', error: 'Could not load an alert. Is the backend running?' })
    }
  }

  const openReview = () => {
    patchReview({ open: true, tab: 'review' })
    loadNextReview()
    loadReviewStats()
    loadReviewLog()
  }

  const submitReview = async () => {
    patchReview({ phase: 'submitting', error: '' })
    try {
      const { data } = await axios.post(`${API}/review/${review.alert.id}`, { severity: review.choice, note: review.note })
      patchReview({ phase: 'reveal', result: data })
      loadReviewStats()
      loadReviewLog()
      fetchData()
    } catch (e) {
      patchReview({ phase: 'guess', error: e.response?.data?.detail || 'Could not save your answer.' })
    }
  }

  // exports follow the severity / status filter that is selected
  const exportQuery = () => {
    if (['Critical', 'High', 'Medium', 'Low'].includes(filter)) return `&severity=${filter}`
    if (filter === 'New') return '&status=New'
    return ''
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
            <button
              onClick={openReview}
              className="flex items-center gap-2 px-4 py-2 rounded-lg bg-indigo-600/80 hover:bg-indigo-500 transition text-sm font-medium"
            >
              <Eye className="w-4 h-4" /> Blind review
            </button>

            {demo.running && (
              <span className="text-xs text-gray-400">{demo.created} alerts added this run</span>
            )}
          </div>
        </section>

        <section className="glass rounded-2xl p-4" aria-label="Reports">
          <div className="flex flex-wrap items-center gap-3">
            <h2 className="mr-2 text-sm font-semibold uppercase tracking-wide text-gray-300">Reports</h2>
            {[
              ['Export CSV', `${API}/reports/export?format=csv${exportQuery()}`],
              ['Export JSON', `${API}/reports/export?format=json${exportQuery()}`],
              ['Summary report', `${API}/reports/summary?format=html`],
            ].map(([label, href]) => (
              <a key={label} href={href} target="_blank" rel="noreferrer"
                className="flex items-center gap-2 px-4 py-2 rounded-lg glass hover:bg-white/5 transition text-sm font-medium">
                <FileText className="w-4 h-4" /> {label}
              </a>
            ))}
            <span className="text-xs text-gray-400">Exports follow the filter below ({filter === 'all' ? 'all alerts' : filter}).</span>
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
                    <div className="flex sm:flex-col gap-2">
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
                      <a
                        href={`${API}/reports/incident/${alert.id}?format=html`}
                        target="_blank"
                        rel="noreferrer"
                        className="flex items-center gap-2 px-3 py-1.5 rounded-lg glass hover:bg-white/5 text-sm font-medium"
                      >
                        <FileText className="w-4 h-4" />
                        Report
                      </a>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </main>

      {review.open && (
        <div className="fixed inset-0 z-[60] flex items-center justify-center bg-black/70 backdrop-blur-sm p-4" role="dialog" aria-modal="true" aria-label="Blind review">
          <div className="glass rounded-2xl p-6 w-full max-w-2xl max-h-[90vh] overflow-y-auto" style={{ background: '#0f1420' }}>
            <div className="flex items-start justify-between gap-4 mb-4">
              <div>
                <h2 className="text-lg font-semibold flex items-center gap-2">
                  <Eye className="w-5 h-5 text-indigo-400" /> Blind review
                </h2>
                <p className="text-xs text-gray-400 mt-1">
                  Choose the severity yourself first. Then Llama&apos;s verdict is revealed. Where you disagree is where you learn.
                </p>
              </div>
              <button onClick={() => patchReview({ open: false })} aria-label="Close" className="p-2 rounded-lg glass hover:bg-white/5">
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-2 mb-4 text-sm">
              <button onClick={() => patchReview({ tab: 'review' })}
                className={`px-3 py-1.5 rounded-lg ${review.tab === 'review' ? 'bg-indigo-600' : 'glass'}`}>Review</button>
              <button onClick={() => { patchReview({ tab: 'log' }); loadReviewLog() }}
                className={`px-3 py-1.5 rounded-lg ${review.tab === 'log' ? 'bg-indigo-600' : 'glass'}`}>
                Learning log ({review.log.length})
              </button>
              {review.stats && (
                <span className="ml-auto text-xs text-gray-400">
                  Reviewed {review.stats.reviewed} &middot; Agreement {review.stats.agreement_rate === null ? '-' : `${Math.round(review.stats.agreement_rate * 100)}%`}
                </span>
              )}
            </div>

            {review.tab === 'review' && (
              <div>
                {(review.phase === 'loading' || review.phase === 'submitting') && (
                  <p className="text-gray-400 py-8 text-center">{review.phase === 'loading' ? 'Loading an alert...' : 'Revealing Llama\'s verdict...'}</p>
                )}
                {review.phase === 'empty' && (
                  <p className="text-gray-400 py-8 text-center">No alerts left to review. Close this window and click Start demo or Add 5 alerts.</p>
                )}
                {review.phase === 'error' && (
                  <div className="py-8 text-center">
                    <p className="text-red-300 mb-3">{review.error}</p>
                    <button onClick={loadNextReview} className="px-4 py-2 rounded-lg glass hover:bg-white/5 text-sm">Try again</button>
                  </div>
                )}

                {review.phase === 'guess' && review.alert && (
                  <div>
                    <div className="p-4 rounded-xl bg-gray-900/80 border border-white/5 mb-4">
                      <p className="font-medium">{review.alert.signature}</p>
                      <p className="text-xs text-gray-400 mt-1">
                        {review.alert.source_ip} → {review.alert.dest_ip} • {review.alert.category}
                      </p>
                      {review.alert.raw && (
                        <pre className="mt-3 p-3 rounded-lg bg-black/40 text-xs text-gray-300 whitespace-pre-wrap break-words">{review.alert.raw}</pre>
                      )}
                    </div>
                    <p className="text-sm font-medium mb-2">How severe is this?</p>
                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 mb-4">
                      {['Critical', 'High', 'Medium', 'Low'].map(sev => (
                        <button key={sev} onClick={() => patchReview({ choice: sev })}
                          className={`px-3 py-2 rounded-lg text-sm font-semibold transition ${review.choice === sev ? 'text-gray-900' : 'glass hover:bg-white/5'}`}
                          style={review.choice === sev ? { backgroundColor: SEVERITY_COLORS[sev] } : { color: SEVERITY_COLORS[sev] }}>
                          {sev}
                        </button>
                      ))}
                    </div>
                    <label htmlFor="review-note" className="text-sm font-medium">Why? (optional)</label>
                    <textarea id="review-note" rows={2} maxLength={300} value={review.note}
                      onChange={e => patchReview({ note: e.target.value })}
                      className="w-full mt-1 mb-3 px-3 py-2 rounded-xl bg-gray-900 border border-white/10 focus:outline-none focus:border-indigo-500 text-sm"
                      placeholder="What made you pick it?" />
                    {review.error && <p className="text-red-300 text-sm mb-3">{review.error}</p>}
                    <button onClick={submitReview} disabled={!review.choice}
                      className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-sm font-medium disabled:opacity-50">
                      Lock in my answer and reveal Llama
                    </button>
                  </div>
                )}

                {review.phase === 'reveal' && review.result && (
                  <div>
                    <div className="grid grid-cols-2 gap-3 mb-4">
                      {[['You chose', review.result.your_severity], ['Llama chose', review.result.llama_severity]].map(([label, sev]) => (
                        <div key={label} className="rounded-xl p-4 bg-gray-900 border border-white/10">
                          <p className="text-xs text-gray-400 mb-1">{label}</p>
                          <span className="px-2 py-1 rounded-md text-sm font-semibold"
                            style={{ backgroundColor: SEVERITY_COLORS[sev] + '22', color: SEVERITY_COLORS[sev] }}>{sev}</span>
                        </div>
                      ))}
                    </div>
                    <p className={`text-sm font-medium mb-3 ${review.result.agree ? 'text-green-400' : 'text-amber-400'}`}>
                      {review.result.verdict}{!review.result.agree && ' Look at the raw log again: who is right?'}
                    </p>
                    <div className="flex flex-wrap items-center gap-2 mb-3">
                      {review.result.mitre_technique && (
                        <span className="text-xs px-2 py-0.5 rounded bg-indigo-500/20 text-indigo-300">{review.result.mitre_technique}</span>
                      )}
                      {review.result.confidence !== null && review.result.confidence !== undefined && (
                        <span className="text-xs text-gray-400">Llama confidence {Math.round(review.result.confidence * 100)}%</span>
                      )}
                    </div>
                    {review.result.analysis && <p className="text-sm text-gray-300 leading-relaxed mb-3">{review.result.analysis}</p>}
                    <p className="text-xs text-gray-500 mb-4">Llama&apos;s verdict is not the ground truth. A small local model can be wrong.</p>
                    <button onClick={loadNextReview} className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-sm font-medium">Next alert</button>
                  </div>
                )}
              </div>
            )}

            {review.tab === 'log' && (
              <div className="space-y-3">
                {review.log.length === 0 && <p className="text-gray-400 py-8 text-center">No disagreements yet. Review a few alerts first.</p>}
                {review.log.map(e => (
                  <div key={e.alert_id} className="p-4 rounded-xl bg-gray-900/80 border border-white/5">
                    <p className="font-medium text-sm">{e.signature}</p>
                    <p className="text-xs mt-1">
                      You <span style={{ color: SEVERITY_COLORS[e.analyst_severity] }}>{e.analyst_severity}</span>
                      {' '}&middot; Llama <span style={{ color: SEVERITY_COLORS[e.llama_severity] }}>{e.llama_severity}</span>
                    </p>
                    {e.note && <p className="text-sm text-gray-300 mt-2">Your reason: {e.note}</p>}
                    {e.analysis && <p className="text-sm text-gray-400 mt-1">Llama: {e.analysis}</p>}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  )
}

export default App
