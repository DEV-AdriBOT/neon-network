import React, { useEffect, useState } from 'react'
import { createRoot } from 'react-dom/client'
import './style.css'

async function api(path, options = {}) {
  const response = await fetch(path, { credentials: 'include', headers: { 'Content-Type': 'application/json', ...options.headers }, ...options })
  if (response.status === 204) return null
  const data = await response.json().catch(() => ({}))
  if (!response.ok) throw new Error(data.detail || 'Request failed')
  return data
}

function Login({ onLogin }) {
  const [error, setError] = useState('')
  async function submit(event) {
    event.preventDefault(); const form = new FormData(event.currentTarget)
    try { onLogin(await api('/v1/auth/login', { method: 'POST', body: JSON.stringify({ username: form.get('username'), password: form.get('password') }) })) } catch (e) { setError(e.message) }
  }
  return <main className="login card"><div className="brand">NEON<span>://</span></div><h1>Enter the network</h1><p className="muted">Manage names, routes and tunnels.</p><form onSubmit={submit}><input name="username" placeholder="Username" required/><input name="password" type="password" placeholder="Password" required/><button>Sign in</button><p className="error">{error}</p></form></main>
}

function ChangePassword({ onDone }) {
  const [error, setError] = useState('')
  async function submit(event) { event.preventDefault(); const form = new FormData(event.currentTarget); try { await api('/v1/auth/change-password', { method: 'POST', body: JSON.stringify({ currentPassword: form.get('current'), newPassword: form.get('next') }) }); onDone() } catch (e) { setError(e.message) } }
  return <main className="login card"><h1>Choose a new password</h1><p className="muted">Temporary credentials can only be used once.</p><form onSubmit={submit}><input name="current" type="password" placeholder="Temporary password" required/><input name="next" type="password" minLength="12" placeholder="New password (12+ characters)" required/><button>Change password</button><p className="error">{error}</p></form></main>
}

function Dashboard({ me, onLogout }) {
  const [domains, setDomains] = useState([]), [suffixes, setSuffixes] = useState([]), [tunnels, setTunnels] = useState([]), [error, setError] = useState(''), [token, setToken] = useState('')
  const refresh = () => Promise.all([api('/v1/domains'), api('/v1/suffixes'), api('/v1/tunnels')]).then(([d, s, t]) => { setDomains(d); setSuffixes(s); setTunnels(t) })
  useEffect(() => { refresh().catch(e => setError(e.message)) }, [])
  async function register(event) { event.preventDefault(); const f = new FormData(event.currentTarget); try { await api('/v1/domains', { method: 'POST', body: JSON.stringify({ hostname: `${f.get('label')}.${f.get('suffix')}` }) }); await refresh() } catch (e) { setError(e.message) } }
  async function remove(id) { if (!confirm('Remove this domain and all records?')) return; await api(`/v1/domains/${id}`, { method: 'DELETE' }); await refresh() }
  async function createTunnel(event) { event.preventDefault(); const f = new FormData(event.currentTarget); try { const result = await api('/v1/tunnels/enrollment', { method: 'POST', body: JSON.stringify({ name: f.get('name') }) }); setToken(result.token) } catch (e) { setError(e.message) } }
  const allowed = suffixes.filter(s => !s.ownerOnly || me.role === 'owner')
  return <div className="shell"><header className="top"><div className="brand">NEON<span>://</span> domains</div><div><span className="pill">{me.role}</span> {me.username} <button className="ghost" onClick={onLogout}>Log out</button></div></header><main className="wrap"><section className="hero"><h1>Your corner of<br/>the Neon Network.</h1><p className="muted">{me.role === 'owner' ? 'Owner access · unlimited names' : `${domains.length} of ${me.domainQuota} names registered`}</p></section>{error && <p className="error">{error}</p>}<div className="grid"><section className="card"><h2>Register a name</h2><form className="row" onSubmit={register}><input name="label" pattern="[a-zA-Z0-9-]+" placeholder="project" required/><select name="suffix">{allowed.map(s => <option key={s.name}>{s.name}</option>)}</select><button>Claim</button></form>{domains.map(d => <div className="item" key={d.id}><a href={`neon://${d.hostname}`}>{d.hostname}</a><button className="ghost" onClick={() => remove(d.id)}>Remove</button></div>)}</section><section className="card"><h2>Neon Tunnel</h2><form className="row" onSubmit={createTunnel}><input name="name" placeholder="my-server" required/><button>Create token</button></form><p className="muted secret">{token || 'Enrollment tokens appear here once.'}</p>{tunnels.map(t => <div className="item" key={t.id}><span>{t.name}</span><span className="pill">{t.connected ? 'online' : 'offline'}</span></div>)}</section><section className="card"><h2>Routing</h2><p className="muted">Create A, AAAA, CNAME or TUNNEL records. Private origins always require Neon Tunnel.</p><code>GET /v1/resolve/name.web</code></section></div></main></div>
}

function App() {
  const [me, setMe] = useState(undefined)
  const load = () => api('/v1/me').then(setMe).catch(() => setMe(null))
  useEffect(() => { load() }, [])
  if (me === undefined) return null
  if (!me) return <Login onLogin={setMe}/>
  if (me.mustChangePassword) return <ChangePassword onDone={load}/>
  return <Dashboard me={me} onLogout={async () => { await api('/v1/auth/logout', { method: 'POST' }); setMe(null) }}/>
}

createRoot(document.getElementById('root')).render(<App/>)
