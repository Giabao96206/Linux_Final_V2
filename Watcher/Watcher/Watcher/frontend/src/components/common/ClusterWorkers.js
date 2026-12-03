import React, { useEffect, useState } from 'react';
import { connect } from 'react-redux';
import axios from 'axios';
import { uiText } from '../../i18n';
function ClusterWorkers({ auth }) {
    const [data, setData] = useState(null);
    const [error, setError] = useState(false);
    useEffect(() => {
        if (!auth.isAuthenticated) return undefined;
        const controller = new AbortController(); let busy = false, live = true;
        const load = async () => {
            if (busy) return; busy = true;
            try {
                const r = await axios.get('/api/cluster-status/', { headers: { Authorization: `Token ${auth.token}` }, signal: controller.signal });
                if (live) { setData(r.data); setError(false); }
            } catch (_) { if (live) setError(true); }
            finally { busy = false; }
        };
        load(); const timer = setInterval(load, 5000);
        return () => { live = false; controller.abort(); clearInterval(timer); };
    }, [auth.isAuthenticated, auth.token]);
    if (!data?.enabled) return null;
    const online = data.workers.filter(w => w.online && w.enabled).length;
    return <div className="card p-3 mb-3">
        <h5>{uiText('Distributed workers')} · {online}/{data.workers.length} {uiText('online')}</h5>
        <div className="small text-muted mb-2">{uiText('Workers keep local queues and automatically sync results to the central server.')}</div>
        {error && <div className="text-warning">{uiText('Worker status temporarily unavailable')}</div>}
        <div className="table-responsive"><table className="table table-sm mb-0"><thead><tr>
            <th>{uiText('Machine')}</th><th>Tailscale IP</th><th>{uiText('Status')}</th><th>{uiText('Task')}</th><th>{uiText('Completed')}</th><th>{uiText('Local queue (last reported)')}</th>
        </tr></thead><tbody>{data.workers.map(w => <tr key={w.name}>
            <td>{w.name} {w.is_local && <span className="badge bg-primary">{uiText('Central + worker')}</span>}<div className="small text-muted">{w.owner}</div>{w.online && w.protocol<2 && <div className="small text-warning">{uiText('Update worker to enable independent hunting')}</div>}</td>
            <td>{w.tailscale_ip}</td><td><span className={`badge ${!w.enabled ? 'bg-secondary' : w.online ? 'bg-success' : 'bg-warning text-dark'}`}>{uiText(!w.enabled ? 'Disabled' : w.online ? 'Online' : 'Not connected')}</span></td>
            <td>{w.online ? w.kind==='phishing_hunt' ? uiText('Hunting suspected impersonation domains') : w.kind || uiText('Waiting for a task') : '—'}</td><td>{w.completed.toLocaleString()}</td><td>{w.local_queue?.pending_results ?? '—'} {uiText('results to sync')}{w.local_queue?.rejected_results > 0 && <div className="small text-warning">{w.local_queue.rejected_results} {uiText('retained for review')}</div>}</td>
        </tr>)}</tbody></table></div>
    </div>;
}
export default connect(state => ({ auth: state.auth }))(ClusterWorkers);
