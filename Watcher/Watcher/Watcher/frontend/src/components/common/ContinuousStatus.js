import React, { useEffect, useState } from 'react';
import { connect } from 'react-redux';
import axios from 'axios';
import { uiText } from '../../i18n';


const PHASES = {
    phishing_feeds: 'Importing phishing feeds', discovering_sources: 'Discovering new RSS sources',
    collecting_articles: 'Collecting RSS articles', cycle_completed: 'Starting next cycle',
    scanning_domain: 'Scanning domain', domain_completed: 'Starting next domain',
    retry_after_error: 'Retrying after source error', waiting_for_domains: 'Waiting for a monitored domain',
};
function ContinuousStatus({ auth, compact = false }) {
    const [data, setData] = useState(null);
    const [error, setError] = useState(false);
    useEffect(() => {
        if (!auth.isAuthenticated) return undefined;
        let live = true, busy = false;
        const controller = new AbortController();
        const load = async () => {
            if (busy) return;
            busy = true;
            try {
                const r = await axios.get('/api/threats_watcher/source/continuous-status/', {
                    headers: { Authorization: `Token ${auth.token}` }, signal: controller.signal
                });
                if (live) { setData(r.data); setError(false); }
            } catch (_) { if (live) setError(true); }
            finally { busy = false; }
        };
        load(); const timer = setInterval(load, 5000);
        return () => { live = false; clearInterval(timer); controller.abort(); };
    }, [auth.isAuthenticated, auth.token]);
    if (!auth.isAuthenticated) return null;
    return <div className={compact ? 'small mb-2' : 'card p-3 mb-3'} aria-live="polite">
        <strong>{uiText('Continuous collection')}</strong>
        {error ? <span className="text-warning ms-2">{uiText('Collector status unavailable')}</span> : data && <>
            <span className={`badge ms-2 ${data.enabled && data.workers?.length ? 'bg-success' : 'bg-secondary'}`}>
                {uiText(data.enabled && data.workers?.length ? 'Running continuously' : 'Not running')}
            </span>
            <div className="text-muted mt-1">{uiText('RSS sources')}: {data.rss_sources} · {uiText('Automatically discovered')}: {data.discovered_sources} · {uiText('Discovery pages')}: {data.discovery_sites}</div>
            {(data.cluster ? [] : data.collectors || []).filter(c => ['rss', 'dns'].includes(c.name)).map(c => <div className="mt-1" key={c.name}>
                <span className="badge bg-primary me-2">{c.name.toUpperCase()}</span>
                {uiText(PHASES[c.phase] || c.phase)} · {uiText('Completed cycles')}: {c.cycles}
                {c.stats?.domain && <span> · {c.stats.domain}</span>}
                {c.heartbeat && <span className="small text-muted ms-2">{new Date(c.heartbeat).toLocaleString()}</span>}
                {c.error && <span className="text-warning ms-2">{c.error}</span>}
            </div>)}
            {!compact && <div className="small text-muted mt-2">{uiText('The next cycle starts immediately after completion. New data depends on the upstream sources.')}</div>}
        </>}
    </div>;
}
export default connect(state => ({ auth: state.auth }))(ContinuousStatus);
