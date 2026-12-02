import React from 'react';
import axios from 'axios';
import { uiText, formatText } from '../../i18n';

import ContinuousStatus from '../common/ContinuousStatus';

const BASE = '/api/threats_watcher/monitored-keywords/';
const active = job => job && ['queued', 'running'].includes(job.state);
export const rssScanActive = active;
export function rssScanLabel(job) {
    return uiText(({ queued: 'Queued', running: 'Scanning', completed: 'Scan completed', failed: 'Scan failed' })[job?.state] || 'Scan now');
}

export default class RssScanToolbar extends React.Component {
    state = { jobs: [], error: '', submitting: false, unavailable: false };
    mounted = false;
    signature = '';
    config = () => ({ headers: { Authorization: `Token ${this.props.auth.token}` } });
    componentDidMount() {
        this.mounted = true;
        this.poll();
        this.timer = setInterval(this.poll, 5000);
    }
    componentWillUnmount() {
        this.mounted = false;
        clearInterval(this.timer);
    }
    poll = async () => {
        if (!this.props.auth.isAuthenticated || this.polling) return;
        this.polling = true;
        try {
            const { data } = await axios.get(`${BASE}scan-status/`, this.config());
            if (!this.mounted) return;
            this.setState({ jobs: data, unavailable: false });
            this.props.onJobs?.(data);
            const signature = JSON.stringify(data.filter(j => !active(j)));
            if (signature !== this.signature) {
                this.signature = signature;
                this.props.onCompleted?.();
            }
        } catch (_) {
            if (this.mounted) this.setState({ unavailable: true });
        } finally {
            this.polling = false;
        }
    };
    scan = async keywordId => {
        if (this.state.submitting) return;
        this.setState({ submitting: true, error: '' });
        const endpoint = keywordId != null ? `${BASE}${keywordId}/scan-now/`
            : this.props.endpoint || `${BASE}scan-all/`;
        try {
            await axios.post(endpoint, {}, this.config());
            await this.poll();
        } catch (err) {
            if (this.mounted) this.setState({ error: uiText(err.response?.status === 429
                ? 'RSS scan queue is full. Try again later.'
                : 'Unable to start RSS scan. Check your permissions and server connection.') });
        } finally {
            if (this.mounted) this.setState({ submitting: false });
        }
    };
    render() {
        const { jobs, submitting, error, unavailable } = this.state;
        const globalJob = jobs.find(j => j.keyword_id == null);
        const last = jobs.filter(j => j.state === 'completed' && j.finished_at).sort((a, b) => b.finished_at.localeCompare(a.finished_at))[0];
        return <div className="mb-3">
            <ContinuousStatus compact />
            <p className="text-muted mb-2">{uiText('RSS discovery and collection run back to back continuously. New keywords are queued automatically.')}</p>
            {this.props.canScan && <button className="btn btn-primary btn-sm" disabled={submitting || active(globalJob)} onClick={() => this.scan()}>
                {active(globalJob) ? rssScanLabel(globalJob) : uiText(this.props.label || 'Scan all keywords')}
            </button>}
            {jobs.some(active) && <span className="ms-2" role="status">{uiText('RSS scan in progress')} {(() => { const job = jobs.find(j => j.state === 'running'); return job?.sources_total ? `(${job.sources_checked}/${job.sources_total})` : ''; })()}</span>}
            {last && <div className="small text-muted mt-2">{formatText('Latest scan: {sources} working sources, {failed} failed sources, {articles} new article matches, {added} sources added.', {
                sources: last.sources_ok, failed: last.sources_failed, articles: last.new_articles, added: last.sources_added
            })} <span>{new Date(last.finished_at).toLocaleString()}</span></div>}
            {globalJob?.state === 'failed' && <div className="text-danger mt-2">{uiText('RSS scan failed. Check source status and server logs, then retry.')}</div>}
            {unavailable && <div className="text-warning mt-2">{uiText('RSS scan status is temporarily unavailable.')}</div>}
            {error && <div className="alert alert-danger mt-2" role="alert">{error}</div>}
        </div>;
    }
}
