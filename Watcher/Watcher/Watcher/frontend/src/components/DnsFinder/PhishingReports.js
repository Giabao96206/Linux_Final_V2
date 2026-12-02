import React, { useState, useEffect } from 'react';
import { connect } from 'react-redux';
import axios from 'axios';
import { Button, Modal, Form } from 'react-bootstrap';
import { uiText } from '../../i18n';
import ContinuousStatus from '../common/ContinuousStatus';
const BASE = '/api/dns_finder/phishing-reports/';
const STATUSES = ['pending', 'suspected', 'confirmed', 'resolved', 'false_positive'];
const LABELS = { pending: 'Pending', suspected: 'Suspected', confirmed: 'Confirmed', resolved: 'Resolved', false_positive: 'False Positive' };
function PhishingReports({ auth }) {
    const [page, setPage] = useState(1), [search, setSearch] = useState('');
    const [source, setSource] = useState(''), [status, setStatus] = useState('');
    const [data, setData] = useState({ count: 0, results: [], next: null });
    const [stats, setStats] = useState({ total: 0, sources: [] });
    const [error, setError] = useState(''), [version, setVersion] = useState(0);
    const [show, setShow] = useState(false), [domain, setDomain] = useState(''), [notes, setNotes] = useState('');
    const [saving, setSaving] = useState(false);
    const can = action => auth.user?.is_superuser || auth.user?.permissions?.includes(`dns_finder.${action}_phishingreport`);
    const config = () => ({ headers: { Authorization: `Token ${auth.token}` } });
    useEffect(() => {
        if (!auth.isAuthenticated) return undefined;
        let live = true, busy = false;
        const controller = new AbortController();
        const load = async () => {
            if (busy) return;
            busy = true;
            try {
                const params = new URLSearchParams({ page, page_size: 50, search, source, status });
                const results = await Promise.all([
                    axios.get(`${BASE}?${params}`, { ...config(), signal: controller.signal }),
                    axios.get(`${BASE}statistics/`, { ...config(), signal: controller.signal })
                ]);
                if (live) { setData(results[0].data); setStats(results[1].data); setError(''); }
            } catch (_) { if (live) setError(uiText('Unable to load phishing reports. Check permissions or connection.')); }
            finally { busy = false; }
        };
        load(); const timer = setInterval(load, 5000);
        return () => { live = false; clearInterval(timer); controller.abort(); };
    }, [page, search, source, status, version, auth.token, auth.isAuthenticated]);
    const add = async e => {
        e.preventDefault(); setSaving(true);
        try {
            await axios.post(BASE, { domain_name: domain.trim(), notes }, config());
            setShow(false); setDomain(''); setNotes(''); setPage(1); setVersion(v => v + 1);
        } catch (_) { setError(uiText('Unable to save report. Check the domain, duplicates and permissions.')); }
        finally { setSaving(false); }
    };
    const updateStatus = async (id, next) => {
        try { await axios.patch(`${BASE}${id}/`, { status: next }, config()); setVersion(v => v + 1); }
        catch (_) { setError(uiText('Unable to update report.')); }
    };
    return <>
        <ContinuousStatus />
        <div className="card p-3 mb-3">
            <div className="d-flex justify-content-between align-items-center flex-wrap gap-2">
                <h4 className="mb-0">{uiText('Reported phishing domains')}</h4>
                {can('add') && <Button onClick={() => setShow(true)}>{uiText('Add phishing report')}</Button>}
            </div>
            <p className="text-muted small mt-2">{uiText('Public reports are imported continuously and stored with their source. A report is not an independent confirmation. Domains are shown as text, not opened automatically.')}</p>
            <div className="mb-2"><strong>{uiText('Stored reports')}: {stats.total.toLocaleString()}</strong>
                {stats.sources.map(s => <span className="badge bg-secondary ms-2" key={s.source_name}>{s.source_name}: {s.total.toLocaleString()}</span>)}
            </div>
            <div className="d-flex flex-wrap gap-2 mb-2">
                <input className="form-control" style={{ maxWidth: 300 }} value={search} placeholder={uiText('Search domain')} aria-label={uiText('Search domain')} onChange={e => { setSearch(e.target.value); setPage(1); }} />
                <select className="form-select" style={{ maxWidth: 220 }} value={source} aria-label={uiText('Source')} onChange={e => { setSource(e.target.value); setPage(1); }}>
                    <option value="">{uiText('All sources')}</option>{stats.sources.map(s => <option key={s.source_name} value={s.source_name}>{s.source_name}</option>)}
                </select>
                <select className="form-select" style={{ maxWidth: 220 }} value={status} aria-label={uiText('Status')} onChange={e => { setStatus(e.target.value); setPage(1); }}>
                    <option value="">{uiText('All statuses')}</option>{STATUSES.map(s => <option value={s} key={s}>{uiText(LABELS[s])}</option>)}
                </select>
            </div>
            {error && <div className="alert alert-danger" role="alert">{error}</div>}
            <div className="table-responsive watcher-readable-table" style={{ maxHeight: 'clamp(420px, 65vh, 800px)' }}>
                <table className="table table-striped table-hover"><thead><tr>
                    <th>{uiText('Domain')}</th><th>{uiText('Source')}</th><th>{uiText('Status')}</th><th>{uiText('Last seen')}</th><th>{uiText('Notes')}</th>
                </tr></thead><tbody>
                    {data.results.map(row => <tr key={row.id}>
                        <td style={{ maxWidth: 420, wordBreak: 'break-all' }}><code>{row.domain_name.replace(/\./g, '[.]')}</code>
                            {row.reported_url && <div className="small text-muted text-truncate" style={{ maxWidth: 400 }} title={row.reported_url}>{row.reported_url.replace(/^http/, 'hxxp')}</div>}
                        </td>
                        <td>{row.source_url ? <a href={row.source_url} target="_blank" rel="noopener noreferrer">{row.source_name}</a> : row.source_name}
                            {!row.currently_listed && <div className="small text-muted">{uiText('No longer in latest source snapshot')}</div>}
                        </td>
                        <td>{can('change') ? <select className="form-select form-select-sm" value={row.status} aria-label={`${uiText('Status')} ${row.domain_name}`} onChange={e => updateStatus(row.id, e.target.value)}>
                            {STATUSES.map(s => <option value={s} key={s}>{uiText(LABELS[s])}</option>)}
                        </select> : uiText(LABELS[row.status] || row.status)}</td>
                        <td className="small text-nowrap">{new Date(row.last_seen).toLocaleString()}</td><td className="small">{row.notes}</td>
                    </tr>)}
                    {!data.results.length && <tr><td colSpan={5}>{uiText('No results found')}</td></tr>}
                </tbody></table>
            </div>
            <div className="d-flex align-items-center gap-3 mt-2">
                <Button size="sm" disabled={page <= 1} onClick={() => setPage(p => p - 1)}>{uiText('Previous')}</Button>
                <span>{uiText('Page')} {page} · {data.count.toLocaleString()} {uiText('reports')}</span>
                <Button size="sm" disabled={!data.next} onClick={() => setPage(p => p + 1)}>{uiText('Next')}</Button>
            </div>
        </div>
        <Modal show={show} onHide={() => setShow(false)} centered><Form onSubmit={add}>
            <Modal.Header closeButton><Modal.Title>{uiText('Add phishing report')}</Modal.Title></Modal.Header>
            <Modal.Body>
                <Form.Label>{uiText('Domain')}</Form.Label><Form.Control value={domain} onChange={e => setDomain(e.target.value)} required maxLength={253} />
                <Form.Label className="mt-2">{uiText('Notes')}</Form.Label><Form.Control as="textarea" value={notes} onChange={e => setNotes(e.target.value)} maxLength={300} />
                <p className="small text-muted mt-2">{uiText('Manual reports start as suspected and can be reviewed later.')}</p>
            </Modal.Body><Modal.Footer><Button variant="secondary" onClick={() => setShow(false)}>{uiText('Close')}</Button><Button type="submit" disabled={saving || !domain.trim()}>{uiText('Add')}</Button></Modal.Footer>
        </Form></Modal>
    </>;
}
export default connect(state => ({ auth: state.auth }))(PhishingReports);
