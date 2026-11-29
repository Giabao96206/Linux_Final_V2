import { uiText, formatText } from '../../i18n';
import React, {Component, Fragment} from 'react';
import {connect} from 'react-redux';
import PropTypes from 'prop-types';
import { getDnsMonitored, deleteDnsMonitored, addDnsMonitored, patchDnsMonitored, getDnsMonitoredDanglingSubdomains } from "../../actions/DnsFinder";
import { Button, Modal, Container, Row, Col, Form } from 'react-bootstrap';
import BulkTextField from "../common/BulkTextField";
import { bulkCreate } from "../../actions/Bulk";
import { DNS_MONITORED_BULK } from '../../actions/DnsFinder';
import TableManager from '../common/TableManager';
import DateWithTooltip from '../common/DateWithTooltip';
import { TimelineModal, LastEventCell, LastEventHeader } from '../Timeline/TimelineModal';
import { startDnsScan, getDnsScanStatuses, refreshDnsScanResults } from '../../actions/DnsFinder';

const ACTIVE_SCAN_STATES = ['queued', 'running'];
const SCAN_ERRORS = {
    scan_permission_denied: 'You do not have permission to scan this domain.',
    scan_queue_full: 'The scan queue is full. Please try again after a scan finishes.',
    scan_timed_out: 'The scan timed out. You can try again.',
    domain_deleted: 'This domain was removed before the scan could run.',
    scan_failed: 'The scan failed. Please try again or check the server logs.',
};

export class DnsMonitored extends Component {
    constructor(props) {
        super(props);
        this.state = {
            showDeleteModal: false,
            showEditModal: false,
            showAddModal: false,
            showTimelineModal: false,
            timelineId: null,
            timelineLabel: '',
            id: 0,
            word: "",
            isLoading: true,
            showDanglingModal: false,
            danglingSubdomains: [],
            danglingLoading: false,
            danglingDomainName: '',
            scans: {},
            startingScans: {},
            scanError: '',
            scanStatusUnavailable: false,
        };
        this.inputRef = React.createRef();
    }

    static propTypes = {
        dnsMonitored: PropTypes.array.isRequired,
        getDnsMonitored: PropTypes.func.isRequired,
        deleteDnsMonitored: PropTypes.func.isRequired,
        addDnsMonitored: PropTypes.func.isRequired,
        bulkCreate: PropTypes.func.isRequired,
        patchDnsMonitored: PropTypes.func.isRequired,
        getDnsMonitoredDanglingSubdomains: PropTypes.func.isRequired,
        startDnsScan: PropTypes.func.isRequired,
        getDnsScanStatuses: PropTypes.func.isRequired,
        refreshDnsScanResults: PropTypes.func.isRequired,
        onShowScanResults: PropTypes.func,
        auth: PropTypes.object.isRequired,
        globalFilters: PropTypes.object,
        filteredData: PropTypes.array
    };

    componentDidMount() {
        this.mounted = true;
        this.props.getDnsMonitored();
        this.refreshScanStates();
        this.scanPollTimer = setInterval(this.refreshScanStates, 3000);
    }

    componentWillUnmount() {
        this.mounted = false;
        clearInterval(this.scanPollTimer);
    }

    refreshScanStates = async () => {
        if (this.scanPollInFlight) return;
        this.scanPollInFlight = true;
        try {
            const jobs = await this.props.getDnsScanStatuses();
            if (!this.mounted) return;
            const finished = jobs.some(job => job.state === 'completed' &&
                ACTIVE_SCAN_STATES.includes(this.state.scans[job.domain_id]?.state));
            this.setState({
                scans: Object.fromEntries(jobs.map(job => [job.domain_id, job])),
                scanStatusUnavailable: false,
            });
            if (finished) this.resultsNeedRefresh = true;
            if (this.resultsNeedRefresh) {
                await this.props.refreshDnsScanResults();
                this.resultsNeedRefresh = false;
            }
        } catch {
            if (this.mounted) this.setState({ scanStatusUnavailable: true });
        } finally {
            this.scanPollInFlight = false;
        }
    };

    scanNow = async domain => {
        this.setState(previous => ({
            startingScans: { ...previous.startingScans, [domain.id]: true },
            scanError: '',
        }));
        try {
            const job = await this.props.startDnsScan(domain.id);
            if (this.mounted) this.setState(previous => ({ scans: { ...previous.scans, [domain.id]: job } }));
        } catch (error) {
            if (this.mounted) this.setState({ scanError: uiText(
                SCAN_ERRORS[error.response?.data?.code] || 'Could not start the scan. Please try again.'
            ) });
        } finally {
            if (this.mounted) this.setState(previous => ({
                startingScans: { ...previous.startingScans, [domain.id]: false },
            }));
        }
    };

    renderScanState = domain => {
        const job = this.state.scans[domain.id];
        if (!job) return null;
        return (
            <div role="status" aria-live="polite" className="small mt-1" style={{ maxWidth: 360 }}>
                {job.state === 'queued' && <span className="text-info">{uiText('Waiting to scan')}</span>}
                {job.state === 'running' && <span className="text-info">{uiText('Scanning DNS variants…')}</span>}
                {job.state === 'failed' && <span className="text-danger">{uiText(SCAN_ERRORS[job.error] || SCAN_ERRORS.scan_failed)}</span>}
                {job.state === 'completed' && <>
                    <span className="text-success">{formatText('Scan complete: {new} new alerts; {total} total.', {
                        new: job.new_alerts, total: job.total_alerts,
                    })}</span>
                    {this.props.onShowScanResults && <button
                        type="button" className="btn btn-link btn-sm p-0 ms-2"
                        onClick={() => this.props.onShowScanResults(domain)}
                    >{uiText('View results')}</button>}
                </>}
            </div>
        );
    };

    componentDidUpdate(prevProps) {
        if (this.props.dnsMonitored !== prevProps.dnsMonitored && this.state.isLoading) {
            this.setState({ isLoading: false });
        }
    }

    customFilters = (filtered, filters) => {
        const { globalFilters = {} } = this.props;

        if (globalFilters.search) {
            const searchTerm = globalFilters.search.toLowerCase();
            filtered = filtered.filter(domain =>
                (domain.domain_name || '').toLowerCase().includes(searchTerm)
            );
        }

        if (globalFilters.domain) {
            filtered = filtered.filter(domain => 
                domain.domain_name === globalFilters.domain
            );
        }

        return filtered;
    };

    displayDeleteModal = (id, word) => {
        this.setState({
            showDeleteModal: true,
            id: id,
            word: word,
        });
    };

    deleteModal = () => {
        const handleClose = () => this.setState({ showDeleteModal: false });

        const onSubmit = e => {
            e.preventDefault();
            this.props.deleteDnsMonitored(this.state.id, this.state.word);
            this.setState({
                word: "",
                id: 0
            });
            handleClose();
        };

        return (
            <Modal show={this.state.showDeleteModal} onHide={handleClose} centered>
                <Modal.Header closeButton>
                    <Modal.Title>{uiText("Action Requested")}</Modal.Title>
                </Modal.Header>
                <Modal.Body>{uiText("Are you sure you want to ")}<b><u>delete</u></b> <b>{this.state.word}</b>{uiText(" domain name, the")}<b>{uiText(" associated alerts")}</b>{uiText(", and ")}<b>{uiText("twisted dns")}</b>?</Modal.Body>
                <Modal.Footer>
                    <form onSubmit={onSubmit}>
                        <Button variant="secondary" className="me-2" onClick={handleClose}>{uiText("Close")}</Button>
                        <Button type="submit" variant="danger">{uiText("Yes, I'm sure")}</Button>
                    </form>
                </Modal.Footer>
            </Modal>
        );
    };

    displayDanglingModal = (domain) => {
        this.setState({ showDanglingModal: true, danglingLoading: true, danglingDomainName: domain.domain_name, danglingSubdomains: [] });
        this.props.getDnsMonitoredDanglingSubdomains(domain.id)
            .then(subdomains => this.setState({ danglingSubdomains: subdomains, danglingLoading: false }))
            .catch(() => this.setState({ danglingLoading: false }));
    };

    danglingModal = () => {
        const handleClose = () => this.setState({ showDanglingModal: false, danglingSubdomains: [] });
        const STATUS_BADGES = {
            pending: { label: uiText("Pending"), className: 'bg-secondary' },
            suspected: { label: uiText("Suspected"), className: 'bg-warning text-dark' },
            confirmed: { label: uiText("Confirmed"), className: 'bg-danger' },
            resolved: { label: uiText("Resolved"), className: 'bg-success' },
            false_positive: { label: uiText("False Positive"), className: 'bg-dark' },
        };

        return (
            <Modal show={this.state.showDanglingModal} onHide={handleClose} centered size="lg">
                <Modal.Header closeButton>
                    <Modal.Title>{uiText("Dangling Subdomains for ")}<b>{this.state.danglingDomainName}</b></Modal.Title>
                </Modal.Header>
                <Modal.Body>
                    {this.state.danglingLoading ? (
                        <div className="d-flex flex-column align-items-center py-4">
                            <div className="spinner-border text-primary mb-2" role="status">
                                <span className="visually-hidden">{uiText("Loading...")}</span>
                            </div>
                        </div>
                    ) : this.state.danglingSubdomains.length === 0 ? (
                        <p className="text-muted text-center py-4 mb-0">{uiText("No subdomains tracked for this asset yet.")}</p>
                    ) : (
                        <table className="table table-striped table-hover mb-0">
                            <thead>
                                <tr>
                                    <th>{uiText("Subdomain")}</th>
                                    <th>{uiText("Provider")}</th>
                                    <th>{uiText("CNAME Target")}</th>
                                    <th>{uiText("Last Checked")}</th>
                                </tr>
                            </thead>
                            <tbody>
                                {this.state.danglingSubdomains.map(sub => {
                                    const badge = STATUS_BADGES[sub.status] || { label: sub.status, className: 'bg-secondary' };
                                    return (
                                        <tr key={sub.id}>
                                            <td>
                                                <div>{sub.domain_name}</div>
                                                <span className={`badge ${badge.className} mt-1`}>{badge.label}</span>
                                            </td>
                                            <td>{sub.provider || '-'}</td>
                                            <td>{sub.cname_target || '-'}</td>
                                            <td>
                                                <DateWithTooltip date={sub.last_checked_at} includeTime={true} type="default" />
                                            </td>
                                        </tr>
                                    );
                                })}
                            </tbody>
                        </table>
                    )}
                </Modal.Body>
                <Modal.Footer>
                    <Button variant="secondary" onClick={handleClose}>{uiText("Close")}</Button>
                </Modal.Footer>
            </Modal>
        );
    };

    displayEditModal = (id, word) => {
        this.setState({
            showEditModal: true,
            id: id,
            word: word,
        });
    };

    editModal = () => {
        const handleClose = () => this.setState({ showEditModal: false });

        const onSubmit = e => {
            e.preventDefault();
            const domain_name = this.inputRef.current.value;
            const dns_monitored = { domain_name };
            this.props.patchDnsMonitored(this.state.id, dns_monitored);
            this.setState({
                word: "",
                id: 0
            });
            handleClose();
        };

        return (
            <Modal show={this.state.showEditModal} onHide={handleClose} centered>
                <Modal.Header closeButton>
                    <Modal.Title>{uiText("Edit Domain Name")}</Modal.Title>
                </Modal.Header>
                <Modal.Body>
                    <Container>
                        <Row>
                            <Col>
                                <Form onSubmit={onSubmit}>
                                    <Form.Group as={Row} className="mb-3 align-items-center">
                                        <Form.Label column sm={4}>{uiText("Domain name")}</Form.Label>
                                        <Col sm={8}>
                                            <Form.Control 
                                                required 
                                                ref={this.inputRef}
                                                type="text"
                                                pattern="^[a-zA-Z0-9]+(-[a-zA-Z0-9]+)*\.[a-zA-Z0-9]+(-[a-zA-Z0-9]+)*(?:\.[a-zA-Z]{2,})*$"
                                                placeholder="example.com"
                                                defaultValue={this.state.word}
                                            />
                                        </Col>
                                    </Form.Group>
                                    
                                    <div className="d-flex justify-content-end gap-2 modal-buttons-group">
                                        <Button variant="secondary" onClick={handleClose}>{uiText("Close")}</Button>
                                        <Button type="submit" variant="warning">{uiText("Update")}</Button>
                                    </div>
                                </Form>
                            </Col>
                        </Row>
                    </Container>
                </Modal.Body>
            </Modal>
        );
    };

    displayAddModal = () => {
        this.setState({
            showAddModal: true
        });
    };

    addModal = () => {
        const handleClose = () => this.setState({ showAddModal: false });

        const onSubmit = e => {
            e.preventDefault();
            const domain_name = this.inputRef.current.value;
            if (this.inputRef.current.isBulk()) {
                const dryRun = this.inputRef.current.consumePreview();
                this.props.bulkCreate({
                    target: DNS_MONITORED_BULK,
                    values: domain_name,
                    dryRun,
                    label: uiText("Add corporate domains")
                });
                if (!dryRun) handleClose();
                return;
            }
            const dns_monitored = { domain_name };
            this.props.addDnsMonitored(dns_monitored);
            this.setState({
                word: ""
            });
            handleClose();
        };

        return (
            <Modal show={this.state.showAddModal} onHide={handleClose} centered>
                <Modal.Header closeButton>
                    <Modal.Title>{uiText("Add New Domain Name")}</Modal.Title>
                </Modal.Header>
                <Modal.Body>
                    <Container>
                        <Row>
                            <Col>
                                <Form onSubmit={onSubmit}>
                                    <Form.Group as={Row} className="mb-3 align-items-center">
                                        <Form.Label column sm={4}>{uiText("Domain name")}</Form.Label>
                                        <Col sm={8}>
                                            <BulkTextField
                                                ref={this.inputRef}
                                                placeholder="example.com"
                                            />
                                        </Col>
                                    </Form.Group>

                                    <div className="d-flex justify-content-end gap-2 modal-buttons-group">
                                        <Button variant="secondary" onClick={handleClose}>{uiText("Close")}</Button>
                                        <Button type="submit" variant="success">{uiText("Add")}</Button>
                                    </div>
                                </Form>
                            </Col>
                        </Row>
                    </Container>
                </Modal.Body>
            </Modal>
        );
    };

    render() {
        const { dnsMonitored, auth, globalFilters } = this.props;
        const { isAuthenticated, user } = auth;
        const canManage = isAuthenticated && !!user && (user.is_superuser || user.is_staff || (Array.isArray(user.permissions) && user.permissions.some(p => p === 'dns_finder.change_dnsmonitored' || p === 'dns_finder.delete_dnsmonitored')));
        const canScan = isAuthenticated && !!user && (user.is_superuser ||
            (Array.isArray(user.permissions) && user.permissions.includes('dns_finder.change_dnsmonitored')));

        const { showTimelineModal, timelineId, timelineLabel } = this.state;

        const renderLoadingState = () => (
            <tr>
                <td colSpan="4" className="text-center py-5">
                    <div className="d-flex flex-column align-items-center">
                        <div className="spinner-border text-primary mb-3" role="status">
                            <span className="visually-hidden">{uiText("Loading...")}</span>
                        </div>
                        <p className="text-muted mb-0">{uiText("Loading data...")}</p>
                    </div>
                </td>
            </tr>
        );

        return (
            <Fragment>
                <div className="row">
                    <div className="col-lg-12">
                        <div className="d-flex justify-content-between align-items-center" style={{marginBottom: 12}}>
                            <div>
                                <h4>{uiText("Corporate DNS Assets Monitored")}</h4>
                                <h6 className="text-muted">{uiText("Dnstwist Algorithm & Subdomain Takeover Detection")}</h6>
                            </div>
                            <div>
                                <button className="btn btn-success" onClick={() => {
                                    this.displayAddModal()
                                }}>
                                    <i className="material-icons me-1 align-middle"
                                       style={{fontSize: 23}}>&#xE147;</i>
                                    <span className="align-middle">{uiText("Add New DNS")}</span>
                                </button>
                            </div>
                        </div>
                    </div>
                </div>

                <p className="text-muted small mb-2">{uiText('Scans run in the background. Results update automatically.')}</p>
                {this.state.scanError && <div className="alert alert-danger py-2" role="alert">{this.state.scanError}</div>}
                {this.state.scanStatusUnavailable && <div className="alert alert-warning py-2" role="alert">{uiText('Cannot retrieve scan status. Retrying…')}</div>}
                <TableManager
                    data={dnsMonitored}
                    filterConfig={[]}
                    customFilters={this.customFilters}
                    searchFields={['domain_name']}
                    dateFields={['created_at']}
                    defaultSort="created_at"
                    globalFilters={globalFilters}
                    moduleKey="dnsFinder_domains"
                    bulkActions={canManage ? {
                        target: DNS_MONITORED_BULK,
                        label: uiText("corporate domains")
                    } : undefined}
                >
                    {({
                        paginatedData,
                        renderItemsInfo,
                        renderPagination,
                        handleSort,
                        renderSortIcons,
                        getTableContainerStyle,
                        theadRef,
                        renderSelectAll,
                        renderSelectRow,
                        renderBulkBar
                    }) => (
                        <Fragment>
                            {renderItemsInfo()}
                            {renderBulkBar()}

                            <div className="row">
                                <div className="col-lg-12">
                                    <div style={{ ...getTableContainerStyle(),  overflowX: 'auto' }}>
                                        <table className="table table-striped table-hover">
                                            <thead ref={theadRef}>
                                                <tr>
                                                    {canManage && <th style={{ width: 32 }}>{renderSelectAll()}</th>}
                                                    <th style={{ cursor: 'pointer' }} onClick={() => handleSort('domain_name')}>{uiText("Domain Name")}{renderSortIcons('domain_name')}
                                                    </th>
                                                    <th style={{ cursor: 'pointer' }} onClick={() => handleSort('created_at')}>{uiText("Created At")}{renderSortIcons('created_at')}
                                                    </th>
                                                    <LastEventHeader />
                                                    <th />
                                                </tr>
                                            </thead>
                                            <tbody>
                                                {this.state.isLoading ? (
                                                    renderLoadingState()
                                                ) : paginatedData.length === 0 ? (
                                                    <tr>
                                                        <td colSpan="5" className="text-center text-muted py-4">{uiText("No results found")}</td>
                                                    </tr>
                                                ) : (
                                                    paginatedData.map(domain => (
                                                        <tr key={domain.id}>
                                                            {canManage && <td>{renderSelectRow(domain)}</td>}
                                                            <td><h5 className="mb-1">{domain.domain_name}</h5>{this.renderScanState(domain)}</td>
                                                            <td>
                                                                <DateWithTooltip 
                                                                    date={domain.created_at} 
                                                                    includeTime={false}
                                                                    type="created"
                                                                />
                                                            </td>
                                                            <LastEventCell event={domain.last_event} />
                                                            <td className="text-end" style={{ whiteSpace: 'nowrap' }}>
                                                                {canScan && <button
                                                                    type="button"
                                                                    className="btn btn-primary btn-sm me-2"
                                                                    aria-label={formatText('Scan {domain} now', { domain: domain.domain_name })}
                                                                    disabled={this.state.startingScans[domain.id] || ACTIVE_SCAN_STATES.includes(this.state.scans[domain.id]?.state)}
                                                                    onClick={() => this.scanNow(domain)}
                                                                >
                                                                    {(this.state.startingScans[domain.id] || ACTIVE_SCAN_STATES.includes(this.state.scans[domain.id]?.state)) &&
                                                                        <span className="spinner-border spinner-border-sm me-1" aria-hidden="true" />}
                                                                    {uiText(ACTIVE_SCAN_STATES.includes(this.state.scans[domain.id]?.state) || this.state.startingScans[domain.id] ? 'Scanning…' : 'Scan now')}
                                                                </button>}
                                                                <button
                                                                    className="btn btn-outline-secondary btn-sm me-2"
                                                                    data-toggle="tooltip"
                                                                    data-placement="top"
                                                                    title={uiText("View Dangling Subdomains")}
                                                                    onClick={() => this.displayDanglingModal(domain)}
                                                                >
                                                                    <i className="material-icons" style={{ fontSize: 17, lineHeight: 1.8, margin: -2.5 }}>link</i>
                                                                </button>
                                                                {canManage && (
                                                                    <>
                                                                        <button
                                                                            className="btn btn-outline-warning btn-sm me-2"
                                                                            data-toggle="tooltip"
                                                                            data-placement="top"
                                                                            title={uiText("Edit")}
                                                                            onClick={() => this.displayEditModal(domain.id, domain.domain_name)}
                                                                        >
                                                                            <i className="material-icons" style={{ fontSize: 17, lineHeight: 1.8, margin: -2.5 }}>edit</i>
                                                                        </button>
                                                                        <button
                                                                            className="btn btn-outline-danger btn-sm me-2"
                                                                            data-toggle="tooltip"
                                                                            data-placement="top"
                                                                            title={uiText("Delete")}
                                                                            onClick={() => this.displayDeleteModal(domain.id, domain.domain_name)}
                                                                        >
                                                                            <i className="material-icons" style={{ fontSize: 17, lineHeight: 1.8, margin: -2.5 }}>delete</i>
                                                                        </button>
                                                                        <button
                                                                            className="btn btn-outline-secondary btn-sm"
                                                                            data-toggle="tooltip"
                                                                            data-placement="top"
                                                                            title={uiText("History")}
                                                                            onClick={() => this.setState({ showTimelineModal: true, timelineId: domain.id, timelineLabel: domain.domain_name })}
                                                                        >
                                                                            <i className="material-icons" style={{ fontSize: 17, lineHeight: 1.8, margin: -2.5 }}>history</i>
                                                                        </button>
                                                                    </>
                                                                )}
                                                            </td>
                                                        </tr>
                                                    ))
                                                )}
                                            </tbody>
                                        </table>
                                    </div>
                                </div>
                            </div>

                            {renderPagination()}
                        </Fragment>
                    )}
                </TableManager>

                {this.deleteModal()}
                {this.editModal()}
                {this.addModal()}
                {this.danglingModal()}
                <TimelineModal
                    show={showTimelineModal}
                    onHide={() => this.setState({ showTimelineModal: false, timelineId: null, timelineLabel: '' })}
                    contentType="dns_finder.dnsmonitored"
                    objectId={timelineId}
                    label={timelineLabel}
                />
            </Fragment>
        );
    }
}

const mapStateToProps = state => ({
    dnsMonitored: state.DnsFinder.dnsMonitored,
    auth: state.auth
});

export default connect(mapStateToProps, {
    bulkCreate,
    getDnsMonitored,
    deleteDnsMonitored,
    addDnsMonitored,
    patchDnsMonitored,
    getDnsMonitoredDanglingSubdomains,
    startDnsScan,
    getDnsScanStatuses,
    refreshDnsScanResults
})(DnsMonitored);
