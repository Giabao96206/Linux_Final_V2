import { uiText } from '../../i18n';
import React, { Component, Fragment } from 'react';
import { connect } from 'react-redux';
import PropTypes from 'prop-types';
import {
    getWatchRules,
    addWatchRule,
    deleteWatchRule,
    patchWatchRule,
} from '../../actions/CyberWatch';
import { Button, Modal, Form, Badge } from 'react-bootstrap';
import TableManager from '../common/TableManager';
import DateWithTooltip from '../common/DateWithTooltip';
import { TimelineModal, LastEventCell, LastEventHeader } from '../Timeline/TimelineModal';


const SCOPE_LABELS = { cve: 'CVE', ransomware: 'Ransomware', both: 'Both' };
const SCOPE_BADGE  = { cve: 'bg-info text-dark', ransomware: 'bg-danger', both: 'bg-primary' };

const EMPTY_FORM = { name: '', keywords: '', exceptions: '', scope: 'both', is_active: true };

const RULES_FILTER_CONFIG = [
    { key: 'search',    type: 'search', label: uiText("Search"),    placeholder: 'Search by rule name...', width: 3 },
    { key: 'scope',     type: 'select', label: uiText("Scope"),     width: 2,
      options: [{ value: 'cve', label: 'CVE' }, { value: 'ransomware', label: uiText("Ransomware") }, { value: 'both', label: uiText("Both") }] },
    { key: 'is_active', type: 'select', label: uiText("Active"),    width: 2,
      options: [{ value: 'true', label: uiText("Active") }, { value: 'false', label: uiText("Inactive") }] },
];


class WatchRules extends Component {
    constructor(props) {
        super(props);
        this.state = {
            showHelp:          false,
            showAddModal:      false,
            showEditModal:     false,
            showDeleteModal:   false,
            editId:            null,
            deleteId:          null,
            deleteName:        '',
            form:              { ...EMPTY_FORM },
            showTimelineModal: false,
            timelineId:        null,
            timelineLabel:     '',
        };
    }

    static propTypes = {
        watchRules:      PropTypes.array.isRequired,
        getWatchRules:   PropTypes.func.isRequired,
        addWatchRule:    PropTypes.func.isRequired,
        deleteWatchRule: PropTypes.func.isRequired,
        patchWatchRule:  PropTypes.func.isRequired,
        auth:            PropTypes.object.isRequired,
    };

    componentDidMount() {
        this.props.getWatchRules();
    }


    parseKeywords = str => str.split(',').map(s => s.trim()).filter(Boolean);

    handleFormChange = (key, value) =>
        this.setState(prev => ({ form: { ...prev.form, [key]: value } }));

    openAddModal = () =>
        this.setState({ showAddModal: true, form: { ...EMPTY_FORM } });

    openEditModal = rule =>
        this.setState({
            showEditModal: true,
            editId: rule.id,
            form: {
                name:       rule.name,
                keywords:   (rule.keywords   || []).join(', '),
                exceptions: (rule.exceptions || []).join(', '),
                scope:      rule.scope,
                is_active:  rule.is_active,
            },
        });

    openDeleteModal = (id, name) =>
        this.setState({ showDeleteModal: true, deleteId: id, deleteName: name });

    submitAdd = e => {
        e.preventDefault();
        const { form } = this.state;
        this.props.addWatchRule({
            name:       form.name.trim(),
            keywords:   this.parseKeywords(form.keywords),
            exceptions: this.parseKeywords(form.exceptions),
            scope:      form.scope,
            is_active:  form.is_active,
        });
        this.setState({ showAddModal: false, form: { ...EMPTY_FORM } });
    };

    submitEdit = e => {
        e.preventDefault();
        const { form, editId } = this.state;
        this.props.patchWatchRule(editId, {
            name:       form.name.trim(),
            keywords:   this.parseKeywords(form.keywords),
            exceptions: this.parseKeywords(form.exceptions),
            scope:      form.scope,
            is_active:  form.is_active,
        });
        this.setState({ showEditModal: false, editId: null });
    };

    submitDelete = e => {
        e.preventDefault();
        this.props.deleteWatchRule(this.state.deleteId);
        this.setState({ showDeleteModal: false, deleteId: null });
    };


    rulesCustomFilters = (filtered, filters) => {
        if (filters.scope)     filtered = filtered.filter(r => r.scope === filters.scope);
        if (filters.is_active === 'true')  filtered = filtered.filter(r => r.is_active);
        if (filters.is_active === 'false') filtered = filtered.filter(r => !r.is_active);
        return filtered;
    };




    renderForm = () => {
        const { form } = this.state;
        return (
            <Fragment>
                <Form.Group className="mb-3">
                    <Form.Label><strong>{uiText("Rule name")}</strong></Form.Label>
                    <Form.Control
                        type="text"
                        required
                        placeholder="Watch, CVE watch…"
                        value={form.name}
                        onChange={e => this.handleFormChange('name', e.target.value)}
                    />
                </Form.Group>
                <Form.Group className="mb-3">
                    <Form.Label>
                        <strong>{uiText("Keywords")}</strong>{' '}
                        <span className="text-muted">{uiText("(comma-separated, case-insensitive)")}</span>
                    </Form.Label>
                    <Form.Control
                        as="textarea"
                        rows={2}
                        required
                        placeholder="company, company.com..."
                        value={form.keywords}
                        onChange={e => this.handleFormChange('keywords', e.target.value)}
                    />
                    <Form.Text className="text-muted">{uiText("A hit is recorded when ANY keyword appears in the matched fields.")}</Form.Text>
                </Form.Group>
                <Form.Group className="mb-3">
                    <Form.Label>
                        <strong>{uiText("Exceptions")}</strong>{' '}
                        <span className="text-muted">{uiText("(comma-separated)")}</span>
                    </Form.Label>
                    <Form.Control
                        as="textarea"
                        rows={1}
                        placeholder="protected, confidential..."
                        value={form.exceptions}
                        onChange={e => this.handleFormChange('exceptions', e.target.value)}
                    />
                    <Form.Text className="text-muted">{uiText("If any exception string is found in the field, the match is cancelled.")}</Form.Text>
                </Form.Group>
                <Form.Group className="mb-3">
                    <Form.Label><strong>{uiText("Scope")}</strong></Form.Label>
                    <Form.Select
                        value={form.scope}
                        onChange={e => this.handleFormChange('scope', e.target.value)}
                    >
                        <option value="both">{uiText("Both (CVE + Ransomware)")}</option>
                        <option value="cve">{uiText("CVE only")}</option>
                        <option value="ransomware">{uiText("Ransomware only")}</option>
                    </Form.Select>
                </Form.Group>
                <Form.Check
                    type="switch"
                    id="is-active-switch"
                    label={uiText("Active")}
                    checked={form.is_active}
                    onChange={e => this.handleFormChange('is_active', e.target.checked)}
                />
            </Fragment>
        );
    };


    renderSubModals = () => {
        const { showAddModal, showEditModal, showDeleteModal } = this.state;
        return (
            <Fragment>
                <Modal show={showAddModal} onHide={() => this.setState({ showAddModal: false })} size="lg" centered>
                    <Modal.Header closeButton><Modal.Title>{uiText("Add Watch Rule")}</Modal.Title></Modal.Header>
                    <Modal.Body>
                        <form id="add-wr-form" onSubmit={this.submitAdd}>{this.renderForm()}</form>
                    </Modal.Body>
                    <Modal.Footer>
                        <Button variant="secondary" className="me-2" onClick={() => this.setState({ showAddModal: false })}>{uiText("Close")}</Button>
                        <Button variant="success" type="submit" form="add-wr-form">{uiText("Add")}</Button>
                    </Modal.Footer>
                </Modal>

                <Modal show={showEditModal} onHide={() => this.setState({ showEditModal: false })} size="lg" centered>
                    <Modal.Header closeButton><Modal.Title>{uiText("Edit Watch Rule")}</Modal.Title></Modal.Header>
                    <Modal.Body>
                        <form id="edit-wr-form" onSubmit={this.submitEdit}>{this.renderForm()}</form>
                    </Modal.Body>
                    <Modal.Footer>
                        <Button variant="secondary" className="me-2" onClick={() => this.setState({ showEditModal: false })}>{uiText("Close")}</Button>
                        <Button variant="warning" type="submit" form="edit-wr-form">{uiText("Update")}</Button>
                    </Modal.Footer>
                </Modal>

                <Modal show={showDeleteModal} onHide={() => this.setState({ showDeleteModal: false })} centered>
                    <Modal.Header closeButton><Modal.Title>{uiText("Confirm Deletion")}</Modal.Title></Modal.Header>
                    <Modal.Body>{uiText("Delete watch rule ")}<b>{this.state.deleteName}</b>{uiText("? All associated hits will also be removed.")}</Modal.Body>
                    <Modal.Footer>
                        <Button variant="secondary" className="me-2" onClick={() => this.setState({ showDeleteModal: false })}>{uiText("Close")}</Button>
                        <form onSubmit={this.submitDelete} style={{ display: 'inline' }}>
                            <Button type="submit" variant="danger">{uiText("Yes, I'm sure")}</Button>
                        </form>
                    </Modal.Footer>
                </Modal>
            </Fragment>
        );
    };


    render() {
        const { watchRules } = this.props;
        const { showHelp, showTimelineModal, timelineId, timelineLabel } = this.state;
        const { isAuthenticated, user } = this.props.auth;
        const canAdd = isAuthenticated && !!user && (
            user.is_superuser || user.is_staff ||
            (Array.isArray(user.permissions) && user.permissions.includes('cyber_watch.add_watchrule'))
        );
        const canManage = isAuthenticated && !!user && (
            user.is_superuser || user.is_staff ||
            (Array.isArray(user.permissions) && user.permissions.some(p =>
                p === 'cyber_watch.change_watchrule' || p === 'cyber_watch.delete_watchrule'
            ))
        );

        return (
            <Fragment>
                {/* Section header */}
                <div className="d-flex justify-content-between align-items-center mb-3">
                    <h4>{uiText("Watch Rules")}</h4>
                    {canAdd && (
                        <button className="btn btn-success" onClick={this.openAddModal}>
                            <i className="material-icons me-1" style={{ verticalAlign: 'middle', fontSize: '18px' }}>add_circle</i>{uiText("Add Rule")}</button>
                    )}
                </div>

                {/* Help toggle */}
                <div className="mb-3">
                    <div
                        className="d-flex align-items-center"
                        onClick={() => this.setState(prev => ({ showHelp: !prev.showHelp }))}
                        style={{ cursor: 'pointer' }}
                    >
                        <i className="material-icons text-primary me-2">
                            {showHelp ? 'expand_less' : 'expand_more'}
                        </i>
                        <span className="text-muted">{uiText("Need help with Watch Rules?")}</span>
                    </div>
                    {showHelp && (
                        <div className="mt-3 ps-4 border-start border-primary">
                            <ul className="mb-0 ps-3 text-muted">
                                <li>{uiText("Watch Rules let you define keywords checked automatically against new CVEs and ransomware victims")}</li>
                                <li><strong>{uiText("Keywords")}</strong> - any match (case-insensitive) triggers a hit</li>
                                <li><strong>{uiText("Exceptions")}</strong> - if any exception string is found, the match is cancelled</li>
                                <li><strong>{uiText("Scope")}</strong> - choose CVE, Ransomware, or Both</li>
                                <li><strong>{uiText("Tip:")}</strong> View hits in Threats Watcher panels (Victims &amp; CVE Vulnerabilities)</li>
                            </ul>
                        </div>
                    )}
                </div>

                {/* Watch Rules table */}
                    <TableManager
                        data={watchRules}
                        filterConfig={RULES_FILTER_CONFIG}
                        searchFields={['name']}
                        defaultSort="name"
                        customFilters={this.rulesCustomFilters}
                        moduleKey="cyberWatch_watchRules"
                    >
                        {({ paginatedData, handleSort, renderSortIcons, renderFilters, renderPagination,
                            renderItemsInfo, renderFilterControls, renderSaveModal, getTableContainerStyle, theadRef }) => (
                            <Fragment>
                                {renderFilterControls()}
                                {renderFilters()}
                                {renderItemsInfo()}
                                <div className="row"><div className="col-lg-12">
                                    <div style={{ ...getTableContainerStyle(), overflowX: 'auto' }}>
                                        <table className="table table-striped table-hover mb-0" style={{ fontSize: '0.95rem' }}>
                                            <thead ref={theadRef}>
                                                <tr>
                                                    <th role="button" onClick={() => handleSort('name')}>{uiText("Name ")}{renderSortIcons('name')}</th>
                                                    <th>{uiText("Keywords")}</th>
                                                    <th className="text-center" role="button" onClick={() => handleSort('scope')}>{uiText("Scope ")}{renderSortIcons('scope')}</th>
                                                    <th className="text-center" role="button" onClick={() => handleSort('hits_count')}>{uiText("Hits ")}{renderSortIcons('hits_count')}</th>
                                                    <th className="text-end" role="button" onClick={() => handleSort('is_active')}>{uiText("Active ")}{renderSortIcons('is_active')}</th>
                                                    <LastEventHeader />
                                                    {canManage && <th className="text-end">{uiText("Actions")}</th>}
                                                </tr>
                                            </thead>
                                            <tbody>
                                                {paginatedData.length === 0 ? (
                                                    <tr>
                                                        <td colSpan={canManage ? 7 : 6} className="text-center text-muted py-4">{uiText("No results found")}</td>
                                                    </tr>
                                                ) : (
                                                    paginatedData.map(rule => (
                                                        <tr key={rule.id}>
                                                            <td className="align-middle fw-semibold">{rule.name}</td>
                                                            <td className="align-middle">
                                                                {(rule.keywords || []).map((kw, i) => (
                                                                    <Badge key={i} bg="secondary" className="me-1 mb-1">{kw}</Badge>
                                                                ))}
                                                            </td>
                                                            <td className="text-center align-middle">
                                                                <span className={`badge ${SCOPE_BADGE[rule.scope] || 'bg-secondary'}`}>
                                                                    {SCOPE_LABELS[rule.scope] || rule.scope}
                                                                </span>
                                                            </td>
                                                            <td className="text-center align-middle">
                                                                <span className="badge bg-secondary">{rule.hits_count || 0}</span>
                                                            </td>
                                                            <td className="text-center align-middle">
                                                                {rule.is_active
                                                                    ? <span className="badge bg-success">{uiText("Yes")}</span>
                                                                    : <span className="badge bg-secondary">{uiText("No")}</span>}
                                                            </td>
                                                            <LastEventCell event={rule.last_event} />
                                                            {canManage && (
                                                                <td className="text-end align-middle" style={{ whiteSpace: 'nowrap' }}>
                                                                    <button className="btn btn-outline-warning btn-sm me-2"
                                                                        title={uiText("Edit")}
                                                                        onClick={() => this.openEditModal(rule)}>
                                                                        <i className="material-icons" style={{ fontSize: 17 }}>edit</i>
                                                                    </button>
                                                                    <button className="btn btn-outline-danger btn-sm me-2"
                                                                        title={uiText("Delete")}
                                                                        onClick={() => this.openDeleteModal(rule.id, rule.name)}>
                                                                        <i className="material-icons" style={{ fontSize: 17 }}>delete</i>
                                                                    </button>
                                                                    <button className="btn btn-outline-secondary btn-sm"
                                                                        title={uiText("History")}
                                                                        onClick={() => this.setState({ showTimelineModal: true, timelineId: rule.id, timelineLabel: rule.name })}>
                                                                        <i className="material-icons" style={{ fontSize: 17 }}>history</i>
                                                                    </button>
                                                                </td>
                                                            )}
                                                        </tr>
                                                    ))
                                                )}
                                            </tbody>
                                        </table>
                                    </div>
                                </div></div>
                                {renderPagination()}
                                {renderSaveModal()}
                            </Fragment>
                        )}
                    </TableManager>

                {this.renderSubModals()}
                <TimelineModal
                    show={showTimelineModal}
                    onHide={() => this.setState({ showTimelineModal: false, timelineId: null, timelineLabel: '' })}
                    contentType="cyber_watch.watchrule"
                    objectId={timelineId}
                    label={timelineLabel}
                />
            </Fragment>
        );
    }
}

const mapStateToProps = state => ({
    watchRules: state.CyberWatch.watchRules,
    auth:       state.auth,
});

export default connect(mapStateToProps, {
    getWatchRules,
    addWatchRule,
    deleteWatchRule,
    patchWatchRule,
})(WatchRules);
