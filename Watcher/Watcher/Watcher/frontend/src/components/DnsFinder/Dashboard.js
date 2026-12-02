import ClusterWorkers from '../common/ClusterWorkers';
import { uiText } from '../../i18n';
import React, {Component, Fragment} from 'react';
import { connect } from 'react-redux';
import { getThreatsMonitored, getDnsMonitored, getKeywordMonitored } from "../../actions/DnsFinder";
import ThreatsMonitored from "./ThreatsMonitored";
import DnsMonitored from "./DnsMonitored";
import KeywordMonitored from "./KeywordMonitored";
import TableManager from '../common/TableManager';
import PhishingReports from './PhishingReports';
import DnsFinderStats from "./DnsFinderStats";
import PanelGrid from '../common/PanelGrid';
import { LAYOUT_PRESETS } from '../../config/layoutPresets';

const DEFAULT_LAYOUT = [
    { i: 'stats',    x: 0, y: 0,  w: 12, h: 8,  minW: 6, minH: 3 },
    { i: 'threats',  x: 0, y: 8,  w: 12, h: 14, minW: 6, minH: 14 },
    { i: 'dns',      x: 0, y: 22, w: 6,  h: 12, minW: 3, minH: 12 },
    { i: 'keywords', x: 6, y: 22, w: 6,  h: 12, minW: 3, minH: 12 },
];

const DEFAULT_ACTIVE = ['stats', 'threats', 'dns', 'keywords'];

const SOURCE_OPTIONS = [
    { value: 'dnstwist', label: uiText("Dnstwist Algorithm") },
    { value: 'certstream_keyword', label: uiText("Certificate Transparency Stream") },
    { value: 'subdomain_takeover', label: uiText("Subdomain Takeover Detection") },
];

const STATUS_OPTIONS = [
    { value: 'open', label: uiText("Open (not resolved)") },
    { value: 'pending', label: uiText("Pending") },
    { value: 'suspected', label: uiText("Suspected") },
    { value: 'confirmed', label: uiText("Confirmed") },
    { value: 'resolved', label: uiText("Resolved") },
    { value: 'false_positive', label: uiText("False Positive") },
];

class Dashboard extends Component {
    constructor(props) {
        super(props);
        this.state = {
            globalFilters: {
                search: '',
                source: '',
                corporate_dns: '',
                status: 'open',
                fuzzer: '',
                corporate_keyword: '',
                provider: '',
                cname_target: ''
            },
            filteredThreats: [],
            filteredThreatsSource: null,
            isLoadingInBackground: false,
            allDataLoaded: false,
            scanResultsVersion: 0
        };
        this.loadingTimer = null;
        this.panelGrid = React.createRef();
    }

    componentDidMount() {
        this.loadInitialData();
        this.liveTimer = setInterval(() => this.props.getThreatsMonitored(1, 100).catch(() => {}), 10000);
    }

    componentWillUnmount() {
        clearInterval(this.liveTimer);
        if (this.loadingTimer) {
            clearTimeout(this.loadingTimer);
        }
    }

    loadInitialData = async () => {
        try {
            await this.props.getThreatsMonitored(1, 100);

            await Promise.all([
                this.props.getDnsMonitored(1, 100),
                this.props.getKeywordMonitored(1, 100)
            ]);

            this.loadingTimer = setTimeout(() => {
                this.loadRemainingDataInBackground();
            }, 500);
        } catch (error) {
        }
    };

    loadRemainingDataInBackground = async () => {
        const { threatsMonitoredNext, dnsMonitoredNext, keywordMonitoredNext } = this.props;

        if (!threatsMonitoredNext && !dnsMonitoredNext && !keywordMonitoredNext) {
            return;
        }

        this.setState({ isLoadingInBackground: true });

        try {
            if (threatsMonitoredNext) {
                let currentPage = 2;
                let hasMore = true;
                while (hasMore) {
                    try {
                        const response = await this.props.getThreatsMonitored(currentPage, 100);
                        hasMore = response?.next !== null;
                        currentPage++;
                        if (hasMore) await new Promise(resolve => setTimeout(resolve, 300));
                    } catch (error) {
                        hasMore = false;
                    }
                }
            }

            if (dnsMonitoredNext) {
                let currentPage = 2;
                let hasMore = true;
                while (hasMore) {
                    try {
                        const response = await this.props.getDnsMonitored(currentPage, 100);
                        hasMore = response?.next !== null;
                        currentPage++;
                        if (hasMore) await new Promise(resolve => setTimeout(resolve, 200));
                    } catch (error) {
                        hasMore = false;
                    }
                }
            }

            if (keywordMonitoredNext) {
                let currentPage = 2;
                let hasMore = true;
                while (hasMore) {
                    try {
                        const response = await this.props.getKeywordMonitored(currentPage, 100);
                        hasMore = response?.next !== null;
                        currentPage++;
                        if (hasMore) await new Promise(resolve => setTimeout(resolve, 200));
                    } catch (error) {
                        hasMore = false;
                    }
                }
            }

            this.setState({ allDataLoaded: true, isLoadingInBackground: false });
        } catch (error) {
            this.setState({ isLoadingInBackground: false });
        }
    };

    getFilterConfig = () => {
        const { dnsMonitored, threatsMonitored } = this.props;
        const { globalFilters } = this.state;
        const uniqueDomains = [...new Set((dnsMonitored || []).map(d => d.domain_name).filter(Boolean))].sort();
        const hasDynamicFilter = Boolean(globalFilters.source);
        const searchWidth = hasDynamicFilter ? 2 : 3;

        const base = [
            {
                key: 'search',
                type: 'search',
                label: uiText("Search"),
                placeholder: uiText("Search domains, keywords, providers..."),
                width: searchWidth
            },
            {
                key: 'source',
                type: 'select',
                label: uiText("Source"),
                width: 2,
                options: SOURCE_OPTIONS
            },
            {
                key: 'corporate_dns',
                type: 'select',
                label: uiText("Corporate DNS"),
                width: 2,
                options: uniqueDomains.map(domain => ({ value: domain, label: domain }))
            },
            {
                key: 'status',
                type: 'select',
                label: uiText("Status"),
                width: 2,
                defaultValue: 'open',
                options: STATUS_OPTIONS
            }
        ];

        if (globalFilters.source === 'dnstwist') {
            const uniqueFuzzers = [...new Set(
                (threatsMonitored || [])
                    .filter(t => t.source === 'dnstwist')
                    .map(t => t.technical_details?.fuzzer)
                    .filter(Boolean)
            )].sort();
            base.push({ key: 'fuzzer', type: 'select', label: uiText("Fuzzer"), width: 2, options: uniqueFuzzers.map(f => ({ value: f, label: f })) });
        }

        if (globalFilters.source === 'certstream_keyword') {
            const uniqueKeywords = [...new Set(
                (threatsMonitored || [])
                    .filter(t => t.source === 'certstream_keyword')
                    .map(t => t.corporate_keyword)
                    .filter(Boolean)
            )].sort();
            base.push({ key: 'corporate_keyword', type: 'select', label: uiText("Corporate Keyword"), width: 2, options: uniqueKeywords.map(k => ({ value: k, label: k })) });
        }

        if (globalFilters.source === 'subdomain_takeover') {
            const uniqueProviders = [...new Set(
                (threatsMonitored || [])
                    .filter(t => t.source === 'subdomain_takeover')
                    .map(t => t.technical_details?.provider)
                    .filter(Boolean)
            )].sort();
            base.push({ key: 'provider', type: 'select', label: uiText("Provider"), width: 2, options: uniqueProviders.map(p => ({ value: p, label: p })) });
        }

        return base;
    };

    handleFilterChange = (filters) => {
        this.setState({
            globalFilters: {
                search: filters.search || '',
                source: filters.source || '',
                corporate_dns: filters.corporate_dns || '',
                status: filters.status || '',
                fuzzer: filters.fuzzer || '',
                corporate_keyword: filters.corporate_keyword || '',
                provider: filters.provider || '',
                cname_target: filters.cname_target || ''
            }
        });
    };

    showScanResults = domain => {
        this.panelGrid.current?.showPanel('threats');
        this.setState(previous => ({
            globalFilters: {
                search: '', source: 'dnstwist', corporate_dns: domain.domain_name,
                status: '', fuzzer: '', corporate_keyword: '', provider: '', cname_target: '',
            },
            scanResultsVersion: previous.scanResultsVersion + 1,
        }), () => requestAnimationFrame(() =>
            document.getElementById('dns-scan-results')?.scrollIntoView({ behavior: 'smooth', block: 'start' })
        ));
    };

    onDataFiltered = (filteredData, sourceData) => {
        this.setState({ filteredThreats: filteredData, filteredThreatsSource: sourceData });
    };

    buildPanels() {
        const { globalFilters, filteredThreats, filteredThreatsSource } = this.state;
        const { threatsMonitored } = this.props;
        const filterConfig = this.getFilterConfig().map(filter => ({
            ...filter,
            defaultValue: globalFilters[filter.key] ?? filter.defaultValue ?? '',
        }));
        const hasActiveFilters = Object.values(globalFilters).some(val => val !== '');
        const filteredThreatsIsFresh = filteredThreatsSource === threatsMonitored;
        const dataToPass = (hasActiveFilters && filteredThreatsIsFresh) ? filteredThreats : null;
        const hasDynamicFilter = Boolean(globalFilters.source);

        return {
            stats: {
                label: uiText("Statistics"),
                icon: 'bar_chart',
                tooltip: uiText("Overview of DNS threats across all three detection sources"),
                children: (
                    <div style={{ padding: '12px 16px', height: '100%', overflowY: 'auto' }}>
                        <DnsFinderStats />
                    </div>
                ),
            },
            threats: {
                label: uiText("DNS Threats Monitored"),
                icon: 'link',
                tooltip: uiText("Dnstwist, Certificate Transparency Stream and Subdomain Takeover detections, unified"),
                children: (
                    <div style={{ padding: '12px 16px', minHeight: '100%', flexShrink: 0, display: 'flex', flexDirection: 'column' }}>
                        <TableManager
                            key={this.state.scanResultsVersion}
                            data={threatsMonitored}
                            filterConfig={filterConfig}
                            onFiltersChange={this.handleFilterChange}
                            onDataFiltered={this.onDataFiltered}
                            enableDateFilter={true}
                            dateFields={['created_at']}
                            dateFilterWidth={hasDynamicFilter ? 1 : 2}
                            clearButtonWidth={1}
                            searchFields={['domain_name', 'corporate_dns', 'corporate_keyword']}
                            defaultSort="created_at"
                            moduleKey="dnsFinder"
                        >
                            {({ renderFilterControls, renderFilters, renderSaveModal }) => (
                                <Fragment>
                                    {renderFilterControls()}
                                    {renderFilters()}
                                    {renderSaveModal()}
                                </Fragment>
                            )}
                        </TableManager>
                        <div id="dns-scan-results"><ThreatsMonitored globalFilters={globalFilters} filteredData={dataToPass} /></div>
                    </div>
                ),
            },
            dns: {
                label: uiText("Corporate DNS Assets Monitored"),
                icon: 'dns',
                tooltip: uiText("Corporate domains watched for typosquatting, phishing variants, and subdomain takeover"),
                children: (
                    <div style={{ padding: '12px 16px', minHeight: '100%', flexShrink: 0, display: 'flex', flexDirection: 'column' }}>
                        <DnsMonitored globalFilters={globalFilters} onShowScanResults={this.showScanResults} />
                    </div>
                ),
            },
            keywords: {
                label: uiText("Corporate Keywords Monitored"),
                icon: 'search',
                tooltip: uiText("Keywords used to detect suspicious domain registrations in CertStream"),
                children: (
                    <div style={{ padding: '12px 16px', minHeight: '100%', flexShrink: 0, display: 'flex', flexDirection: 'column' }}>
                        <KeywordMonitored globalFilters={globalFilters} />
                    </div>
                ),
            },
        };
    }

    render() {
        return (
            <Fragment>
                <ClusterWorkers />
                <PhishingReports />
                <PanelGrid
                    ref={this.panelGrid}
                    panels={this.buildPanels()}
                    defaultLayout={DEFAULT_LAYOUT}
                    defaultActive={DEFAULT_ACTIVE}
                    storageKey="watcher_dns_finder_grid_v2"
                    layoutPresets={LAYOUT_PRESETS['watcher_dns_finder_grid_v2']}
                />
            </Fragment>
        );
    }
}

const mapStateToProps = state => ({
    threatsMonitored: state.DnsFinder.threatsMonitored || [],
    threatsMonitoredCount: state.DnsFinder.threatsMonitoredCount || 0,
    threatsMonitoredNext: state.DnsFinder.threatsMonitoredNext || null,
    dnsMonitored: state.DnsFinder.dnsMonitored || [],
    dnsMonitoredNext: state.DnsFinder.dnsMonitoredNext || null,
    keywordMonitored: state.DnsFinder.keywordMonitored || [],
    keywordMonitoredNext: state.DnsFinder.keywordMonitoredNext || null
});

export default connect(mapStateToProps, {getThreatsMonitored, getDnsMonitored, getKeywordMonitored})(Dashboard);
