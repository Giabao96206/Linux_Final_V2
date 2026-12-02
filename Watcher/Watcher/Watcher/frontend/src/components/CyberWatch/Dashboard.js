import ClusterWorkers from '../common/ClusterWorkers';
import { uiText } from '../../i18n';
import React, { Component, Fragment } from 'react';
import WatchRules from './WatchRules';
import CyberWatchStats from './CyberWatchStats';
import MonitoredKeywordsPanel from './MonitoredKeywordsPanel';
import SourcesPanel from './SourcesPanel';
import BannedWordsPanel from './BannedWordsPanel';
import ArchivedAlerts from './ArchivedAlerts';
import PanelGrid from '../common/PanelGrid';
import { LAYOUT_PRESETS } from '../../config/layoutPresets';

const DEFAULT_LAYOUT = [
    { i: 'stats',     x: 0, y: 0,  w: 12, h: 4,  minW: 6, minH: 4 },
    { i: 'monitored', x: 0, y: 4,  w: 6,  h: 18, minW: 4, minH: 18 },
    { i: 'watchrules',x: 6, y: 4,  w: 6,  h: 12, minW: 4, minH: 12 },
    { i: 'sources',   x: 0, y: 19, w: 6,  h: 18, minW: 4, minH: 18 },
    { i: 'banned',    x: 6, y: 15, w: 6,  h: 12, minW: 4, minH: 12 },
    { i: 'archived',  x: 0, y: 26, w: 12, h: 12, minW: 4, minH: 12 },
];

const DEFAULT_ACTIVE = ['stats', 'monitored', 'watchrules', 'sources', 'banned', 'archived'];

class CyberWatchDashboard extends Component {
    buildPanels() {
        return {
            stats: {
                label: uiText("Statistics"),
                icon: 'bar_chart',
                tooltip: uiText("Overview of watch rules, keywords, and alert activity"),
                children: (
                    <div style={{ padding: '12px 16px', height: '100%', overflowY: 'auto' }}>
                        <CyberWatchStats />
                    </div>
                ),
            },
            monitored: {
                label: uiText("Monitored Keywords"),
                icon: 'track_changes',
                tooltip: uiText("Manage keywords tracked across all RSS feed articles"),
                children: (
                    <div style={{ padding: '12px 16px', minHeight: '100%', flexShrink: 0, display: 'flex', flexDirection: 'column' }}>
                        <MonitoredKeywordsPanel />
                    </div>
                ),
            },
            watchrules: {
                label: uiText("Watch Rules"),
                icon: 'visibility',
                tooltip: uiText("Configure rules to match CVEs and ransomware events"),
                children: (
                    <div style={{ padding: '12px 16px', minHeight: '100%', flexShrink: 0, display: 'flex', flexDirection: 'column' }}>
                        <WatchRules />
                    </div>
                ),
            },
            sources: {
                label: uiText("Sources"),
                icon: 'rss_feed',
                tooltip: uiText("Manage RSS feed sources monitored for threats"),
                children: (
                    <div style={{ padding: '12px 16px', minHeight: '100%', flexShrink: 0, display: 'flex', flexDirection: 'column' }}>
                        <SourcesPanel />
                    </div>
                ),
            },
            banned: {
                label: uiText("Banned Words"),
                icon: 'block',
                tooltip: uiText("Words excluded from trending detection"),
                children: (
                    <div style={{ padding: '12px 16px', minHeight: '100%', flexShrink: 0, display: 'flex', flexDirection: 'column' }}>
                        <BannedWordsPanel />
                    </div>
                ),
            },
            archived: {
                label: uiText("Archived Alerts"),
                icon: 'inventory',
                tooltip: uiText("CVE alerts and ransomware victims that have been archived"),
                children: (
                    <div style={{ padding: '12px 16px', minHeight: '100%', flexShrink: 0, display: 'flex', flexDirection: 'column' }}>
                        <ArchivedAlerts />
                    </div>
                ),
            },
        };
    }

    render() {
        return (
            <Fragment>
                <ClusterWorkers />
                <PanelGrid
                    panels={this.buildPanels()}
                    defaultLayout={DEFAULT_LAYOUT}
                    defaultActive={DEFAULT_ACTIVE}
                    storageKey="watcher_cyber_watch_grid"
                    layoutPresets={LAYOUT_PRESETS['watcher_cyber_watch_grid']}
                />
            </Fragment>
        );
    }
}

export default CyberWatchDashboard;

