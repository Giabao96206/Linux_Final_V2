// Size constraints come from the page design, never from measured table content.
export function normalizePanelLayout(layout, defaults, minimized = []) {
    const collapsed = new Set(minimized);
    let changed = false;
    const result = layout.map(item => {
        if (collapsed.has(item.i)) return item;
        const base = defaults.find(d => d.i === item.i);
        if (!base) return item;
        const minH = base.minH || 1;
        const h = Math.max(Number.isFinite(item.h) ? item.h : base.h, minH);
        if (h === item.h && minH === item.minH) return item;
        changed = true;
        return { ...item, h, minH };
    });
    return changed ? result : layout;
}
