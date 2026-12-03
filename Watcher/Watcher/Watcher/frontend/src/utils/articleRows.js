// Legacy API rows contain "URL,timestamp". URLs themselves can contain commas.
export function parseArticleRows(rows) {
    if (!Array.isArray(rows)) return [];
    return rows.map((raw, id) => {
        if (typeof raw !== 'string') return null;
        const separator = raw.lastIndexOf(',');
        const url = (separator < 0 ? raw : raw.slice(0, separator)).trim();
        const timestamp = separator < 0 ? '' : raw.slice(separator + 1).trim();
        let parsedUrl;
        try { parsedUrl = new URL(url); } catch (_) { return null; }
        if (!['http:', 'https:'].includes(parsedUrl.protocol)) return null;
        const date = timestamp ? new Date(timestamp) : null;
        return {
            id, url, domainName: parsedUrl.hostname,
            created_at: date && Number.isFinite(date.getTime()) ? date.toISOString() : null,
        };
    }).filter(Boolean);
}
