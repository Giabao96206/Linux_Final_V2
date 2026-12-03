const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
(async () => {
    const source = fs.readFileSync(path.join(__dirname, '../Watcher/frontend/src/utils/articleRows.js'), 'utf8');
    const { parseArticleRows } = await import(`data:text/javascript;base64,${Buffer.from(source).toString('base64')}`);
    const url = 'https://example.org/news/apple,microsoft,google?tags=security,news';
    const [row] = parseArticleRows([`${url},2026-12-03 10:20:30`]);
    assert.equal(row.url, url);
    assert.equal(row.domainName, 'example.org');
    assert.equal(row.created_at, new Date('2026-12-03 10:20:30').toISOString());
    const [utc] = parseArticleRows(['https://example.org/news,2026-12-03T03:20:30Z']);
    assert.equal(utc.created_at, '2026-12-03T03:20:30.000Z');
    for (const suffix of ['', 'not-a-date', 'NaN', '2026-13-50']) {
        const [invalid] = parseArticleRows([`https://example.org/article,${suffix}`]);
        assert.equal(invalid.url, 'https://example.org/article');
        assert.equal(invalid.created_at, null);
    }
    assert.equal(parseArticleRows(['https://example.org/article'])[0].created_at, null);
    assert.deepEqual(parseArticleRows([null, {}, 12, 'bad-url,date', 'javascript:alert(1),date']), []);
    assert.deepEqual(parseArticleRows(null), []);
    assert.deepEqual(parseArticleRows({}), []);
    console.log('PASS: comma-containing URLs, legacy/ISO dates, unknown dates and malformed rows never crash parsing.');
})().catch(e => { console.error(e); process.exitCode = 1; });
