// Translate only presentation literals. Never rewrite routes, form values or API payloads.
const fs = require('fs');
const path = require('path');
const parser = require('@babel/parser');
const root = path.resolve(__dirname, '../Watcher/frontend/src');
const translations = require('../Watcher/frontend/src/i18n/vi.json');
const attributes = new Set(['title', 'placeholder', 'aria-label', 'label', 'alt', 'sub', 'text']);
const presentationKeys = new Set(['label', 'title', 'help', 'placeholder', 'description', 'tooltip']);
let filesChanged = 0, labelsChanged = 0;
function cleanJSX(value) {
    const lines = value.split(/\r\n|\n|\r/);
    let last = 0;
    lines.forEach((line, i) => { if (/[^ \t]/.test(line)) last = i; });
    return lines.map((line, i) => {
        let text = line.replace(/\t/g, ' ');
        if (i !== 0) text = text.replace(/^ +/, '');
        if (i !== lines.length - 1) text = text.replace(/ +$/, '');
        return text ? text + (i !== last ? ' ' : '') : '';
    }).join('');
}
function translateFile(filename) {
    const source = fs.readFileSync(filename, 'utf8');
    const ast = parser.parse(source, { sourceType: 'module', plugins: ['jsx'] });
    const edits = [];
    function visit(node, ancestors = []) {
        if (!node || typeof node !== 'object') return;
        if (Array.isArray(node)) { node.forEach(child => visit(child, ancestors)); return; }
        const parent = ancestors.at(-1);
        if (node.type === 'CallExpression' && node.callee?.name === 'uiText') return;
        if (node.type === 'JSXText') {
            const text = cleanJSX(node.value);
            if (translations[text.trim()]) edits.push({ start: node.start, end: node.end, text: `{uiText(${JSON.stringify(text)})}` });
        } else if (node.type === 'StringLiteral' && translations[node.value.trim()]) {
            const attr = [...ancestors].reverse().find(p => p.type === 'JSXAttribute');
            const expr = [...ancestors].reverse().find(p => p.type === 'JSXExpressionContainer');
            const allowedAttr = attr && attributes.has(attr.name?.name);
            const property = parent?.type === 'ObjectProperty' && parent.value === node && presentationKeys.has(parent.key.name || parent.key.value);
            // Only simple JSX expressions; calls may use strings as IDs, request keys or arguments.
            const inExpression = expr && (!attr || allowedAttr) && !ancestors.slice(ancestors.indexOf(expr) + 1).some(p => ['CallExpression', 'ObjectProperty', 'ArrayExpression', 'JSXElement', 'BinaryExpression'].includes(p.type));
            if (property || allowedAttr && parent === attr || inExpression) {
                const text = `uiText(${JSON.stringify(node.value)})`;
                edits.push({ start: node.start, end: node.end, text: parent === attr ? `{${text}}` : text });
            }
        }
        for (const [key, child] of Object.entries(node)) {
            if (!['loc', 'comments', 'tokens', 'extra'].includes(key) && child && typeof child === 'object') visit(child, [...ancestors, node]);
        }
    }
    visit(ast);
    if (!edits.length) return;
    let result = source;
    for (const edit of edits.sort((a,b) => b.start - a.start)) result = result.slice(0, edit.start) + edit.text + result.slice(edit.end);
    let modulePath = path.relative(path.dirname(filename), path.join(root, 'i18n')).split(path.sep).join('/');
    if (!modulePath.startsWith('.')) modulePath = './' + modulePath;
    if (!/import \{[^}]*\buiText\b[^}]*\}/.test(source)) result = `import { uiText } from '${modulePath}';\n` + result;
    parser.parse(result, { sourceType: 'module', plugins: ['jsx'] });
    fs.writeFileSync(filename, result);
    filesChanged++; labelsChanged += edits.length;
}
function walk(directory) {
    for (const name of fs.readdirSync(directory)) {
        const filename = path.join(directory, name);
        if (fs.statSync(filename).isDirectory()) walk(filename);
        else if (name.endsWith('.js')) translateFile(filename);
    }
}
walk(path.join(root, 'components'));
console.log(`Localized ${labelsChanged} UI labels in ${filesChanged} components.`);
