import vietnamese from './vi.json';

export const LANGUAGE_KEY = 'watcher.ui.language';
export const LANGUAGES = ['vi', 'en', 'vi-en'];

export function getLanguage() {
    try {
        const saved = window.localStorage.getItem(LANGUAGE_KEY);
        return LANGUAGES.includes(saved) ? saved : 'vi';
    } catch {
        return 'vi';
    }
}

// UI labels only: API values, user data and technical identifiers stay untouched.
export function uiText(english, language = getLanguage()) {
    if (typeof english !== 'string' || language === 'en') return english;
    const key = english.trim();
    const translated = Object.prototype.hasOwnProperty.call(vietnamese, key) ? vietnamese[key] : null;
    if (!translated) return english;
    const label = language === 'vi-en' ? `${translated} (${key})` : translated;
    return english.replace(key, () => label);
}

export function formatText(english, values) {
    return uiText(english).replace(/\{(\w+)\}/g, (placeholder, key) =>
        Object.prototype.hasOwnProperty.call(values, key) ? String(values[key]) : placeholder
    );
}

export function setLanguage(language) {
    if (!LANGUAGES.includes(language)) return;
    try {
        window.localStorage.setItem(LANGUAGE_KEY, language);
    } catch {
        // Keep switching available when localStorage is restricted.
        return false;
    }
    // Reload also translates labels defined once in module-level chart/filter configs.
    window.location.reload();
    return true;
}
