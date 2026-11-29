import React, { useState } from 'react';
import { getLanguage, setLanguage } from './index';

export default function LanguageSelector() {
    const [error, setError] = useState(false);
    return (
        <li className="nav-item d-flex flex-column justify-content-center mx-1">
            <label htmlFor="watcher-language" className="visually-hidden">Ngôn ngữ / Language</label>
            <select
                id="watcher-language"
                className="form-select form-select-sm"
                aria-label="Ngôn ngữ / Language"
                defaultValue={getLanguage()}
                onChange={event => setError(setLanguage(event.target.value) === false)}
                style={{ width: 'auto', maxWidth: 145 }}
            >
                <option value="vi">Tiếng Việt</option>
                <option value="en">English</option>
                <option value="vi-en">Việt – Anh</option>
            </select>
            {error && <small role="alert">Cho phép lưu dữ liệu trình duyệt để đổi ngôn ngữ.</small>}
        </li>
    );
}
