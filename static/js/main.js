// Additional JavaScript utilities for Phishing Detection Platform

class PhishingAnalyzer {
    constructor() {
        this.apiBase = '/api';
    }
    
    async quickAnalyze(text) {
        try {
            const response = await fetch(`${this.apiBase}/analyze`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({ email_content: text })
            });
            return await response.json();
        } catch (error) {
            console.error('Quick analyze error:', error);
            throw error;
        }
    }
    
    async batchAnalyze(files) {
        const results = [];
        for (const file of files) {
            const formData = new FormData();
            formData.append('email_file', file);
            
            try {
                const response = await fetch(`${this.apiBase}/analyze`, {
                    method: 'POST',
                    body: formData
                });
                const result = await response.json();
                results.push({ ...result, filename: file.name });
            } catch (error) {
                results.push({ error: error.message, filename: file.name });
            }
        }
        return results;
    }
    
    async getSystemHealth() {
        try {
            const response = await fetch(`${this.apiBase}/health`);
            return await response.json();
        } catch (error) {
            return { status: 'unhealthy', error: error.message };
        }
    }
}

// Utility functions
const utils = {
    formatRiskScore(score) {
        if (score >= 75) return `<span style="color: #e74c3c">${score}% (High)</span>`;
        if (score >= 40) return `<span style="color: #f39c12">${score}% (Medium)</span>`;
        return `<span style="color: #27ae60">${score}% (Low)</span>`;
    },
    
    formatDate(timestamp) {
        return new Date(timestamp).toLocaleString();
    },
    
    truncateText(text, maxLength = 100) {
        if (text.length <= maxLength) return text;
        return text.substring(0, maxLength) + '...';
    },
    
    downloadText(content, filename) {
        const blob = new Blob([content], { type: 'text/plain' });
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        window.URL.revokeObjectURL(url);
    }
};

// Global analyzer instance
window.analyzer = new PhishingAnalyzer();
window.phishingUtils = utils;

// Service Worker for offline functionality (optional)
if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('/sw.js')
        .then(registration => {
            console.log('SW registered: ', registration);
        })
        .catch(registrationError => {
            console.log('SW registration failed: ', registrationError);
        });
}