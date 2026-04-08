/**
 * CyberGuard AI Chatbot Widget
 * Floating chatbot powered by Claude API
 */

(function () {
    'use strict';

    const LANGUAGES = [
        'English', 'Hindi', 'Spanish', 'French', 'Arabic',
        'Portuguese', 'German', 'Chinese', 'Japanese', 'Russian',
        'Urdu', 'Bengali', 'Punjabi', 'Tamil', 'Telugu'
    ];

    let conversationHistory = [];
    let isOpen = false;
    let isStreaming = false;
    let selectedLanguage = 'English';

    // --- Build Widget HTML ---
    function buildWidget() {
        const widget = document.createElement('div');
        widget.id = 'cyberguard-widget';
        widget.innerHTML = `
            <!-- Toggle Button -->
            <button id="chat-toggle-btn" class="chat-toggle-btn" aria-label="Open AI Chat">
                <span class="chat-toggle-icon chat-icon-open">🤖</span>
                <span class="chat-toggle-icon chat-icon-close" style="display:none;">✕</span>
                <span class="chat-badge" id="chat-badge" style="display:none;">1</span>
            </button>

            <!-- Chat Window -->
            <div id="chat-window" class="chat-window" style="display:none;" role="dialog" aria-label="CyberGuard AI Chat">
                <div class="chat-header">
                    <div class="chat-header-info">
                        <div class="chat-avatar">🛡️</div>
                        <div>
                            <div class="chat-title">CyberGuard AI</div>
                            <div class="chat-subtitle">Cybersecurity Assistant</div>
                        </div>
                    </div>
                    <div class="chat-header-controls">
                        <div class="lang-selector-wrap">
                            <select id="chat-lang-select" class="chat-lang-select" aria-label="Select language">
                                ${LANGUAGES.map(l => `<option value="${l}" ${l === 'English' ? 'selected' : ''}>${l}</option>`).join('')}
                            </select>
                        </div>
                        <button class="chat-clear-btn" id="chat-clear-btn" title="Clear chat" aria-label="Clear chat">🗑️</button>
                        <button class="chat-close-btn" id="chat-close-btn" aria-label="Close chat">✕</button>
                    </div>
                </div>

                <div class="chat-messages" id="chat-messages" role="log" aria-live="polite">
                    <!-- Welcome message -->
                    <div class="chat-msg chat-msg-bot">
                        <div class="chat-msg-bubble">
                            <strong>Hello! I'm CyberGuard AI 👋</strong><br>
                            I can help you understand cybersecurity concepts, explain scan results, and answer security questions — in your preferred language!<br><br>
                            What would you like to know?
                        </div>
                    </div>
                </div>

                <div class="chat-typing" id="chat-typing" style="display:none;">
                    <div class="typing-dot"></div>
                    <div class="typing-dot"></div>
                    <div class="typing-dot"></div>
                </div>

                <div class="chat-input-area">
                    <textarea
                        id="chat-input"
                        class="chat-input"
                        placeholder="Ask about cybersecurity..."
                        rows="1"
                        maxlength="2000"
                        aria-label="Type your message"></textarea>
                    <button id="chat-send-btn" class="chat-send-btn" aria-label="Send message" disabled>
                        <span class="send-icon">➤</span>
                    </button>
                </div>
                <div class="chat-footer-note">Powered by Claude AI · Not a substitute for professional advice</div>
            </div>
        `;
        document.body.appendChild(widget);
    }

    // --- DOM References ---
    function getEl(id) { return document.getElementById(id); }

    // --- Toggle Chat Open/Close ---
    function toggleChat() {
        isOpen = !isOpen;
        const win = getEl('chat-window');
        const iconOpen = document.querySelector('.chat-icon-open');
        const iconClose = document.querySelector('.chat-icon-close');
        const badge = getEl('chat-badge');

        if (isOpen) {
            win.style.display = 'flex';
            iconOpen.style.display = 'none';
            iconClose.style.display = 'inline';
            if (badge) badge.style.display = 'none';
            getEl('chat-input').focus();
        } else {
            win.style.display = 'none';
            iconOpen.style.display = 'inline';
            iconClose.style.display = 'none';
        }
    }

    // --- Append Message to Chat ---
    function appendMessage(role, content, streaming = false) {
        const messagesEl = getEl('chat-messages');
        const msgEl = document.createElement('div');
        msgEl.classList.add('chat-msg', role === 'user' ? 'chat-msg-user' : 'chat-msg-bot');

        const bubble = document.createElement('div');
        bubble.classList.add('chat-msg-bubble');
        if (streaming) bubble.id = 'streaming-bubble';
        bubble.innerHTML = escapeHtml(content).replace(/\n/g, '<br>');

        msgEl.appendChild(bubble);
        messagesEl.appendChild(msgEl);
        messagesEl.scrollTop = messagesEl.scrollHeight;
        return bubble;
    }

    // --- Stream AI Response ---
    async function sendMessage() {
        if (isStreaming) return;

        const input = getEl('chat-input');
        const message = input.value.trim();
        if (!message) return;

        input.value = '';
        input.style.height = 'auto';
        getEl('chat-send-btn').disabled = true;

        appendMessage('user', message);
        conversationHistory.push({ role: 'user', content: message });

        isStreaming = true;
        getEl('chat-typing').style.display = 'flex';

        let streamingBubble = null;
        let fullResponse = '';

        try {
            const csrfToken = document.querySelector('meta[name="csrf-token"]')?.getAttribute('content') || '';

            const response = await fetch('/api/chat', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRFToken': csrfToken,
                },
                body: JSON.stringify({
                    message: message,
                    language: selectedLanguage,
                    history: conversationHistory.slice(-20),
                }),
            });

            if (!response.ok) {
                throw new Error('Server error ' + response.status);
            }

            getEl('chat-typing').style.display = 'none';
            streamingBubble = appendMessage('bot', '', true);

            const reader = response.body.getReader();
            const decoder = new TextDecoder();
            let buffer = '';

            while (true) {
                const { value, done } = await reader.read();
                if (done) break;

                buffer += decoder.decode(value, { stream: true });
                const lines = buffer.split('\n');
                buffer = lines.pop(); // keep incomplete line

                for (const line of lines) {
                    if (!line.startsWith('data: ')) continue;
                    const data = line.slice(6).trim();
                    if (data === '[DONE]') break;

                    try {
                        const parsed = JSON.parse(data);
                        if (parsed.error) {
                            streamingBubble.innerHTML = '<span style="color:var(--color-danger)">⚠️ ' + escapeHtml(parsed.error) + '</span>';
                            fullResponse = '';
                            break;
                        }
                        if (parsed.text) {
                            fullResponse += parsed.text;
                            streamingBubble.innerHTML = formatResponse(fullResponse);
                            getEl('chat-messages').scrollTop = getEl('chat-messages').scrollHeight;
                        }
                    } catch (_) {}
                }
            }

            if (fullResponse) {
                conversationHistory.push({ role: 'assistant', content: fullResponse });
            }

        } catch (err) {
            getEl('chat-typing').style.display = 'none';
            if (streamingBubble) {
                streamingBubble.innerHTML = '<span style="color:var(--color-danger)">⚠️ Connection error. Please try again.</span>';
            } else {
                appendMessage('bot', '⚠️ Connection error. Please try again.');
            }
        } finally {
            isStreaming = false;
            getEl('chat-send-btn').disabled = input.value.trim().length === 0;
        }
    }

    // --- Format response text (basic markdown-like) ---
    function formatResponse(text) {
        return escapeHtml(text)
            .replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>')
            .replace(/\*(.*?)\*/g, '<em>$1</em>')
            .replace(/`(.*?)`/g, '<code style="background:var(--bg-tertiary);padding:2px 5px;border-radius:3px;font-size:0.85em;">$1</code>')
            .replace(/\n/g, '<br>');
    }

    // --- Escape HTML ---
    function escapeHtml(str) {
        const d = document.createElement('div');
        d.textContent = str;
        return d.innerHTML;
    }

    // --- Clear Chat ---
    function clearChat() {
        conversationHistory = [];
        const messagesEl = getEl('chat-messages');
        messagesEl.innerHTML = `
            <div class="chat-msg chat-msg-bot">
                <div class="chat-msg-bubble">
                    Chat cleared. How can I help you with cybersecurity today?
                </div>
            </div>
        `;
    }

    // --- Auto-resize textarea ---
    function autoResize(textarea) {
        textarea.style.height = 'auto';
        textarea.style.height = Math.min(textarea.scrollHeight, 120) + 'px';
    }

    // --- Initialize ---
    function init() {
        buildWidget();

        // Events
        getEl('chat-toggle-btn').addEventListener('click', toggleChat);
        getEl('chat-close-btn').addEventListener('click', toggleChat);
        getEl('chat-clear-btn').addEventListener('click', clearChat);

        getEl('chat-send-btn').addEventListener('click', sendMessage);

        getEl('chat-lang-select').addEventListener('change', function () {
            selectedLanguage = this.value;
        });

        const input = getEl('chat-input');
        input.addEventListener('input', function () {
            autoResize(this);
            getEl('chat-send-btn').disabled = this.value.trim().length === 0 || isStreaming;
        });

        input.addEventListener('keydown', function (e) {
            if (e.key === 'Enter' && !e.shiftKey) {
                e.preventDefault();
                if (!isStreaming && this.value.trim()) sendMessage();
            }
        });
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
