"""
Chatbot routes for ScanSphareG
AI-powered cybersecurity assistant using Claude API
"""
import os
import json

from flask import Blueprint, request, Response, stream_with_context, render_template

chatbot_bp = Blueprint('chatbot', __name__)

SYSTEM_PROMPT = """You are CyberGuard AI, a friendly and expert cybersecurity assistant for ScanSphareG — a threat intelligence platform.

Your role is to:
1. Help users understand cybersecurity concepts: malware, phishing, ransomware, file hashes (MD5/SHA1/SHA256), IP reputation, domain threats, risk scores, etc.
2. Explain scan results from VirusTotal in simple, clear terms
3. Guide users on how to stay safe online and respond to threats
4. Explain what threat indicators mean and how to act on them
5. Answer general cybersecurity questions in an educational way

Always:
- Be clear, friendly, and educational
- Use simple language; define technical terms when you use them
- Give practical, actionable advice
- Respond in the language specified by the user

Never:
- Provide instructions for creating malware or conducting attacks
- Share exploit code or attack methodologies
- Help bypass security systems or evade detection
"""


@chatbot_bp.route('/help')
def help_page():
    """Cybersecurity experts contact page"""
    return render_template('help.html')


@chatbot_bp.route('/api/chat', methods=['POST'])
def chat():
    """Streaming chatbot endpoint using Claude API"""
    data = request.get_json(silent=True)
    if not data:
        return {'error': 'Invalid JSON'}, 400

    message = (data.get('message') or '').strip()
    language = (data.get('language') or 'English').strip()
    history = data.get('history') or []

    if not message:
        return {'error': 'Message is required'}, 400

    if len(message) > 2000:
        return {'error': 'Message too long (max 2000 chars)'}, 400

    api_key = os.environ.get('ANTHROPIC_API_KEY')
    if not api_key:
        def err_gen():
            yield f"data: {json.dumps({'error': 'AI service not configured. Please add ANTHROPIC_API_KEY to your .env file.'})}\n\n"
        return Response(stream_with_context(err_gen()), mimetype='text/event-stream')

    # Build conversation messages (keep last 10 turns)
    messages = []
    for turn in history[-10:]:
        role = turn.get('role')
        content = turn.get('content', '').strip()
        if role in ('user', 'assistant') and content:
            messages.append({'role': role, 'content': content})
    messages.append({'role': 'user', 'content': message})

    system = SYSTEM_PROMPT + f"\n\nIMPORTANT: Always respond in {language}."

    def generate():
        try:
            import anthropic
            client = anthropic.Anthropic(api_key=api_key)
            with client.messages.stream(
                model='claude-opus-4-6',
                max_tokens=1024,
                system=system,
                messages=messages,
            ) as stream:
                for text in stream.text_stream:
                    yield f"data: {json.dumps({'text': text})}\n\n"
            yield "data: [DONE]\n\n"
        except Exception as exc:
            err_msg = 'AI service error. Please try again.'
            if 'Authentication' in type(exc).__name__:
                err_msg = 'Invalid API key. Check your ANTHROPIC_API_KEY.'
            yield f"data: {json.dumps({'error': err_msg})}\n\n"

    return Response(
        stream_with_context(generate()),
        mimetype='text/event-stream',
        headers={
            'Cache-Control': 'no-cache',
            'X-Accel-Buffering': 'no',
        }
    )
