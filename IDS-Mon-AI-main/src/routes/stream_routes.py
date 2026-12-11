import time
import json
from flask import Blueprint, Response, stream_with_context
from auth.security import login_required
from engine.event_stream import event_bus

stream_bp = Blueprint('stream', __name__)

@stream_bp.route('/api/stream/events')
def stream_events():
    """
    Server-Sent Events (SSE) Endpoint:
    Streams live security events, threats, IPS blocking actions,
    and Zero-Trust host discoveries directly to connected SOC dashboard browsers.
    """
    def event_generator():
        q = event_bus.subscribe()
        try:
            # Send initial keep-alive
            yield f": keep-alive\n\n"
            while True:
                try:
                    # Wait up to 15 seconds for a new event
                    msg = q.get(timeout=15.0)
                    yield f"data: {msg}\n\n"
                except Exception:
                    # Timeout: send periodic heartbeat comment to keep connection alive
                    yield f": heartbeat\n\n"
        finally:
            event_bus.unsubscribe(q)

    return Response(
        stream_with_context(event_generator()),
        content_type='text/event-stream',
        headers={
            'Cache-Control': 'no-cache',
            'Connection': 'keep-alive',
            'X-Accel-Buffering': 'no'
        }
    )
