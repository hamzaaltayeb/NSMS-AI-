import json
import time
import queue
import threading

class SecurityEventBus:
    """
    Real-Time Server-Sent Events (SSE) & WebSocket-style Event Bus
    Pushes live security notifications, threat detections, IPS blocks,
    and Zero-Trust host discoveries directly to connected SOC operators.
    """
    _instance = None

    def __init__(self, max_history=100):
        self.subscribers = []
        self.lock = threading.Lock()
        self.history = []
        self.max_history = max_history

    @classmethod
    def get_instance(cls):
        if cls._instance is None:
            cls._instance = SecurityEventBus()
        return cls._instance

    def subscribe(self):
        """Creates a dedicated thread-safe queue for a newly connected SSE client."""
        q = queue.Queue(maxsize=100)
        with self.lock:
            self.subscribers.append(q)
        return q

    def unsubscribe(self, q):
        """Removes client queue on disconnect."""
        with self.lock:
            if q in self.subscribers:
                self.subscribers.remove(q)

    def publish(self, event_type, payload):
        """
        Broadcasts an event message to all connected clients.
        Payload is automatically enriched with timestamp and unique sequence.
        """
        event_data = {
            'type': event_type,
            'timestamp': time.time(),
            'datetime': time.strftime('%Y-%m-%d %H:%M:%S'),
            'payload': payload
        }
        json_payload = json.dumps(event_data)

        # Store in rolling history
        with self.lock:
            self.history.append(event_data)
            if len(self.history) > self.max_history:
                self.history.pop(0)

            # Deliver to all subscriber queues (dropping oldest if queue full)
            dead_queues = []
            for q in self.subscribers:
                try:
                    q.put_nowait(json_payload)
                except queue.Full:
                    try:
                        q.get_nowait()
                        q.put_nowait(json_payload)
                    except Exception:
                        dead_queues.append(q)
                except Exception:
                    dead_queues.append(q)

            for dq in dead_queues:
                if dq in self.subscribers:
                    self.subscribers.remove(dq)

    def publish_threat(self, threat_data):
        self.publish('THREAT_DETECTED', threat_data)

    def publish_block(self, block_data):
        self.publish('IP_BLOCKED', block_data)

    def publish_unblock(self, unblock_data):
        self.publish('IP_UNBLOCKED', unblock_data)

    def publish_new_host(self, host_data):
        self.publish('NEW_HOST_DISCOVERED', host_data)

    def publish_endpoint_event(self, event_data):
        self.publish('ENDPOINT_ALERT', event_data)

# Singleton global event bus
event_bus = SecurityEventBus.get_instance()
