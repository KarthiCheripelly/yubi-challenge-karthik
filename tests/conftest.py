import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from voiceguard.models import Call  # noqa: E402


def make_call(*turns, campaign="collections", started="2026-11-02T11:00:00+05:30", dnd=False,
              opening=True):
    """turns: ("agent"|"customer", text). Adds a compliant opening unless opening=False."""
    ts = []
    if opening:
        ts.append(("agent", "Hello, this is Priya calling from Lotus Credit. This call is being recorded."))
    ts.extend(turns)
    return Call.from_dict({
        "call_id": "T1", "started_at": started, "campaign": campaign, "customer_dnd": dnd,
        "turns": [{"speaker": s, "text": t, "t": float(i)} for i, (s, t) in enumerate(ts)],
    })
