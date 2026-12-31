"""Stream de-identified application audit events and count cross-session transitions."""
import argparse
from collections import Counter, OrderedDict, deque
import json
from pathlib import Path
import re

from core.deployment import valid_name


def evaluate(events, application):
    if not valid_name(application):
        raise ValueError("Invalid application")
    histories = OrderedDict()
    counts = Counter()
    last = 0
    for event in events:
        if (not isinstance(event, dict)
                or set(event) != {"application", "revision", "subject", "session", "second", "decision"}
                or event["application"] != application or event["decision"] not in ("deny", "allow")
                or type(event["revision"]) is not int or event["revision"] < 0
                or any(not isinstance(event[k], str) or not re.fullmatch("[a-f0-9]{32}", event[k])
                       for k in ("subject", "session"))
                or type(event["second"]) is not int or event["second"] < last):
            raise ValueError("Expected ordered, scoped, pseudonymous audit events")
        now = last = event["second"]
        key = event["revision"], event["subject"]
        history = histories.pop(key, deque(maxlen=3))
        while history and history[0][0] <= now - 60:
            history.popleft()
        counts["events"] += 1
        if event["decision"] == "allow":
            if len(history) == 3 and all(session != event["session"] for _, session in history):
                counts["cross_session_success"] += 1
            continue
        history.append((now, event["session"]))
        if len(histories) >= 1024:
            histories.popitem(last=False)
            counts["evictions"] += 1
        histories[key] = history
    return dict(counts)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("application")
    parser.add_argument("events", type=Path)
    args = parser.parse_args()
    with args.events.open() as stream:
        print(json.dumps(evaluate((json.loads(line) for line in stream), args.application)))
