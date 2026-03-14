import json


def build_usage_report(user_id: str, events):
    payload = {
        "user_id": user_id,
        "events": events,
    }
    print("user_id", user_id)
    return json.dumps(payload)
