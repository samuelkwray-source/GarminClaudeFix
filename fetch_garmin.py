import json, os
from datetime import date, timedelta
from garminconnect import Garmin

TOKENS = os.path.expanduser("~/.garminconnect")
g = Garmin(os.environ["GARMIN_EMAIL"], os.environ["GARMIN_PASSWORD"])
g.login(TOKENS)  # reuses cached tokens, saves new ones here

def safe(fn, *a):
    try:
        return fn(*a)
    except Exception as e:
        print("skip:", fn.__name__, e)
        return None

today = date.today()
days = []
for i in range(7):
    d = (today - timedelta(days=i)).isoformat()
    sleep = safe(g.get_sleep_data, d) or {}
    hrv = safe(g.get_hrv_data, d) or {}
    stats = safe(g.get_stats, d) or {}
    dto = sleep.get("dailySleepDTO") or {}
    days.append({
        "date": d,
        "sleep_hours": round((dto.get("sleepTimeSeconds") or 0) / 3600, 1),
        "sleep_score": ((dto.get("sleepScores") or {}).get("overall") or {}).get("value"),
        "hrv": (hrv.get("hrvSummary") or {}).get("lastNightAvg"),
        "resting_hr": stats.get("restingHeartRate"),
        "steps": stats.get("totalSteps"),
        "body_battery": stats.get("bodyBatteryMostRecentValue"),
    })

acts = safe(g.get_activities_by_date, (today - timedelta(days=6)).isoformat(), today.isoformat()) or []
activities = [{
    "name": a.get("activityName"),
    "type": (a.get("activityType") or {}).get("typeKey"),
    "start": a.get("startTimeLocal"),
    "km": round((a.get("distance") or 0) / 1000, 2),
    "minutes": round((a.get("duration") or 0) / 60),
    "avg_hr": a.get("averageHR"),
} for a in acts]

import base64
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

payload = json.dumps({"updated": today.isoformat(), "days": days, "activities": activities}).encode()
salt, iv = os.urandom(16), os.urandom(12)
key = PBKDF2HMAC(hashes.SHA256(), 32, salt, 200000).derive(os.environ["DATA_PASSPHRASE"].encode())
ct = AESGCM(key).encrypt(iv, payload, None)
b64 = lambda b: base64.b64encode(b).decode()
with open("data.enc.json", "w") as f:
    json.dump({"salt": b64(salt), "iv": b64(iv), "data": b64(ct)}, f)
