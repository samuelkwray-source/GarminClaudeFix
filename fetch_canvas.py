import os, re, json, base64, datetime as dt, urllib.request
from icalendar import Calendar
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

UTC = dt.timezone.utc
req = urllib.request.Request(os.environ["CANVAS_ICS_URL"], headers={"User-Agent": "Mozilla/5.0"})
cal = Calendar.from_ical(urllib.request.urlopen(req, timeout=30).read())

now = dt.datetime.now(UTC)
lo, hi = now - dt.timedelta(days=3), now + dt.timedelta(days=21)
items = []
for e in cal.walk("VEVENT"):
    s = e.get("DTSTART").dt
    all_day = not isinstance(s, dt.datetime)
    when = dt.datetime.combine(s, dt.time.min, tzinfo=UTC) if all_day else (s if s.tzinfo else s.replace(tzinfo=UTC))
    if not lo <= when <= hi:
        continue
    title = str(e.get("SUMMARY", "")).strip()
    m = re.match(r"^(.*?)\s*\[([^\]]+)\]\s*$", title)
    items.append({
        "title": m.group(1) if m else title,
        "course": m.group(2) if m else "",
        "due": s.isoformat() if all_day else when.isoformat(),
        "all_day": all_day,
        "url": str(e.get("URL", "")),
    })
items.sort(key=lambda i: i["due"])

payload = {"updated": now.date().isoformat(), "items": items}
salt, iv = os.urandom(16), os.urandom(12)
key = PBKDF2HMAC(hashes.SHA256(), 32, salt, 200000).derive(os.environ["DATA_PASSPHRASE"].encode())
ct = AESGCM(key).encrypt(iv, json.dumps(payload).encode(), None)
b64 = lambda x: base64.b64encode(x).decode()
json.dump({"salt": b64(salt), "iv": b64(iv), "data": b64(ct)}, open("canvas.enc.json", "w"))
print(f"wrote {len(items)} Canvas items")
