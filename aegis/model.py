import json
import urllib.request
from .config import MODEL_URL, MODEL_NAME

class ModelUnavailable(RuntimeError):
    pass

def complete(system_prompt: str, user_prompt: str) -> str:
    payload = {"model": MODEL_NAME, "messages": [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_prompt}],
        "temperature": 0.2, "max_tokens": 400}
    req = urllib.request.Request(MODEL_URL, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=180) as response:
            result = json.loads(response.read().decode())
        return result["choices"][0]["message"]["content"]
    except Exception as exc:
        raise ModelUnavailable("Local model server unavailable or invalid response") from exc
