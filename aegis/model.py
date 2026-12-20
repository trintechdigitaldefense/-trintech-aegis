import json
import urllib.request
from urllib.parse import urlsplit
from urllib.error import HTTPError
from urllib.request import build_opener, HTTPRedirectHandler
from .config import MODEL_URL, MODEL_NAME

class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        return None

class ModelUnavailable(RuntimeError):
    pass

def complete(system_prompt: str, user_prompt: str) -> str:
    parsed=urlsplit(MODEL_URL)
    if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1","localhost","::1"} or parsed.username or parsed.password:
        raise ModelUnavailable("Local model endpoint must use HTTP on loopback only")
    payload = {"model": MODEL_NAME, "messages": [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_prompt}],
        "temperature": 0.2, "max_tokens": 400}
    req = urllib.request.Request(MODEL_URL, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with build_opener(_NoRedirect()).open(req, timeout=180) as response:
            raw=response.read(2_000_001)
        if len(raw)>2_000_000:
            raise ValueError("Model response exceeded size limit")
        result = json.loads(raw.decode())
        content=result["choices"][0]["message"]["content"]
        if not isinstance(content,str) or len(content)>200_000:
            raise ValueError("Invalid model response content")
        return content
    except Exception as exc:
        raise ModelUnavailable("Local model server unavailable or invalid response") from exc

def health_check() -> bool:
    parsed=urlsplit(MODEL_URL)
    if parsed.scheme!="http" or parsed.hostname not in {"127.0.0.1","localhost","::1"} or parsed.username or parsed.password:
        return False
    url=f"{parsed.scheme}://{parsed.netloc}/health"
    try:
        req=urllib.request.Request(url,headers={"Accept":"application/json"},method="GET")
        with build_opener(_NoRedirect()).open(req,timeout=2) as response:
            return response.status==200
    except Exception:
        return False
