"""Strictly read-only GitHub API adapter. Only allowlisted repositories and GET requests."""
import json, re, urllib.request
from urllib.request import build_opener, HTTPRedirectHandler
from .config import GITHUB_TOKEN, GITHUB_OWNER, GITHUB_REPOS

class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        return None

class GitHubUnavailable(RuntimeError):
    pass

def configured():
    return bool(GITHUB_TOKEN)

def _get(path):
    if not GITHUB_TOKEN:
        raise GitHubUnavailable("AEGIS_GITHUB_TOKEN is not configured")
    req=urllib.request.Request(
      "https://api.github.com"+path,
      headers={"Accept":"application/vnd.github+json",
        "Authorization":"Bearer "+GITHUB_TOKEN,
        "X-GitHub-Api-Version":"2022-11-28",
        "User-Agent":"TrinTech-AEGIS-readonly"},
      method="GET")
    try:
        with build_opener(_NoRedirect()).open(req,timeout=15) as response:
            raw=response.read(1_000_001)
        if len(raw)>1_000_000:
            raise ValueError("GitHub response exceeded size limit")
        return json.loads(raw.decode())
    except Exception as exc:
        raise GitHubUnavailable("GitHub read request failed") from exc

def repository(name):
    if name not in GITHUB_REPOS or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}",name):
        raise ValueError("Repository is not in the configured allowlist")
    data=_get(f"/repos/{GITHUB_OWNER}/{name}")
    return {k:data.get(k) for k in ("full_name","private","default_branch","html_url","updated_at","pushed_at","archived","visibility")}

def workflow_runs(name,limit=5):
    if name not in GITHUB_REPOS or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}",name):
        raise ValueError("Repository is not in the configured allowlist")
    data=_get(f"/repos/{GITHUB_OWNER}/{name}/actions/runs?per_page={max(1,min(int(limit),10))}")
    return [{"name":x.get("name"),"status":x.get("status"),"conclusion":x.get("conclusion"),
      "branch":x.get("head_branch"),"updated_at":x.get("updated_at"),"url":x.get("html_url")}
      for x in data.get("workflow_runs",[])]

def pull_requests(name,limit=10):
    if name not in GITHUB_REPOS or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}",name):
        raise ValueError("Repository is not in the configured allowlist")
    data=_get(f"/repos/{GITHUB_OWNER}/{name}/pulls?state=all&per_page={max(1,min(int(limit),20))}")
    return [{"number":x.get("number"),"title":x.get("title"),"state":x.get("state"),
      "draft":x.get("draft"),"merged_at":x.get("merged_at"),"updated_at":x.get("updated_at"),
      "url":x.get("html_url"),"base":(x.get("base") or {}).get("ref"),
      "head":(x.get("head") or {}).get("ref")} for x in data]
