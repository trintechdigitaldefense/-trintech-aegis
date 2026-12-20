"""Conservative, read-only parsers for versioned TrinTech JSON report artifacts."""
import ipaddress, re
from typing import Any

class ReportParseError(ValueError):
    pass

_RFC1918=tuple(ipaddress.ip_network(x) for x in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))
_ALLOWED_SEVERITIES={"critical","high","medium","low","info","informational","unscored"}

def _text(value,limit=500):
    if not isinstance(value,str): return ""
    value=re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]"," ",value)
    value=re.sub(r"(?i)(password|token|api[_-]?key|secret|authorization)(\s*[:=]\s*)\S+",r"\1\2[REDACTED]",value)
    return re.sub(r"\s+"," ",value).strip()[:limit]

def _severity(value):
    value=_text(value,30).lower()
    return value if value in _ALLOWED_SEVERITIES else "unscored"

def parse_camguard(data:dict[str,Any],expected_version:str):
    if data.get("tool")!="TrinTech CamGuard":
        raise ReportParseError("JSON does not identify itself as a TrinTech CamGuard report.")
    version=_text(data.get("version"),40)
    if not version or version.split(".")[:2]!=["0","7"]:
        raise ReportParseError("Only CamGuard 0.7.x report files are supported.")
    if expected_version and version!=expected_version:
        raise ReportParseError("Supplied CamGuard version does not match the report.")
    scope=data.get("scope") if isinstance(data.get("scope"),dict) else {}
    cidr=_text(scope.get("cidr"),80)
    if not cidr:
        raise ReportParseError("CamGuard scope CIDR is missing.")
    try:
        network=ipaddress.ip_network(cidr,strict=False)
        if network.version!=4 or not any(network.subnet_of(allowed) for allowed in _RFC1918):
            raise ValueError()
    except ValueError as exc:
        raise ReportParseError("CamGuard scope is not a valid private IPv4 network.") from exc
    assets=data.get("assets") if isinstance(data.get("assets"),list) else []
    observations=data.get("service_observations") if isinstance(data.get("service_observations"),list) else []
    raw_findings=data.get("findings") if isinstance(data.get("findings"),list) else []
    findings=[]
    for item in raw_findings[:100]:
        if not isinstance(item,dict): continue
        findings.append({"title":_text(item.get("title"),200),"severity":_severity(item.get("severity")),
          "asset":_text(item.get("asset_ip"),80),"evidence":_text(item.get("evidence"),500),
          "recommendation":_text(item.get("recommendation"),500),
          "risk_score":item.get("risk_score") if isinstance(item.get("risk_score"),(int,float)) else None,
          "confidence":_text(item.get("evidence_confidence"),40) or "unknown"})
    limitations=data.get("limitations") if isinstance(data.get("limitations"),list) else []
    return {"parser":"camguard-json-v1","tool":"CamGuard","version":version,
      "assessment_id":_text(data.get("assessment_id"),80),"generated_at":_text(data.get("generated_at"),80),
      "scope":{"cidr":cidr,"addresses_considered":scope.get("addresses_considered")},
      "assets_count":len(assets),"service_observations_count":len(observations),
      "report_findings_count":len(raw_findings),"findings_extracted":findings,
      "limitations":[_text(x,300) for x in limitations[:30]],
      "interpretation":"Parsed report content only. No scan was run and no finding was independently verified."}

def parse_fortifyone(data:dict[str,Any],expected_version:str):
    meta=data.get("audit_metadata") if isinstance(data.get("audit_metadata"),dict) else None
    scope=data.get("scope") if isinstance(data.get("scope"),dict) else {}
    final=data.get("final_report") if isinstance(data.get("final_report"),dict) else {}
    if not meta or not final:
        raise ReportParseError("JSON does not match the documented FortifyOne report structure.")
    version=_text(meta.get("framework_version"),40)
    engagement_id=_text(meta.get("engagement_id"),100)
    targets=scope.get("in_scope_targets")
    if not engagement_id or not isinstance(targets,list) or not targets:
        raise ReportParseError("FortifyOne report requires an engagement ID and at least one in-scope target.")
    if not version:
        raise ReportParseError("FortifyOne framework_version is missing.")
    if expected_version and version!=expected_version:
        raise ReportParseError("Supplied FortifyOne version does not match the report.")
    module_names=("external_scan","internal_scan","credentialed_scan","vuln_probe","web_probe",
      "tls_posture","local_hardening","saas_posture","policy_compliance","breach_exposure","osint_recon")
    findings=[]
    module_counts={}
    for name in module_names:
        module=data.get(name)
        if not isinstance(module,dict):
            module_counts[name]=0
            continue
        rows=module.get("findings",[])
        if not isinstance(rows,list): rows=[]
        module_counts[name]=len(rows)
        for item in rows:
            if not isinstance(item,dict) or len(findings)>=100: continue
            title=item.get("title") or item.get("name") or item.get("question") or "Untitled finding"
            findings.append({"module":name,"title":_text(title,200),
              "severity":_severity(item.get("severity")),
              "asset":_text(item.get("host") or item.get("ip") or item.get("target"),80),
              "description":_text(item.get("description") or item.get("detail") or item.get("evidence"),500),
              "remediation":_text(item.get("remediation"),500)})
    inventory=data.get("inventory") if isinstance(data.get("inventory"),dict) else {}
    scoring=data.get("scoring") if isinstance(data.get("scoring"),dict) else {}
    return {"parser":"fortifyone-json-v1","tool":"FortifyOne","version":version,
      "engagement_id":engagement_id,
      "scope":{"targets_count":len(targets),
        "excluded_targets_count":len(scope.get("out_of_scope",[])) if isinstance(scope.get("out_of_scope"),list) else None},
      "asset_count":inventory.get("asset_count"),
      "risk_score":scoring.get("score",final.get("risk_score")),
      "grade":_text(scoring.get("grade",final.get("grade")),30),
      "report_findings_total":final.get("findings_total"),
      "module_findings_counts":module_counts,"findings_extracted":findings,
      "interpretation":"Parsed report content only. Module outputs and findings were not independently verified by AEGIS."}

def parse_report(source_tool,data,expected_version):
    if not isinstance(data,dict):
        raise ReportParseError("Only JSON object reports can be analyzed.")
    if source_tool=="CamGuard": return parse_camguard(data,expected_version)
    if source_tool=="FortifyOne": return parse_fortifyone(data,expected_version)
    raise ReportParseError("No structured JSON parser is enabled for this source tool.")
