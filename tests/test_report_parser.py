import pytest
from aegis.report_parser import parse_report, ReportParseError

def test_camguard_report_parser_preserves_evidence_limits_and_redacts_secrets():
    report={"tool":"TrinTech CamGuard","version":"0.7.0","assessment_id":"assessment-1",
      "generated_at":"2026-12-20T12:00:00Z","scope":{"cidr":"192.168.10.0/24","addresses_considered":254},
      "assets":[{"ip":"192.168.10.5"}],"service_observations":[{"port":80}],
      "findings":[{"title":"HTTP observed","severity":"low","asset_ip":"192.168.10.5",
        "evidence":"password=do-not-show","recommendation":"Prefer HTTPS","evidence_confidence":"high"}],
      "limitations":["No authentication was attempted."]}
    result=parse_report("CamGuard",report,"0.7.0")
    assert result["assets_count"]==1
    assert result["report_findings_count"]==1
    assert "[REDACTED]" in result["findings_extracted"][0]["evidence"]
    assert "do-not-show" not in str(result)

def test_camguard_parser_rejects_wrong_scope_and_version():
    report={"tool":"TrinTech CamGuard","version":"0.7.0","scope":{"cidr":"192.0.2.0/24"}}
    with pytest.raises(ReportParseError): parse_report("CamGuard",report,"0.7.0")
    report["scope"]={"cidr":"192.168.1.0/24"}
    with pytest.raises(ReportParseError): parse_report("CamGuard",report,"0.6.0")

def test_fortifyone_parser_uses_documented_report_sections():
    report={"audit_metadata":{"framework_version":"6.1.0","engagement_id":"ENG-TEST"},
      "scope":{"in_scope_targets":["192.168.1.0/24"],"out_of_scope":[]},
      "final_report":{"risk_score":42,"grade":"C","findings_total":1},
      "scoring":{"score":42,"grade":"C"},
      "inventory":{"asset_count":4},
      "external_scan":{"findings":[{"title":"Exposed service","severity":"high","host":"192.168.1.4","remediation":"Restrict access"}]}}
    result=parse_report("FortifyOne",report,"6.1.0")
    assert result["asset_count"]==4
    assert result["findings_extracted"][0]["severity"]=="high"
    assert result["report_findings_total"]==1

def test_parser_refuses_unverified_source_tools():
    with pytest.raises(ReportParseError):
        parse_report("Sentinel",{"events":[]},"3.16.21")

def test_report_parsers_require_explicit_engagement_scope():
    with pytest.raises(ReportParseError):
        parse_report("CamGuard",{"tool":"TrinTech CamGuard","version":"0.7.0","scope":{}},"0.7.0")
    with pytest.raises(ReportParseError):
        parse_report("FortifyOne",{"audit_metadata":{"framework_version":"6.1.0"},
          "scope":{"in_scope_targets":[]},"final_report":{}},"6.1.0")
