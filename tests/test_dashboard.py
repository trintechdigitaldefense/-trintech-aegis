import re, shutil, subprocess, pytest
from pathlib import Path

def test_dashboard_javascript_syntax():
    node=shutil.which("node")
    if not node:
        pytest.skip("Node.js is not installed; JavaScript syntax check runs in CI")
    html=(Path(__file__).parents[1]/"dashboard"/"index.html").read_text(encoding="utf-8")
    scripts=re.findall(r"<script(?:\\s[^>]*)?>(.*?)</script>",html,re.S)
    assert scripts, "Dashboard script block is missing"
    for script in scripts:
        result=subprocess.run([node,"--check","-"],input=script,text=True,capture_output=True)
        assert result.returncode==0, result.stderr
