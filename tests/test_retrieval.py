from pathlib import Path
from aegis import retrieval

def test_retrieval_skips_private_symlink_and_oversized_documents(tmp_path,monkeypatch):
    knowledge=tmp_path/"knowledge"
    knowledge.mkdir()
    (knowledge/"public.md").write_text("Sentinel monitoring coverage and endpoint health",encoding="utf-8")
    private=tmp_path/"secret.md"
    private.write_text("Sentinel private credential secret",encoding="utf-8")
    (knowledge/"linked.md").symlink_to(private)
    (knowledge/"clients").mkdir()
    (knowledge/"clients"/"client.md").write_text("Sentinel client confidential report",encoding="utf-8")
    (knowledge/"huge.txt").write_text("Sentinel "*8000,encoding="utf-8")
    monkeypatch.setattr(retrieval,"KNOWLEDGE_DIR",knowledge)
    docs=retrieval.retrieve("Sentinel monitoring")
    names=[x["document"] for x in docs]
    assert "public.md" in names
    assert "linked.md" not in names
    assert "client.md" not in names
    assert "huge.txt" not in names

def test_retrieval_returns_relative_document_paths(tmp_path,monkeypatch):
    knowledge=tmp_path/"knowledge"
    (knowledge/"company").mkdir(parents=True)
    (knowledge/"company"/"policy.md").write_text("authorization scope and rate limits",encoding="utf-8")
    monkeypatch.setattr(retrieval,"KNOWLEDGE_DIR",knowledge)
    docs=retrieval.retrieve("authorization scope")
    assert docs[0]["document"]=="company/policy.md"
