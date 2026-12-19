"""Fresh PoC repositories from GitHub search (ADR-056)."""

from __future__ import annotations

from waldo.sources.poc_search import cves_of, to_event


def repo(name: str, description: str = "", **kw: object) -> dict[str, object]:
    url = f"https://github.com/someone/{name}"
    return {"full_name": f"someone/{name}", "name": name, "description": description, "html_url": url,
            "created_at": "2026-12-15T08:00:00Z", **kw}  # fmt: skip


def test_one_event_per_repository_with_its_cves() -> None:
    e = to_event(repo("CVE-2026-12345-PoC", "RCE in Example, also cve-2026-12346"), "poc-search")
    assert e is not None and e.ids == ["CVE-2026-12345", "CVE-2026-12346"] and e.kind == "intel"
    assert (
        e.references[0].type == "poc"
        and e.references[0].url == "https://github.com/someone/CVE-2026-12345-PoC"
    )
    assert e.guid == "someone/CVE-2026-12345-PoC"


def test_what_counts() -> None:
    four = to_event(repo("x", "CVE-2026-1111 CVE-2026-2222 CVE-2026-3333 CVE-2026-4444"), "s")
    assert four is not None and len(four.ids) == 4  # several real CVEs in one PoC are fine
    many = " ".join(f"CVE-2026-{1000 + i}" for i in range(11))
    assert to_event(repo("x", many), "s") is None  # a collection
    assert to_event(repo("awesome-cve-2026-1111"), "s") is None
    assert to_event(repo("CVE-2026-1111", fork=True, pushed_at="2026-12-15T08:05:00Z"), "s") is None
    assert to_event(repo("CVE-2026-1111", fork=True, pushed_at="2026-12-15T12:00:00Z"), "s") is not None
    assert to_event(repo("CVE-2026-1111", archived=True), "s") is not None
    assert to_event(repo("exploit-tools", "no id here"), "s") is None
    assert cves_of(repo("CVE-2025-0001")) == ["CVE-2025-0001"]
