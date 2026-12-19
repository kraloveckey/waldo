import pytest

from waldo.expr import ExprError, compile_expr

NAMES = frozenset({"matched", "kev", "cvss", "cvss_high", "exposure", "kind", "release.type", "eol_days"})


@pytest.mark.parametrize(
    ("source", "context", "expected"),
    [
        ("matched and kev", {"matched": True, "kev": True}, True),
        ("matched and kev", {"matched": True, "kev": False}, False),
        ("cvss >= cvss_high", {"cvss": 7.5, "cvss_high": 7.0}, True),
        ("cvss >= cvss_high", {"cvss": None, "cvss_high": 7.0}, False),
        ("exposure == 'internet'", {"exposure": "internet"}, True),
        ("kind in ['vuln', 'advisory']", {"kind": "news"}, False),
        ("release.type in ['minor','patch']", {"release.type": "patch"}, True),
        ("eol_days is not None and eol_days <= 90", {"eol_days": None}, False),
        ("eol_days is not None and eol_days <= 90", {"eol_days": 30}, True),
        ("not matched", {"matched": False}, True),
        ("true", {}, True),
        ("false or matched", {"matched": True}, True),
    ],
)
def test_evaluate(source: str, context: dict[str, object], expected: bool) -> None:
    assert compile_expr(source, NAMES).evaluate(context) is expected


@pytest.mark.parametrize(
    "source",
    [
        "__import__('os').system('id')",
        "open('/etc/passwd')",
        "kev.__class__",
        "[x for x in kind]",
        "lambda: 1",
        "cvss[0]",
        "cvss + 1 > 2",
    ],
)
def test_forbidden_constructs(source: str) -> None:
    with pytest.raises(ExprError):
        compile_expr(source, NAMES | {"x"})


def test_unknown_name() -> None:
    with pytest.raises(ExprError, match="unknown name"):
        compile_expr("matched and kve", NAMES)


def test_syntax_error() -> None:
    with pytest.raises(ExprError, match="syntax"):
        compile_expr("matched and", NAMES)
