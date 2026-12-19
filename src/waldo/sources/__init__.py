"""Source plugins. ``REGISTRY`` maps the ``type`` in sources.yaml to an implementation."""

from __future__ import annotations

from waldo.config.schema import Source as SourceConfig
from waldo.sources.base import BaseSource, FetchResult, SourceParseError, SourceState
from waldo.sources.circl import CirclSource
from waldo.sources.cvelist import CvelistSource
from waldo.sources.epss import EpssSource
from waldo.sources.euvd import EuvdSource
from waldo.sources.ghsa import GhsaSource
from waldo.sources.kev import KevSource
from waldo.sources.nvd import NvdSource
from waldo.sources.osv import OsvSource
from waldo.sources.poc_github import PocGithubSource
from waldo.sources.poc_search import PocSearchSource
from waldo.sources.rss import RssSource
from waldo.sources.vulncheck import VulncheckKevSource
from waldo.sources.wazuh import WazuhSource
from waldo.sources.weaponized import ExploitdbSource, MetasploitSource, NucleiSource, SigmaSource

REGISTRY: dict[str, type[BaseSource]] = {
    cls.type: cls
    for cls in (
        KevSource,
        CvelistSource,
        PocGithubSource,
        EpssSource,
        GhsaSource,
        NvdSource,
        WazuhSource,
        RssSource,
        PocSearchSource,
        MetasploitSource,
        ExploitdbSource,
        NucleiSource,
        CirclSource,
        OsvSource,
        EuvdSource,
        VulncheckKevSource,
        SigmaSource,
    )
}


def build_source(config: SourceConfig) -> BaseSource | None:
    """Instantiate the plugin for ``config``, or ``None`` if its type is not implemented yet."""
    cls = REGISTRY.get(config.type)
    return cls(config) if cls else None


__all__ = ["REGISTRY", "BaseSource", "FetchResult", "SourceParseError", "SourceState", "build_source"]
