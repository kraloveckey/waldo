"""Two audiences (ADR-055): what the world publishes, and what is true only of your environment.

General channels get the watch: CVEs for products on the watchlist, releases, the exploit feed,
digests. Facts about your own environment – the versions you run and on how many hosts, end-of-life
lines you run, your public hosts and their ports, fleet alerts, leaks, the dashboard – go only to
private destinations:

* ``environment_channels`` in rules.yaml, plus every destination of ``fleet``, ``exposure``,
  ``leaks`` and ``dashboard``, are private;
* a reference without a topic (``discord-environment``) covers the whole channel, ``tg-security:environment``
  one Telegram topic.

When ``environment_channels`` is empty there is one audience: everything goes everywhere, as before.
Nothing here depends on Wazuh: versions from probes and ``deployed.version`` are environment facts too.
"""

from __future__ import annotations

from waldo.config.loader import ConfigBundle


def split(config: ConfigBundle) -> bool:
    return bool(config.rules.environment_channels)


def private_refs(config: ConfigBundle) -> set[str]:
    r = config.rules
    refs = set(r.environment_channels)
    for feature in (r.fleet, r.exposure, r.leaks):
        if feature is not None:
            refs |= set(feature.channels)
    refs |= set(r.dashboard.channels)
    return refs


def is_private(config: ConfigBundle, ref: str) -> bool:
    """May this destination see facts about your environment?"""
    if not split(config):
        return True
    refs = private_refs(config)
    return ref in refs or ref.partition(":")[0] in refs


def environment(config: ConfigBundle, refs: list[str]) -> list[str]:
    """Where an environment-only message goes: the private ones among ``refs``, or, when none of
    them is private, ``environment_channels``."""
    if not split(config):
        return refs
    mine = [ref for ref in refs if is_private(config, ref)]
    return mine or list(config.rules.environment_channels)
