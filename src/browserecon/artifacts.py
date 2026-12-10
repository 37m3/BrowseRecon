"""Catalogue of browser artifacts: the single source of truth for locations and counting.

Paths are relative to the profile folder (e.g. ...\\User Data\\Default). Chrome and Edge
are both Chromium-based, so most locations are identical; the differences are recorded here.
"""
from __future__ import annotations

from dataclasses import dataclass, field

BASE_PATH = {
    "chrome": r"%LOCALAPPDATA%\Google\Chrome\User Data\<Profile>",
    "edge": r"%LOCALAPPDATA%\Microsoft\Edge\User Data\<Profile>",
}


@dataclass(frozen=True)
class Artifact:
    key: str
    label: str
    kind: str                      # sqlite | json | dir
    paths: tuple[str, ...]         # candidate relative paths (first existing wins)
    query: str | None = None       # sqlite: COUNT query
    extra_queries: tuple[tuple[str, str], ...] = ()   # (label, query) extra figures
    method: str = ""
    browsers: tuple[str, ...] = ("chrome", "edge")
    notes: str = ""
    timeline: bool = False
    tags: tuple[str, ...] = field(default=())


ARTIFACTS: list[Artifact] = [
    Artifact("history", "History (URLs)", "sqlite", ("History",),
             "SELECT COUNT(*) FROM urls", method="rows in urls",
             notes="Typed counts and titles also stored in urls."),
    Artifact("visits", "Visits / visit counts", "sqlite", ("History",),
             "SELECT COUNT(*) FROM visits",
             extra_queries=(("sum_visit_count", "SELECT COALESCE(SUM(visit_count),0) FROM urls"),
                            ("sum_typed_count", "SELECT COALESCE(SUM(typed_count),0) FROM urls")),
             method="rows in visits; SUM(urls.visit_count)",
             notes="visits.transition records how each page was reached (decoded in the timeline: "
                   "TYPED, LINK, FORM_SUBMIT ...).", timeline=True),
    Artifact("search_terms", "Search terms", "sqlite", ("History",),
             "SELECT COUNT(*) FROM keyword_search_terms",
             extra_queries=(("distinct_terms",
                             "SELECT COUNT(DISTINCT normalized_term) FROM keyword_search_terms"),),
             method="rows in keyword_search_terms",
             notes="What the user typed into the search engine, linked to the results URL "
                   "(url_id). Listed in the timeline as 'search'.", timeline=True),
    Artifact("downloads", "Downloads", "sqlite", ("History",),
             "SELECT COUNT(*) FROM downloads",
             extra_queries=(("url_chain_rows", "SELECT COUNT(*) FROM downloads_url_chains"),),
             method="rows in downloads", notes="target_path, referrer, danger_type, start/end time.",
             timeline=True),
    Artifact("cookies", "Cookies", "sqlite", ("Network/Cookies", "Cookies"),
             "SELECT COUNT(*) FROM cookies",
             extra_queries=(("distinct_hosts", "SELECT COUNT(DISTINCT host_key) FROM cookies"),),
             method="rows in cookies",
             notes="Moved to Network\\Cookies in Chromium 96+. Values are DPAPI/AES-GCM encrypted.",
             timeline=True),
    Artifact("cache", "Cache", "dir", ("Cache/Cache_Data", "Cache"),
             method="cache entries (block-file: index header num_entries; simple cache: <hash>_0 files)",
             notes="Windows Chromium uses the block-file cache: small entries live inside data_1..3, so file counts undercount."),
    Artifact("autofill", "Autofill", "sqlite", ("Web Data",),
             "SELECT COUNT(*) FROM autofill",
             extra_queries=(("addresses", "SELECT COUNT(*) FROM addresses"),
                            ("autofill_profiles", "SELECT COUNT(*) FROM autofill_profiles"),
                            ("credit_cards", "SELECT COUNT(*) FROM credit_cards")),
             method="rows in autofill (form name/value pairs)",
             notes="Address table name varies by version (autofill_profiles / addresses).", timeline=True),
    Artifact("bookmarks", "Bookmarks", "json", ("Bookmarks",),
             method="url nodes in Bookmarks JSON", notes="date_added is a WebKit timestamp.",
             timeline=True),
    Artifact("sessions", "Sessions / tabs", "dir", ("Sessions", "Current Session"),
             method="Session_* and Tabs_* files (SNSS format)",
             notes="Older builds used Current Session / Last Session in the profile root."),
    Artifact("extensions", "Extensions", "dir", ("Extensions", "Secure Preferences", "Preferences"),
             method="extensions registered in (Secure) Preferences + Extensions folders, leftover entries excluded; split by category",
             notes="Category from location code, from_webstore and was_installed_by_default. Edge store IDs differ from Chrome Web Store.",
             timeline=True),
    Artifact("logins", "Saved logins (count only)", "sqlite", ("Login Data",),
             "SELECT COUNT(*) FROM logins", method="rows in logins",
             notes="Passwords are encrypted and are NOT decrypted by this tool."),
    Artifact("top_sites", "Top sites", "sqlite", ("Top Sites",),
             "SELECT COUNT(*) FROM top_sites", method="rows in top_sites"),
    Artifact("collections", "Collections (Edge only)", "sqlite",
             ("Collections/collectionsSQLite",), "SELECT COUNT(*) FROM items",
             extra_queries=(("collections", "SELECT COUNT(*) FROM collections"),),
             method="rows in items", browsers=("edge",),
             notes="Edge-specific feature; no Chrome equivalent."),
]

BY_KEY = {a.key: a for a in ARTIFACTS}


def display_path(browser: str, artifact: Artifact, used_rel: str | None = None) -> str:
    if browser not in artifact.browsers:
        return "n/a"
    rel = used_rel or artifact.paths[0]
    return BASE_PATH[browser] + "\\" + rel.replace("/", "\\")
