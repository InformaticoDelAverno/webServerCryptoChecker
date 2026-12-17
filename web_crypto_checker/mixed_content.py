"""Finding insecure ``http://`` subresources in an HTTPS page (mixed content).

An HTTPS page that pulls a subresource over plain ``http://`` breaks its own guarantee:
the resource travels in the clear, so an on-path attacker can read or tamper with it.
Browsers treat two classes differently, and so do we:

* *active* mixed content -- scripts, stylesheets, iframes, framed objects, form targets
  -- lets the attacker run code in the page's origin, so browsers **block** it outright;
* *passive* mixed content -- images, audio, video -- can be watched or swapped but not
  scripted, so browsers **warn** and try to upgrade it.

The HTML is tokenised with the standard library's lenient ``html.parser`` (no runtime
dependency), and only genuinely insecure references are reported: a protocol-relative
(``//host``) or relative URL inherits the page's ``https`` scheme, so it is not mixed
content; only an explicit ``http://`` is. CSS ``url()`` references and script-built URLs
are out of scope -- they are not visible in the served HTML. An ``http://`` ``<base
href>`` makes every relative URL after it insecure, and ``srcset`` candidates, preloaded
links and ``<input type=image>`` are read too.
"""

from __future__ import annotations

from html.parser import HTMLParser
from typing import Dict, List, Optional, Tuple

from .models import MixedContent

#: HTML element -> attributes whose ``http://`` value is *active* (blockable) mixed content.
_ACTIVE: Dict[str, Tuple[str, ...]] = {
    "script": ("src",),
    "iframe": ("src",),
    "object": ("data",),
    "embed": ("src",),
    "form": ("action",),
    "input": ("formaction",),
    "button": ("formaction",),
}
#: HTML element -> attributes whose ``http://`` value is *passive* (display) mixed content.
_PASSIVE: Dict[str, Tuple[str, ...]] = {
    "img": ("src",),
    "audio": ("src",),
    "video": ("src", "poster"),
    "source": ("src",),
    "track": ("src",),
    "input": ("src",),  # <input type=image>
}
#: Attributes holding a comma-separated list of ``URL [descriptor]`` candidates.
_SRCSET = ("srcset",)
#: Link relations that fetch a subresource the page then runs.
_ACTIVE_LINKS = ("stylesheet", "preload", "modulepreload", "prefetch")
_MAX_URLS = 20  # a bounded sample per bucket -- enough to prove the point, not the whole page


def _is_insecure(url: str) -> bool:
    """Whether a URL is an explicit, insecure ``http://`` reference."""
    return url.strip().lower().startswith("http://")


class _MixedContentParser(HTMLParser):
    """Collects the insecure http:// subresource URLs, split into active and passive."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.active: List[str] = []
        self.passive: List[str] = []
        self.base = ""
        """An ``http://`` ``<base href>``: every relative URL after it resolves to http."""

    def _resolved(self, url: str) -> str:
        """The URL as the browser resolves it: a relative one against an http:// base is
        an http:// URL (a protocol-relative or absolute one is not affected)."""
        url = url.strip()
        if not url or not self.base or "://" in url or url.startswith(("//", "data:", "#")):
            return url
        return self.base.rstrip("/") + "/" + url.lstrip("/")

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        values = {name: (value or "") for name, value in attrs}
        if tag == "base" and _is_insecure(values.get("href", "")):
            self.base = values["href"].strip()
            return
        for bucket, table in ((self.active, _ACTIVE), (self.passive, _PASSIVE)):
            for attribute in table.get(tag, ()):
                url = self._resolved(values.get(attribute, ""))
                if _is_insecure(url):
                    bucket.append(url)
        for attribute in _SRCSET:
            for candidate in values.get(attribute, "").split(","):
                url = self._resolved(candidate.strip().split(" ")[0])
                if _is_insecure(url):
                    self.passive.append(url)
        # A stylesheet or a preloaded script <link> loads active content; other
        # relations (icons, preconnect, dns-prefetch) do not, so they are not mixed
        # content worth blocking.
        relations = values.get("rel", "").lower().split()
        if tag == "link" and any(relation in _ACTIVE_LINKS for relation in relations):
            url = self._resolved(values.get("href", ""))
            if _is_insecure(url):
                self.active.append(url)


def scan_mixed_content(body: bytes) -> MixedContent:
    """The insecure ``http://`` subresources referenced in an HTML ``body``."""
    parser = _MixedContentParser()
    parser.feed(body.decode("utf-8", "replace"))
    return MixedContent(
        active=list(dict.fromkeys(parser.active))[:_MAX_URLS],  # dedupe, keep order, cap
        passive=list(dict.fromkeys(parser.passive))[:_MAX_URLS],
    )
