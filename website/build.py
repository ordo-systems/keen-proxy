#!/usr/bin/env python3
"""Build the bilingual local preview without changing the published docs."""

import argparse
import json
import posixpath
import struct
from html.parser import HTMLParser
from pathlib import Path
from shutil import copyfile
from urllib.parse import urlsplit

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape
from markdown import Markdown
from markdown.extensions.toc import slugify_unicode
from markdown.treeprocessors import Treeprocessor

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
DOCS = ROOT / "docs"
OUTPUT = ROOT / ".agents-work" / "website"
SITE = "https://ordo-systems.github.io/keen-proxy/"
SOURCE = "https://github.com/ordo-systems/keen-proxy"
LOCALES = ("ru", "en")
REFERENCE_PAGES = {"threat-model": "threat-model.md", "releases": "releases/index.md"}
GROUPS = {
    "setup": ("start", "demo", "requirements", "prepare", "install", "openwrt", "first-login", "first-rule"),
    "scenarios": ("presets", "except-ru", "full-tunnel", "router-vpn", "failover", "smart-tv"),
    "panel": ("overview", "connections", "subscriptions", "rules", "clients", "dns", "diagnostics", "journal", "settings"),
    "maintenance": ("backup", "updates", "uninstall"),
    "help": ("help", "panel-access", "site-problems", "support"),
    "reference": ("traffic", "security", "glossary", *REFERENCE_PAGES),
}
GUIDES = tuple(page for group in GROUPS.values() for page in group if page not in REFERENCE_PAGES)
# Both router paths lead to first login. Shared steps must not send readers
# back into the installation instructions for a different platform.
SETUP_BRANCHES = {
    "requirements": ("demo", None),
    "install": ("prepare", "first-login"),
    "openwrt": ("requirements", "first-login"),
    "first-login": (None, "first-rule"),
}
HERO = {"ru": "ru-landing-overview.png", "en": "readme-overview.png"}
SCREENSHOTS = DOCS / "assets" / "screenshots"


def screenshot_name(src):
    """Resolve the output-relative screenshot convention to a local PNG name."""
    path = urlsplit(src).path
    prefix = "../assets/screenshots/"
    if not path.startswith(prefix):
        return None
    name = path.removeprefix(prefix)
    if Path(name).name != name or not name.endswith(".png"):
        raise ValueError(f"Invalid screenshot reference: {src}")
    return name


class ScreenshotDimensions(Treeprocessor):
    """Reserve article screenshot space before loading the full image."""

    def run(self, root):
        for image in root.iter("img"):
            name = screenshot_name(image.get("src", ""))
            if not name:
                continue
            with (SCREENSHOTS / name).open("rb") as source:
                header = source.read(24)
            if len(header) != 24 or header[:8] != b"\x89PNG\r\n\x1a\n" or header[12:16] != b"IHDR":
                raise ValueError(f"Invalid PNG header: {name}")
            width, height = struct.unpack(">II", header[16:24])
            image.set("width", str(width))
            image.set("height", str(height))
            image.set("loading", "lazy")
            image.set("decoding", "async")


def published_route(source):
    """Convert a locale-relative Markdown path to its published MkDocs route."""
    if posixpath.basename(source) == "index.md":
        return source.removesuffix("index.md")
    return source.removesuffix(".md") + "/"


class ReferenceLinks(Treeprocessor):
    """Keep bundled reference links local; send other source links to MkDocs."""

    def __init__(self, md, published, local, source):
        super().__init__(md)
        self.published = published
        self.local = local
        self.source = source

    def run(self, root):
        for link in root.iter("a"):
            url = urlsplit(link.get("href", ""))
            destination = self.local.get(url._replace(query="", fragment="").geturl())
            if self.source and not (url.scheme or url.netloc) and url.path.endswith(".md"):
                source = posixpath.normpath(posixpath.join(posixpath.dirname(self.source), url.path))
                published = self.published + published_route(source)
                destination = self.local.get(published, published)
            if destination:
                link.set("href", urlsplit(destination)._replace(query=url.query, fragment=url.fragment).geturl())


class GuideText(HTMLParser):
    """Collect searchable text by section and discover local screenshot references."""

    def __init__(self):
        super().__init__()
        self.sections = {"": []}
        self.active = self.sections[""]
        self.images = set()
        self.intro = []
        self.in_intro = False
        self.intro_seen = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in {"h2", "h3", "h4", "h5", "h6"} and attrs.get("id"):
            self.active = self.sections.setdefault(attrs["id"], [])
        if tag == "p" and not self.intro_seen and self.active is self.sections[""]:
            self.in_intro = True
            self.intro_seen = True
        if tag == "img" and (name := screenshot_name(attrs.get("src", ""))):
            self.images.add(name)

    def handle_endtag(self, tag):
        if tag == "p":
            self.in_intro = False
        if tag in {"p", "li", "td", "th", "pre", "h2", "h3", "h4", "h5", "h6"}:
            self.active.append(" ")

    def handle_data(self, data):
        self.active.append(data)
        if self.in_intro:
            self.intro.append(data)


def section_index(sections, text, page, title):
    """Index each heading and its own text, including nested sections."""
    for section in sections:
        yield {
            "title": title,
            "section": section["name"],
            "href": f"{page}.html#{section['id']}",
            "text": " ".join("".join(text.sections.get(section["id"], [])).split()),
        }
        yield from section_index(section["children"], text, page, title)


def load_article(path, page, published, local, source):
    """Render and index a trusted Markdown article, preserving MkDocs anchors for references."""
    heading, _, body = path.read_text(encoding="utf-8").lstrip().partition("\n")
    if not heading.startswith("# ") or not heading[2:].strip():
        raise ValueError(f"{path}: expected a plain Markdown H1 as the first line")
    md = Markdown(
        extensions=["toc", "fenced_code", "tables", "attr_list", "admonition"],
        extension_configs={} if source else {"toc": {"slugify": slugify_unicode}},
    )
    md.treeprocessors.register(ScreenshotDimensions(md), "preview_screenshot_dimensions", 4)
    md.treeprocessors.register(ReferenceLinks(md, published, local, source), "preview_reference_links", 4)
    html = md.convert(body)
    if not source and (not md.toc_tokens or any(section["level"] != 2 for section in md.toc_tokens)):
        raise ValueError(f"{path}: expected sections starting with Markdown H2")
    text = GuideText()
    text.feed(html)
    text.close()
    title = heading[2:].strip()
    intro = " ".join("".join(text.intro).split())
    if not source and not intro:
        raise ValueError(f"{path}: expected an introductory paragraph before the first section")
    summary = " ".join("".join(text.sections[""]).split()) if source else intro
    search = [{
        "title": title, "section": "", "href": f"{page}.html",
        "text": summary,
    }, *section_index(md.toc_tokens, text, page, title)]
    return {"title": title, "intro": intro, "body": html, "sections": md.toc_tokens}, search, text.images


def guide_navigation(page):
    """Keep reading within a topic group, with explicit platform branches."""
    for group, items in GROUPS.items():
        if page in items:
            index = items.index(page)
            previous, following = SETUP_BRANCHES.get(
                page, (items[index - 1] if index else None, items[index + 1] if index + 1 < len(items) else None),
            )
            return group, previous, following
    return None, None, None


def build(guide_root=DOCS, output=OUTPUT):
    """Read both locales before writing so missing inputs cannot produce a half-site."""
    env = Environment(
        loader=FileSystemLoader(HERE / "templates"),
        autoescape=select_autoescape(),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    assets = output / "assets"
    images = set(HERO.values())
    pages = {"index.html": env.get_template("redirect.html").render()}
    translations = {
        locale: json.loads((DOCS / locale / "website-preview" / "strings.json").read_text(encoding="utf-8"))
        for locale in LOCALES
    }

    missing = [
        guide_root / locale / "website-preview" / f"{page}.md"
        for locale in LOCALES for page in GUIDES
        if not (guide_root / locale / "website-preview" / f"{page}.md").is_file()
    ]
    if missing:
        paths = "\n".join(f"  {path.relative_to(guide_root)}" for path in missing)
        raise SystemExit(f"Cannot build: {len(missing)} guide sources are missing.\n{paths}")

    versions = {
        path.stem for locale in LOCALES for path in (DOCS / locale / "releases").glob("*.md")
        if path.name != "index.md"
    }
    references = REFERENCE_PAGES | {
        f"release-{version}": f"releases/{version}.md" for version in sorted(versions)
    }

    for locale, alternate in (LOCALES, LOCALES[::-1]):
        directory = guide_root / locale / "website-preview"
        strings = translations[locale]
        guides, index = {}, []
        published = SITE + ("ru/" if locale == "ru" else "")
        local = {published + published_route(source): f"{page}.html" for page, source in references.items()}
        for page in (*GUIDES, *references):
            source = references.get(page)
            path = DOCS / locale / source if source else directory / f"{page}.md"
            guides[page], entries, screenshots = load_article(path, page, published, local, source)
            index.extend(entries)
            images.update(screenshots)
        context = dict(
            lang=locale, alternate=alternate, alternate_name=translations[alternate]["language_name"],
            s=strings, groups=GROUPS, guides=guides,
            demo=SITE + "demo/", source=SOURCE, hero=HERO[locale],
            published=published,
        )
        for page in ("index", "docs", *guides):
            article = guides.get(page)
            template = env.get_template("guide.html" if article else f"{page}.html")
            parent = "releases" if page.startswith("release-") else None
            group, previous, following = ("reference", None, None) if parent else guide_navigation(page)
            pages[f"{locale}/{page}.html"] = template.render(
                **context, page=page, article=article, parent=parent,
                active_group=group, previous_page=previous, next_page=following,
                platform_paths=("prepare", "openwrt") if page == "requirements" else (),
            )
        pages[f"{locale}/search.json"] = json.dumps(index, ensure_ascii=False)

    copies = [(HERE / "static" / name, assets / name) for name in ("site.css", "site.js", "theme.js")]
    copies.append((DOCS / "assets" / "logo.png", assets / "logo.png"))
    copies.extend(
        (SCREENSHOTS / name, assets / "screenshots" / name)
        for name in sorted(images)
    )
    for src, _ in copies:
        if not src.is_file():
            raise FileNotFoundError(f"Missing preview asset: {src.relative_to(ROOT)}")
    for src, dest in copies:
        dest.parent.mkdir(parents=True, exist_ok=True)
        copyfile(src, dest)
    for relative, content in pages.items():
        dest = output / relative
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content + "\n", encoding="utf-8")
    print(f"Built {len(pages) - len(LOCALES) - 1} localized pages and the root redirect in {output.relative_to(ROOT)}/")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--guide-root", type=Path, default=DOCS, help="override docs/ for local fixtures")
    parser.add_argument("--output", type=Path, default=OUTPUT, help="output directory inside .agents-work/")
    args = parser.parse_args()
    output = args.output.resolve()
    if not output.is_relative_to(ROOT / ".agents-work") or output == ROOT / ".agents-work":
        parser.error("--output must be a subdirectory of .agents-work/")
    if args.guide_root.resolve() != DOCS and output.is_relative_to(OUTPUT):
        parser.error("fixture guides must use a separate --output directory")
    build(args.guide_root.resolve(), output)
