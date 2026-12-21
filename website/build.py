#!/usr/bin/env python3
"""Build the bilingual KeenProxy documentation website."""

import argparse
import json
import posixpath
import re
import struct
import sys
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path
from shutil import copyfile
from urllib.parse import unquote, urlsplit

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape
from markdown import Markdown
from markdown.extensions.toc import slugify_unicode
from markdown.treeprocessors import Treeprocessor

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
DOCS = ROOT / "docs"
OUTPUT = ROOT / ".agents-work" / "website"
SITE_OUTPUT = ROOT / "site"
SITE = "https://ordo-systems.github.io/keen-proxy/"
SOURCE = "https://github.com/ordo-systems/keen-proxy"
LOCALES = ("ru", "en")
REFERENCE_PAGES = {
    "technical-overview": "overview.md",
    "browser-demo": "browser-demo.md",
    "getting-started": "getting-started.md",
    "user-guide": "user-guide.md",
    "routing": "routing.md",
    "network-flow": "network-flow.md",
    "troubleshooting": "troubleshooting.md",
    "threat-model": "threat-model.md",
    "development": "development.md",
    "releases": "releases/index.md",
}
GROUPS = {
    "setup": ("start", "demo", "requirements", "prepare", "install", "openwrt", "first-login", "first-rule"),
    "scenarios": ("presets", "except-ru", "full-tunnel", "router-vpn", "failover", "smart-tv"),
    "panel": ("overview", "connections", "subscriptions", "rules", "clients", "dns", "diagnostics", "journal", "settings"),
    "maintenance": ("backup", "updates", "uninstall"),
    "help": ("help", "panel-access", "site-problems", "support"),
    "reference": ("traffic", "security", "glossary", "threat-model", "releases"),
    "technical": (
        "technical-overview", "browser-demo", "getting-started", "user-guide",
        "routing", "network-flow", "troubleshooting", "development",
    ),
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
    """Rewrite site URLs and relative Markdown links to local HTML pages."""

    def __init__(self, md, published, local, source):
        super().__init__(md)
        self.published = published
        self.local = local
        self.source = source

    def run(self, root):
        for link in root.iter("a"):
            url = urlsplit(link.get("href", ""))
            base_url = url._replace(query="", fragment="").geturl()
            destination = self.local.get(base_url) or self.local.get(base_url + "/")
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


def load_article(path, page, published, local, source, demo_url):
    """Render and index a trusted Markdown article, preserving MkDocs anchors for references."""
    raw = path.read_text(encoding="utf-8").lstrip()
    heading, _, body = raw.partition("\n")
    if not heading.startswith("# ") or not heading[2:].strip():
        raise ValueError(f"{path}: expected a plain Markdown H1 as the first line")
    md = Markdown(
        extensions=["toc", "fenced_code", "tables", "attr_list", "admonition", "md_in_html"],
        extension_configs={} if source else {"toc": {"slugify": slugify_unicode}},
    )
    md.treeprocessors.register(ScreenshotDimensions(md), "preview_screenshot_dimensions", 4)
    md.treeprocessors.register(ReferenceLinks(md, published, local, source), "preview_reference_links", 4)
    if source:
        html = md.convert(raw)
        html = re.sub(r"\A<h1\b[^>]*>.*?</h1>\s*", "", html, count=1, flags=re.DOTALL)
        html = re.sub(r'href="(?:\.\./)+demo/"', f'href="{demo_url}"', html)
        sections = []
        for token in md.toc_tokens:
            sections.extend(token["children"] if token["level"] == 1 else [token])
    else:
        html = md.convert(body)
        sections = md.toc_tokens
    if not source and (not sections or any(section["level"] != 2 for section in sections)):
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
    }, *section_index(sections, text, page, title)]
    return {"title": title, "intro": intro, "body": html, "sections": sections}, search, text.images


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


class PageChecker(HTMLParser):
    """Collect element IDs and outbound local/asset/refresh references from an HTML page."""

    REF_ATTRS = {
        "a": "href",
        "link": "href",
        "script": "src",
        "img": "src",
        "source": "src",
        "video": "src",
        "iframe": "src",
    }

    def __init__(self):
        super().__init__()
        self.ids = set()
        self.refs = []

    def handle_starttag(self, tag, attrs):
        attr_map = dict(attrs)
        if element_id := attr_map.get("id"):
            self.ids.add(element_id)
        if attr_name := self.REF_ATTRS.get(tag):
            if value := attr_map.get(attr_name):
                self.refs.append((tag, value))
        if tag == "meta" and attr_map.get("http-equiv", "").lower() == "refresh":
            content = attr_map.get("content", "")
            if match := re.search(r"url\s*=\s*([^;\s]+)", content, re.IGNORECASE):
                self.refs.append(("meta-refresh", match.group(1).strip("'\"")))


def check_output(output, html_files, demo_url):
    """Verify every generated HTML file has valid local links, assets, fragments, and no stale site URLs."""
    ids_by_file = {}
    refs_by_file = {}
    for rel in html_files:
        path = (output / rel).resolve()
        parser = PageChecker()
        parser.feed(path.read_text(encoding="utf-8"))
        parser.close()
        ids_by_file[path] = parser.ids
        refs_by_file[path] = parser.refs

    errors = []
    ref_count = 0
    for path, refs in refs_by_file.items():
        rel_path = path.relative_to(output).as_posix()
        for tag, raw_ref in refs:
            ref_count += 1
            parsed = urlsplit(raw_ref)
            if parsed.scheme in {"mailto", "tel", "javascript", "data"}:
                continue
            if parsed.scheme in {"http", "https"}:
                if raw_ref.startswith(SITE) and raw_ref != demo_url:
                    if rel_path == "404.html":
                        target = (output / unquote(raw_ref.removeprefix(SITE))).resolve()
                        if not target.is_relative_to(output) or not target.is_file():
                            errors.append(f"{rel_path}: missing site target in <{tag}>: {raw_ref}")
                    else:
                        errors.append(f"{rel_path}: unrewritten site URL in <{tag}>: {raw_ref}")
                continue
            if raw_ref == demo_url:
                target = (path.parent / unquote(parsed.path)).resolve()
                if not target.is_relative_to(output):
                    errors.append(f"{rel_path}: demo URL escapes output root in <{tag}>: {raw_ref}")
                continue

            if not parsed.path:
                target_html = path
            else:
                target = (path.parent / unquote(parsed.path)).resolve()
                if not target.is_relative_to(output):
                    errors.append(f"{rel_path}: reference escapes output root in <{tag}>: {raw_ref}")
                    continue
                if target.is_dir():
                    index_html = target / "index.html"
                    if not index_html.is_file():
                        errors.append(f"{rel_path}: missing directory index for <{tag}>: {raw_ref}")
                        continue
                    target_html = index_html
                elif target.is_file():
                    target_html = target if target.suffix == ".html" else None
                else:
                    errors.append(f"{rel_path}: missing target for <{tag}>: {raw_ref}")
                    continue

            if parsed.fragment:
                fragment = unquote(parsed.fragment)
                if target_html is None or target_html not in ids_by_file:
                    errors.append(f"{rel_path}: fragment on non-HTML target in <{tag}>: {raw_ref}")
                elif fragment not in ids_by_file[target_html]:
                    errors.append(f"{rel_path}: missing fragment #{fragment} in <{tag}>: {raw_ref}")

    root_index = (output / "index.html").resolve()
    if ("meta-refresh", "en/index.html") not in refs_by_file.get(root_index, []):
        errors.append("index.html: expected meta-refresh redirect to en/index.html")
    required_legacy_paths = (
        "network-diagrams/interception.svg",
        "getting-started/index.html",
        "ru/getting-started/index.html",
        "threat-model/index.html",
        "browser-demo/index.html",
        "overview/index.html",
        "releases/1.2.1/index.html",
    )
    for rel in required_legacy_paths:
        if not (output / rel).is_file():
            errors.append(f"missing required legacy path: {rel}")

    if not (output / "404.html").is_file():
        errors.append("missing required file: 404.html")

    sitemap_path = output / "sitemap.xml"
    if not sitemap_path.is_file():
        errors.append("missing required file: sitemap.xml")
    else:
        try:
            sitemap_root = ET.parse(sitemap_path).getroot()
        except ET.ParseError as exc:
            errors.append(f"sitemap.xml: invalid XML: {exc}")
        else:
            ns = "{http://www.sitemaps.org/schemas/sitemap/0.9}"
            urls = sitemap_root.findall(f"{ns}url")
            if not urls:
                errors.append("sitemap.xml: expected non-empty <url> list")
            for url_elem in urls:
                loc = url_elem.findtext(f"{ns}loc", "")
                if not loc.startswith(SITE):
                    errors.append(f"sitemap.xml: unexpected <loc>: {loc}")
                else:
                    target = (output / unquote(loc.removeprefix(SITE))).resolve()
                    if not target.is_relative_to(output) or not target.is_file():
                        errors.append(f"sitemap.xml: missing target for <loc>: {loc}")

    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        raise SystemExit(f"Verification failed with {len(errors)} error(s) across {len(html_files)} HTML files.")
    print(f"Checked {len(html_files)} HTML files, {ref_count} references: OK")


def build(guide_root=DOCS, output=OUTPUT, demo_url=SITE + "demo/", check=False):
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
    legacy_redirect = env.get_template("legacy-redirect.html")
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
    titles_by_locale = {}
    canonical_pages = []

    for locale, alternate in (LOCALES, LOCALES[::-1]):
        directory = guide_root / locale / "website-preview"
        strings = translations[locale]
        guides, index = {}, []
        published = SITE + ("ru/" if locale == "ru" else "")
        local = {
            published: "index.html",
            SITE + "demo/": demo_url,
            **{published + published_route(source): f"{page}.html" for page, source in references.items()},
        }
        for page in (*GUIDES, *references):
            source = references.get(page)
            path = DOCS / locale / source if source else directory / f"{page}.md"
            guides[page], entries, screenshots = load_article(path, page, published, local, source, demo_url)
            index.extend(entries)
            images.update(screenshots)
        titles_by_locale[locale] = {page: data["title"] for page, data in guides.items()}
        context = dict(
            lang=locale, alternate=alternate, alternate_name=translations[alternate]["language_name"],
            s=strings, groups=GROUPS, guides=guides,
            demo=demo_url, source=SOURCE, hero=HERO[locale],
            published=published,
        )
        for page in ("index", "docs", *guides):
            article = guides.get(page)
            template = env.get_template("guide.html" if article else f"{page}.html")
            parent = "releases" if page.startswith("release-") else None
            group, previous, following = ("reference", None, None) if parent else guide_navigation(page)
            rel_page = f"{locale}/{page}.html"
            canonical_pages.append(rel_page)
            pages[rel_page] = template.render(
                **context, page=page, article=article, parent=parent,
                active_group=group, previous_page=previous, next_page=following,
                platform_paths=("prepare", "openwrt") if page == "requirements" else (),
            )
        pages[f"{locale}/search.json"] = json.dumps(index, ensure_ascii=False)

    pages["404.html"] = env.get_template("404.html").render(
        site=SITE,
        en=translations["en"],
        ru=translations["ru"],
        ru_heading="\u0421\u0442\u0440\u0430\u043d\u0438\u0446\u0430 \u043d\u0435 \u043d\u0430\u0439\u0434\u0435\u043d\u0430",
        ru_body="\u0417\u0430\u043f\u0440\u043e\u0448\u0435\u043d\u043d\u0430\u044f \u0441\u0442\u0440\u0430\u043d\u0438\u0446\u0430 \u043d\u0435 \u0441\u0443\u0449\u0435\u0441\u0442\u0432\u0443\u0435\u0442 \u0438\u043b\u0438 \u0431\u044b\u043b\u0430 \u043f\u0435\u0440\u0435\u043c\u0435\u0449\u0435\u043d\u0430.",
    )

    urlset = ET.Element("urlset", xmlns="http://www.sitemaps.org/schemas/sitemap/0.9")
    for rel_page in sorted(canonical_pages):
        url_elem = ET.SubElement(urlset, "url")
        ET.SubElement(url_elem, "loc").text = SITE + rel_page
    ET.indent(urlset, space="  ")
    pages["sitemap.xml"] = ET.tostring(urlset, encoding="unicode", xml_declaration=True)

    legacy_slugs = {
        published_route(source).rstrip("/"): page
        for page, source in REFERENCE_PAGES.items()
    }
    for slug, page in legacy_slugs.items():
        pages[f"{slug}/index.html"] = legacy_redirect.render(
            lang="en", target=f"../en/{page}.html", title=titles_by_locale["en"][page],
        )
        pages[f"ru/{slug}/index.html"] = legacy_redirect.render(
            lang="ru", target=f"../{page}.html", title=titles_by_locale["ru"][page],
        )
    for version in sorted(versions):
        release_page = f"release-{version}"
        pages[f"releases/{version}/index.html"] = legacy_redirect.render(
            lang="en", target=f"../../en/{release_page}.html", title=titles_by_locale["en"][release_page],
        )
        pages[f"ru/releases/{version}/index.html"] = legacy_redirect.render(
            lang="ru", target=f"../../{release_page}.html", title=titles_by_locale["ru"][release_page],
        )

    copies = [(HERE / "static" / name, assets / name) for name in ("site.css", "site.js", "theme.js")]
    copies.append((DOCS / "assets" / "logo.png", assets / "logo.png"))
    copies.append((DOCS / "assets" / "ordo-systems-logo.png", assets / "ordo-systems-logo.png"))
    copies.extend(
        (SCREENSHOTS / name, assets / "screenshots" / name)
        for name in sorted(images)
    )
    for locale in LOCALES:
        diagrams_dir = DOCS / locale / "network-diagrams"
        if diagrams_dir.is_dir():
            for svg in sorted(diagrams_dir.glob("*.svg")):
                copies.append((svg, output / locale / "network-diagrams" / svg.name))
                if locale == "en":
                    copies.append((svg, output / "network-diagrams" / svg.name))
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
    html_files = [rel for rel in pages if rel.endswith(".html")]
    print(f"Built {len(html_files)} HTML pages in {output.relative_to(ROOT)}/")
    if check:
        check_output(output, html_files, demo_url)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--guide-root", type=Path, default=DOCS, help="override docs/ for local fixtures")
    parser.add_argument("--output", type=Path, default=OUTPUT, help="output directory inside .agents-work/ or site/")
    parser.add_argument("--demo-url", default=SITE + "demo/", help="URL for the interactive browser demo")
    parser.add_argument("--check", action="store_true", help="validate generated HTML links, assets, and fragments")
    args = parser.parse_args()
    output = args.output.resolve()
    in_agents_work = output.is_relative_to(ROOT / ".agents-work") and output != ROOT / ".agents-work"
    if not (in_agents_work or output == SITE_OUTPUT):
        parser.error("--output must be a subdirectory of .agents-work/ or site/")
    if args.guide_root.resolve() != DOCS and (output.is_relative_to(OUTPUT) or output.is_relative_to(SITE_OUTPUT)):
        parser.error("fixture guides must use a separate --output directory")
    build(args.guide_root.resolve(), output, demo_url=args.demo_url, check=args.check)
