# KeenProxy documentation website

This generator builds the bilingual static documentation website deployed to
GitHub Pages, combining the product homepage, task-oriented guides, full
technical reference pages, release history, SVG network diagrams, and legacy
MkDocs redirect pages.

Run these commands from the repository root with Python 3.10 or later for a
local preview:

```sh
python3 -m venv .agents-work/website-venv
.agents-work/website-venv/bin/python -m pip install -r website/requirements.txt
.agents-work/website-venv/bin/python website/build.py --check
python3 -m http.server 8765 --bind 127.0.0.1 --directory .agents-work/website
```

Open [the local preview](http://127.0.0.1:8765/). The root opens the English
homepage (`/en/`); use the language switch or go directly to `/ru/` for Russian.
Run the build command again and refresh the browser after editing. Serve it over
HTTP so that the browser can load the local search index.

To build the production output used by GitHub Pages (with the colocated
standalone demo under `site/demo/`), run `make docs` (or `make docs-preview` to
serve it on `http://127.0.0.1:8097/`), or invoke the generator directly:

```sh
.agents-work/website-venv/bin/python website/build.py --output site --demo-url ../demo/ --check
```

- `templates/` and `static/` own the shared layout, styles, and interactions.
- `docs/{ru,en}/website-preview/` owns the task-oriented guide Markdown and UI
  strings. Start each guide with a plain `#` title, followed by an introductory
  paragraph and `##` sections. The title and intro feed the index, and section
  headings are searchable links. Link to other guides by their output filename,
  for example `first-rule.html`. Use `../assets/screenshots/<name>.png` for
  screenshots from `docs/assets/screenshots/`.
- `build.py` owns the grouped guide manifest, technical reference manifest,
  branch-aware article navigation, and legacy MkDocs URL redirects. Add both
  language versions of a new guide before building. Missing guides fail the
  build before any output is written.
- The reference and technical sections render each locale's `overview.md`,
  `browser-demo.md`, `getting-started.md`, `user-guide.md`, `routing.md`,
  `network-flow.md`, `troubleshooting.md`, `threat-model.md`, `development.md`,
  `releases/index.md`, and version notes in `releases/` directly from `docs/`.
  SVG diagrams from `docs/{ru,en}/network-diagrams/` are copied alongside the
  generated locale pages, and English SVGs are also copied to
  `network-diagrams/` for legacy URL compatibility. Both locales need matching
  version files. Internal Markdown links and
  `https://ordo-systems.github.io/keen-proxy/` links are rewritten to local HTML
  pages with fragments preserved.
- Legacy MkDocs directory routes (`<slug>/index.html`, `ru/<slug>/index.html`,
  and release version routes) redirect to the flat locale pages while preserving
  URL `#fragment` hashes.
- `--output` accepts a subdirectory of `.agents-work/` (default
  `.agents-work/website`) or `site/`. `--demo-url` overrides the interactive
  demo link (defaults to the published demo URL; CI passes `../demo/`).
  `--check` validates every generated HTML page for missing local targets,
  missing `#fragment` anchors, and unrewritten site URLs.

For isolated fixture QA, use `--guide-root <fixture-docs>` with the same
`{ru,en}/website-preview/` directory structure and `--output
.agents-work/<separate-directory>`. The builder reads UI strings and
screenshot assets from the checkout, and refuses to write fixtures into the
default preview directory or `site/`.

Theme changes affect the website, not the existing screenshot images. The
dashboard uses real panel captures with synthetic demo data.
