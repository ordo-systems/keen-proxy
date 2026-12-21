# KeenProxy website preview

This is a local, bilingual static preview with a product homepage and a
task-oriented guide library. It does not replace the published MkDocs site
or build a new copy of the router panel. The demo buttons point to the existing
public browser demo; `demo.html` is the local guide to using it.

Run these commands from the repository root with Python 3.10 or later:

```sh
python3 -m venv .agents-work/website-venv
.agents-work/website-venv/bin/python -m pip install -r docs/mkdocs/requirements.txt
.agents-work/website-venv/bin/python website/build.py
python3 -m http.server 8765 --bind 127.0.0.1 --directory .agents-work/website
```

Open [the local preview](http://127.0.0.1:8765/). The root opens the Russian
homepage; use the language switch or go directly to `/en/`. Run the build
command again and refresh the browser after editing. Serve it over HTTP so that
the browser can load the local search index.

- `templates/` and `static/` own the shared layout, styles, and interactions.
- `docs/{ru,en}/website-preview/` owns the guide Markdown and UI strings.
  Start each guide with a plain `#` title, followed by an introductory paragraph
  and `##` sections. The title and intro feed the index, and section headings are
  searchable links. Link to other guides by their output filename, for example
  `first-rule.html`. Use `../assets/screenshots/<name>.png` for screenshots
  from the existing `docs/assets/screenshots/` collection.
- `build.py` owns the grouped guide manifest and branch-aware article navigation.
  Add both language versions of a new guide before building. The output lives
  under the ignored `.agents-work/website/` directory. Missing guides fail the
  build before any output is written.
- The reference section also renders each locale's existing `threat-model.md`,
  `releases/index.md`, and version notes in `releases/` directly from `docs/`.
  The flat output uses `threat-model.html`, `releases.html`, and
  `release-<version>.html`. Both locales need the same version files. Links
  between these pages stay local; links to other MkDocs pages go to the
  published documentation. Version notes are searchable and listed under
  release history, not in the guide sidebar.

For isolated fixture QA, use `--guide-root <fixture-docs>` with the same
`{ru,en}/website-preview/` directory structure and `--output
.agents-work/<separate-directory>`. The builder reads UI strings and
screenshot assets from the checkout, and refuses to write fixtures into the
normal served output.

Theme changes affect the website, not the existing screenshot images. The
dashboard uses real panel captures with synthetic demo data.
