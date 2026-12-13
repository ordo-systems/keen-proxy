const root = document.documentElement;
const themeButton = document.querySelector('[data-theme-toggle]');
const colorPreference = matchMedia('(prefers-color-scheme: dark)');

function isDark() {
  return root.dataset.theme ? root.dataset.theme === 'dark' : colorPreference.matches;
}

function updateThemeControl() {
  themeButton.setAttribute('aria-pressed', String(isDark()));
}

themeButton.hidden = false;
updateThemeControl();
colorPreference.addEventListener('change', updateThemeControl);
themeButton.addEventListener('click', () => {
  root.dataset.theme = isDark() ? 'light' : 'dark';
  updateThemeControl();
  try {
    localStorage.setItem('keenproxy-website-theme', root.dataset.theme);
  } catch {
    // The preference remains active on this page.
  }
});

const dialog = document.querySelector('[data-search]');
const input = document.querySelector('#search-input');
const status = document.querySelector('.search-status');
const results = document.querySelector('.search-results');
let searchIndex;
let loading;
let opener;

function normalize(text) {
  return text.toLocaleLowerCase(root.lang).replaceAll('\u0451', '\u0435').trim();
}

function renderResults() {
  if (!searchIndex) return;
  const term = normalize(input.value);
  const words = term.split(/\s+/);
  const matches = term ? searchIndex.flatMap(entry => {
    if (!words.every(word => entry.haystack.includes(word))) return [];
    const score = entry.heading === term ? 6
      : entry.heading.includes(term) ? 5
      : words.every(word => entry.heading.includes(word)) ? 4
      : entry.body.includes(term) ? 2 : 1;
    return [{ entry, score }];
  }).sort((a, b) => b.score - a.score) : [];
  const visible = matches.slice(0, 12);

  const count = visible.length < matches.length ? `${visible.length} / ${matches.length}` : `${matches.length}`;
  status.textContent = !term ? '' : matches.length ? `${dialog.dataset.count} ${count}` : dialog.dataset.empty;
  results.replaceChildren(...visible.map(({ entry }) => {
    const item = document.createElement('li');
    const link = document.createElement('a');
    link.href = entry.href;
    link.textContent = entry.section || entry.title;
    if (entry.section) {
      const guide = document.createElement('small');
      guide.textContent = entry.title;
      link.append(guide);
    }
    link.addEventListener('click', () => dialog.close());
    item.append(link);
    return item;
  }));
}

async function showSearch(button) {
  opener = button;
  input.value = '';
  results.replaceChildren();
  status.textContent = searchIndex ? '' : dialog.dataset.loading;
  dialog.showModal();
  try {
    // Each locale has its own index, generated from the same guides the visitor reads.
    loading ??= fetch('search.json').then(response => {
      if (!response.ok) throw new Error('Search index unavailable');
      return response.json();
    });
    searchIndex ??= (await loading).map(entry => ({
      ...entry,
      heading: normalize(entry.section || entry.title),
      body: normalize(entry.text),
      haystack: normalize(`${entry.section} ${entry.title} ${entry.text}`),
    }));
    renderResults();
  } catch {
    loading = undefined;
    status.textContent = dialog.dataset.error;
  }
}

if (typeof dialog.showModal === 'function') {
  for (const button of document.querySelectorAll('[data-search-open]')) {
    button.hidden = false;
    button.addEventListener('click', () => showSearch(button));
  }
  input.addEventListener('input', renderResults);
  dialog.addEventListener('keydown', event => {
    // A native search input may otherwise consume Escape to clear its value.
    if (event.key === 'Escape') {
      event.preventDefault();
      dialog.close();
    }
  });
  dialog.addEventListener('close', () => opener?.focus({ preventScroll: true }));
}

const article = document.querySelector('[data-reading]');
if (article) {
  for (const image of article.querySelectorAll('img[loading="lazy"]')) {
    if (image.closest('a')) continue;
    const link = document.createElement('a');
    link.className = 'screenshot-link';
    link.href = image.getAttribute('src');
    link.title = article.dataset.image;
    link.setAttribute('aria-label', `${article.dataset.image}: ${image.alt}`);
    image.before(link);
    link.append(image);
  }

  if (navigator.clipboard?.writeText) {
    for (const code of article.querySelectorAll('pre > code')) {
      const pre = code.parentElement;
      const block = document.createElement('div');
      block.className = 'code-block';
      const toolbar = document.createElement('div');
      toolbar.className = 'code-toolbar';
      const feedback = document.createElement('span');
      feedback.className = 'code-feedback';
      feedback.setAttribute('role', 'status');
      const copy = document.createElement('button');
      copy.className = 'control';
      copy.type = 'button';
      copy.textContent = article.dataset.copy;
      copy.addEventListener('click', async () => {
        feedback.textContent = '';
        try {
          await navigator.clipboard.writeText(code.textContent.replace(/\n$/, ''));
          feedback.textContent = article.dataset.copied;
        } catch {
          feedback.textContent = article.dataset.copyError;
        }
      });
      toolbar.append(feedback, copy);
      pre.before(block);
      block.append(toolbar, pre);
    }
  }

  function markSection() {
    for (const link of document.querySelectorAll('.toc a, .mobile-toc a')) {
      if (link.hash === location.hash) link.setAttribute('aria-current', 'location');
      else link.removeAttribute('aria-current');
    }
  }
  markSection();
  addEventListener('hashchange', markSection);
}
