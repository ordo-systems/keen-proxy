// Apply a saved preference before the stylesheet paints. CSS follows the system otherwise.
try {
  const savedTheme = localStorage.getItem('keenproxy-website-theme');
  if (savedTheme === 'light' || savedTheme === 'dark') {
    document.documentElement.dataset.theme = savedTheme;
  }
} catch {
  // The system theme still works when storage is disabled.
}
