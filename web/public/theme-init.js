(function () {
  try {
    var pref = localStorage.getItem('oboard.theme');
    var theme = pref === 'light' || pref === 'dark'
      ? pref
      : (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
    var root = document.documentElement;
    var bg = theme === 'dark' ? '#0a0a0a' : '#fafafa';
    root.dataset.theme = theme;
    root.classList.toggle('dark', theme === 'dark');
    root.style.colorScheme = theme;
    root.style.backgroundColor = bg;
  } catch (e) {}
})();
