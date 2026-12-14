(function () {
  try {
    var savedTheme = localStorage.getItem('theme') || 'dark';
    document.documentElement.setAttribute('data-theme', savedTheme);
  } catch {
    document.documentElement.setAttribute('data-theme', 'dark');
  }
})();
