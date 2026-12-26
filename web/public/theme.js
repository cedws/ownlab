// Set the theme before the first paint: a file of its own, since the
// console's CSP allows no inline scripts. src/lib/prefs.ts sets it from then on.
(function () {
  var t = null;
  try {
    t = localStorage.getItem("ownlab.theme");
  } catch (e) {}
  if (t === "system") t = matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  document.documentElement.dataset.theme = t === "light" ? "light" : "dark";
})();
