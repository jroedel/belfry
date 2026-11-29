// live.js refreshes the live parts of a console page (docs/09, "Live
// updates"). An element with data-live="<path>" has its contents replaced,
// every few seconds, by the HTML fragment belfry answers at that path; the
// rest of the page stays as it was rendered. data-every sets the seconds,
// 3 unless given. A tab that isn't showing doesn't ask, and an answer
// that isn't the fragment (a signed-out session's redirect, an error)
// leaves what is there.
"use strict";
document.querySelectorAll("[data-live]").forEach(function (el) {
  var every = (parseInt(el.getAttribute("data-every"), 10) || 3) * 1000;
  var path = el.getAttribute("data-live");
  function again() { setTimeout(tick, every); }
  function tick() {
    if (document.hidden) { again(); return; }
    fetch(path, { credentials: "same-origin", redirect: "manual", headers: { "Accept": "text/html" } })
      .then(function (r) { return r.ok ? r.text() : null; })
      .then(function (html) { if (html !== null) { el.innerHTML = html; } })
      .catch(function () {})
      .then(again);
  }
  again();
});
