/* TrustCheck – shared UI behaviour (no inline scripts; CSP friendly). */
(function () {
  "use strict";

  // Loading state on submit for forms marked data-loading.
  document.querySelectorAll("form[data-loading]").forEach(function (form) {
    form.addEventListener("submit", function () {
      var btn = form.querySelector("button[type=submit]");
      if (!btn || btn.disabled) return;
      btn.classList.add("is-loading");
      btn.setAttribute("aria-busy", "true");
      // Disable after the browser has captured the submit to avoid double posts.
      setTimeout(function () { btn.disabled = true; }, 0);
    });
  });

  // Animated semicircle risk gauge: <svg class="tc-gauge" data-score="72">.
  document.querySelectorAll("svg.tc-gauge").forEach(function (svg) {
    var arc = svg.querySelector(".value");
    if (!arc) return;
    var score = Math.max(0, Math.min(100, parseInt(svg.getAttribute("data-score"), 10) || 0));
    var length = arc.getTotalLength();
    arc.style.strokeDasharray = length + " " + length;
    arc.style.strokeDashoffset = String(length);
    var label = svg.querySelector(".score");
    requestAnimationFrame(function () {
      requestAnimationFrame(function () {
        arc.style.strokeDashoffset = String(length * (1 - score / 100));
      });
    });
    if (label && !window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      var start = null;
      var step = function (ts) {
        if (!start) start = ts;
        var p = Math.min((ts - start) / 1000, 1);
        label.textContent = String(Math.round(score * p));
        if (p < 1) requestAnimationFrame(step);
      };
      requestAnimationFrame(step);
    }
  });

  // Copy buttons: data-copy-target="#id" copies the target's innerText.
  document.querySelectorAll("[data-copy-target]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var target = document.querySelector(btn.getAttribute("data-copy-target"));
      if (!target) return;
      var text = Array.prototype.map.call(target.querySelectorAll("li"), function (li, i) {
        return (i + 1) + ". " + li.innerText.trim();
      }).join("\n") || target.innerText;
      var done = function () {
        var original = btn.innerHTML;
        btn.innerHTML = '<i class="bi bi-check2" aria-hidden="true"></i> Copied';
        btn.classList.add("copy-ok");
        setTimeout(function () { btn.innerHTML = original; btn.classList.remove("copy-ok"); }, 2000);
      };
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(text).then(done);
      } else {
        var ta = document.createElement("textarea");
        ta.value = text; document.body.appendChild(ta); ta.select();
        try { document.execCommand("copy"); done(); } catch (e) { /* ignore */ }
        document.body.removeChild(ta);
      }
    });
  });

  // Character counters: <textarea data-maxlength="1000" aria-describedby="x-count">.
  document.querySelectorAll("textarea[data-maxlength]").forEach(function (ta) {
    var max = parseInt(ta.getAttribute("data-maxlength"), 10);
    var counter = document.getElementById(ta.id + "-count");
    if (!counter) return;
    var update = function () {
      var n = ta.value.length;
      counter.textContent = n + " / " + max + " characters";
      counter.classList.toggle("near", n > max * 0.9);
    };
    ta.addEventListener("input", update);
    update();
  });

  // Steps checklists: remember ticks only for this page view (no storage).
  document.querySelectorAll(".tc-steps input[type=checkbox]").forEach(function (cb) {
    cb.addEventListener("change", function () {
      var li = cb.closest("li");
      if (li) li.classList.toggle("opacity-50", cb.checked);
    });
  });

  // Progress bars sized from data-width (CSSOM, so no inline style attributes).
  document.querySelectorAll("[data-width]").forEach(function (el) {
    var w = Math.max(0, Math.min(100, parseFloat(el.getAttribute("data-width")) || 0));
    requestAnimationFrame(function () { el.style.width = w + "%"; });
  });

  // Confirm dangerous admin actions.
  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (e) {
      if (!window.confirm(form.getAttribute("data-confirm"))) e.preventDefault();
    });
  });
})();
