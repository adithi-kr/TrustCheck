/* Chart.js renderers. Data comes from <script type="application/json"> blocks
   (not executed, so allowed by the CSP). Each chart has an accessible title
   and a data table fallback in the page. */
(function () {
  "use strict";
  if (typeof Chart === "undefined") {
    document.querySelectorAll(".chart-fallback-note").forEach(function (el) { el.hidden = false; });
    return;
  }
  var NAVY = "#0B1F3A", TEAL = "#14B8A6";
  var PALETTE = ["#0B1F3A", "#14B8A6", "#F59E0B", "#EF4444", "#6366F1", "#0EA5A4", "#94A3B8", "#22C55E", "#A855F7"];
  Chart.defaults.font.family = getComputedStyle(document.body).fontFamily;
  Chart.defaults.color = "#526077";
  Chart.defaults.plugins.legend.labels.usePointStyle = true;

  function readJSON(id) {
    var el = document.getElementById(id);
    if (!el) return null;
    try { return JSON.parse(el.textContent); } catch (e) { return null; }
  }
  function reduceMotion() { return window.matchMedia("(prefers-reduced-motion: reduce)").matches; }

  function bar(canvasId, labels, datasets, opts) {
    var el = document.getElementById(canvasId);
    if (!el) return null;
    return new Chart(el, {
      type: "bar",
      data: { labels: labels, datasets: datasets },
      options: Object.assign({
        responsive: true, maintainAspectRatio: false, animation: reduceMotion() ? false : undefined,
        plugins: { legend: { display: datasets.length > 1 } },
        scales: { y: { beginAtZero: true, ticks: { precision: 0 }, grid: { color: "#EEF2F7" } }, x: { grid: { display: false } } }
      }, opts || {})
    });
  }

  // ---- Insights page
  var insights = readJSON("insights-data");
  if (insights) {
    bar("chart-categories", insights.categories.labels, [{
      label: (insights.i18n && insights.i18n.reviewed) || "Reviewed reports", data: insights.categories.counts, backgroundColor: NAVY, borderRadius: 8, maxBarThickness: 42
    }], { indexAxis: "y", scales: { x: { beginAtZero: true, ticks: { precision: 0 } }, y: { grid: { display: false } } } });

    var dEl = document.getElementById("chart-share");
    if (dEl) {
      new Chart(dEl, {
        type: "doughnut",
        data: { labels: insights.categories.labels, datasets: [{ data: insights.categories.counts, backgroundColor: PALETTE, borderWidth: 2, borderColor: "#fff" }] },
        options: { responsive: true, maintainAspectRatio: false, cutout: "62%", animation: reduceMotion() ? false : undefined,
          plugins: { legend: { position: "bottom" } } }
      });
    }

    var trend = bar("chart-trend", insights.monthly.labels, [{
      label: (insights.i18n && insights.i18n.reports) || "Reports", data: insights.monthly.counts, backgroundColor: TEAL, borderRadius: 8, maxBarThickness: 48
    }]);
    document.querySelectorAll("[data-trend]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var key = btn.getAttribute("data-trend");
        document.querySelectorAll("[data-trend]").forEach(function (b) {
          b.classList.toggle("active", b === btn);
          b.setAttribute("aria-pressed", b === btn ? "true" : "false");
        });
        if (!trend) return;
        trend.data.labels = insights[key].labels;
        trend.data.datasets[0].data = insights[key].counts;
        trend.update();
        var cap = document.getElementById("trend-caption");
        if (cap) cap.textContent = cap.getAttribute(key === "weekly" ? "data-weekly" : "data-monthly") || (key === "weekly" ? "Reports per week" : "Reports per month");
      });
    });
  }

  // ---- Loan page
  var loan = readJSON("loan-data");
  if (loan) {
    bar("chart-loan", loan.labels || ["Amount offered", "You actually receive", "You must repay"], [{
      label: "₹", data: [loan.amount, loan.net_received, loan.total_repayment],
      backgroundColor: ["#94A3B8", TEAL, "#EF4444"], borderRadius: 10, maxBarThickness: 70
    }], { plugins: { legend: { display: false },
      tooltip: { callbacks: { label: function (c) { return "₹" + Number(c.raw).toLocaleString("en-IN"); } } } },
      scales: { y: { beginAtZero: true, ticks: { callback: function (v) { return "₹" + Number(v).toLocaleString("en-IN"); } } }, x: { grid: { display: false } } } });
  }
})();
