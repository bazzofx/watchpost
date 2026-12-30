// static/app/core/state.js
"use strict";
// Watchpost UI shell and the classic views. All server data is rendered with textContent
// (via el()), never innerHTML. The SOC dashboard and live stream live in dashboard.js; its
// charts are SVG strings from charts.js/map.js with every text value escaped.

const state = { user: null, csrf: null, view: "dashboard", viewId: null, keys: null, restore: null, focusSearch: false };
const detailTrail = [];
const ROLE_RANK = { viewer: 1, analyst: 2, admin: 3 };
const can = (role) => state.user && ROLE_RANK[state.user.role] >= ROLE_RANK[role];

// The document is the scroll surface. Hash routes and in-page targets keep their destinations.
history.scrollRestoration = "manual";
window.addEventListener("load", () => {
  const target = document.getElementById(location.hash.slice(1));
  if (target) target.scrollIntoView(); else window.scrollTo(0, 0);
});

const Motion = {
  reduced: window.matchMedia("(prefers-reduced-motion: reduce)"),
  observer: null,
  intro(node) {
    if (!this.reduced.matches) node.classList.add("load-intro");
  },
  reveal(root) {
    this.observer?.disconnect();
    if (this.reduced.matches || !window.IntersectionObserver) return;
    this.observer = new IntersectionObserver((entries, observer) => {
      for (const entry of entries) {
        if (!entry.isIntersecting) continue;
        entry.target.classList.remove("reveal-pending");
        observer.unobserve(entry.target);
      }
    }, { threshold: 0.05 });
    const sections = root.querySelectorAll(":scope > .card, :scope > .grid > .card, :scope > .kpis > .kpi, :scope > .soc > .panel");
    for (const section of sections) {
      section.classList.add("scroll-reveal", "reveal-pending");
      this.observer.observe(section);
    }
  },
};
Motion.reduced.addEventListener("change", () => {
  Motion.observer?.disconnect();
  document.querySelectorAll(".reveal-pending").forEach((node) => node.classList.remove("reveal-pending"));
});
