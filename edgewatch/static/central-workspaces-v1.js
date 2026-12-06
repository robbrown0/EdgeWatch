
(() => {
  const nav = document.querySelector(".section-nav");
  const select = document.getElementById("workspaceView");
  const panels = [...document.querySelectorAll(".dashboard-grid > section")];
  const overview = document.getElementById("overview");
  const strip = document.querySelector(".metric-strip");
  if (!nav || !select || !overview || !strip || !panels.length) return;
  const links = [...nav.querySelectorAll("a")];
  const ids = links.map(link => link.hash.slice(1));
  const groups = new Map();
  for (const panel of panels) {
    let view = "service-health";
    if (panel.id === "operationsOverview") view = panel.id;
    else if (panel.id === "streamingActivityPanel") view = panel.id;
    else if (panel.matches(".map-panel,.flow-panel")) view = "connection-map";
    else if (panel.matches(".viewer-protection-panel,.viewer-activity-panel,.acknowledged-panel,#current-findings") || panel.querySelector("#controlGrid")) view = "edgeProtectionPanel";
    else if (panel.matches(".event-panel")) view = "security-events";
    groups.set(panel, view);
  }
  for (const link of links) select.add(new Option(link.textContent,link.hash.slice(1)));
  function show() {
    const hash = location.hash.slice(1);
    const target = document.getElementById(hash);
    const view = ids.includes(hash) ? hash : groups.get(target?.closest(".dashboard-grid > section")) || "overview";
    for (const [panel,group] of groups) panel.classList.toggle("outside-view",view !== group);
    for (const item of [overview,strip]) item.classList.toggle("outside-view",view !== "overview");
    for (const link of links) {
      if (link.hash === "#"+view) link.setAttribute("aria-current","page");
      else link.removeAttribute("aria-current");
    }
    select.value = view;
    document.body.dataset.workspace = view;
    requestAnimationFrame(() => {
      if (hash && hash !== view && target) target.scrollIntoView();
      else window.scrollTo(0,0);
      window.dispatchEvent(new Event("resize"));
    });
  }
  select.addEventListener("change",()=>{location.hash=select.value;});
  window.addEventListener("hashchange",show);
  show();
})();
