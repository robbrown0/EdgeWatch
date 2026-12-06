"use strict";

(() => {
  const VERSION = "0.5.9";
  // Operations evaluates the current snapshot. No additional history is retained by this view.

  function operationsStatusClass(status) {
    const value = String(status || "unknown").toLowerCase();
    if (value === "healthy") return "good";
    if (value === "degraded") return "warn";
    if (value === "unavailable") return "bad";
    return "unknown";
  }

  function operationsStatusLabel(status) {
    const value = String(status || "unknown").toLowerCase();
    return {
      configured: "Configured",
      healthy: "Healthy",
      degraded: "Degraded",
      unavailable: "Unavailable",
      unknown: "Unknown",
    }[value] || "Unknown";
  }

  function operationsSummaryCard(label, value, detail, status, action) {
    const card = node("button", `operations-summary-card ${operationsStatusClass(status)}`);
    card.type = "button";
    card.appendChild(node("span", "", label));
    card.appendChild(node("strong", "", value));
    card.appendChild(node("small", "", detail));
    card.addEventListener("click", action);
    return card;
  }

  function openOperationsDrawer(item, eyebrow = "OPERATIONS INTELLIGENCE") {
    if (!item || typeof showInsightDrawer !== "function") return;
    const status = operationsStatusLabel(item.status);
    showInsightDrawer({
      eyebrow,
      title: item.title || "Operational detail",
      subtitle: `${item.category || "Operations"} · ${status}`,
      render(body) {
        const stats = node("div", "metric-detail-grid");
        stats.appendChild(insightStat("Status", status));
        stats.appendChild(insightStat("Category", item.category || "Operations"));
        stats.appendChild(insightStat("User impact", item.affects_users ? "Possible or confirmed" : "Not identified"));
        stats.appendChild(insightStat("Source", item.source || "Current snapshot"));
        body.appendChild(stats);

        for (const [heading, value] of [
          ["Current assessment", item.summary],
          ["Technical detail", item.detail],
          ["Likely impact", item.impact],
          ["Suggested check", item.action],
        ]) {
          if (!value) continue;
          body.appendChild(insightSection(heading));
          const section = node("section", "operations-drawer-section");
          section.appendChild(node("p", "", value));
          body.appendChild(section);
        }
      },
    });
  }

  function openOperationsCollection(title, rows, subtitle) {
    if (typeof showInsightDrawer !== "function") return;
    const items = Array.isArray(rows) ? rows : [];
    showInsightDrawer({
      eyebrow: "OPERATIONS INTELLIGENCE",
      title,
      subtitle,
      render(body) {
        if (!items.length) {
          body.appendChild(node("div", "empty-state", "No matching current operational items."));
          return;
        }
        const list = node("div", "operations-issue-list");
        items.forEach((item) => list.appendChild(operationsIssueCard(item)));
        body.appendChild(list);
      },
    });
  }

  function operationsIssueCard(item) {
    const statusClass = operationsStatusClass(item.status);
    const card = node("button", `operations-issue-card ${statusClass}`);
    card.type = "button";
    card.appendChild(node("span", "operations-issue-icon", statusClass === "bad" ? "!" : statusClass === "warn" ? "△" : "i"));
    const copy = node("span", "operations-issue-copy");
    copy.appendChild(node("span", "", item.category || "Operations"));
    copy.appendChild(node("strong", "", item.title || "Operational item"));
    copy.appendChild(node("small", "", item.summary || "No current summary was supplied."));
    card.appendChild(copy);
    card.appendChild(node("span", "operations-issue-state", operationsStatusLabel(item.status)));
    card.addEventListener("click", () => openOperationsDrawer(item));
    return card;
  }

  function renderOperations(snapshot) {
    const operations = snapshot?.operations;
    const container = $("operationsIssueList");
    const summary = $("operationsSummary");
    const grid = $("operationsSummaryGrid");
    if (!operations || !container || !summary || !grid) return;

    const checks = Array.isArray(operations.checks) ? operations.checks : [];
    const issues = checks.filter((item) => ["degraded", "unavailable", "unknown"].includes(String(item?.status || "")));
    const userIssues = issues.filter((item) => Boolean(item?.affects_users));
    const overall = operations.overall || {};
    const userImpact = operations.user_impact || {};
    const threats = operations.threats || {};
    const capacity = operations.capacity || {};

    setStatusBadge(summary, overall.label || operationsStatusLabel(overall.status), operationsStatusClass(overall.status));

    clear(grid);
    grid.appendChild(
      operationsSummaryCard(
        "Platform status",
        overall.label || operationsStatusLabel(overall.status),
        overall.summary || "Current dependency evaluation unavailable.",
        overall.status,
        () => openOperationsCollection("Platform status", issues, `${issues.length} current item${issues.length === 1 ? "" : "s"} need attention`)
      )
    );
    grid.appendChild(
      operationsSummaryCard(
        "User impact",
        String(userImpact.level || "none").replace(/^./, (value) => value.toUpperCase()),
        userImpact.summary || "No current user impact is identified.",
        userIssues.some((item) => item.status === "unavailable") ? "unavailable" : userIssues.length ? "degraded" : "healthy",
        () => openOperationsCollection("User impact", userIssues, userImpact.summary || "Current user-facing dependency assessment")
      )
    );
    grid.appendChild(
      operationsSummaryCard(
        "Active threats",
        String(number(threats.count)),
        threats.summary || "No current threat-pattern finding is active.",
        number(threats.count) ? (String(threats.highest_severity).toLowerCase() === "critical" ? "unavailable" : "degraded") : "healthy",
        () => {
          const threatChecks = (snapshot?.posture?.insights || []).filter((item) => String(item?.category || "").toLowerCase() === "threat activity");
          if (threatChecks.length && typeof openSecurityFindingDrawer === "function") {
            openSecurityFindingDrawer(threatChecks[0], snapshot);
          } else {
            openOperationsCollection("Active threats", [], threats.summary || "No current threat-pattern finding is active.");
          }
        }
      )
    );
    grid.appendChild(
      operationsSummaryCard(
        "Capacity",
        operationsStatusLabel(capacity.status),
        capacity.summary || "Current capacity state unavailable.",
        capacity.status,
        () => openOperationsCollection("Capacity", checks.filter((item) => item.category === "Capacity"), capacity.summary || "Current capacity checks")
      )
    );

    clear(container);
    if (!issues.length) {
      container.appendChild(node("div", "operations-empty", "All evaluated current dependencies, configuration checks, and capacity thresholds are healthy."));
    } else {
      issues.slice(0, 6).forEach((item) => container.appendChild(operationsIssueCard(item)));
    }

    const count = $("operationsIssueCount");
    if (count) count.textContent = issues.length ? `${issues.length} current` : "All clear";
  }

  let topologyClipCounter = 0;

  function topologyPointMap(nodes) {
    const hasAuthentication = nodes.some((item) => item.id === "oauth2-proxy");
    const points = {
      internet: { x: 20, y: 190, width: 160, height: 100 },
      caddy: { x: 330, y: 185, width: 190, height: 101 },
      edgewatch: {
        x: hasAuthentication ? 1020 : 680,
        y: 48,
        width: 180,
        height: 101,
      },
      wireguard: { x: 680, y: 315, width: 180, height: 101 },
    };
    if (hasAuthentication) {
      points["oauth2-proxy"] = { x: 680, y: 52, width: 170, height: 101 };
    }
    const serviceNodes = nodes.filter((item) => String(item.id || "").startsWith("service-"));
    const height = serviceNodes.length <= 3 ? 110 : 96;
    const available = 430;
    const gap = serviceNodes.length <= 1 ? 0 : Math.max(14, (available - serviceNodes.length * height) / (serviceNodes.length - 1));
    serviceNodes.forEach((item, index) => {
      points[item.id] = {
        x: 1350,
        y: serviceNodes.length === 1 ? 315 : 38 + index * (height + gap),
        width: 220,
        height,
      };
    });
    return points;
  }

  function topologyTextLines(value, box, maxLines = 2) {
    const text = String(value || "").trim();
    if (!text) return [];
    const maxChars = Math.max(16, Math.floor((box.width - 32) / 5.8));
    const words = text.split(/\s+/);
    const lines = [];
    let current = "";
    for (const word of words) {
      const candidate = current ? `${current} ${word}` : word;
      if (candidate.length <= maxChars) {
        current = candidate;
        continue;
      }
      if (current) lines.push(current);
      current = word.length > maxChars ? `${word.slice(0, maxChars - 1)}…` : word;
      if (lines.length >= maxLines) break;
    }
    if (lines.length < maxLines && current) lines.push(current);
    if (lines.length > maxLines) lines.length = maxLines;
    const consumed = lines.join(" ").replace(/…$/, "");
    if (consumed.length < text.length && lines.length) {
      lines[lines.length - 1] = `${lines[lines.length - 1].replace(/…$/, "").slice(0, Math.max(1, maxChars - 1))}…`;
    }
    return lines;
  }

  function enhancedTopologyNode(parent, item, box) {
    const statusClass = operationsStatusClass(item.status);
    const group = svgNode("g", {
      class: `topology-node ${statusClass} interactive`,
      tabindex: "0",
      role: "button",
      "aria-label": `${item.title || "Dependency"}: ${operationsStatusLabel(item.status)}`,
    });
    group.appendChild(svgNode("rect", { x: box.x, y: box.y, width: box.width, height: box.height, rx: 17 }));
    group.appendChild(svgNode("circle", { cx: box.x + box.width - 18, cy: box.y + 18, r: 5, class: "topology-status" }));

    // SVG text does not honor CSS overflow. Clip every text line to the
    // interior of its node so long peer and service details can never bleed
    // into neighboring cards.
    topologyClipCounter += 1;
    const clipId = `edgewatch-topology-clip-${topologyClipCounter}`;
    const defs = svgNode("defs");
    const clip = svgNode("clipPath", { id: clipId });
    clip.appendChild(svgNode("rect", {
      x: box.x + 12,
      y: box.y + 8,
      width: Math.max(1, box.width - 24),
      height: Math.max(1, box.height - 16),
      rx: 10,
    }));
    defs.appendChild(clip);
    group.appendChild(defs);
    const textGroup = svgNode("g", { "clip-path": `url(#${clipId})` });

    const eyebrow = svgNode("text", { x: box.x + 16, y: box.y + 21, class: "topology-eyebrow" });
    eyebrow.textContent = topologyTextLines(item.eyebrow || "DEPENDENCY", box, 1)[0] || "DEPENDENCY";
    textGroup.appendChild(eyebrow);
    const title = svgNode("text", { x: box.x + 16, y: box.y + 47, class: "topology-title" });
    title.textContent = topologyTextLines(item.title || "Dependency", box, 1)[0] || "Dependency";
    textGroup.appendChild(title);
    const maxDetailLines = box.height >= 106 ? 2 : 1;
    const chunks = topologyTextLines(item.detail || "No current detail", box, maxDetailLines);
    chunks.forEach((line, index) => {
      const text = svgNode("text", { x: box.x + 16, y: box.y + 69 + index * 14, class: "topology-detail" });
      text.textContent = line;
      textGroup.appendChild(text);
    });
    const metric = svgNode("text", { x: box.x + 16, y: box.y + box.height - 12, class: "topology-metric" });
    metric.textContent = topologyTextLines(item.metric || operationsStatusLabel(item.status), box, 1)[0] || operationsStatusLabel(item.status);
    if (item.status !== "configured") textGroup.appendChild(metric);
    group.appendChild(textGroup);
    const open = () => showInsightDrawer({
      eyebrow: "EDGE TOPOLOGY", title: item.title, subtitle: item.eyebrow || "Dependency",
      render(body) {
        const facts = node("dl", "topology-facts");
        const add = (label, value) => {
          if (value) facts.append(node("dt", "", label), node("dd", "", value));
        };
        add("Status", item.status === "configured" ? "Configured" : operationsStatusLabel(item.status));
        add("Detail", item.detail);
        if (item.status !== "configured") add("Activity", item.metric);
        add("Impact", item.impact);
        add("Suggested check", item.action);
        if (item.id === "wireguard") {
          for (const peer of state.snapshot?.wireguard || []) add(peer.name || "Peer", (peer.allowed_ips || []).join(", "));
        }
        body.appendChild(facts);
      }
    });
    group.addEventListener("click", open);
    group.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        open();
      }
    });
    parent.appendChild(group);
  }

  let topologyScale = 1;
  function sizeDiagram(width, height) {
    const svg = $("topologyMap");
    svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
    svg.style.setProperty("width", width * topologyScale + "px", "important");
    svg.style.setProperty("height", height * topologyScale + "px", "important");
    bindTopologyGestures($("topologyViewport"), svg);
    const tools = $("topologyTools");
    tools.querySelector('[data-scale="reset"]').textContent = Math.round(topologyScale * 100) + "%";
    tools.onclick = event => {
      const action = event.target.closest("button")?.dataset.scale;
      if (!action) return;
      const viewport = $("topologyViewport");
      const old = topologyScale;
      topologyScale = action === "reset" ? 1 : Math.min(2, Math.max(.4, old * (action === "in" ? 1.25 : .8)));
      const ratio = topologyScale / old;
      const left = (viewport.scrollLeft + viewport.clientWidth / 2) * ratio - viewport.clientWidth / 2;
      const top = (viewport.scrollTop + viewport.clientHeight / 2) * ratio - viewport.clientHeight / 2;
      sizeDiagram(width, height);
      viewport.scrollTo(left, top);
    };
  }

  function bindTopologyGestures(viewport, svg) {
    if (viewport.dataset.touchBound) return;
    viewport.dataset.touchBound = "true";
    const pointers = new Map();
    let moved = false;
    function geometry() {
      const [a, b = a] = pointers.values();
      const bounds = viewport.getBoundingClientRect();
      return {x:(a.x+b.x)/2-bounds.left, y:(a.y+b.y)/2-bounds.top,
              distance:Math.hypot(a.x-b.x,a.y-b.y)};
    }
    viewport.addEventListener("pointerdown", event => {
      if (event.pointerType === "mouse") return;
      if (!pointers.size) moved = false;
      pointers.set(event.pointerId,{x:event.clientX,y:event.clientY, startX:event.clientX,startY:event.clientY});
      if (pointers.size > 1) moved = true;
      event.target.setPointerCapture(event.pointerId);
    });
    viewport.addEventListener("pointermove", event => {
      const point = pointers.get(event.pointerId);
      if (!point) return;
      const before = geometry();
      const oldScale = topologyScale;
      const left = viewport.scrollLeft + before.x, top = viewport.scrollTop + before.y;
      point.x = event.clientX; point.y = event.clientY;
      moved ||= Math.hypot(point.x-point.startX,point.y-point.startY)>4;
      const after = geometry();
      if (before.distance > 0 && after.distance > 0) {
        topologyScale = Math.min(3,Math.max(.25,oldScale*after.distance/before.distance));
        const box = svg.viewBox.baseVal;
        sizeDiagram(box.width,box.height);
      }
      viewport.scrollTo(left*topologyScale/oldScale-after.x,top*topologyScale/oldScale-after.y);
    });
    viewport.addEventListener("pointerup", event => {
      if (!pointers.has(event.pointerId) || moved) return;
      const node = event.target.closest(".topology-node");
      if (node) {
        node.dispatchEvent(new MouseEvent("click", {bubbles:true,detail:0}));
        moved = true;
      }
    });
    for (const type of ["pointerup","pointercancel","lostpointercapture"]) {
      viewport.addEventListener(type,event=>pointers.delete(event.pointerId));
    }
    viewport.addEventListener("click", event => {
      if (moved && event.detail) {event.preventDefault();event.stopImmediatePropagation();moved=false;}
    },true);
  }

  function drawRouteRows(snapshot, nodes, links, top) {
    const peers = new Map();
    for (const peer of snapshot.wireguard || []) {
      for (const addr of peer.allowed_ips || []) peers.set(addr.split("/")[0], peer);
    }
    const routes = (snapshot.topology?.proxy_routes || []).map(([host, ip, port]) =>
      ({host, ip, port, proxy:"Caddy", listener:"HTTPS · 443"}));
    for (const [host, listener, ip, port] of snapshot.topology?.tcp_proxy_paths || [])
      routes.push({host, listener, ip, port, proxy:"HAProxy"});
    let width = 1000;
    routes.forEach(({host, listener, ip, port, proxy}, row) => {
      const peer = peers.get(ip);
      const local = ip === "::1" || ip.startsWith("127.");
      const steps = [["Ingress", host, listener], ["Proxy", proxy, host]];
      if (peer) steps.push(["Tunnel", peer.interface || snapshot.topology.wireguard_interface, "WireGuard"],
                           ["Peer", peer.name, ip]);
      else if (local) steps.push(["Local route", "Loopback", ip]);
      steps.push(["Upstream", ip + ":" + port, "Configured destination"]);
      const y = top + row * 100;
      steps.forEach(([eyebrow,title,detail], column) => {
        const x = 20 + column * 260;
        if (column) topologyLink(links,x-40,y+42,x,y+42,"","unknown",false);
        enhancedTopologyNode(nodes,{eyebrow,title,detail,metric:"Configured route",status:"configured"},
                             {x,y,width:220,height:84});
        width = Math.max(width,x+240);
      });
    });
    return [width,top + routes.length * 100 + 20];
  }

  function renderOperationsTopology(snapshot) {
    const topology = snapshot?.operations?.topology;
    if (!topology || !Array.isArray(topology.nodes) || !Array.isArray(topology.links)) {
      return false;
    }

    state.mapRenderToken += 1;
    window.EdgeWatchMapLibre?.hide();
    $("connectionMapLibre")?.classList.add("hidden");
    $("mapZoomControls")?.classList.add("hidden");
    $("connectionMap")?.classList.add("hidden");
    $("topologyMap")?.classList.remove("hidden");
    $("mapLegend")?.classList.add("hidden");
    $("mapEmpty").style.display = "none";

    const links = $("topologyLinks");
    const nodes = $("topologyNodes");
    clear(links);
    clear(nodes);

    $("topologyInventory").replaceChildren(inventoryList(snapshot));
    const boxes = topologyPointMap(topology.nodes);
    const byId = Object.fromEntries(topology.nodes.map((item) => [item.id, item]));
    topology.links.forEach((link) => {
      const source = boxes[link.source];
      const target = boxes[link.target];
      if (!source || !target) return;
      const sourceX = source.x + source.width;
      const sourceY = source.y + source.height / 2;
      const targetX = target.x;
      const targetY = target.y + target.height / 2;
      topologyLink(
        links,
        sourceX,
        sourceY,
        targetX,
        targetY,
        link.label || "",
        operationsStatusClass(link.status),
        Boolean(link.dashed)
      );
    });
    topology.nodes.forEach((item) => {
      const box = boxes[item.id];
      if (box) enhancedTopologyNode(nodes, item, box);
    });

    const bottom = Math.max(480, ...Object.values(boxes).map(box => box.y + box.height));
    const [routeWidth, height] = drawRouteRows(snapshot, nodes, links, bottom + 32);
    sizeDiagram(Math.max(routeWidth, ...Object.values(boxes).map(box => box.x + box.width + 20)), height);
    const attention = topology.nodes.filter((item) => ["degraded", "unavailable", "unknown"].includes(String(item.status || ""))).length;
    $("mapSummary").textContent = attention ? `${attention} dependency item${attention === 1 ? "" : "s"} need attention` : "All dependencies healthy";
    $("mapNote").textContent = "Live dependencies appear first, followed by configured proxy paths. Scroll in either direction or select a node for details.";
    return true;
  }

  if (typeof renderTopology === "function") {
    const baseRenderTopology = renderTopology;
    renderTopology = function edgewatch057RenderTopology(snapshot) {
      if (!renderOperationsTopology(snapshot)) baseRenderTopology(snapshot);
    };
  }

  if (typeof renderSnapshot === "function") {
    const baseRenderSnapshot = renderSnapshot;
    renderSnapshot = function edgewatch057RenderSnapshot(snapshot) {
      baseRenderSnapshot(snapshot);
      renderOperations(snapshot);
    };
  }

  document.documentElement.dataset.edgewatchOperations = VERSION;
})();

(function improveMapNavigation() {
  history.scrollRestoration = "manual";
  const reloaded = performance.getEntriesByType("navigation")[0]?.type === "reload";
  if (reloaded) {
    if (location.hash) history.replaceState(history.state, "", location.pathname + location.search);
    const top = () => window.scrollTo({top: 0, behavior: "instant"});
    top();
    window.addEventListener("pageshow", () => requestAnimationFrame(top), {once:true});
  }
  // Measure immediately around a live DOM update. Never replay a saved scroll
  // position after a network wait, when the reader may have moved elsewhere.
  let readingX;
  document.addEventListener("pointermove", event => { readingX = event.clientX; }, {passive:true});
  window.edgewatchWhileReading = function (update) {
    if (scrollY < 12 || document.body.matches(".map-expanded,.metric-drawer-open,.edgewatch-management-open")) return update();
    // Once playback is above the viewport, its trailing edge measures the
    // exact displacement of everything below it, even over a chart or gutter.
    const media = document.getElementById("overview-media");
    const boundary = media?.getBoundingClientRect();
    const mediaAbove = boundary && media.getClientRects().length && boundary.bottom <= 0;
    const grid = document.querySelector(".dashboard-grid").getBoundingClientRect();
    const candidates = [readingX, grid.left + grid.width * .45, grid.left + grid.width * .75];
    const hit = candidates.filter(Number.isFinite).map(x => document.elementFromPoint(x, innerHeight * .38))
      .find(el => el?.closest(".panel,#overview,.metric-strip"));
    const panel = hit?.closest(".panel,#overview,.metric-strip");
    if (!panel && !mediaAbove) return update();
    const anchors = [];
    for (let el = hit; el && panel?.contains(el); el = el.parentElement) {
      const key = el.getAttribute("data-connection-id");
      const label = el.matches("h2,h3,summary,strong,button") ? el.textContent.trim() : "";
      anchors.push({el, key, label, top:el.getBoundingClientRect().top});
    }
    try { return update(); } finally {
      if (mediaAbove) anchors.push({el:media, key:null, label:null, top:boundary.top});
      for (const {el,key,label,top} of anchors) {
        let target = el.isConnected ? el : null;
        if (!target && key) target = panel.querySelector('[data-connection-id="' + CSS.escape(key) + '"]');
        if (!target && label) target = Array.from(panel.querySelectorAll(el.localName)).find(n => n.textContent.trim() === label);
        if (!target || !target.getClientRects().length) continue;
        const delta = target === media && mediaAbove ? media.getBoundingClientRect().bottom - boundary.bottom : target.getBoundingClientRect().top - top;
        if (Math.abs(delta) > 1) window.scrollBy({top:delta, behavior:"instant"});
        break;
      }
    }
  };
  function setup() {
    const panel = document.querySelector("#connection-map");
    const toggle = document.querySelector("#mapFullscreen");
    const stage = panel.querySelector(".map-stage");
    let holdMap = false;
    const paintMap = renderMap;
    renderMap = function paintUnlessReading(snapshot) {
      if (!holdMap) paintMap(snapshot);
    };
    let originalY = 0;
    function expand(on) {
      if (on) originalY = window.scrollY;
      panel.classList.toggle("expanded-map", on);
      document.body.classList.toggle("map-expanded", on);
      toggle.textContent = on ? "Exit full screen" : "Full screen";
      toggle.setAttribute("aria-expanded", String(on));
      if (!on) {
        toggle.focus({preventScroll: true});
        window.scrollTo({top: originalY, behavior: "instant"});
      }
      window.dispatchEvent(new Event("resize"));
    }
    toggle.onclick = () => expand(!panel.classList.contains("expanded-map"));
    document.addEventListener("keydown", event => {
      if (event.key === "Escape" && panel.classList.contains("expanded-map") && !document.body.classList.contains("metric-drawer-open")) expand(false);
    });
    const render = renderSnapshot;
    renderSnapshot = function updateAtReadingPosition(snapshot) {
      const rect = stage.getBoundingClientRect();
      const readingMap = panel.classList.contains("expanded-map") ||
        (rect.bottom > 0 && rect.top < innerHeight);
      holdMap = Boolean(state.snapshot && readingMap);
      try { window.edgewatchWhileReading(() => render(snapshot)); } finally { holdMap = false; }
    };
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", setup);
  else setup();
})();
