"use strict";

(function attachEdgeWatchViewerDashboard(global) {
  const status = global.EdgeWatchViewerStatus;
  const state = {
    snapshot: null,
    summary: null,
    selectedConnectionId: null,
    requestSerial: 0,
    controller: null,
    activityCursor: null,
    activityItems: [],
  };

  function element(id) { return document.getElementById(id); }
  function text(value, fallback = "") { return String(value ?? fallback); }
  function number(value, fallback = 0) {
    const parsed = Number(value);
    return Number.isFinite(parsed) ? parsed : fallback;
  }
  function plural(value, singular, pluralValue = `${singular}s`) {
    return `${value} ${value === 1 ? singular : pluralValue}`;
  }
  function activeScope() {
    return document.querySelector("#flowScopeControl button[aria-pressed='true']")?.dataset.flowScope || "active";
  }
  function publicConnectionsSelected() {
    return (document.querySelector("#flowKindControl button[aria-pressed='true']")?.dataset.flowKind || "public") === "public";
  }
  function formatTime(epoch) {
    if (!number(epoch)) return "Unavailable";
    return new Date(number(epoch) * 1000).toLocaleString([], {
      month: "short", day: "numeric", hour: "numeric", minute: "2-digit",
    });
  }
  function age(epoch) {
    const seconds = Math.max(0, Math.floor(Date.now() / 1000) - number(epoch));
    if (!number(epoch)) return "Unavailable";
    if (seconds < 60) return "Now";
    if (seconds < 3600) return `${Math.floor(seconds / 60)} min ago`;
    if (seconds < 86400) return `${Math.floor(seconds / 3600)} hr ago`;
    return `${Math.floor(seconds / 86400)} days ago`;
  }
  function duration(seconds) {
    const value = Math.max(0, number(seconds));
    if (!value) return "Not applicable";
    if (value % 86400 === 0) return plural(value / 86400, "day");
    if (value % 3600 === 0) return plural(value / 3600, "hour");
    if (value % 60 === 0) return plural(value / 60, "minute");
    return plural(value, "second");
  }
  function safeFetch(url, options = {}) {
    return fetch(url, { cache: "no-store", credentials: "same-origin", ...options }).then(async (response) => {
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.detail || `${response.status} ${response.statusText}`);
      }
      return response.json();
    });
  }
  function clear(node) { if (node) node.replaceChildren(); }
  function make(tag, className = "", content = "") {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (content !== "") node.textContent = text(content);
    return node;
  }
  function setStateColor(node, key) {
    const token = status.token(key);
    node.style.setProperty("--viewer-state-color", token.color);
    node.dataset.displayState = token.key;
  }
  function badge(label, className = "viewer-secondary-badge") {
    return make("span", className, label);
  }

  function openDrawer({ eyebrow, title, subtitle, render }) {
    const drawer = element("metricDrawer");
    const backdrop = element("metricDrawerBackdrop");
    const body = element("metricDrawerBody");
    if (!drawer || !backdrop || !body) return;
    element("metricDrawerEyebrow").textContent = eyebrow;
    element("metricDrawerTitle").textContent = title;
    element("metricDrawerSubtitle").textContent = subtitle || "";
    clear(body);
    render(body);
    drawer.hidden = false;
    backdrop.hidden = false;
    drawer.setAttribute("aria-hidden", "false");
    document.body.classList.add("metric-drawer-open");
    requestAnimationFrame(() => {
      backdrop.classList.add("open");
      drawer.classList.add("open");
      element("metricDrawerClose")?.focus({ preventScroll: true });
    });
  }

  function detailRow(label, value) {
    const row = make("div", "viewer-detail-row");
    row.append(make("span", "", label), make("strong", "", value ?? "Unavailable"));
    return row;
  }
  function detailSection(body, title, rows) {
    const section = make("section", "viewer-detail-section");
    section.appendChild(make("h3", "", title));
    const grid = make("div", "viewer-detail-grid");
    rows.filter((row) => row && row[1] !== undefined && row[1] !== null && row[1] !== "")
      .forEach(([label, value]) => grid.appendChild(detailRow(label, value)));
    section.appendChild(grid);
    body.appendChild(section);
  }

  function listText(value, fallback = "Unavailable") {
    if (!Array.isArray(value)) return text(value, fallback) || fallback;
    const clean = value.map((item) => text(item).trim()).filter(Boolean);
    return clean.length ? clean.join(", ") : fallback;
  }

  function endpointText(endpoint, addresses, ports) {
    const address = endpoint && typeof endpoint === "object" ? endpoint.address : null;
    const port = endpoint && typeof endpoint === "object" ? endpoint.port : null;
    if (address) return `${address}${port ? `:${port}` : ""}`;
    const addressList = Array.isArray(addresses) ? addresses : [];
    const portList = Array.isArray(ports) ? ports : [];
    if (!addressList.length) return "Unavailable";
    return `${addressList.join(", ")}${portList.length ? `:${portList.join(", ")}` : ""}`;
  }

  function locationText(value, fallback) {
    if (!value || typeof value !== "object") return fallback;
    return text(value.label || value.display_name || value.location, fallback) || fallback;
  }

  function originLabel(originType) {
    return ({
      local_process: "Process running on the EdgeWatch node",
      forwarded_client: "Internal device routed through EdgeWatch",
      reverse_proxy_client: "Client connection correlated through a local reverse proxy",
      container_or_namespace: "Container or separate network namespace on EdgeWatch",
      observed_network_flow: "Flow reported by an external telemetry source",
      origin_unknown: "Origin could not be determined",
    })[originType] || "Origin could not be determined";
  }

  function renderTechnicalFlows(body, detail) {
    const flows = Array.isArray(detail.flows) ? detail.flows : (Array.isArray(detail.active_flows) ? detail.active_flows : []);
    const section = make("details", "viewer-technical-details");
    section.appendChild(make("summary", "", `Technical flow details (${flows.length})`));
    const content = make("div", "viewer-technical-content");
    if (!flows.length) {
      content.appendChild(make("div", "viewer-empty", "Individual flow records are unavailable for this legacy connection."));
    }
    flows.forEach((flow, index) => {
      const process = Array.isArray(flow.process_details) ? flow.process_details[0] : flow.process_details;
      const container = Array.isArray(flow.containers) ? flow.containers[0] : (flow.container || flow.containers);
      const device = Array.isArray(flow.devices) ? flow.devices[0] : (flow.origin_device || flow.devices);
      const card = make("article", "viewer-flow-technical-card");
      card.appendChild(make("h4", "", `Flow ${index + 1}${flow.active ? " · Active" : " · Closed"}`));
      const grid = make("div", "viewer-detail-grid");
      [
        ["Flow ID", flow.flow_id], ["Origin", originLabel(flow.origin_type)],
        ["Direction", flow.direction], ["Protocol", flow.protocol],
        ["Local endpoint", endpointText(flow.local_endpoint)], ["Remote endpoint", endpointText(flow.remote_endpoint)],
        ["Original source", endpointText(flow.original_source)], ["Original destination", endpointText(flow.original_destination)],
        ["Translated source", endpointText(flow.translated_source)], ["Translated destination", endpointText(flow.translated_destination)],
        ["Process", process?.name], ["PID", process?.pid], ["UID", process?.uid],
        ["Systemd unit", process?.systemd_unit || listText(flow.systemd_units, "")],
        ["Container", container?.name || container?.id], ["Origin device", device?.canonical_name || device?.address],
        ["Ingress interface", flow.ingress_interface], ["Egress interface", flow.egress_interface],
        ["VPN or tunnel peer", flow.tunnel_or_vpn_peer], ["Telemetry source", flow.telemetry_source],
        ["First observed", formatTime(flow.first_observed)], ["Last observed", formatTime(flow.last_observed)],
        ["Duration", duration(flow.duration_seconds)], ["Collection samples", number(flow.sample_count)],
        ["Attribution limitation", flow.attribution_failure_reason],
      ].filter((row) => row[1] !== undefined && row[1] !== null && row[1] !== "")
        .forEach(([label, value]) => grid.appendChild(detailRow(label, value)));
      card.appendChild(grid);
      content.appendChild(card);
    });
    section.appendChild(content);
    body.appendChild(section);
  }

  function connectionById(connectionId) {
    return state.summary?.connections?.find((item) => item.connection_id === connectionId) || null;
  }

  async function openConnectionDetail(connectionId) {
    const summary = connectionById(connectionId);
    openDrawer({
      eyebrow: "EDGEWATCH CONNECTION",
      title: summary?.display_name || summary?.ip || "Connection details",
      subtitle: "Loading viewer-safe activity, protection, and reputation context.",
      render: (body) => body.appendChild(make("div", "viewer-loading", "Loading connection details")),
    });
    try {
      const payload = await safeFetch(`/api/v1/viewer/connections/${encodeURIComponent(connectionId)}`);
      renderConnectionDetail(payload.connection);
    } catch (error) {
      const body = element("metricDrawerBody");
      clear(body);
      body?.appendChild(make("div", "viewer-empty", `Connection details are unavailable. ${error.message}`));
    }
  }

  function renderConnectionDetail(detail) {
    const originDevice = detail.origin_device && typeof detail.origin_device === "object" ? detail.origin_device : {};
    const processDetails = Array.isArray(detail.process_details) ? detail.process_details[0] : detail.process_details;
    const containers = Array.isArray(detail.containers) ? detail.containers : [];
    const identityEvidence = originDevice.identity_evidence || detail.origin_evidence || [];
    openDrawer({
      eyebrow: "EDGEWATCH CONNECTION",
      title: detail.display_name || detail.ip,
      subtitle: `${detail.activity_label || "Network relationship"} on ${detail.service || "a monitored service"}`,
      render: (body) => {
        const display = status.token(detail.display_state?.key);
        const summary = make("div", "viewer-detail-note");
        summary.textContent = `${display.label}. ${detail.reputation_indicator?.detail || "No cached reputation explanation is available."}`;
        summary.style.borderLeft = `4px solid ${display.color}`;
        body.appendChild(summary);

        const identity = connectionIdentity(connectionById(detail.connection_id) || detail);
        const session = identity.session;
        detailSection(body, "Application and client", [
          ["Application", identity.name], ["Attribution", identity.note],
          ["Plex account", session?.user], ["Client application", session?.product],
          ["Device", session?.player], ["Platform", session?.platform], ["Server", session?.server],
          ["Playback", session?.state], ["Media", session?.title],
        ]);
        detailSection(body, "Origin and direction", [
          ["Origin type", originLabel(detail.origin_type)],
          ["Origin confidence", detail.origin_confidence || "Unknown"],
          ["Direction", detail.direction_label || detail.direction?.label || detail.connection_direction],
          ["Direction confidence", detail.direction_confidence || "Unknown"],
          ["Origin device", originDevice.canonical_name || originDevice.address || "Unavailable"],
          ["Device identity confidence", originDevice.identity_confidence || "Unknown"],
          ["Observed through", [detail.ingress_interface, detail.egress_interface, detail.tunnel_or_vpn_peer, detail.telemetry_source].filter(Boolean).join(" to ") || "Unavailable"],
          ["Attribution limitation", detail.attribution_failure_reason || "None recorded"],
        ]);
        detailSection(body, "Endpoints and lifecycle", [
          ["Local endpoint", endpointText(detail.local_endpoint, detail.local_addresses, detail.local_ports)],
          ["Remote endpoint", endpointText(detail.remote_endpoint, detail.remote_addresses, detail.remote_ports)],
          ["Remote service", detail.remote_service || detail.service || listText(detail.services)],
          ["Address family", detail.address_family], ["Protocol", detail.protocol || "TCP"],
          ["Active flows", number(detail.active_flow_count ?? detail.active_connection_count)],
          ["Historical flows", number(detail.historical_flow_count)],
          ["Collection samples", number(detail.sample_count ?? detail.observation_count)],
          ["First observed", formatTime(detail.first_observed)], ["Last observed", formatTime(detail.last_observed)],
          ["Duration", duration(detail.duration_seconds)],
        ]);
        detailSection(body, "Ownership and network path", [
          ["Process running on EdgeWatch", processDetails?.name || listText(detail.processes)],
          ["Systemd unit", processDetails?.systemd_unit || listText(detail.systemd_units)],
          ["Container or namespace", containers.length ? containers.map((item) => item.name || item.id || item.network_namespace).filter(Boolean).join(", ") : "Unavailable"],
          ["Ingress interface", detail.ingress_interface || "Unavailable"],
          ["Egress interface", detail.egress_interface || "Unavailable"],
          ["VPN or tunnel peer", detail.tunnel_or_vpn_peer || "Unavailable"],
        ]);
        detailSection(body, "Service classification", [
          ["Provider", detail.provider || "Unknown"], ["ASN", detail.asn ?? "Unknown"],
          ["Service family", detail.service_family || "Unknown"],
          ["Likely activity", detail.activity_classification || detail.activity_summary || "Unknown"],
          ["Classification confidence", detail.classification_confidence || "Unknown"],
          ["Hostname candidates", listText(detail.hostname_candidates)],
          ["Remote infrastructure location", locationText(detail.remote_infrastructure_location || detail.infrastructure_location, "Unavailable")],
          ["Client location", locationText(detail.client_location, "Unknown or not applicable")],
        ]);

        if (Array.isArray(identityEvidence) && identityEvidence.length) {
          detailSection(body, "Attribution evidence", identityEvidence.map((value, index) => [`Evidence ${index + 1}`, value]));
        }
        detailSection(body, "Locally observed protection evidence", [
          ["Trust state", detail.trust_label], ["Protection state", detail.protection_label],
          ["Local category", detail.local_protection_category], ["Sanitized reason", detail.sanitized_reason],
        ]);
        detailSection(body, "External reputation evidence", [
          ["Reputation score", detail.reputation_score ?? "Unavailable"], ["Risk", detail.reputation_risk ?? "Unavailable"],
          ["Verdict", detail.reputation_verdict], ["Summary", detail.reputation_summary],
        ]);

        const providers = make("section", "viewer-detail-section");
        providers.appendChild(make("h3", "", "Provider summary"));
        const providerList = make("div", "viewer-provider-list");
        const rows = Array.isArray(detail.provider_summary) ? detail.provider_summary : [];
        if (!rows.length) providerList.appendChild(make("div", "viewer-empty", "No cached provider summary is available."));
        rows.forEach((provider) => {
          const row = make("div", "viewer-provider-row");
          row.appendChild(make("strong", "", `${provider.provider || "Provider"}: ${provider.verdict || provider.status}`));
          row.appendChild(make("small", "", provider.summary || `Status: ${provider.status}`));
          providerList.appendChild(row);
        });
        providers.appendChild(providerList);
        body.appendChild(providers);

        detailSection(body, "Intelligent Blocking interpretation", [
          ["Decision mode", detail.decision_mode], ["Decision result", detail.decision_result],
          ["Combined risk", detail.combined_risk ?? "Unavailable"], ["Combined confidence", detail.combined_confidence ?? "Unavailable"],
          ["Reputation affected decision", detail.reputation_affected_decision ? "Yes" : "No"],
        ]);
        detailSection(body, "Current enforcement state", [
          ["Block status", detail.current_block_status === "active" ? "Actively blocked" : "Not actively blocked"],
          ["Block expiration", detail.block_expiration ? formatTime(detail.block_expiration) : "Not applicable"],
          ["Allow exception", detail.allow_exception?.active ? (detail.allow_exception.temporary ? "Temporarily allowed" : "Allowed indefinitely") : "None"],
          ["Allow expiration", detail.allow_exception?.expires_at ? formatTime(detail.allow_exception.expires_at) : "Not applicable"],
        ]);

        renderTechnicalFlows(body, detail);
        const activity = make("section", "viewer-detail-section");
        activity.appendChild(make("h3", "", "Recent significant activity"));
        const activityList = make("div", "viewer-activity-list");
        renderActivityItems(activityList, detail.recent_significant_activity || [], false);
        activity.appendChild(activityList);
        body.appendChild(activity);
      },
    });
  }

  function selectConnection(connectionId, { openDetail = true, source = "list" } = {}) {
    state.selectedConnectionId = connectionId;
    document.querySelectorAll(".viewer-connection-card").forEach((card) => {
      const selected = card.dataset.connectionId === connectionId;
      card.classList.toggle("selected", selected);
      card.setAttribute("aria-pressed", String(selected));
      if (selected && source === "map") card.scrollIntoView({ behavior: "smooth", block: "nearest" });
    });
    if (openDetail) openConnectionDetail(connectionId);
  }

  function selectConnectionByIp(ip, options = {}) {
    const normalized = text(ip).trim().toLowerCase();
    if (!normalized) return false;
    const connections = Array.isArray(state.summary?.connections) ? state.summary.connections : [];
    const match = connections.find((connection) => text(connection.ip).trim().toLowerCase() === normalized);
    if (!match?.connection_id) return false;
    selectConnection(match.connection_id, options);
    return true;
  }

  function connectionIdentity(row) {
    const snapshot = state.snapshot || {};
    const label = row.service_family || row.service || "";
    const result = (kind, name, note = "", session = null) => ({kind, name, note, session});
    const ports = row.local_ports || [];
    const ingress = row.connection_direction === "inbound" && ports.some(p => [80,443].includes(Number(p)));
    const peer = (snapshot.network?.connections?.public_peers || []).find(p => p.ip === row.ip);
    const activity = peer?.activity;
    const age = Date.now()/1000 - Number(activity?.ts);
    if (row.active && ingress && age >= -5 && age <= 120 && activity) {
      if (String(activity.kind).startsWith("plex")) {
        const profile = peer.connection_profile;
        const sessions = (snapshot.plex?.sessions || []).filter(s => s.state !== "stopped");
        const matches = sessions.filter(s => s.client_identifier && s.client_identifier === activity.client_identifier);
        const session = profile?.confidence === "confirmed" && matches.length === 1 ? matches[0] : null;
        const app = session?.product || activity.product || "";
        const shared = sessions.filter(s => s.address === row.ip).length > 1;
        const note = [shared ? "Shared address · latest Plex request" : "Recent Plex request",
          session?.user, session?.player, session?.platform, session?.state].filter(Boolean).join(" · ");
        return result("media", /plexamp/i.test(app) ? "Plexamp" : "Plex", note, session);
      }
      if (activity.host) {
        const kind = /^(arrify|plex)/i.test(activity.site) ? "media" : "web";
        return result(kind, activity.host, "Recent request observed by Caddy");
      }
    }
    if (/ssh/i.test(label)) return result("admin", label);
    if (/plex|arrify/i.test(label)) return result("media", label, row.proxy_role === "upstream" ? "Backend connection" : "");
    if (/oauth|identity|authentication/i.test(label)) return result("identity",label);
    if (["127.0.0.1","::1"].includes(row.ip)) {
      const port = Number((row.service || "").match(/^Port (\d+)$/)?.[1]);
      const local = {4180:["identity","OAuth sign-in proxy"],8765:["admin","EdgeWatch dashboard"],8766:["admin","EdgeWatch monitor users"]}[port];
      if (local) return result(...local,"Local service");
    }
    if (row.proxy_role === "upstream") return result("infra",label || "Upstream","Backend connection");
    if (/wireguard|dns|infrastructure/i.test(label)) return result("infra",label);
    if (/^https?$/i.test(label)) return result("web",label,"Application unidentified");
    return result("other",label || "Unidentified service");
  }

  function identityBadge(identity) {
    const chip = badge(identity.name, "connection-type-chip");
    chip.dataset.kind = identity.kind;
    return chip;
  }

  function renderConnections(connections) {
    if (!publicConnectionsSelected()) return;
    const list = element("flowList");
    if (!list) return;
    clear(list);
    element("flowTitle").textContent = "EdgeWatch Connections";
    const total = connections.reduce((sum, item) => sum + number(item.active_connection_count), 0);
    element("flowSummary").textContent = `${plural(connections.length, "remote client")} · ${plural(total, "active connection")}`;
    element("flowContext").textContent = activeScope() === "recent"
      ? "Recently observed clients, with ended activity faded and direction shown independently from status color."
      : "Current activity, trust, protection, and direction are shown as separate connection attributes.";

    if (!connections.length) {
      list.appendChild(make("div", "viewer-empty", activeScope() === "recent"
        ? "No recently observed EdgeWatch Connections are available."
        : "No active EdgeWatch Connections are available."));
      return;
    }

    const categoryNames = {playback:"Plex playback", media:"Media services", admin:"Administration",
      identity:"Identity", web:"Web", infra:"Infrastructure", other:"Other connections", ended:"Recently ended"};
    const groups = new Map();
    for (const raw of connections) {
      const identity = connectionIdentity(raw);
      const category = !raw.active ? "ended" : identity.session ? "playback" : identity.kind;
      if (!groups.has(category)) groups.set(category, []);
      groups.get(category).push({raw, identity});
    }
    for (const [key, name] of Object.entries(categoryNames)) {
      const rows = groups.get(key);
      if (!rows) continue;
      const heading = make("h3","connection-group-title",name);
      heading.dataset.category = key;
      heading.appendChild(make("small","",rows.length));
      list.appendChild(heading);
      rows.sort((a,b)=>number(b.raw.duration_seconds)-number(a.raw.duration_seconds)
        || String(a.raw.connection_id).localeCompare(String(b.raw.connection_id)));
      for (const {raw,identity} of rows) {
      const connection = status.normalize(raw);
      const token = status.token(connection.display_state.key);
      const card = make("button", `viewer-connection-card ${connection.active ? "" : "recently-ended"}`.trim());
      card.type = "button";
      card.dataset.connectionId = connection.connection_id;
      card.setAttribute("aria-label", `Open EdgeWatch Connection details for ${connection.display_name}`);
      card.setAttribute("aria-pressed", String(state.selectedConnectionId === connection.connection_id));
      setStateColor(card, token.key);
      if (state.selectedConnectionId === connection.connection_id) card.classList.add("selected");

      const main = make("div", "viewer-connection-main");
      const identity = connectionIdentity(raw);
      const session = identity.session;
      const headline = make("div", "connection-headline");
      const title = session?.user || connection.display_name || connection.ip;
      headline.append(identityBadge(identity), make("strong", "connection-preview-title", title));
      const subtitle = session
        ? [session.player, session.state, identity.note.startsWith("Shared address") ? "Shared address" : ""]
        : [identity.note || connection.activity_label, connection.direction.label];
      const warning = ["blocked", "suspicious", "review"].includes(token.key) ? token.label : "";
      if (number(raw.duration_seconds)>0) subtitle.push(duration(raw.duration_seconds));
      if (warning) subtitle.unshift(warning);
      main.append(headline, make("span", "connection-preview-subtitle", subtitle.filter(Boolean).join(" · ")));
      const flows = number(connection.active_connection_count);
      const count = make("span", "connection-preview-count", plural(flows, "flow"));
      const arrow = make("span", "connection-preview-arrow", "›");
      arrow.setAttribute("aria-hidden", "true");
      card.setAttribute("aria-label", [identity.name,title,...subtitle,count.textContent,"Open details"].filter(Boolean).join(", "));
      card.append(main, count, arrow);
      card.addEventListener("click", () => selectConnection(connection.connection_id));
      list.appendChild(card);
      }
    }
  }

  function protectionMetrics(summary) {
    return [
      ["Protection status", summary.status],
      ["Intelligent Blocking", text(summary.mode).replace(/^./, (value) => value.toUpperCase())],
      ["Active blocks", number(summary.active_blocks)],
      ["Blocks in last 24 hours", number(summary.blocks_last_24_hours)],
      ["Reputation-assisted", number(summary.reputation_assisted_blocks)],
      ["Recent decisions", number(summary.recent_significant_decisions)],
      ["Last protection event", summary.last_protection_event ? age(summary.last_protection_event) : "None recorded"],
      ["Reputation intelligence", summary.reputation_health?.label || "Unavailable"],
    ];
  }

  function renderProtection(summary) {
    const statusBadge = element("edgeProtectionStatus");
    const grid = element("edgeProtectionSummary");
    if (!statusBadge || !grid) return;
    statusBadge.textContent = summary.status || "Unavailable";
    statusBadge.className = `summary-badge ${summary.status === "Protected" ? "good" : summary.status === "Monitoring" ? "warn" : "bad"}`;
    clear(grid);
    protectionMetrics(summary).slice(1, 5).forEach(([label, value], index) => {
      const metric = make("button", "viewer-protection-metric");
      metric.type = "button";
      metric.setAttribute("aria-controls", "protectionRecords");
      metric.setAttribute("aria-expanded", String(!element("protectionRecords").hidden && element("protectionRecords").dataset.title === label));
      metric.addEventListener("click", () => index === 0 ? openProtectionDetail() : openRecords(label, ["", "active", "day", "assisted"][index]));
      metric.append(make("span", "", label), make("strong", "", value));
      grid.appendChild(metric);
    });
  }

  function showProtectionRecords({ title, subtitle, render }) {
    const region = element("protectionRecords");
    const buttons = [...element("edgeProtectionSummary").children];
    const close = !region.hidden && region.dataset.title === title;
    buttons.forEach(button => button.setAttribute("aria-expanded", String(!close && button.firstChild.textContent === title)));
    region.replaceChildren();
    region.hidden = close;
    region.dataset.title = close ? "" : title;
    if (close) return;
    region.append(make("h3", "", title), make("p", "", subtitle));
    const body = make("div");
    region.append(body);
    render(body);
  }

  function openRecords(title, kind) {
    showProtectionRecords({ title, subtitle: kind === "assisted" ? "Decisions influenced by reputation in the last 24 hours" : kind === "active" ? "Currently blocked addresses" : "Blocks created in the last 24 hours", render(body) {
      const list = make("div", "block-record-list");
      const more = make("button", "ghost-button", "Load more");
      body.append(list, more);
      let cursor = 0;
      async function load() {
        more.disabled = true;
        more.textContent = "Loading…";
        try {
          const page = await safeFetch("/api/v1/viewer/protection/records/" + kind + "?before=" + cursor);
          for (const item of page.items) {
            const row = make("article", "block-record");
            row.append(make("strong", "", item.ip), make("span", "", item.category),
              make("small", "", formatTime(item.created_at)), make("small", "", kind === "assisted"
                ? (item.changed_duration ? "Duration changed" : "Decision changed")
                : (item.expires_at ? "Expires " + formatTime(item.expires_at) : "Permanent")));
            list.append(row);
          }
          if (!list.children.length) list.append(make("p", "", "No matching records."));
          cursor = page.next;
          more.hidden = !cursor;
          more.textContent = "Load more";
        } catch {
          more.textContent = "Records unavailable · Retry";
        } finally { more.disabled = false; }
      }
      more.onclick = load;
      load();
    }});
  }

  function openProtectionDetail() {
    const summary = state.summary?.edge_protection;
    if (!summary) return;
    showProtectionRecords({
      title: "Intelligent Blocking",
      subtitle: "Current enforcement mode and reputation provider availability.",
      render: (body) => {
        detailSection(body, "Enforcement mode", protectionMetrics(summary).slice(0, 2));
        const note = make("div", "viewer-detail-note",
          summary.reputation_health?.summary || "Reputation provider health details are unavailable.");
        body.appendChild(note);
      },
    });
  }

  function renderActivityItems(container, items, clickable = true, append = false) {
    if (!append) clear(container);
    if (!items.length && !append) {
      container.appendChild(make("div", "viewer-empty", "No significant protection activity is available."));
      return;
    }
    items.forEach((item) => {
      const row = make(clickable && item.connection_id ? "button" : "article", `viewer-activity-item ${item.severity || "info"}`);
      if (row.tagName === "BUTTON") {
        row.type = "button";
        row.setAttribute("aria-label", `Open connection details for ${item.ip}`);
        row.addEventListener("click", () => selectConnection(item.connection_id, { source: "activity" }));
      }
      row.appendChild(make("time", "viewer-activity-time", formatTime(item.event_at)));
      const copy = make("div", "viewer-activity-copy");
      copy.appendChild(make("strong", "", item.title || "Protection activity"));
      if (item.ip) copy.appendChild(make("span", "", item.ip));
      const details = [item.category, item.detail, item.duration_seconds ? duration(item.duration_seconds) : ""].filter(Boolean).join(" · ");
      if (details) copy.appendChild(make("small", "", details));
      row.appendChild(copy);
      container.appendChild(row);
    });
  }

  function renderActivity(payload) {
    const container = element("recentProtectionActivity");
    if (!container) return;
    state.activityItems = payload.items || [];
    state.activityCursor = payload.next_cursor || null;
    renderActivityItems(container, state.activityItems);
    element("recentProtectionCount").textContent = plural(state.activityItems.length, "significant event");
    const more = element("protectionActivityMore");
    more.hidden = !state.activityCursor;
  }

  async function loadMoreActivity() {
    if (!state.activityCursor) return;
    const button = element("protectionActivityMore");
    button.disabled = true;
    try {
      const payload = await safeFetch(`/api/v1/viewer/protection/activity?limit=12&cursor=${encodeURIComponent(state.activityCursor)}`);
      const container = element("recentProtectionActivity");
      renderActivityItems(container, payload.items || [], true, true);
      state.activityItems.push(...(payload.items || []));
      state.activityCursor = payload.next_cursor || null;
      element("recentProtectionCount").textContent = plural(state.activityItems.length, "significant event");
      button.hidden = !state.activityCursor;
    } catch (error) {
      button.textContent = `Unable to load more: ${error.message}`;
    } finally {
      button.disabled = false;
    }
  }

  async function refreshViewer() {
    if (document.hidden || !state.snapshot || !publicConnectionsSelected()) return;
    const serial = ++state.requestSerial;
    state.controller?.abort();
    state.controller = new AbortController();
    const scope = activeScope();
    try {
      const payload = await safeFetch(`/api/v1/viewer/summary?scope=${encodeURIComponent(scope)}&connection_limit=75&activity_limit=12`, {
        signal: state.controller.signal,
      });
      if (serial !== state.requestSerial) return;
      state.summary = payload;
      if (state.selectedConnectionId && !connectionById(state.selectedConnectionId)) state.selectedConnectionId = null;
      window.edgewatchWhileReading(() => {
        renderConnections(payload.connections || []);
        renderProtection(payload.edge_protection || {});
        renderActivity(payload.recent_protection_activity || { items: [], next_cursor: null });
      });
    } catch (error) {
      if (error.name === "AbortError") return;
      const list = element("flowList");
      if (list && publicConnectionsSelected()) {
        clear(list);
        list.appendChild(make("div", "viewer-empty", `EdgeWatch Connections are unavailable. ${error.message}`));
      }
    }
  }

  function updateBuildFallbacks() {
    const build = document.querySelector('meta[name="edgewatch-build"]')?.content || "";
    if (!build) return;
    document.querySelectorAll("footer span:first-child").forEach((node) => { node.textContent = `EdgeWatch ${build}`; });
  }

  function bind() {
    updateBuildFallbacks();
    element("connectionsInfoButton")?.addEventListener("click", (event) => {
      const explanation = element("connectionsInfoText");
      const expanded = event.currentTarget.getAttribute("aria-expanded") === "true";
      event.currentTarget.setAttribute("aria-expanded", String(!expanded));
      explanation.hidden = expanded;
    });
    element("edgeProtectionOpen")?.addEventListener("click", openProtectionDetail);
    element("protectionActivityMore")?.addEventListener("click", loadMoreActivity);
    element("flowScopeControl")?.addEventListener("click", () => setTimeout(refreshViewer, 0));
    element("flowKindControl")?.addEventListener("click", () => setTimeout(refreshViewer, 0));
    document.addEventListener("visibilitychange", () => { if (!document.hidden) refreshViewer(); });
    global.addEventListener("edgewatch:snapshot", (event) => {
      state.snapshot = event.detail;
      refreshViewer();
    });
    setTimeout(() => {
      if (!state.snapshot) safeFetch("/api/v1/snapshot").then((snapshot) => {
        state.snapshot = snapshot;
        refreshViewer();
      }).catch(() => {});
    }, 50);
  }

  global.EdgeWatchViewerDashboard = Object.freeze({
    refresh: refreshViewer,
    selectConnection,
    selectConnectionByIp,
    state,
    __test: { plural, duration, activeScope, publicConnectionsSelected },
  });

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", bind, { once: true });
  else bind();
})(window);
