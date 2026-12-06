(() => {
  "use strict";

  const managementState = {
    view: "administration",
    returnFocus: null,
    adminPayload: null,
    initialSiteToml: "",
    initialLinode: null,
    initialNotifications: null,
    initialReputation: null,
    initialLanding: null,
    revealTimers: new Map(),
    closeTimer: null,
    reputationTab: "activity",
    reputationPollTimer: null,
    reputationPaused: false,
    reputationAutoScroll: true,
    reputationCursor: 0,
    reputationFilters: {},
  };

  const credentialDefinitions = [
    {
      key: "plex_token",
      label: "Plex token",
      description: "Authorizes EdgeWatch to read Plex server and session information.",
      placeholder: "Paste a replacement Plex token",
      autocomplete: "new-password",
    },
    {
      key: "ntfy_url",
      label: "ntfy destination",
      description: "Private notification endpoint used for EdgeWatch alerts.",
      placeholder: "Paste the ntfy destination URL",
      autocomplete: "off",
    },
    {
      key: "ntfy_token",
      label: "ntfy token",
      description: "Bearer token used to authenticate notification delivery.",
      placeholder: "Paste a replacement ntfy token",
      autocomplete: "new-password",
    },
    {
      key: "abuseipdb_api_key",
      label: "AbuseIPDB API key",
      description: "Required for AbuseIPDB API v2 reputation checks.",
      placeholder: "Paste the AbuseIPDB API key",
      autocomplete: "new-password",
    },
    {
      key: "greynoise_api_key",
      label: "GreyNoise API key",
      description: "Optional credential for GreyNoise Community lookups.",
      placeholder: "Paste the GreyNoise API key",
      autocomplete: "new-password",
    },
    {
      key: "spamhaus_dqs_key",
      label: "Spamhaus DQS key",
      description: "Required for authenticated Spamhaus web query service lookups.",
      placeholder: "Paste the Spamhaus DQS key",
      autocomplete: "new-password",
    },
    {
      key: "virustotal_api_key",
      label: "VirusTotal API key",
      description: "Required for VirusTotal IP address reputation lookups.",
      placeholder: "Paste the VirusTotal API key",
      autocomplete: "new-password",
    },
  ];

  const reputationProviderDefinitions = [
    {
      key: "abuseipdb",
      label: "AbuseIPDB",
      credential: "abuseipdb_api_key",
      credentialRequired: true,
      description: "Community abuse reports, confidence score, report recency, ISP, usage type, and Tor context.",
    },
    {
      key: "greynoise",
      label: "GreyNoise Community",
      credential: "greynoise_api_key",
      credentialRequired: false,
      description: "Internet scanner context, malicious classification, RIOT business-service context, and last-seen data.",
    },
    {
      key: "spamhaus",
      label: "Spamhaus DQS",
      credential: "spamhaus_dqs_key",
      credentialRequired: true,
      description: "Authenticated IP blocklist checks with policy-only PBL results separated from malicious listings.",
    },
    {
      key: "virustotal",
      label: "VirusTotal",
      credential: "virustotal_api_key",
      credentialRequired: true,
      description: "Aggregated malicious and suspicious engine verdicts for public IP addresses.",
    },
  ];

  function managementIcon(name) {
    const paths = {
      dashboard: "M4 4h7v7H4V4Zm9 0h7v7h-7V4ZM4 13h7v7H4v-7Zm9 0h7v7h-7v-7Z",
      settings: "M19.14 12.94c.04-.31.06-.62.06-.94s-.02-.63-.06-.94l2.03-1.58a.5.5 0 0 0 .12-.64l-1.92-3.32a.5.5 0 0 0-.61-.22l-2.39.96a7.3 7.3 0 0 0-1.63-.95l-.36-2.51a.5.5 0 0 0-.49-.4h-3.84a.5.5 0 0 0-.49.4L9.2 5.31c-.58.25-1.12.57-1.63.95L5.18 5.3a.5.5 0 0 0-.61.22L2.65 8.84a.5.5 0 0 0 .12.64l2.03 1.58c-.04.31-.05.62-.05.94s.01.63.05.94l-2.03 1.58a.5.5 0 0 0-.12.64l1.92 3.32a.5.5 0 0 0 .61.22l2.39-.96c.51.38 1.05.7 1.63.95l.36 2.51a.5.5 0 0 0 .49.4h3.84a.5.5 0 0 0 .49-.4l.36-2.51c.58-.25 1.12-.57 1.63-.95l2.39.96a.5.5 0 0 0 .61-.22l1.92-3.32a.5.5 0 0 0-.12-.64l-2.03-1.58ZM12 15.5a3.5 3.5 0 1 1 0-7 3.5 3.5 0 0 1 0 7Z",
      shield: "M12 2 20 5.5V11c0 5.2-3.3 9.2-8 11-4.7-1.8-8-5.8-8-11V5.5L12 2Zm0 3.1L7 7.2V11c0 3.5 1.9 6.3 5 7.8 3.1-1.5 5-4.3 5-7.8V7.2l-5-2.1Z",
      close: "m6.4 5 5.6 5.6L17.6 5 19 6.4 13.4 12l5.6 5.6-1.4 1.4-5.6-5.6L6.4 19 5 17.6l5.6-5.6L5 6.4 6.4 5Z",
      eye: "M12 5c5.2 0 9.5 3.2 11 7-1.5 3.8-5.8 7-11 7S2.5 15.8 1 12c1.5-3.8 5.8-7 11-7Zm0 2c-3.7 0-7 2-8.7 5 1.7 3 5 5 8.7 5s7-2 8.7-5C19 9 15.7 7 12 7Zm0 2.2a2.8 2.8 0 1 1 0 5.6 2.8 2.8 0 0 1 0-5.6Z",
      eyeOff: "m3.3 2 18.7 18.7-1.3 1.3-3.1-3.1A12.8 12.8 0 0 1 12 20c-5.2 0-9.5-3.2-11-7a12.5 12.5 0 0 1 4.1-5.3L2 4.6 3.3 3.3Zm3.3 7.2A9.8 9.8 0 0 0 3.3 13c1.7 3 5 5 8.7 5 1.5 0 2.9-.3 4.2-.9l-2-2a4 4 0 0 1-5.3-5.3L6.6 7.5v1.7ZM12 6c5.2 0 9.5 3.2 11 7a12.2 12.2 0 0 1-2.8 4.1l-1.4-1.4a9.7 9.7 0 0 0 1.9-2.7c-1.7-3-5-5-8.7-5-.8 0-1.6.1-2.3.3L8.1 6.7C9.3 6.2 10.6 6 12 6Zm0 3a4 4 0 0 1 4 4c0 .5-.1 1-.3 1.4l-5.1-5.1c.4-.2.9-.3 1.4-.3Z",
      key: "M7 14a5 5 0 1 1 4.6-3H22v4h-2v2h-3v2h-4v-3.4l-1.4-1.4A5 5 0 0 1 7 14Zm0-2a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z",
      code: "M8.6 16.6 4 12l4.6-4.6L10 8.8 6.8 12l3.2 3.2-1.4 1.4Zm6.8 0L14 15.2l3.2-3.2L14 8.8l1.4-1.4L20 12l-4.6 4.6ZM10.8 20l-1.9-.6L13.2 4l1.9.6L10.8 20Z",
      refresh: "M17.7 6.3A8 8 0 1 0 20 12h-2a6 6 0 1 1-1.8-4.3L13 11h8V3l-3.3 3.3Z",
      check: "m9.2 16.2-4.4-4.4 1.4-1.4 3 3L17.8 5l1.4 1.4-10 9.8Z",
      bell: "M12 22a2.4 2.4 0 0 0 2.3-2h-4.6a2.4 2.4 0 0 0 2.3 2Zm7-6V11a7 7 0 0 0-5-6.7V3a2 2 0 0 0-4 0v1.3A7 7 0 0 0 5 11v5l-2 2v1h18v-1l-2-2Z",
      globe: "M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20Zm6.9 6h-3.1a15.7 15.7 0 0 0-1.4-3.4A8.1 8.1 0 0 1 18.9 8ZM12 4c.9 1.1 1.6 2.4 2 4h-4c.4-1.6 1.1-2.9 2-4ZM4.3 14a8 8 0 0 1 0-4h3.3a16.5 16.5 0 0 0 0 4H4.3Zm.8 2h3.1a15.7 15.7 0 0 0 1.4 3.4A8.1 8.1 0 0 1 5.1 16ZM8.2 8H5.1a8.1 8.1 0 0 1 4.5-3.4A15.7 15.7 0 0 0 8.2 8ZM12 20c-.9-1.1-1.6-2.4-2-4h4c-.4 1.6-1.1 2.9-2 4Zm2.4-6H9.6a14.5 14.5 0 0 1 0-4h4.8a14.5 14.5 0 0 1 0 4Zm0 5.4a15.7 15.7 0 0 0 1.4-3.4h3.1a8.1 8.1 0 0 1-4.5 3.4ZM16.4 14a16.5 16.5 0 0 0 0-4h3.3a8 8 0 0 1 0 4h-3.3Z",
      warning: "M12 2 1 21h22L12 2Zm0 5 6.9 12H5.1L12 7Zm-1 3v5h2v-5h-2Zm0 6.5v2h2v-2h-2Z",
      copy: "M8 8h11v11H8V8Zm-3 8H3V3h13v2H5v11Z",
    };
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("class", "edgewatch-management-icon");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("aria-hidden", "true");
    const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
    path.setAttribute("d", paths[name] || paths.dashboard);
    svg.appendChild(path);
    return svg;
  }

  function iconButton(label, icon, className = "") {
    const button = node("button", `edgewatch-management-icon-button ${className}`.trim());
    button.type = "button";
    button.setAttribute("aria-label", label);
    button.title = label;
    button.appendChild(managementIcon(icon));
    return button;
  }

  function showSessionExpired() {
    if (document.getElementById("edgewatchSessionExpired")) return;
    const overlay = node("section", "edgewatch-session-expired");
    overlay.id = "edgewatchSessionExpired";
    overlay.setAttribute("role", "alertdialog");
    overlay.setAttribute("aria-modal", "true");
    const card = node("div", "edgewatch-session-expired-card");
    const icon = node("span", "edgewatch-session-expired-icon");
    icon.appendChild(managementIcon("key"));
    card.appendChild(icon);
    card.appendChild(node("p", "eyebrow", "SECURE SESSION"));
    card.appendChild(node("h2", "", "Your EdgeWatch session has expired"));
    card.appendChild(node("p", "", "Sign in again to resume live metrics and protected administration. Your configuration has not been changed."));
    const signIn = node("button", "edgewatch-management-primary", "Sign in again");
    signIn.type = "button";
    signIn.addEventListener("click", () => window.location.assign(`/oauth2/sign_in?rd=${encodeURIComponent(window.location.href)}`));
    card.appendChild(signIn);
    overlay.appendChild(card);
    document.body.appendChild(overlay);
    window.requestAnimationFrame(() => overlay.classList.add("open"));
    signIn.focus();
  }

  window.edgewatchHandleSessionExpired = showSessionExpired;

  function closeMetricDrawerImmediately() {
    const drawer = document.getElementById("metricDrawer");
    const backdrop = document.getElementById("metricDrawerBackdrop");
    if (!drawer || drawer.hidden) return;
    drawer.classList.remove("open");
    backdrop?.classList.remove("open");
    drawer.hidden = true;
    if (backdrop) backdrop.hidden = true;
    drawer.setAttribute("aria-hidden", "true");
    document.body.classList.remove("metric-drawer-open");
  }

  function ensureManagementWorkspace() {
    let workspace = document.getElementById("edgewatchManagementWorkspace");
    if (workspace) return workspace;

    workspace = node("section", "edgewatch-management-workspace");
    workspace.id = "edgewatchManagementWorkspace";
    workspace.hidden = true;
    workspace.inert = true;
    workspace.setAttribute("role", "dialog");
    workspace.setAttribute("aria-modal", "true");
    workspace.setAttribute("aria-hidden", "true");
    workspace.setAttribute("aria-labelledby", "edgewatchManagementTitle");

    const header = node("header", "edgewatch-management-header");
    const brand = node("div", "edgewatch-management-brand");
    const mark = node("div", "brand-mark edgewatch-management-mark");
    mark.appendChild(managementIcon("shield"));
    const brandCopy = node("div");
    brandCopy.appendChild(node("p", "eyebrow", "EDGEWATCH CONTROL PLANE"));
    const brandTitle = node("div", "edgewatch-management-brand-title");
    brandTitle.appendChild(node("strong", "", "EdgeWatch"));
    brandTitle.appendChild(node("span", "", "Administration"));
    brandCopy.appendChild(brandTitle);
    brand.appendChild(mark);
    brand.appendChild(brandCopy);

    const headerContext = node("div", "edgewatch-management-context");
    const live = node("span", "edgewatch-management-live");
    live.appendChild(node("span", "pulse-dot"));
    live.appendChild(node("span", "", "Protected admin session"));
    const account = node("div", "edgewatch-management-account");
    account.id = "edgewatchManagementAccount";
    headerContext.appendChild(live);
    headerContext.appendChild(account);

    const headerActions = node("div", "edgewatch-management-header-actions");
    const back = node("button", "edgewatch-management-back");
    back.type = "button";
    back.setAttribute("aria-label", "Back to dashboard");
    back.title = "Back to dashboard";
    back.appendChild(managementIcon("dashboard"));
    back.appendChild(node("span", "", "Back to dashboard"));
    back.addEventListener("click", closeManagementWorkspace);
    const close = iconButton("Close management workspace", "close", "edgewatch-management-close");
    close.id = "edgewatchManagementClose";
    close.addEventListener("click", closeManagementWorkspace);
    headerActions.appendChild(back);
    headerActions.appendChild(close);

    header.appendChild(brand);
    header.appendChild(headerContext);
    header.appendChild(headerActions);

    const layout = node("div", "edgewatch-management-layout");
    const rail = node("aside", "edgewatch-management-rail");
    rail.setAttribute("aria-label", "Administration sections");
    const nav = node("nav", "edgewatch-management-nav");
    for (const [view, label, description, icon] of [
      ["administration", "Administration", "Configuration and credentials", "settings"],
      ["reputation", "Reputation", "Live evidence and provider health", "globe"],
      ["protection", "Protection Center", "Policies and enforcement", "shield"],
    ]) {
      const button = node("button", "edgewatch-management-nav-item");
      button.type = "button";
      button.dataset.managementView = view;
      button.appendChild(managementIcon(icon));
      const copy = node("span");
      copy.appendChild(node("strong", "", label));
      copy.appendChild(node("small", "", description));
      button.appendChild(copy);
      button.addEventListener("click", () => setManagementView(view));
      nav.appendChild(button);
    }
    rail.appendChild(nav);
    const railCard = node("div", "edgewatch-management-rail-card");
    railCard.appendChild(node("span", "", "BUILD"));
    const buildValue = node("strong", "", `EdgeWatch ${document.querySelector('meta[name="edgewatch-build"]')?.content || "Current"}`);
    buildValue.id = "edgewatchManagementBuild";
    railCard.appendChild(buildValue);
    railCard.appendChild(node("small", "", "Audited changes with health-checked rollback"));
    rail.appendChild(railCard);

    const main = node("main", "edgewatch-management-main");
    const hero = node("section", "edgewatch-management-hero");
    const heroCopy = node("div");
    heroCopy.appendChild(node("p", "eyebrow", "EDGEWATCH ADMINISTRATION"));
    const heroTitle = node("h1");
    heroTitle.id = "edgewatchManagementTitle";
    heroCopy.appendChild(heroTitle);
    const heroSubtitle = node("p", "edgewatch-management-subtitle");
    heroSubtitle.id = "edgewatchManagementSubtitle";
    heroCopy.appendChild(heroSubtitle);
    const heroBadge = node("div", "edgewatch-management-hero-badge");
    heroBadge.id = "edgewatchManagementHeroBadge";
    hero.appendChild(heroCopy);
    hero.appendChild(heroBadge);
    const content = node("div", "edgewatch-management-content");
    content.id = "edgewatchManagementContent";
    main.appendChild(hero);
    main.appendChild(content);

    layout.appendChild(rail);
    layout.appendChild(main);
    workspace.appendChild(header);
    workspace.appendChild(layout);
    document.body.appendChild(workspace);

    workspace.addEventListener("keydown", (event) => {
      if (event.key === "Escape") {
        event.preventDefault();
        closeManagementWorkspace();
      }
    });
    return workspace;
  }

  async function updateManagementBuild() {
    const target = document.getElementById("edgewatchManagementBuild");
    if (!target) return;
    try {
      const response = await fetch("/healthz", {
        headers: { Accept: "application/json" },
        cache: "no-store",
      });
      if (!response.ok) throw new Error(`Health returned ${response.status}`);
      const payload = await response.json();
      const value = String(payload.build || document.querySelector('meta[name="edgewatch-build"]')?.content || "Current").trim();
      target.textContent = value.startsWith("EdgeWatch ") ? value : `EdgeWatch ${value}`;
    } catch (_error) {
      target.textContent = `EdgeWatch ${document.querySelector('meta[name="edgewatch-build"]')?.content || "Current"}`;
    }
  }

  function updateManagementIdentity() {
    const account = document.getElementById("edgewatchManagementAccount");
    if (!account) return;
    account.replaceChildren();
    const avatar = node("span", "edgewatch-management-account-avatar");
    const initials = String(edgewatchIdentity.name || edgewatchIdentity.email || "EW")
      .split(/\s+|@/)
      .filter(Boolean)
      .slice(0, 2)
      .map((value) => value.charAt(0).toUpperCase())
      .join("");
    avatar.textContent = initials || "EW";
    const copy = node("span");
    copy.appendChild(node("strong", "", edgewatchIdentity.name || "Administrator"));
    copy.appendChild(node("small", "", edgewatchIdentity.email || "EdgeWatch.Admin"));
    account.appendChild(avatar);
    account.appendChild(copy);
  }

  function openManagementWorkspace(view) {
    if (!edgewatchIdentity.isAdmin) return;
    closeMetricDrawerImmediately();
    const workspace = ensureManagementWorkspace();
    if (managementState.closeTimer) {
      window.clearTimeout(managementState.closeTimer);
      managementState.closeTimer = null;
    }
    managementState.returnFocus = document.activeElement;
    workspace.hidden = false;
    workspace.inert = false;
    workspace.setAttribute("aria-hidden", "false");
    document.body.classList.add("edgewatch-management-open");
    updateManagementIdentity();
    void updateManagementBuild();
    setManagementView(view || "administration");
    window.requestAnimationFrame(() => {
      workspace.classList.add("open");
      document.getElementById("edgewatchManagementClose")?.focus();
    });
  }

  function closeManagementWorkspace() {
    stopReputationPolling();
    const workspace = document.getElementById("edgewatchManagementWorkspace");
    if (!workspace || workspace.hidden) return;
    workspace.classList.remove("open");
    workspace.inert = true;
    workspace.setAttribute("aria-hidden", "true");
    document.body.classList.remove("edgewatch-management-open");
    if (managementState.closeTimer) window.clearTimeout(managementState.closeTimer);
    managementState.closeTimer = window.setTimeout(() => {
      workspace.hidden = true;
      managementState.closeTimer = null;
      if (managementState.returnFocus instanceof HTMLElement) {
        managementState.returnFocus.focus();
      }
    }, 180);
  }

  function managementStatusCard(label, value, note, tone = "") {
    const card = node("article", `edgewatch-management-stat ${tone}`.trim());
    card.appendChild(node("span", "", label));
    card.appendChild(node("strong", "", String(value)));
    card.appendChild(node("small", "", note));
    return card;
  }

  function panelHeader(eyebrow, title, copy, action = null) {
    const header = node("header", "edgewatch-management-panel-header");
    const text = node("div");
    text.appendChild(node("p", "eyebrow", eyebrow));
    text.appendChild(node("h2", "", title));
    if (copy) text.appendChild(node("p", "", copy));
    header.appendChild(text);
    if (action) header.appendChild(action);
    return header;
  }

  function setManagementView(view) {
    if (!edgewatchIdentity.isAdmin) return;
    const workspace = ensureManagementWorkspace();
    managementState.view = ["administration", "reputation", "protection"].includes(view) ? view : "administration";
    if (managementState.view !== "reputation") stopReputationPolling();
    workspace.querySelectorAll("[data-management-view]").forEach((button) => {
      const active = button.dataset.managementView === managementState.view;
      button.classList.toggle("active", active);
      button.setAttribute("aria-current", active ? "page" : "false");
    });
    const title = document.getElementById("edgewatchManagementTitle");
    const subtitle = document.getElementById("edgewatchManagementSubtitle");
    const badge = document.getElementById("edgewatchManagementHeroBadge");
    const content = document.getElementById("edgewatchManagementContent");
    if (!title || !subtitle || !badge || !content) return;
    if (managementState.view === "protection") {
      title.textContent = "Protection Center";
      subtitle.textContent = "Review policy decisions, manage active blocks, maintain allow exceptions, and inspect the complete enforcement audit trail.";
      badge.replaceChildren(managementIcon("shield"), node("span", "", "Policy engine online"));
      renderProtectionWorkspace(content);
    } else if (managementState.view === "reputation") {
      title.textContent = "Reputation Providers";
      subtitle.textContent = "Inspect live processing, normalized external evidence, provider health, and provider-owned storage diagnostics.";
      badge.replaceChildren(managementIcon("globe"), node("span", "", "Cached evidence"));
      renderReputationWorkspace(content);
    } else {
      title.textContent = "Administration";
      subtitle.textContent = "Manage private configuration and credentials through an audited, health-checked control plane.";
      badge.replaceChildren(managementIcon("settings"), node("span", "", "EdgeWatch.Admin"));
      renderAdministrationWorkspace(content);
    }
  }

  function secretDetail(payload, key) {
    const status = payload?.secret_status || {};
    const details = status.details || {};
    const detail = details[key] || {};
    return {
      configured: Boolean(detail.configured ?? status[key]),
      length: Number(detail.length || 0),
      suffix: String(detail.suffix || ""),
    };
  }

  function normalizedLinodeConfig(payload) {
    const value = payload?.linode_config || {};
    return {
      enabled: Boolean(value.enabled),
      linode_id: Math.max(0, Number(value.linode_id || 0)),
      firewall_id: Math.max(0, Number(value.firewall_id || 0)),
    };
  }

  function currentLinodeConfig() {
    return {
      enabled: Boolean(document.getElementById("edgewatchAdminLinodeEnabled")?.checked),
      linode_id: Math.max(0, Number(document.getElementById("edgewatchAdminLinodeId")?.value || 0)),
      firewall_id: Math.max(0, Number(document.getElementById("edgewatchAdminFirewallId")?.value || 0)),
    };
  }

  function upsertTomlSectionValues(text, section, values) {
    const lines = String(text || "").replace(/\r\n/g, "\n").split("\n");
    const sectionPattern = new RegExp(`^\\s*\\[${section.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\]\\s*(?:#.*)?$`);
    const anySectionPattern = /^\s*\[\[?[^\]]+\]?\]\s*(?:#.*)?$/;
    let start = lines.findIndex((line) => sectionPattern.test(line));
    if (start < 0) {
      while (lines.length && !lines[lines.length - 1].trim()) lines.pop();
      if (lines.length) lines.push("");
      lines.push(`[${section}]`);
      Object.entries(values).forEach(([key, value]) => lines.push(`${key} = ${value}`));
      lines.push("");
      return lines.join("\n");
    }
    let end = lines.length;
    for (let index = start + 1; index < lines.length; index += 1) {
      if (anySectionPattern.test(lines[index])) {
        end = index;
        break;
      }
    }
    const remaining = new Set(Object.keys(values));
    for (let index = start + 1; index < end; index += 1) {
      for (const [key, value] of Object.entries(values)) {
        const keyPattern = new RegExp(`^\\s*${key.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*=`);
        if (keyPattern.test(lines[index])) {
          const comment = lines[index].includes("#") ? ` ${lines[index].slice(lines[index].indexOf("#")).trim()}` : "";
          lines[index] = `${key} = ${value}${comment}`;
          remaining.delete(key);
          break;
        }
      }
    }
    if (remaining.size) {
      const additions = [...remaining].map((key) => `${key} = ${values[key]}`);
      lines.splice(end, 0, ...additions);
    }
    return lines.join("\n");
  }

  function syncLinodeConfigToEditor() {
    const editor = document.getElementById("edgewatchAdminSiteToml");
    if (!editor) return;
    const value = currentLinodeConfig();
    editor.value = upsertTomlSectionValues(editor.value, "linode", {
      enabled: value.enabled ? "true" : "false",
      linode_id: String(Math.trunc(value.linode_id)),
      firewall_id: String(Math.trunc(value.firewall_id)),
    });
    markAdministrationDirty();
  }

  function renderLinodeIntegrationPanel(payload) {
    const value = normalizedLinodeConfig(payload);
    managementState.initialLinode = value;
    const panel = node("section", "edgewatch-management-panel edgewatch-linode-panel");
    panel.appendChild(panelHeader(
      "CLOUD INTEGRATION",
      "Linode account and firewall",
      "Manage the non-secret identifiers used for account transfer and Cloud Firewall verification. The API token remains in the credential vault."
    ));
    const grid = node("div", "edgewatch-linode-grid");

    const enabled = node("label", "edgewatch-linode-toggle");
    const enabledCopy = node("span");
    enabledCopy.appendChild(node("strong", "", "Enable Linode API checks"));
    enabledCopy.appendChild(node("small", "", "Collect transfer usage and verify the configured Cloud Firewall."));
    const enabledControl = node("span", "edgewatch-setting-control");
    const enabledInput = document.createElement("input");
    enabledInput.id = "edgewatchAdminLinodeEnabled";
    enabledInput.type = "checkbox";
    enabledInput.checked = value.enabled;
    enabledInput.setAttribute("aria-label", "Enable Linode API checks");
    enabledControl.appendChild(enabledInput);
    enabledControl.appendChild(node("span", "edgewatch-setting-slider"));
    enabled.appendChild(enabledCopy);
    enabled.appendChild(enabledControl);
    grid.appendChild(enabled);

    for (const [id, label, note, current] of [
      ["edgewatchAdminLinodeId", "Linode instance ID", "The Linode ID used by account transfer and instance API requests.", value.linode_id],
      ["edgewatchAdminFirewallId", "Cloud Firewall ID", "The firewall ID EdgeWatch verifies against the Linode or its interface.", value.firewall_id],
    ]) {
      const field = node("label", "edgewatch-linode-field");
      field.appendChild(node("span", "", label));
      const input = node("input", "edgewatch-admin-input");
      input.id = id;
      input.type = "number";
      input.min = "0";
      input.step = "1";
      input.inputMode = "numeric";
      input.value = String(current);
      input.setAttribute("aria-label", label);
      field.appendChild(input);
      field.appendChild(node("small", "", note));
      grid.appendChild(field);
      input.addEventListener("input", syncLinodeConfigToEditor);
    }
    enabledInput.addEventListener("change", syncLinodeConfigToEditor);
    panel.appendChild(grid);
    panel.appendChild(node("div", "edgewatch-linode-note", "Changes are staged in the private [linode] site overlay and use the same validate, backup, health-check, and rollback workflow as all other administration changes."));
    return panel;
  }

  function normalizedNotificationConfig(payload) {
    const value = payload?.notification_config || {};
    return {
      enabled: Boolean(value.enabled),
      provider: String(value.provider || "ntfy"),
      minimum_severity: String(value.minimum_severity || "high"),
      cooldown_seconds: Math.max(60, Number(value.cooldown_seconds || 900)),
      recovery_notifications: value.recovery_notifications !== false,
      dashboard_url: String(value.dashboard_url || ""),
    };
  }

  function currentNotificationConfig() {
    return {
      enabled: Boolean(document.getElementById("edgewatchAdminNotificationsEnabled")?.checked),
      provider: String(document.getElementById("edgewatchAdminNotificationProvider")?.value || "ntfy"),
      minimum_severity: String(document.getElementById("edgewatchAdminNotificationSeverity")?.value || "high"),
      cooldown_seconds: Math.max(60, Number(document.getElementById("edgewatchAdminNotificationCooldown")?.value || 900)),
      recovery_notifications: Boolean(document.getElementById("edgewatchAdminNotificationRecovery")?.checked),
      dashboard_url: edgewatchText(document.getElementById("edgewatchAdminNotificationDashboard")?.value),
    };
  }

  function syncNotificationConfigToEditor() {
    const editor = document.getElementById("edgewatchAdminSiteToml");
    if (!editor) return;
    const value = currentNotificationConfig();
    editor.value = upsertTomlSectionValues(editor.value, "notifications", {
      enabled: value.enabled ? "true" : "false",
      provider: JSON.stringify(value.provider),
      minimum_severity: JSON.stringify(value.minimum_severity),
      cooldown_seconds: String(Math.trunc(value.cooldown_seconds)),
      recovery_notifications: value.recovery_notifications ? "true" : "false",
      dashboard_url: JSON.stringify(value.dashboard_url),
    });
    markAdministrationDirty();
  }

  function notificationToggle(id, title, note, checked) {
    const row = node("label", "edgewatch-notification-toggle");
    const copy = node("span");
    copy.appendChild(node("strong", "", title));
    copy.appendChild(node("small", "", note));
    const control = node("span", "edgewatch-setting-control");
    const input = document.createElement("input");
    input.id = id;
    input.type = "checkbox";
    input.checked = checked;
    input.setAttribute("aria-label", title);
    control.appendChild(input);
    control.appendChild(node("span", "edgewatch-setting-slider"));
    row.appendChild(copy);
    row.appendChild(control);
    input.addEventListener("change", syncNotificationConfigToEditor);
    return row;
  }

  function renderNotificationProviderPanel(payload) {
    const value = normalizedNotificationConfig(payload);
    managementState.initialNotifications = value;
    const panel = node("section", "edgewatch-management-panel edgewatch-notification-panel");
    const test = node("button", "edgewatch-management-secondary");
    test.type = "button";
    test.appendChild(managementIcon("bell"));
    test.appendChild(node("span", "", "Send saved-config test"));
    panel.appendChild(panelHeader(
      "NOTIFICATIONS",
      "Notification provider",
      "Configure the full ntfy delivery policy, destination, authentication, alert threshold, cooldown, recovery notices, and dashboard link.",
      test
    ));

    const providerBar = node("div", "edgewatch-notification-provider-bar");
    const providerIdentity = node("div", "edgewatch-notification-provider-identity");
    const providerIcon = node("span", "edgewatch-notification-provider-icon");
    providerIcon.appendChild(managementIcon("bell"));
    const providerCopy = node("div");
    providerCopy.appendChild(node("strong", "", "ntfy"));
    providerCopy.appendChild(node("small", "", "HTTP push notifications with optional bearer-token authentication"));
    providerIdentity.appendChild(providerIcon);
    providerIdentity.appendChild(providerCopy);
    providerBar.appendChild(providerIdentity);
    providerBar.appendChild(node("span", `edgewatch-notification-state ${value.enabled ? "enabled" : "disabled"}`, value.enabled ? "Enabled" : "Disabled"));
    panel.appendChild(providerBar);

    const form = node("div", "edgewatch-notification-form");
    form.appendChild(notificationToggle("edgewatchAdminNotificationsEnabled", "Enable notifications", "Allow EdgeWatch to send alerts through ntfy.", value.enabled));
    form.appendChild(notificationToggle("edgewatchAdminNotificationRecovery", "Send recovery notifications", "Notify when a previously active condition returns to normal.", value.recovery_notifications));

    const providerField = node("label", "edgewatch-admin-field");
    providerField.appendChild(node("span", "", "Provider"));
    const provider = node("select", "edgewatch-admin-input");
    provider.id = "edgewatchAdminNotificationProvider";
    const ntfy = node("option", "", "ntfy");
    ntfy.value = "ntfy";
    provider.appendChild(ntfy);
    provider.value = value.provider;
    provider.addEventListener("change", syncNotificationConfigToEditor);
    providerField.appendChild(provider);
    providerField.appendChild(node("small", "", "ntfy is the supported notification provider in this release."));
    form.appendChild(providerField);

    const severityField = node("label", "edgewatch-admin-field");
    severityField.appendChild(node("span", "", "Minimum alert severity"));
    const severity = node("select", "edgewatch-admin-input");
    severity.id = "edgewatchAdminNotificationSeverity";
    for (const [key, label] of [["low", "Low and above"], ["medium", "Medium and above"], ["high", "High and critical"], ["critical", "Critical only"]]) {
      const option = node("option", "", label);
      option.value = key;
      severity.appendChild(option);
    }
    severity.value = value.minimum_severity;
    severity.addEventListener("change", syncNotificationConfigToEditor);
    severityField.appendChild(severity);
    severityField.appendChild(node("small", "", "Controls which active findings are eligible for delivery."));
    form.appendChild(severityField);

    const cooldownField = node("label", "edgewatch-admin-field");
    cooldownField.appendChild(node("span", "", "Repeat cooldown in seconds"));
    const cooldown = node("input", "edgewatch-admin-input");
    cooldown.id = "edgewatchAdminNotificationCooldown";
    cooldown.type = "number";
    cooldown.min = "60";
    cooldown.step = "60";
    cooldown.value = String(value.cooldown_seconds);
    cooldown.addEventListener("input", syncNotificationConfigToEditor);
    cooldownField.appendChild(cooldown);
    cooldownField.appendChild(node("small", "", "Minimum 60 seconds between repeated notifications for the same finding."));
    form.appendChild(cooldownField);

    const dashboardField = node("label", "edgewatch-admin-field");
    dashboardField.appendChild(node("span", "", "Notification dashboard link"));
    const dashboard = node("input", "edgewatch-admin-input");
    dashboard.id = "edgewatchAdminNotificationDashboard";
    dashboard.type = "url";
    dashboard.placeholder = "https://edgewatch.example.com";
    dashboard.value = value.dashboard_url;
    dashboard.addEventListener("input", syncNotificationConfigToEditor);
    dashboardField.appendChild(dashboard);
    dashboardField.appendChild(node("small", "", "Used as the click-through URL in ntfy messages and updated with the landing page when appropriate."));
    form.appendChild(dashboardField);
    panel.appendChild(form);

    const secretGrid = node("div", "edgewatch-notification-secret-grid");
    for (const key of ["ntfy_url", "ntfy_token"]) {
      const definition = credentialDefinitions.find((item) => item.key === key);
      if (definition) secretGrid.appendChild(renderCredentialCard(definition, secretDetail(payload, key)));
    }
    panel.appendChild(secretGrid);

    const testStatus = node("div", "edgewatch-admin-status edgewatch-notification-test-status", "The test action uses the currently saved provider settings.");
    test.addEventListener("click", async () => {
      test.disabled = true;
      testStatus.textContent = "Sending ntfy test…";
      testStatus.className = "edgewatch-admin-status edgewatch-notification-test-status pending";
      try {
        const result = await edgewatchAdminRequest("/api/v1/admin/notifications/test", "admin-notification-test", {});
        testStatus.textContent = `Test delivered successfully · ${result.detail || "ntfy accepted the request"}`;
        testStatus.className = "edgewatch-admin-status edgewatch-notification-test-status applied";
      } catch (error) {
        testStatus.textContent = `Test failed: ${error.message}`;
        testStatus.className = "edgewatch-admin-status edgewatch-notification-test-status rolled_back";
      } finally {
        test.disabled = false;
      }
    });
    panel.appendChild(testStatus);
    return panel;
  }

  function reputationElementId(provider, suffix) {
    return `edgewatchAdminReputation${provider.charAt(0).toUpperCase()}${provider.slice(1)}${suffix}`;
  }

  function normalizedReputationConfig(payload) {
    const value = payload?.reputation_config || {};
    const runtime = payload?.reputation_status || {};
    const providerRuntime = runtime.provider_status || {};
    const providers = {};
    for (const definition of reputationProviderDefinitions) {
      const configured = value.providers?.[definition.key] || {};
      const active = providerRuntime[definition.key] || {};
      providers[definition.key] = {
        enabled: Boolean(configured.enabled),
        configured: Boolean(configured.configured ?? active.configured),
        credential_required: Boolean(configured.credential_required ?? definition.credentialRequired),
        credential_configured: Boolean(configured.credential_configured ?? active.credential_configured),
        daily_query_limit: Math.max(1, Number(configured.daily_query_limit || active.daily_query_limit || 250)),
        max_age_days: Math.max(1, Number(configured.max_age_days || 90)),
        dataset: String(configured.dataset || "ZEN"),
        queries_today: Math.max(0, Number(active.queries_today || 0)),
        capabilities: configured.capabilities || active.capabilities || {},
      };
    }
    return {
      enabled: Boolean(value.enabled),
      cache_seconds: Math.max(300, Number(value.cache_seconds || 86400)),
      error_cache_seconds: Math.max(60, Number(value.error_cache_seconds || 900)),
      lookup_timeout_seconds: Math.max(1, Number(value.lookup_timeout_seconds || 5)),
      worker_interval_seconds: Math.max(0, Number(value.worker_interval_seconds || 1)),
      queue_limit: Math.max(10, Number(value.queue_limit || 1000)),
      observation_retention_days: Math.max(1, Number(value.observation_retention_days || runtime.observation_retention_days || 30)),
      provider_query_retention_days: Math.max(30, Number(value.provider_query_retention_days || runtime.provider_query_retention_days || 30)),
      cleanup_interval_seconds: Math.max(300, Number(value.cleanup_interval_seconds || 3600)),
      cleanup_batch_size: Math.max(100, Number(value.cleanup_batch_size || 1000)),
      mode: String(value.mode || runtime.mode || "observe_only"),
      enforcement_enabled: Boolean(value.enforcement_enabled || runtime.enforcement_enabled),
      main_dashboard_enabled: Boolean(value.main_dashboard_enabled),
      configuration_error: String(value.configuration_error || ""),
      providers,
      storage: runtime.storage || {},
      diagnostics: runtime.diagnostics || {},
      recent: Array.isArray(runtime.recent) ? runtime.recent : [],
    };
  }

  function currentReputationConfig() {
    const providers = {};
    for (const definition of reputationProviderDefinitions) {
      const key = definition.key;
      providers[key] = {
        enabled: Boolean(document.getElementById(reputationElementId(key, "Enabled"))?.checked),
        daily_query_limit: Math.max(1, Number(document.getElementById(reputationElementId(key, "DailyLimit"))?.value || 250)),
        max_age_days: Math.max(1, Number(document.getElementById(reputationElementId(key, "MaxAge"))?.value || 90)),
        dataset: String(document.getElementById(reputationElementId(key, "Dataset"))?.value || "ZEN"),
      };
    }
    return {
      enabled: Boolean(document.getElementById("edgewatchAdminReputationEnabled")?.checked),
      cache_seconds: Math.max(300, Number(document.getElementById("edgewatchAdminReputationCache")?.value || 86400)),
      error_cache_seconds: Math.max(60, Number(document.getElementById("edgewatchAdminReputationErrorCache")?.value || 900)),
      lookup_timeout_seconds: Math.max(1, Number(document.getElementById("edgewatchAdminReputationTimeout")?.value || 5)),
      worker_interval_seconds: Math.max(0, Number(document.getElementById("edgewatchAdminReputationSpacing")?.value || 1)),
      queue_limit: Math.max(10, Number(document.getElementById("edgewatchAdminReputationQueue")?.value || 1000)),
      observation_retention_days: Math.max(1, Number(document.getElementById("edgewatchAdminReputationObservationRetention")?.value || 30)),
      provider_query_retention_days: Math.max(30, Number(document.getElementById("edgewatchAdminReputationQueryRetention")?.value || 30)),
      cleanup_interval_seconds: Math.max(300, Number(document.getElementById("edgewatchAdminReputationCleanupInterval")?.value || 3600)),
      cleanup_batch_size: Math.max(100, Number(document.getElementById("edgewatchAdminReputationCleanupBatch")?.value || 1000)),
      providers,
    };
  }

  function syncReputationConfigToEditor() {
    const editor = document.getElementById("edgewatchAdminSiteToml");
    if (!editor) return;
    const value = currentReputationConfig();
    let text = upsertTomlSectionValues(editor.value, "reputation", {
      enabled: value.enabled ? "true" : "false",
      cache_seconds: String(Math.trunc(value.cache_seconds)),
      error_cache_seconds: String(Math.trunc(value.error_cache_seconds)),
      lookup_timeout_seconds: String(value.lookup_timeout_seconds),
      worker_interval_seconds: String(value.worker_interval_seconds),
      queue_limit: String(Math.trunc(value.queue_limit)),
      observation_retention_days: String(Math.trunc(value.observation_retention_days)),
      provider_query_retention_days: String(Math.trunc(value.provider_query_retention_days)),
      cleanup_interval_seconds: String(Math.trunc(value.cleanup_interval_seconds)),
      cleanup_batch_size: String(Math.trunc(value.cleanup_batch_size)),
    });
    for (const definition of reputationProviderDefinitions) {
      const provider = value.providers[definition.key];
      const values = {
        enabled: provider.enabled ? "true" : "false",
        daily_query_limit: String(Math.trunc(provider.daily_query_limit)),
      };
      if (definition.key === "abuseipdb") values.max_age_days = String(Math.trunc(provider.max_age_days));
      if (definition.key === "spamhaus") values.dataset = JSON.stringify(provider.dataset);
      text = upsertTomlSectionValues(text, `reputation.${definition.key}`, values);
    }
    editor.value = text;
    markAdministrationDirty();
  }

  function reputationNumberField(id, label, note, value, minimum, step = 1) {
    const field = node("label", "edgewatch-admin-field");
    field.appendChild(node("span", "", label));
    const input = node("input", "edgewatch-admin-input");
    input.id = id;
    input.type = "number";
    input.min = String(minimum);
    input.step = String(step);
    input.value = String(value);
    input.addEventListener("input", syncReputationConfigToEditor);
    field.appendChild(input);
    field.appendChild(node("small", "", note));
    return field;
  }

  function reputationTime(value) {
    const timestamp = Number(value || 0);
    return timestamp > 0 ? new Date(timestamp * 1000).toLocaleString() : "Not available";
  }

  function reputationFact(label, value) {
    const item = node("div", "edgewatch-reputation-fact");
    item.appendChild(node("span", "", label));
    item.appendChild(node("strong", "", value === null || value === undefined || value === "" ? "Not available" : String(value)));
    return item;
  }

  function renderReputationQueryResult(container, result) {
    container.replaceChildren();
    const summary = node("div", `edgewatch-reputation-result-summary ${String(result.verdict || "unrated")}`);
    const score = result.reputation_score ?? result.score;
    summary.appendChild(reputationFact("Reputation score, 100 is best", score === null || score === undefined ? "Unrated" : `${score} / 100`));
    summary.appendChild(reputationFact("Reputation risk, 100 is worst", result.reputation_risk === null || result.reputation_risk === undefined ? "Unrated" : `${result.reputation_risk} / 100`));
    summary.appendChild(reputationFact("Verdict", String(result.verdict || "unrated").replaceAll("_", " ")));
    summary.appendChild(reputationFact("Intelligent Blocking eligibility", result.enforcement_eligible ? "Contextually eligible when qualifying local inbound evidence exists" : "Not eligible"));
    container.appendChild(summary);
    container.appendChild(node("p", "edgewatch-reputation-result-copy", result.summary || "No summary returned."));

    const primary = result.primary_observation || result.observation_context?.primary || {};
    const context = node("section", "edgewatch-reputation-context");
    context.appendChild(node("h4", "", "Observation context"));
    const facts = node("div", "edgewatch-reputation-context-grid");
    facts.appendChild(reputationFact("First observed", reputationTime(result.first_observed || result.first_seen)));
    facts.appendChild(reputationFact("Last observed", reputationTime(result.last_observed || result.last_seen)));
    facts.appendChild(reputationFact("Observation count", result.observation_count ?? 0));
    facts.appendChild(reputationFact("Last checked", reputationTime(result.last_checked)));
    facts.appendChild(reputationFact("Observation source", String(primary.observation_source || "unknown").replaceAll("_", " ")));
    facts.appendChild(reputationFact("Direction", String(primary.direction || "unknown").replaceAll("_", " ")));
    facts.appendChild(reputationFact("Local service", primary.service_name || primary.service_id || "Unknown"));
    facts.appendChild(reputationFact("Local port", primary.local_port));
    facts.appendChild(reputationFact("Remote port", primary.remote_port));
    facts.appendChild(reputationFact("Hostname", primary.hostname));
    facts.appendChild(reputationFact("Protection event present", primary.protection_event_present ? "Yes" : "No"));
    facts.appendChild(reputationFact("Eligibility reason", result.eligibility_reason || "Insufficient observation context"));
    context.appendChild(facts);
    const observations = Array.isArray(result.recent_observations) ? result.recent_observations : [];
    if (observations.length > 1) {
      const details = node("details", "edgewatch-reputation-observations");
      details.appendChild(node("summary", "", `Show ${observations.length} recent observations`));
      for (const observation of observations) {
        details.appendChild(node("p", "", `${reputationTime(observation.observed_at)} · ${String(observation.direction || "unknown").replaceAll("_", " ")} · ${String(observation.observation_source || "unknown").replaceAll("_", " ")} · ${observation.service_name || "Unknown service"}${observation.local_port ? ` on port ${observation.local_port}` : ""}`));
      }
      context.appendChild(details);
    }
    container.appendChild(context);

    const rows = node("div", "edgewatch-reputation-result-providers");
    for (const provider of Array.isArray(result.providers) ? result.providers : []) {
      const row = node("article", `edgewatch-reputation-provider-result ${provider.verdict || "unknown"}`);
      const heading = node("div");
      heading.appendChild(node("strong", "", String(provider.provider || "provider")));
      heading.appendChild(node("span", "", String(provider.status || "unknown").replaceAll("_", " ")));
      row.appendChild(heading);
      row.appendChild(node("p", "", provider.error ? `${provider.summary}: ${provider.error}` : provider.summary || "No result summary"));
      const risk = provider.risk_score === null || provider.risk_score === undefined ? "No risk value" : `Provider risk ${provider.risk_score} / 100`;
      const cache = provider.cached ? "cached" : provider.status === "not_applicable" ? "not applicable" : "live query";
      row.appendChild(node("small", "", `${risk} · ${cache} · confidence ${provider.confidence ?? "unknown"}`));
      rows.appendChild(row);
    }
    container.appendChild(rows);
  }

  function renderReputationProvidersPanel(payload) {
    const value = normalizedReputationConfig(payload);
    managementState.initialReputation = value;
    const panel = node("section", "edgewatch-management-panel edgewatch-reputation-panel");
    const modeBadge = node("span", "edgewatch-reputation-mode", "Evidence only");
    panel.appendChild(panelHeader(
      "THREAT INTELLIGENCE",
      "Reputation providers",
      "Passively enrich every observed public IP with cached external reputation context and an explainable EdgeWatch score.",
      modeBadge
    ));

    const safety = node("div", "edgewatch-reputation-safety");
    safety.appendChild(managementIcon("shield"));
    const safetyCopy = node("div");
    safetyCopy.appendChild(node("strong", "", "No direct provider enforcement"));
    safetyCopy.appendChild(node("p", "", "Providers store normalized evidence in the separate reputation database. Intelligent Blocking may consume a cached provider-neutral summary only under Protection policy and only with qualifying local inbound evidence."));
    safety.appendChild(safetyCopy);
    panel.appendChild(safety);

    const storage = value.storage || {};
    const stats = node("div", "edgewatch-reputation-stats");
    stats.appendChild(managementStatusCard("Observed IPs", Number(storage.observed_ips || 0), "Public IPs discovered by connection telemetry"));
    stats.appendChild(managementStatusCard("Checked IPs", Number(storage.checked_ips || 0), "IPs with at least one completed score"));
    stats.appendChild(managementStatusCard("Elevated", Number(storage.elevated_ips || 0), "High-risk or malicious aggregate verdicts", Number(storage.elevated_ips || 0) ? "warn" : "good"));
    panel.appendChild(stats);

    const master = notificationToggle(
      "edgewatchAdminReputationEnabled",
      "Enable passive background enrichment",
      "Queue current and recently observed public IPs for provider checks without delaying the collector.",
      value.enabled
    );
    master.querySelector("input")?.removeEventListener("change", syncNotificationConfigToEditor);
    master.querySelector("input")?.addEventListener("change", syncReputationConfigToEditor);
    master.classList.add("edgewatch-reputation-master");
    panel.appendChild(master);

    const common = node("div", "edgewatch-reputation-common-grid");
    common.appendChild(reputationNumberField("edgewatchAdminReputationCache", "Successful result cache, seconds", "Minimum 300. A day is 86400 seconds.", value.cache_seconds, 300, 300));
    common.appendChild(reputationNumberField("edgewatchAdminReputationErrorCache", "Error retry cache, seconds", "Prevents a failed provider from being hammered repeatedly.", value.error_cache_seconds, 60, 60));
    common.appendChild(reputationNumberField("edgewatchAdminReputationTimeout", "Per-provider timeout, seconds", "Each external request is isolated and capped between 1 and 20 seconds.", value.lookup_timeout_seconds, 1, 0.5));
    common.appendChild(reputationNumberField("edgewatchAdminReputationSpacing", "Background spacing, seconds", "Pause between queued IPs to keep enrichment polite and predictable.", value.worker_interval_seconds, 0, 0.5));
    common.appendChild(reputationNumberField("edgewatchAdminReputationQueue", "Maximum queued IPs", "Bounds memory use during a burst of newly observed addresses.", value.queue_limit, 10, 10));
    common.appendChild(reputationNumberField("edgewatchAdminReputationObservationRetention", "Detailed observation retention, days", "Detailed provenance defaults to 30 days. Aggregate first seen, last seen, and counts remain.", value.observation_retention_days, 1, 1));
    common.appendChild(reputationNumberField("edgewatchAdminReputationQueryRetention", "Provider query history retention, days", "Retains quota and external-call history for at least 30 days.", value.provider_query_retention_days, 30, 1));
    common.appendChild(reputationNumberField("edgewatchAdminReputationCleanupInterval", "Cleanup interval, seconds", "Bounded cleanup runs independently of collection.", value.cleanup_interval_seconds, 300, 60));
    common.appendChild(reputationNumberField("edgewatchAdminReputationCleanupBatch", "Cleanup batch size", "Limits rows removed in one cleanup pass.", value.cleanup_batch_size, 100, 100));
    panel.appendChild(common);

    const providerGrid = node("div", "edgewatch-reputation-provider-grid");
    for (const definition of reputationProviderDefinitions) {
      const provider = value.providers[definition.key];
      const card = node("article", "edgewatch-reputation-provider-card");
      const header = node("header");
      const identity = node("div");
      identity.appendChild(node("strong", "", definition.label));
      identity.appendChild(node("p", "", definition.description));
      const capabilities = provider.capabilities || {};
      identity.appendChild(node("small", "edgewatch-reputation-capabilities", `Address families: ${capabilities.supports_ipv4 ? "IPv4" : ""}${capabilities.supports_ipv4 && capabilities.supports_ipv6 ? " and " : ""}${capabilities.supports_ipv6 ? "IPv6" : "not supported"}`));
      header.appendChild(identity);
      const credentialLabel = provider.credential_configured
        ? "Credential stored"
        : definition.credentialRequired
          ? "Credential required"
          : "Credential optional";
      header.appendChild(node("span", `edgewatch-reputation-credential-state ${provider.credential_configured ? "good" : definition.credentialRequired ? "warn" : "neutral"}`, credentialLabel));
      card.appendChild(header);

      const enabled = notificationToggle(
        reputationElementId(definition.key, "Enabled"),
        `Enable ${definition.label}`,
        "Provider results are cached and included in the EdgeWatch reputation score.",
        provider.enabled
      );
      enabled.querySelector("input")?.removeEventListener("change", syncNotificationConfigToEditor);
      enabled.querySelector("input")?.addEventListener("change", syncReputationConfigToEditor);
      card.appendChild(enabled);

      const options = node("div", "edgewatch-reputation-provider-options");
      options.appendChild(reputationNumberField(
        reputationElementId(definition.key, "DailyLimit"),
        "Local daily query safety limit",
        `${provider.queries_today} request(s) recorded today. This limit is independent of the provider account quota.`,
        provider.daily_query_limit,
        1,
        1
      ));
      if (definition.key === "abuseipdb") {
        options.appendChild(reputationNumberField(
          reputationElementId(definition.key, "MaxAge"),
          "Report lookback, days",
          "AbuseIPDB accepts a report age window from 1 through 365 days.",
          provider.max_age_days,
          1,
          1
        ));
      }
      if (definition.key === "spamhaus") {
        const field = node("label", "edgewatch-admin-field");
        field.appendChild(node("span", "", "Dataset"));
        const select = node("select", "edgewatch-admin-input");
        select.id = reputationElementId(definition.key, "Dataset");
        for (const dataset of ["ZEN", "SBL", "XBL", "PBL", "SBL-XBL", "AUTHBL"]) {
          const option = node("option", "", dataset);
          option.value = dataset;
          select.appendChild(option);
        }
        select.value = provider.dataset;
        select.addEventListener("change", syncReputationConfigToEditor);
        field.appendChild(select);
        field.appendChild(node("small", "", "ZEN is the broad combined IP reputation dataset. PBL-only results receive a small informational penalty."));
        options.appendChild(field);
      }
      card.appendChild(options);

      const definitionCredential = credentialDefinitions.find((item) => item.key === definition.credential);
      if (definitionCredential) {
        const credential = renderCredentialCard(definitionCredential, secretDetail(payload, definition.credential));
        credential.classList.add("edgewatch-reputation-credential-card");
        card.appendChild(credential);
      }
      providerGrid.appendChild(card);
    }
    panel.appendChild(providerGrid);

    const diagnostics = value.diagnostics || {};
    const diagnosticPanel = node("section", "edgewatch-reputation-diagnostics");
    diagnosticPanel.appendChild(node("h3", "", "Reputation diagnostics"));
    const diagnosticGrid = node("div", "edgewatch-reputation-context-grid");
    const diagnosticFacts = [
      ["Inbound IPs", diagnostics.inbound_ips || 0],
      ["Outbound IPs", diagnostics.outbound_ips || 0],
      ["Unknown direction IPs", diagnostics.unknown_direction_ips || 0],
      ["Manual queries", diagnostics.manual_queries || 0],
      ["Not applicable checks", diagnostics.not_applicable_provider_checks || 0],
      ["Provider errors", diagnostics.provider_errors || 0],
      ["Cache hits today", diagnostics.cache_hits_today || 0],
      ["Cache misses today", diagnostics.cache_misses_today || 0],
      ["Enforcement eligible", diagnostics.enforcement_eligible_ips || 0],
      ["Informational only", diagnostics.informational_only_ips || 0],
      ["Database size", `${diagnostics.database_size_bytes || 0} bytes`],
      ["Newest observation", reputationTime(diagnostics.newest_observation)],
    ];
    for (const [label, fact] of diagnosticFacts) diagnosticGrid.appendChild(reputationFact(label, fact));
    diagnosticPanel.appendChild(diagnosticGrid);
    panel.appendChild(diagnosticPanel);

    const tester = node("section", "edgewatch-reputation-tester");
    const testCopy = node("div");
    testCopy.appendChild(node("strong", "", "Query a public IP"));
    testCopy.appendChild(node("p", "", "Uses the currently saved provider settings. Manual lookups are informational only and are never enforcement eligible. Save staged changes before testing."));
    tester.appendChild(testCopy);
    const controls = node("div", "edgewatch-reputation-test-controls");
    const ip = node("input", "edgewatch-admin-input");
    ip.id = "edgewatchAdminReputationTestIp";
    ip.type = "text";
    ip.placeholder = "8.8.8.8";
    ip.autocomplete = "off";
    ip.spellcheck = false;
    ip.setAttribute("aria-label", "Public IP address to query");
    const refreshLabel = node("label", "edgewatch-reputation-force");
    const force = document.createElement("input");
    force.type = "checkbox";
    force.id = "edgewatchAdminReputationForce";
    refreshLabel.appendChild(force);
    refreshLabel.appendChild(node("span", "", "Ignore cache"));
    const query = node("button", "edgewatch-management-primary", "Query reputation");
    query.type = "button";
    controls.appendChild(ip);
    controls.appendChild(refreshLabel);
    controls.appendChild(query);
    tester.appendChild(controls);
    const status = node("div", "edgewatch-admin-status edgewatch-reputation-query-status", "No reputation test has been run in this session.");
    const result = node("div", "edgewatch-reputation-query-result");
    tester.appendChild(status);
    tester.appendChild(result);
    query.addEventListener("click", async () => {
      query.disabled = true;
      status.textContent = "Querying saved providers…";
      status.className = "edgewatch-admin-status edgewatch-reputation-query-status pending";
      result.replaceChildren();
      try {
        const response = await edgewatchAdminRequest(
          "/api/v1/admin/reputation/query",
          "admin-reputation-query",
          {
            ip: edgewatchText(ip.value),
            force: force.checked,
            providers: reputationProviderDefinitions.map((item) => item.key),
          }
        );
        status.textContent = `Completed reputation query for ${response.result?.ip || ip.value}.`;
        status.className = "edgewatch-admin-status edgewatch-reputation-query-status applied";
        renderReputationQueryResult(result, response.result || {});
      } catch (error) {
        status.textContent = `Reputation query failed: ${error.message}`;
        status.className = "edgewatch-admin-status edgewatch-reputation-query-status rolled_back";
      } finally {
        query.disabled = false;
      }
    });
    panel.appendChild(tester);
    return panel;
  }

  function normalizedLandingPage(payload) {
    const value = payload?.landing_page || {};
    return {
      hostname: String(value.hostname || ""),
      public_url: String(value.public_url || ""),
      callback_url: String(value.callback_url || ""),
      dns_addresses: Array.isArray(value.dns_addresses) ? value.dns_addresses.map(String) : [],
      dns_ready: Boolean(value.dns_ready),
      caddy_config_path: String(value.caddy_config_path || ""),
      caddy_configured: Boolean(value.caddy_configured),
      oauth_config_path: String(value.oauth_config_path || ""),
      oauth_configured: Boolean(value.oauth_configured),
      refresh_ready: Boolean(value.refresh_ready),
      cookie_refresh: String(value.cookie_refresh || ""),
      cookie_expire: String(value.cookie_expire || ""),
      oauth_scope: Array.isArray(value.oauth_scope) ? value.oauth_scope.map(String) : [],
      oauth_provider: String(value.oauth_provider || ""),
      oauth_issuer_url: String(value.oauth_issuer_url || ""),
      entra_tenant_id: String(value.entra_tenant_id || ""),
      oauth_client_id: String(value.oauth_client_id || ""),
      oauth_client_credential_configured: Boolean(value.oauth_client_credential_configured),
    };
  }

  function currentLandingPage() {
    return {
      hostname: edgewatchText(document.getElementById("edgewatchAdminLandingHostname")?.value).toLowerCase().replace(/\.$/, ""),
      entra_redirect_confirmed: Boolean(document.getElementById("edgewatchAdminEntraRedirectConfirmed")?.checked),
    };
  }

  function renderLandingPagePanel(payload) {
    const value = normalizedLandingPage(payload);
    managementState.initialLanding = value;
    const panel = node("section", "edgewatch-management-panel edgewatch-landing-panel");
    panel.appendChild(panelHeader("PUBLIC ENTRY POINT", "EdgeWatch landing page", "Change the public hostname through one coordinated, validated transaction covering EdgeWatch, Caddy, and oauth2-proxy."));

    const hero = node("div", "edgewatch-landing-current");
    const heroIcon = node("span", "edgewatch-landing-icon");
    heroIcon.appendChild(managementIcon("globe"));
    const heroCopy = node("div");
    heroCopy.appendChild(node("span", "", "Current landing page"));
    heroCopy.appendChild(node("strong", "", value.public_url || "Not detected"));
    heroCopy.appendChild(node("small", "", value.dns_addresses.length ? value.dns_addresses.join(" · ") : "DNS address not resolved"));
    hero.appendChild(heroIcon);
    hero.appendChild(heroCopy);
    hero.appendChild(node("span", `edgewatch-landing-health ${value.dns_ready ? "good" : "warn"}`, value.dns_ready ? "DNS ready" : "DNS unresolved"));
    panel.appendChild(hero);

    const form = node("div", "edgewatch-landing-form");
    const hostField = node("label", "edgewatch-admin-field edgewatch-landing-host-field");
    hostField.appendChild(node("span", "", "Public hostname"));
    const hostname = node("input", "edgewatch-admin-input");
    hostname.id = "edgewatchAdminLandingHostname";
    hostname.type = "text";
    hostname.autocomplete = "off";
    hostname.spellcheck = false;
    hostname.placeholder = "edgewatch.example.com";
    hostname.value = value.hostname;
    hostField.appendChild(hostname);
    hostField.appendChild(node("small", "", "Enter a hostname only. Do not include https://, a port, or a path."));
    form.appendChild(hostField);

    const callback = node("div", "edgewatch-landing-callback");
    const callbackCopy = node("div");
    callbackCopy.appendChild(node("span", "", "Microsoft Entra redirect URI"));
    const callbackValue = node("code", "", value.callback_url || "Not detected");
    callbackValue.id = "edgewatchAdminCallbackUri";
    callbackCopy.appendChild(callbackValue);
    const copy = iconButton("Copy redirect URI", "copy", "edgewatch-landing-copy");
    copy.addEventListener("click", async () => {
      const proposed = edgewatchText(hostname.value).toLowerCase().replace(/\.$/, "");
      const uri = proposed ? `https://${proposed}/oauth2/callback` : callbackValue.textContent;
      try {
        await navigator.clipboard.writeText(uri);
        copy.title = "Copied";
        window.setTimeout(() => { copy.title = "Copy redirect URI"; }, 1200);
      } catch (_error) {
        window.prompt("Copy the redirect URI", uri);
      }
    });
    callback.appendChild(callbackCopy);
    callback.appendChild(copy);
    form.appendChild(callback);

    const confirmation = node("label", "edgewatch-landing-confirmation");
    const confirmationInput = document.createElement("input");
    confirmationInput.id = "edgewatchAdminEntraRedirectConfirmed";
    confirmationInput.type = "checkbox";
    const confirmationCopy = node("span");
    confirmationCopy.appendChild(node("strong", "", "I added the proposed callback URI to the Microsoft Entra app registration"));
    confirmationCopy.appendChild(node("small", "", "Required only when changing the hostname. EdgeWatch cannot safely modify the external Entra app registration itself."));
    confirmation.appendChild(confirmationInput);
    confirmation.appendChild(confirmationCopy);
    form.appendChild(confirmation);
    panel.appendChild(form);

    const checks = node("div", "edgewatch-landing-checks");
    for (const [label, ok, detail] of [
      ["Caddy configuration", value.caddy_configured, value.caddy_config_path || "Not detected"],
      ["oauth2-proxy configuration", value.oauth_configured, value.oauth_config_path || "Not detected"],
      ["Identity provider", Boolean(value.oauth_provider), value.oauth_provider || "Not detected"],
      ["Microsoft Entra tenant", Boolean(value.entra_tenant_id), value.entra_tenant_id || value.oauth_issuer_url || "Not detected"],
      ["Application client ID", Boolean(value.oauth_client_id), value.oauth_client_id || "Not detected"],
      ["Client credential", value.oauth_client_credential_configured, value.oauth_client_credential_configured ? "Protected file-backed credential configured" : "Not detected"],
      ["Renewable Entra session", value.refresh_ready, value.refresh_ready ? `offline_access · refresh ${value.cookie_refresh || "configured"}` : "offline_access or cookie refresh is missing"],
      ["Browser session lifetime", Boolean(value.cookie_expire), value.cookie_expire || "Not declared"],
    ]) {
      const check = node("div", `edgewatch-landing-check ${ok ? "good" : "warn"}`);
      check.appendChild(managementIcon(ok ? "check" : "warning"));
      const checkCopy = node("span");
      checkCopy.appendChild(node("strong", "", label));
      checkCopy.appendChild(node("small", "", detail));
      check.appendChild(checkCopy);
      checks.appendChild(check);
    }
    panel.appendChild(checks);

    const workflow = node("div", "edgewatch-landing-workflow");
    for (const [number, title, note] of [
      ["01", "Preflight", "Resolve DNS and validate the proposed hostname."],
      ["02", "Validate", "Build temporary Caddy and oauth2-proxy configurations."],
      ["03", "Apply", "Back up and atomically update all managed files."],
      ["04", "Prove", "Reload services, verify health, or automatically restore. The previous hostname remains a safe transition alias."],
    ]) {
      const step = node("div", "edgewatch-landing-step");
      step.appendChild(node("span", "", number));
      const stepCopy = node("div");
      stepCopy.appendChild(node("strong", "", title));
      stepCopy.appendChild(node("small", "", note));
      step.appendChild(stepCopy);
      workflow.appendChild(step);
    }
    panel.appendChild(workflow);

    const updateCallback = () => {
      const proposed = edgewatchText(hostname.value).toLowerCase().replace(/\.$/, "");
      callbackValue.textContent = proposed ? `https://${proposed}/oauth2/callback` : "Enter a hostname";
      confirmation.classList.toggle("required", Boolean(proposed && proposed !== value.hostname));
      markAdministrationDirty();
    };
    hostname.addEventListener("input", updateCallback);
    confirmationInput.addEventListener("change", markAdministrationDirty);
    updateCallback();
    return panel;
  }

  function renderConsolePreferencesPanel() {
    const panel = node("section", "edgewatch-management-panel edgewatch-console-panel");
    panel.appendChild(panelHeader(
      "CONSOLE EXPERIENCE",
      "Dashboard preferences and active sessions",
      "Browser-specific display preferences save immediately. The active-session roster shows browsers that contacted EdgeWatch during the last five minutes."
    ));
    const layout = node("div", "edgewatch-console-grid");
    const preferences = node("div", "edgewatch-console-preferences");
    preferences.appendChild(node("h3", "", "Interface preferences"));
    preferences.appendChild(edgewatchSettingRow("Show account name", "Display your name and email beside the person icon.", "showAccountLabel"));
    preferences.appendChild(edgewatchSettingRow("Compact dashboard", "Reduce card spacing to show more information at once.", "compactDashboard"));
    preferences.appendChild(edgewatchSettingRow("Reduce motion", "Disable most interface animations and transitions.", "reduceMotion"));
    const reset = node("button", "edgewatch-management-secondary", "Restore default interface settings");
    reset.type = "button";
    reset.addEventListener("click", () => {
      edgewatchUiSettings = { ...edgewatchUiDefaults };
      saveEdgewatchUiSettings();
      applyEdgewatchUiSettings();
      renderAdministrationWorkspace(document.getElementById("edgewatchManagementContent"));
    });
    preferences.appendChild(reset);

    const sessions = node("div", "edgewatch-console-sessions");
    const sessionHeader = node("div", "edgewatch-console-session-header");
    const sessionCopy = node("div");
    sessionCopy.appendChild(node("h3", "", "Active monitor users"));
    const summary = node("div", "edgewatch-active-summary", "Loading active sessions…");
    sessionCopy.appendChild(summary);
    const refresh = node("button", "edgewatch-management-secondary", "Refresh sessions");
    refresh.type = "button";
    sessionHeader.appendChild(sessionCopy);
    sessionHeader.appendChild(refresh);
    const list = node("div", "edgewatch-active-user-list edgewatch-console-user-list");
    sessions.appendChild(sessionHeader);
    sessions.appendChild(list);
    refresh.addEventListener("click", async () => {
      refresh.disabled = true;
      await edgewatchMonitorHeartbeat();
      await loadEdgewatchMonitorUsers(summary, list);
      refresh.disabled = false;
    });
    edgewatchMonitorHeartbeat().then(() => loadEdgewatchMonitorUsers(summary, list));
    layout.appendChild(preferences);
    layout.appendChild(sessions);
    panel.appendChild(layout);
    return panel;
  }

  function storedSecretText(detail) {
    return detail.configured ? "••••••••••••••••••••••••" : "No credential stored";
  }

  function hideRevealedCredential(key, storedValue, inspect) {
    const timer = managementState.revealTimers.get(key);
    if (timer) window.clearTimeout(timer);
    managementState.revealTimers.delete(key);
    storedValue.dataset.revealed = "false";
    storedValue.type = "password";
    storedValue.value = storedValue.dataset.maskedText || "••••••••••••••••••••••••";
    storedValue.setSelectionRange(0, 0);
    inspect.replaceChildren(managementIcon("eye"));
    inspect.setAttribute("aria-label", "Reveal stored credential");
    inspect.title = "Reveal stored credential";
  }

  function renderCredentialCard(definition, detail) {
    const card = node("article", "edgewatch-credential-card");
    card.dataset.edgewatchSecretKey = definition.key;
    card.dataset.clearPending = "false";

    const header = node("header", "edgewatch-credential-header");
    const icon = node("span", "edgewatch-credential-icon");
    icon.appendChild(managementIcon("key"));
    const title = node("div");
    title.appendChild(node("h3", "", definition.label));
    title.appendChild(node("p", "", definition.description));
    const status = node(
      "span",
      `edgewatch-credential-status ${detail.configured ? "configured" : "missing"}`,
      detail.configured ? "Configured" : "Not configured"
    );
    header.appendChild(icon);
    header.appendChild(title);
    header.appendChild(status);
    card.appendChild(header);

    const stored = node("div", "edgewatch-stored-secret");
    const storedCopy = node("div");
    storedCopy.appendChild(node("span", "", "Stored value"));
    const storedValue = node(
      "input",
      `edgewatch-stored-secret-value${detail.configured ? "" : " missing"}`
    );
    storedValue.type = detail.configured ? "password" : "text";
    storedValue.readOnly = true;
    storedValue.spellcheck = false;
    storedValue.autocomplete = "off";
    storedValue.value = storedSecretText(detail);
    storedValue.dataset.revealed = "false";
    storedValue.setAttribute("aria-label", `Stored ${definition.label}`);

    const selectStoredValue = () => {
      if (storedValue.dataset.revealed !== "true") return;
      storedValue.focus({ preventScroll: true });
      storedValue.select();
      storedValue.setSelectionRange(0, storedValue.value.length);
    };

    const selectStoredValueAfterPointer = (event) => {
      if (storedValue.dataset.revealed !== "true") return;
      event.preventDefault();
      window.setTimeout(selectStoredValue, 0);
    };

    storedValue.addEventListener("pointerdown", selectStoredValueAfterPointer);
    storedValue.addEventListener("click", selectStoredValueAfterPointer);
    storedValue.addEventListener("dblclick", selectStoredValueAfterPointer);

    storedCopy.appendChild(storedValue);
    stored.appendChild(storedCopy);
    if (detail.configured) {
      storedValue.dataset.maskedText = storedValue.value;
      const inspect = iconButton("Reveal stored credential", "eye", "edgewatch-secret-inspect");
      inspect.addEventListener("click", async () => {
        if (storedValue.dataset.revealed === "true") {
          hideRevealedCredential(definition.key, storedValue, inspect);
          return;
        }
        inspect.disabled = true;
        try {
          const result = await edgewatchAdminRequest(
            "/api/v1/admin/secrets/reveal",
            "admin-secret-reveal",
            { name: definition.key }
          );
          storedValue.dataset.revealed = "true";
          storedValue.type = "text";
          storedValue.value = result.value || "No credential stored";
          inspect.replaceChildren(managementIcon("eyeOff"));
          inspect.setAttribute("aria-label", "Hide stored credential");
          inspect.title = "Hide stored credential";
          window.requestAnimationFrame(() => {
            window.requestAnimationFrame(selectStoredValue);
          });
          const timer = window.setTimeout(
            () => hideRevealedCredential(definition.key, storedValue, inspect),
            Math.max(5, Number(result.expires_in_seconds || 30)) * 1000
          );
          managementState.revealTimers.set(definition.key, timer);
        } catch (error) {
          window.alert(`Credential reveal failed: ${error.message}`);
        } finally {
          inspect.disabled = false;
        }
      });
      stored.appendChild(inspect);
    }
    card.appendChild(stored);

    const editor = node("div", "edgewatch-credential-editor");
    editor.hidden = true;
    const inputWrap = node("div", "edgewatch-secret-input-wrap");
    const input = node("input", "edgewatch-admin-input");
    input.type = "password";
    input.placeholder = definition.placeholder;
    input.autocomplete = definition.autocomplete;
    input.spellcheck = false;
    input.dataset.secretInput = definition.key;
    input.setAttribute("aria-label", `Replacement ${definition.label}`);
    input.addEventListener("input", markAdministrationDirty);
    const inputEye = iconButton(`Show replacement ${definition.label}`, "eye", "edgewatch-secret-input-eye");
    inputEye.addEventListener("click", () => {
      const reveal = input.type === "password";
      input.type = reveal ? "text" : "password";
      inputEye.replaceChildren(managementIcon(reveal ? "eyeOff" : "eye"));
      inputEye.setAttribute("aria-label", `${reveal ? "Hide" : "Show"} replacement ${definition.label}`);
      inputEye.title = inputEye.getAttribute("aria-label");
      input.focus();
    });
    inputWrap.appendChild(input);
    inputWrap.appendChild(inputEye);
    editor.appendChild(inputWrap);
    editor.appendChild(node("small", "", "Replacement values remain masked while entered unless you explicitly use the local eye control."));
    card.appendChild(editor);

    const pending = node("div", "edgewatch-credential-pending", "Credential will be cleared when changes are applied.");
    pending.hidden = true;
    card.appendChild(pending);

    const actions = node("div", "edgewatch-credential-actions");
    const replace = node("button", "edgewatch-management-secondary", detail.configured ? "Replace" : "Add credential");
    replace.type = "button";
    replace.addEventListener("click", () => {
      card.dataset.clearPending = "false";
      card.classList.remove("clear-pending");
      pending.hidden = true;
      editor.hidden = !editor.hidden;
      replace.textContent = editor.hidden ? (detail.configured ? "Replace" : "Add credential") : "Cancel replacement";
      if (!editor.hidden) input.focus();
      else input.value = "";
      markAdministrationDirty();
    });
    actions.appendChild(replace);
    if (detail.configured) {
      const clear = node("button", "edgewatch-management-danger-quiet", "Clear");
      clear.type = "button";
      clear.addEventListener("click", () => {
        const pendingClear = card.dataset.clearPending !== "true";
        card.dataset.clearPending = pendingClear ? "true" : "false";
        card.classList.toggle("clear-pending", pendingClear);
        pending.hidden = !pendingClear;
        clear.textContent = pendingClear ? "Undo clear" : "Clear";
        if (pendingClear) {
          editor.hidden = true;
          input.value = "";
          replace.textContent = "Replace";
        }
        markAdministrationDirty();
      });
      actions.appendChild(clear);
    }
    card.appendChild(actions);
    return card;
  }

  function administrationPayload() {
    const updates = {};
    const clear = [];
    document.querySelectorAll("[data-edgewatch-secret-key]").forEach((card) => {
      const key = card.dataset.edgewatchSecretKey;
      const input = card.querySelector("[data-secret-input]");
      const value = edgewatchText(input?.value);
      if (value) updates[key] = value;
      if (card.dataset.clearPending === "true") clear.push(key);
    });
    return {
      site_toml: document.getElementById("edgewatchAdminSiteToml")?.value || "",
      secret_updates: updates,
      clear_secrets: clear,
      landing_page: currentLandingPage(),
    };
  }

  function hasAdministrationChanges() {
    const editor = document.getElementById("edgewatchAdminSiteToml");
    if (editor && editor.value !== managementState.initialSiteToml) return true;
    const landing = currentLandingPage();
    if (managementState.initialLanding && landing.hostname !== managementState.initialLanding.hostname) return true;
    return [...document.querySelectorAll("[data-edgewatch-secret-key]")].some((card) => {
      const input = card.querySelector("[data-secret-input]");
      return Boolean(edgewatchText(input?.value)) || card.dataset.clearPending === "true";
    });
  }

  function markAdministrationDirty() {
    const state = document.getElementById("edgewatchAdminChangeState");
    const apply = document.getElementById("edgewatchAdminApply");
    const changed = hasAdministrationChanges();
    if (state) {
      state.textContent = changed ? "Unsaved changes" : "No pending changes";
      state.className = `edgewatch-admin-change-state ${changed ? "dirty" : ""}`;
    }
    if (apply) apply.disabled = !changed;
  }

  async function renderAdministrationWorkspace(container) {
    container.replaceChildren(node("div", "edgewatch-management-loading", "Loading protected configuration…"));
    try {
      const payload = await edgewatchAdminRequest("/api/v1/admin/config");
      managementState.adminPayload = payload;
      managementState.initialSiteToml = payload.site_toml || "";
      container.replaceChildren();

      const details = credentialDefinitions.map((item) => secretDetail(payload, item.key));
      const configuredCount = details.filter((item) => item.configured).length;
      const stats = node("section", "edgewatch-management-stats");
      stats.appendChild(managementStatusCard("Credentials", `${configuredCount} of ${credentialDefinitions.length}`, "Stored outside the application release", configuredCount === credentialDefinitions.length ? "good" : "warn"));
      stats.appendChild(managementStatusCard("Private overlay", payload.site_mode || "Unknown", payload.site_path || "Site configuration"));
      stats.appendChild(managementStatusCard("Secrets file", payload.secrets_mode || "Unknown", payload.secrets_path || "Credentials store"));
      stats.appendChild(managementStatusCard("Change safety", "Protected", "Validate, backup, restart, health check, rollback", "good"));
      container.appendChild(stats);
      container.appendChild(renderLandingPagePanel(payload));
      container.appendChild(renderNotificationProviderPanel(payload));
      container.appendChild(renderReputationProvidersPanel(payload));
      
      container.appendChild(renderConsolePreferencesPanel());

      const vault = node("section", "edgewatch-management-panel edgewatch-credential-vault");
      vault.appendChild(panelHeader(
        "CREDENTIAL VAULT",
        "Integration credentials",
        "Reveal a stored value only when needed, stage a replacement, or explicitly clear it. Revealed values automatically hide after 30 seconds."
      ));
      const grid = node("div", "edgewatch-credential-grid");
      credentialDefinitions.forEach((definition, index) => {
        if ([
          "ntfy_url",
          "ntfy_token",
          "abuseipdb_api_key",
          "greynoise_api_key",
          "spamhaus_dqs_key",
          "virustotal_api_key",
        ].includes(definition.key)) return;
        grid.appendChild(renderCredentialCard(definition, details[index]));
      });
      vault.appendChild(grid);
      container.appendChild(vault);

      const config = node("section", "edgewatch-management-panel edgewatch-config-panel");
      const filePill = node("div", "edgewatch-file-pill");
      filePill.appendChild(managementIcon("code"));
      filePill.appendChild(node("span", "", payload.site_path || "site.toml"));
      config.appendChild(panelHeader(
        "PRIVATE CONFIGURATION",
        "Site overlay",
        "Edit supported private sections without changing the immutable application release.",
        filePill
      ));
      const editorShell = node("div", "edgewatch-code-editor-shell");
      const toolbar = node("div", "edgewatch-code-editor-toolbar");
      toolbar.appendChild(node("span", "", "TOML"));
      toolbar.appendChild(node("span", "", `${String(payload.site_toml || "").split("\n").length} lines`));
      const editor = node("textarea", "edgewatch-admin-editor edgewatch-full-editor");
      editor.id = "edgewatchAdminSiteToml";
      editor.value = payload.site_toml || "";
      editor.spellcheck = false;
      editor.setAttribute("aria-label", "Private EdgeWatch site TOML configuration");
      editor.addEventListener("input", markAdministrationDirty);
      editorShell.appendChild(toolbar);
      editorShell.appendChild(editor);
      config.appendChild(editorShell);
      const guardrails = node("div", "edgewatch-config-guardrails");
      for (const item of [
        "Only supported private overlay sections are accepted",
        "Secret-like keys and application path changes are rejected",
        "Landing-page changes require matching DNS and an Entra callback confirmation",
      ]) {
        const row = node("div");
        row.appendChild(managementIcon("check"));
        row.appendChild(node("span", "", item));
        guardrails.appendChild(row);
      }
      config.appendChild(guardrails);
      container.appendChild(config);

      const actionBar = node("section", "edgewatch-admin-action-bar");
      const actionCopy = node("div");
      const changeState = node("strong", "edgewatch-admin-change-state", "No pending changes");
      changeState.id = "edgewatchAdminChangeState";
      actionCopy.appendChild(changeState);
      actionCopy.appendChild(node("small", "", "Changes are validated before any service restart."));
      const status = node("div", "edgewatch-admin-status edgewatch-admin-status-inline", "Ready" );
      status.id = "edgewatchAdminWorkspaceStatus";
      const buttons = node("div", "edgewatch-admin-action-buttons");
      const validate = node("button", "edgewatch-management-secondary", "Validate changes");
      validate.id = "edgewatchAdminValidate";
      validate.type = "button";
      const apply = node("button", "edgewatch-management-primary", "Save and apply");
      apply.id = "edgewatchAdminApply";
      apply.type = "button";
      apply.disabled = true;

      validate.addEventListener("click", async () => {
        validate.disabled = true;
        status.textContent = "Validating configuration…";
        status.className = "edgewatch-admin-status edgewatch-admin-status-inline pending";
        try {
          const result = await edgewatchAdminRequest("/api/v1/admin/config/validate", "admin-config-validate", administrationPayload());
          const validation = result.validation || {};
          const landing = result.landing_page || {};
          const notification = result.notification || {};
          const normalized = String(result.normalized_site_toml || "");
          if (normalized) {
            const editor = document.getElementById("edgewatchAdminSiteToml");
            if (editor) editor.value = normalized;
          }
          const landingNote = landing.hostname ? ` · landing ${landing.hostname}` : "";
          const notificationNote = notification.enabled ? " · notifications enabled" : " · notifications disabled";
          status.textContent = `Valid · ${Number(validation.plex_servers || 0)} Plex servers · ${Number(validation.url_checks || 0)} URL checks${landingNote}${notificationNote}`;
          status.className = "edgewatch-admin-status edgewatch-admin-status-inline applied";
        } catch (error) {
          status.textContent = `Validation failed: ${error.message}`;
          status.className = "edgewatch-admin-status edgewatch-admin-status-inline rolled_back";
        } finally {
          validate.disabled = false;
        }
      });

      apply.addEventListener("click", async () => {
        if (!hasAdministrationChanges()) return;
        const landing = currentLandingPage();
        const hostChanging = Boolean(managementState.initialLanding && landing.hostname !== managementState.initialLanding.hostname);
        const prompt = hostChanging
          ? `Change the EdgeWatch landing page to https://${landing.hostname}? Caddy, oauth2-proxy, and EdgeWatch will be validated and updated together.`
          : "Save these changes and restart EdgeWatch services? Automatic rollback will run if health validation fails.";
        if (!window.confirm(prompt)) return;
        apply.disabled = validate.disabled = true;
        status.textContent = "Saving configuration…";
        status.className = "edgewatch-admin-status edgewatch-admin-status-inline pending";
        try {
          const result = await edgewatchAdminRequest("/api/v1/admin/config/apply", "admin-config-apply", administrationPayload());
          status.textContent = result.message || "Configuration saved.";
          const completed = await edgewatchPollAdminTransaction(result.transaction_id, status);
          if (completed?.state === "applied" && completed.public_url) {
            status.replaceChildren();
            status.className = "edgewatch-admin-status edgewatch-admin-status-inline applied edgewatch-admin-redirect-status";
            status.appendChild(node("span", "", completed.message || "Landing page updated."));
            const continueButton = node("button", "edgewatch-management-primary", "Continue to new landing page");
            continueButton.type = "button";
            continueButton.addEventListener("click", () => window.location.assign(String(completed.public_url)));
            status.appendChild(continueButton);
          } else if (completed?.state === "applied") {
            await renderAdministrationWorkspace(container);
          }
        } catch (error) {
          status.textContent = `Apply failed: ${error.message}`;
          status.className = "edgewatch-admin-status edgewatch-admin-status-inline rolled_back";
        } finally {
          validate.disabled = false;
          markAdministrationDirty();
        }
      });

      buttons.appendChild(validate);
      buttons.appendChild(apply);
      actionBar.appendChild(actionCopy);
      actionBar.appendChild(status);
      actionBar.appendChild(buttons);
      container.appendChild(actionBar);
      markAdministrationDirty();
    } catch (error) {
      container.replaceChildren(node("div", "edgewatch-admin-status rolled_back", `Administration unavailable: ${error.message}`));
    }
  }


  function stopReputationPolling() {
    if (managementState.reputationPollTimer) {
      window.clearTimeout(managementState.reputationPollTimer);
      managementState.reputationPollTimer = null;
    }
  }

  function reputationLabel(value) {
    return String(value || "unknown").replaceAll("_", " ");
  }

  function reputationBadge(value, label = "") {
    const normalized = String(value || "unknown").toLowerCase().replaceAll("_", "-");
    return node("span", `edgewatch-reputation-badge ${normalized}`, label || reputationLabel(value));
  }

  function reputationFormatBytes(value) {
    const size = Number(value || 0);
    if (size < 1024) return `${size} B`;
    if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
    return `${(size / (1024 * 1024)).toFixed(1)} MB`;
  }

  function reputationFilterSelect(id, label, options, selected = "") {
    const field = node("label", "edgewatch-reputation-filter");
    field.appendChild(node("span", "", label));
    const select = node("select", "edgewatch-admin-input");
    select.id = id;
    const any = node("option", "", `All ${label.toLowerCase()}`);
    any.value = "";
    select.appendChild(any);
    for (const optionValue of options) {
      const value = typeof optionValue === "string" ? optionValue : optionValue.value;
      const text = typeof optionValue === "string" ? reputationLabel(optionValue) : optionValue.label;
      const option = node("option", "", text);
      option.value = value;
      select.appendChild(option);
    }
    select.value = selected;
    field.appendChild(select);
    return field;
  }

  function reputationActivityQuery(afterId = 0) {
    const params = new URLSearchParams();
    params.set("after_id", String(Math.max(0, Number(afterId || 0))));
    params.set("limit", "50");
    for (const [key, value] of Object.entries(managementState.reputationFilters || {})) {
      if (value) params.append(key, value);
    }
    return `/api/v1/admin/reputation/activity?${params.toString()}`;
  }

  function renderReputationActivityRow(item) {
    const details = node("details", "edgewatch-reputation-activity-row");
    const summary = node("summary", "edgewatch-reputation-activity-summary");
    const time = node("span", "edgewatch-reputation-activity-time");
    time.appendChild(node("strong", "", new Date(Number(item.last_observed || 0) * 1000).toLocaleTimeString()));
    time.appendChild(node("small", "", `${Number(item.observation_count || 0)} observation${Number(item.observation_count || 0) === 1 ? "" : "s"}`));
    summary.appendChild(time);

    const address = node("button", "edgewatch-reputation-ip-button", item.ip || "Unknown IP");
    address.type = "button";
    address.setAttribute("aria-label", `Open reputation details for ${item.ip || "address"}`);
    address.addEventListener("click", (event) => {
      event.preventDefault();
      event.stopPropagation();
      openReputationIpDetail(item.ip);
    });
    const addressCell = node("span", "edgewatch-reputation-address");
    addressCell.appendChild(address);
    addressCell.appendChild(node("small", "", String(item.address_family || "unknown").toUpperCase()));
    summary.appendChild(addressCell);

    const context = node("span", "edgewatch-reputation-activity-context");
    context.appendChild(node("strong", "", item.service_name || item.service_id || "Unknown service"));
    context.appendChild(node("small", "", [item.hostname, item.local_port ? `port ${item.local_port}` : "", item.request_path_class || item.request_category].filter(Boolean).join(" · ") || "No request class"));
    summary.appendChild(context);

    const badges = node("span", "edgewatch-reputation-activity-badges");
    badges.appendChild(reputationBadge(item.direction));
    badges.appendChild(reputationBadge(item.observation_source));
    badges.appendChild(reputationBadge(item.provider_state));
    badges.appendChild(reputationBadge(item.aggregate_verdict));
    summary.appendChild(badges);

    const scores = node("span", "edgewatch-reputation-activity-scores");
    scores.appendChild(node("strong", "", item.reputation_score === null || item.reputation_score === undefined ? "Score unknown" : `Score ${item.reputation_score}`));
    scores.appendChild(node("small", "", item.reputation_risk === null || item.reputation_risk === undefined ? "Risk unknown" : `Risk ${item.reputation_risk}`));
    summary.appendChild(scores);
    details.appendChild(summary);

    const expanded = node("div", "edgewatch-reputation-activity-expanded");
    const facts = node("div", "edgewatch-reputation-context-grid");
    facts.appendChild(reputationFact("First observed in group", reputationTime(item.first_observed)));
    facts.appendChild(reputationFact("Last observed in group", reputationTime(item.last_observed)));
    facts.appendChild(reputationFact("Direction", reputationLabel(item.direction)));
    facts.appendChild(reputationFact("Source", reputationLabel(item.observation_source)));
    facts.appendChild(reputationFact("Security relevance", reputationLabel(item.security_relevance)));
    facts.appendChild(reputationFact("Enforcement eligibility", item.enforcement_eligible ? "Contextually eligible" : "Not eligible"));
    facts.appendChild(reputationFact("Eligibility reason", item.eligibility_reason));
    facts.appendChild(reputationFact("Interpretation", item.summary));
    expanded.appendChild(facts);
    const recent = Array.isArray(item.recent_events) ? item.recent_events : [];
    if (recent.length) {
      const timeline = node("ol", "edgewatch-reputation-mini-timeline");
      for (const event of recent) {
        const line = node("li");
        line.appendChild(node("time", "", reputationTime(event.observed_at)));
        line.appendChild(node("span", "", `${reputationLabel(event.observation_source)} · ${event.service_name || event.service_id || "Unknown service"}${event.request_path_class ? ` · ${event.request_path_class}` : ""}`));
        timeline.appendChild(line);
      }
      expanded.appendChild(timeline);
    }
    details.appendChild(expanded);
    return details;
  }

  async function loadReputationActivity(list, status, { reset = false, schedule = true } = {}) {
    if (reset) {
      managementState.reputationCursor = 0;
      list.replaceChildren();
    }
    stopReputationPolling();
    status.textContent = managementState.reputationPaused ? "Live polling paused" : "Loading reputation activity…";
    status.className = "edgewatch-admin-status edgewatch-reputation-live-status pending";
    try {
      const response = await edgewatchAdminRequest(reputationActivityQuery(managementState.reputationCursor));
      const items = Array.isArray(response.items) ? response.items : [];
      const empty = list.querySelector(".edgewatch-reputation-empty");
      empty?.remove();
      for (const item of items) {
        list.appendChild(renderReputationActivityRow(item));
      }
      if (!list.children.length) {
        list.appendChild(node("div", "edgewatch-reputation-empty", "No reputation activity matches the selected filters."));
      }
      managementState.reputationCursor = Math.max(managementState.reputationCursor, Number(response.next_cursor || 0));
      status.textContent = managementState.reputationPaused
        ? `Paused at event ${managementState.reputationCursor}`
        : `Live · ${items.length} new group${items.length === 1 ? "" : "s"} · polling every 5 seconds`;
      status.className = "edgewatch-admin-status edgewatch-reputation-live-status applied";
      if (items.length && managementState.reputationAutoScroll) {
        list.lastElementChild?.scrollIntoView({ block: "nearest", behavior: "smooth" });
      }
    } catch (error) {
      status.textContent = `Live activity temporarily unavailable: ${error.message}`;
      status.className = "edgewatch-admin-status edgewatch-reputation-live-status rolled_back";
    } finally {
      if (schedule && !managementState.reputationPaused && managementState.view === "reputation" && managementState.reputationTab === "activity") {
        managementState.reputationPollTimer = window.setTimeout(() => loadReputationActivity(list, status), 5000);
      }
    }
  }

  async function reputationIntelligentConfiguration() {
    try {
      const response = await edgewatchAdminRequest("/api/v1/admin/protection/intelligent/config");
      return response.configuration || {};
    } catch (_error) {
      return { mode: "shadow", reputation_kill_switch: false };
    }
  }

  function renderReputationInfluenceSafety(container, configuration) {
    const mode = ["disabled", "shadow", "enforce"].includes(configuration.mode) ? configuration.mode : "shadow";
    const killed = Boolean(configuration.reputation_kill_switch);
    const effectiveMode = killed ? "disabled" : mode;
    const modeClass = effectiveMode === "enforce" ? "malicious" : effectiveMode === "shadow" ? "suspicious" : "disabled";
    const modeLabel = effectiveMode === "enforce" ? "Enforce" : effectiveMode === "shadow" ? "Shadow" : "Disabled";
    container.appendChild(reputationBadge(modeClass, `Intelligent Blocking: ${modeLabel}`));
    container.appendChild(reputationBadge("cached", "Cached evidence only"));
    const explanation = effectiveMode === "enforce"
      ? "Eligible cached reputation may influence temporary automatic blocks only when qualifying local inbound evidence exists. Reputation cannot independently create a block."
      : effectiveMode === "shadow"
        ? "Reputation-enriched recommendations are recorded for comparison. Existing deterministic protection remains active, and reputation does not change enforcement."
        : "Reputation evidence remains available for diagnostics. Existing deterministic protection remains active without reputation influence.";
    container.appendChild(node("p", "", explanation));
  }

  async function renderReputationActivity(container) {
    stopReputationPolling();
    managementState.reputationCursor = 0;
    container.replaceChildren(node("div", "edgewatch-management-loading", "Loading live reputation processing…"));
    try {
      const [filterResponse, intelligentConfiguration] = await Promise.all([
        edgewatchAdminRequest("/api/v1/admin/reputation/filters"),
        reputationIntelligentConfiguration(),
      ]);
      const available = filterResponse.filters || {};
      container.replaceChildren();
      const safety = node("section", "edgewatch-reputation-live-safety");
      renderReputationInfluenceSafety(safety, intelligentConfiguration);
      container.appendChild(safety);

      const controls = node("section", "edgewatch-reputation-live-controls");
      const filters = node("div", "edgewatch-reputation-filter-grid");
      const definitions = [
        ["direction", "Direction", available.directions || []],
        ["address_family", "Address family", available.address_families || []],
        ["observation_source", "Source", available.observation_sources || []],
        ["service", "Service", available.services || []],
        ["provider", "Provider", available.providers || []],
        ["verdict", "Verdict", available.verdicts || []],
        ["provider_state", "Provider state", available.provider_states || []],
        ["enforcement_eligible", "Eligibility", [
          { value: "true", label: "Enforcement eligible" },
          { value: "false", label: "Not enforcement eligible" },
        ]],
      ];
      for (const [key, label, options] of definitions) {
        const field = reputationFilterSelect(`edgewatchReputationFilter-${key}`, label, options, managementState.reputationFilters[key] || "");
        field.querySelector("select")?.addEventListener("change", (event) => {
          const value = event.target.value;
          if (value) managementState.reputationFilters[key] = value;
          else delete managementState.reputationFilters[key];
          loadReputationActivity(list, status, { reset: true });
        });
        filters.appendChild(field);
      }
      controls.appendChild(filters);

      const actionRow = node("div", "edgewatch-reputation-live-actions");
      const pause = node("button", "edgewatch-management-secondary", managementState.reputationPaused ? "Resume live polling" : "Pause live polling");
      pause.type = "button";
      const refresh = node("button", "edgewatch-management-secondary", "Refresh now");
      refresh.type = "button";
      const autoScrollLabel = node("label", "edgewatch-reputation-auto-scroll");
      const autoScroll = document.createElement("input");
      autoScroll.type = "checkbox";
      autoScroll.checked = managementState.reputationAutoScroll;
      autoScroll.setAttribute("aria-label", "Automatically scroll to new reputation activity");
      autoScroll.addEventListener("change", () => {
        managementState.reputationAutoScroll = autoScroll.checked;
      });
      autoScrollLabel.appendChild(autoScroll);
      autoScrollLabel.appendChild(node("span", "", "Auto-scroll"));
      actionRow.appendChild(pause);
      actionRow.appendChild(refresh);
      actionRow.appendChild(autoScrollLabel);
      controls.appendChild(actionRow);
      const split = node("div", "edgewatch-reputation-live-split");
      const controlPane = node("aside", "edgewatch-reputation-control-pane");
      controlPane.appendChild(controls);
      const status = node("div", "edgewatch-admin-status edgewatch-reputation-live-status", "Preparing live activity…");
      status.setAttribute("role", "status");
      status.setAttribute("aria-live", "polite");
      controlPane.appendChild(status);
      const resultsPane = node("div", "edgewatch-reputation-results-pane");
      const list = node("section", "edgewatch-reputation-activity-list");
      list.setAttribute("aria-label", "Grouped reputation activity");
      resultsPane.appendChild(list);
      split.appendChild(controlPane);
      split.appendChild(resultsPane);
      container.appendChild(split);

      pause.addEventListener("click", () => {
        managementState.reputationPaused = !managementState.reputationPaused;
        pause.textContent = managementState.reputationPaused ? "Resume live polling" : "Pause live polling";
        if (managementState.reputationPaused) {
          stopReputationPolling();
          status.textContent = `Live polling paused at event ${managementState.reputationCursor}`;
        } else {
          loadReputationActivity(list, status);
        }
      });
      refresh.addEventListener("click", async () => {
        refresh.disabled = true;
        await loadReputationActivity(list, status, { schedule: !managementState.reputationPaused });
        refresh.disabled = false;
      });
      await loadReputationActivity(list, status);
    } catch (error) {
      container.replaceChildren(node("div", "edgewatch-admin-status rolled_back", `Live activity unavailable: ${error.message}`));
    }
  }

  function reputationFacetSection(title, rows) {
    const section = node("section", "edgewatch-reputation-detail-section");
    section.appendChild(node("h3", "", title));
    const chips = node("div", "edgewatch-reputation-facet-list");
    for (const row of Array.isArray(rows) ? rows : []) {
      chips.appendChild(node("span", "edgewatch-reputation-facet", `${row.value} · ${row.count}`));
    }
    if (!chips.children.length) chips.appendChild(node("span", "edgewatch-reputation-facet", "No recorded values"));
    section.appendChild(chips);
    return section;
  }

  async function openReputationIpDetail(ip) {
    try {
      const encoded = encodeURIComponent(String(ip || ""));
      const [detailResponse, timelineResponse, intelligentConfiguration] = await Promise.all([
        edgewatchAdminRequest(`/api/v1/admin/reputation/ip/${encoded}/detail`),
        edgewatchAdminRequest(`/api/v1/admin/reputation/ip/${encoded}/timeline?limit=100`),
        reputationIntelligentConfiguration(),
      ]);
      const detail = detailResponse.detail || {};
      const aggregate = detail.aggregate_interpretation || {};
      const enforcement = detail.enforcement_metadata || {};
      showInsightDrawer({
        eyebrow: "REPUTATION EVIDENCE",
        title: detail.ip || ip,
        subtitle: `${String(detail.address_family || "unknown").toUpperCase()} · ${Number(detail.observation_count || 0)} observations`,
        render(body) {
          const safety = node("div", "edgewatch-reputation-live-safety");
          renderReputationInfluenceSafety(safety, intelligentConfiguration);
          safety.appendChild(reputationBadge(enforcement.enforcement_eligible ? "eligible" : "not-eligible", enforcement.enforcement_eligible ? "Contextually eligible" : "Not eligible"));
          safety.appendChild(node("p", "", enforcement.eligibility_reason || "No eligibility reason recorded."));
          body.appendChild(safety);

          body.appendChild(insightSection("Aggregate EdgeWatch interpretation"));
          const aggregateGrid = node("div", "edgewatch-reputation-context-grid");
          aggregateGrid.appendChild(reputationFact("Reputation score", aggregate.reputation_score === null || aggregate.reputation_score === undefined ? "Unknown" : `${aggregate.reputation_score} / 100`));
          aggregateGrid.appendChild(reputationFact("Reputation risk", aggregate.reputation_risk === null || aggregate.reputation_risk === undefined ? "Unknown" : `${aggregate.reputation_risk} / 100`));
          aggregateGrid.appendChild(reputationFact("Verdict", reputationLabel(aggregate.verdict)));
          aggregateGrid.appendChild(reputationFact("Summary", aggregate.summary));
          aggregateGrid.appendChild(reputationFact("First observed", reputationTime(detail.first_observed)));
          aggregateGrid.appendChild(reputationFact("Last observed", reputationTime(detail.last_observed)));
          body.appendChild(aggregateGrid);

          const facets = detail.local_observation_facets || {};
          body.appendChild(insightSection("Locally observed evidence"));
          body.appendChild(reputationFacetSection("Observation sources", facets.observation_sources));
          body.appendChild(reputationFacetSection("Directions", facets.directions));
          body.appendChild(reputationFacetSection("Services reached", facets.services));
          body.appendChild(reputationFacetSection("Hostnames", facets.hostnames));
          body.appendChild(reputationFacetSection("Ports", facets.ports));
          body.appendChild(reputationFacetSection("Normalized request categories", facets.request_categories));

          body.appendChild(insightSection("External provider evidence"));
          const providers = node("div", "edgewatch-reputation-result-providers");
          for (const provider of Array.isArray(detail.external_provider_evidence) ? detail.external_provider_evidence : []) {
            const row = node("article", `edgewatch-reputation-provider-result ${provider.verdict || "unknown"}`);
            const heading = node("div");
            heading.appendChild(node("strong", "", provider.provider || "provider"));
            heading.appendChild(reputationBadge(provider.status));
            row.appendChild(heading);
            row.appendChild(node("p", "", provider.error ? `${provider.summary}: ${provider.error}` : provider.summary || "No provider summary"));
            const facts = node("div", "edgewatch-reputation-provider-facts");
            for (const [label, value] of [
              ["Risk", provider.risk_score],
              ["Classification", provider.classification],
              ["Reports", provider.report_count],
              ["Distinct reporters", provider.distinct_reporter_count],
              ["Country", provider.country_code],
              ["Cache expires", reputationTime(provider.expires_at)],
            ]) facts.appendChild(reputationFact(label, value));
            row.appendChild(facts);
            providers.appendChild(row);
          }
          if (!providers.children.length) providers.appendChild(node("p", "edgewatch-reputation-empty", "No provider evidence is stored for this address."));
          body.appendChild(providers);

          body.appendChild(insightSection("Processing timeline"));
          const timeline = node("ol", "edgewatch-reputation-processing-timeline");
          for (const event of Array.isArray(timelineResponse.items) ? timelineResponse.items : []) {
            const line = node("li");
            line.appendChild(node("time", "", reputationTime(event.event_at)));
            const copy = node("div");
            copy.appendChild(node("strong", "", reputationLabel(event.event_type)));
            copy.appendChild(node("p", "", event.message || reputationLabel(event.outcome)));
            line.appendChild(copy);
            timeline.appendChild(line);
          }
          body.appendChild(timeline);
        },
      });
    } catch (error) {
      showInsightDrawer({
        eyebrow: "REPUTATION EVIDENCE",
        title: ip || "Address details",
        subtitle: "Unable to load evidence",
        render(body) {
          body.appendChild(node("div", "edgewatch-admin-status rolled_back", error.message));
        },
      });
    }
  }

  async function renderReputationProviderHealth(container) {
    stopReputationPolling();
    container.replaceChildren(node("div", "edgewatch-management-loading", "Loading provider health and storage diagnostics…"));
    try {
      const [healthResponse, diagnosticResponse, intelligentConfiguration] = await Promise.all([
        edgewatchAdminRequest("/api/v1/admin/reputation/provider-health"),
        edgewatchAdminRequest("/api/v1/admin/reputation/diagnostics"),
        reputationIntelligentConfiguration(),
      ]);
      container.replaceChildren();
      const safety = node("section", "edgewatch-reputation-live-safety");
      renderReputationInfluenceSafety(safety, intelligentConfiguration);
      safety.appendChild(node("p", "", "Credentials are represented only by configured or not configured state. Secret values are never returned to this browser."));
      container.appendChild(safety);

      const providerGrid = node("section", "edgewatch-reputation-health-grid");
      for (const provider of Array.isArray(healthResponse.providers) ? healthResponse.providers : []) {
        const card = node("article", "edgewatch-management-panel edgewatch-reputation-health-card");
        const heading = node("header");
        const copy = node("div");
        copy.appendChild(node("h3", "", provider.display_name || provider.provider));
        copy.appendChild(node("p", "", `Supported: ${(provider.supported_address_families || []).map((item) => item.toUpperCase()).join(" and ") || "None"}`));
        heading.appendChild(copy);
        heading.appendChild(reputationBadge(provider.enabled ? "enabled" : "disabled"));
        card.appendChild(heading);
        const facts = node("div", "edgewatch-reputation-context-grid");
        for (const [label, value] of [
          ["Credential", provider.credential_configured ? "Configured and masked" : provider.credential_required ? "Required, not configured" : "Optional, not configured"],
          ["Requests today", `${provider.requests_today} / ${provider.configured_daily_local_limit}`],
          ["Successful lookups", provider.successful_lookups],
          ["Cache hits", provider.cache_hits],
          ["Not found", provider.not_found_results],
          ["Not applicable", provider.not_applicable_count],
          ["Errors", provider.errors],
          ["Rate limited", provider.rate_limited_count],
          ["Last successful lookup", reputationTime(provider.last_successful_lookup)],
          ["Last error", provider.last_error || "None"],
          ["Oldest cached result", reputationTime(provider.oldest_cached_result)],
          ["Newest cached result", reputationTime(provider.newest_cached_result)],
        ]) facts.appendChild(reputationFact(label, value));
        card.appendChild(facts);
        providerGrid.appendChild(card);
      }
      container.appendChild(providerGrid);

      const diagnostics = diagnosticResponse.diagnostics || {};
      const panel = node("section", "edgewatch-management-panel edgewatch-reputation-storage-panel");
      panel.appendChild(panelHeader("PROCESSING AND STORAGE", "Operational diagnostics", "Indexed, bounded diagnostics for long-running installations without routine SQLite inspection."));
      const diagnosticGrid = node("div", "edgewatch-reputation-diagnostic-grid");
      for (const [label, value, note] of [
        ["Pending queue", diagnostics.pending_queue_depth || 0, diagnostics.oldest_queued_item ? `Oldest ${reputationTime(diagnostics.oldest_queued_item)}` : "Queue empty"],
        ["Processing rate", `${diagnostics.processing_rate_per_minute || 0} / min`, "Last five minutes"],
        ["Recent lookups", diagnostics.recent_lookup_count || 0, "Last hour"],
        ["Observations", diagnostics.observation_count || 0, `${diagnostics.unique_ip_count || 0} unique IPs`],
        ["Provider results", diagnostics.provider_result_count || 0, "Current normalized cache rows"],
        ["Database size", reputationFormatBytes(diagnostics.database_size_bytes), diagnostics.database_path || "reputation.db"],
        ["Oldest observation", reputationTime(diagnostics.oldest_observation), `Retention ${diagnostics.observation_retention_days || 0} days`],
        ["Newest observation", reputationTime(diagnostics.newest_observation), "Most recent local evidence"],
        ["Last cleanup", reputationTime(diagnostics.last_cleanup), diagnostics.retention_bounded ? "Bounded cleanup enabled" : "Check retention"],
        ["Schema version", diagnostics.schema_version || "Unknown", "Separate reputation database"],
        ["Provider subsystem", diagnostics.observe_only ? "Evidence only" : "Unexpected", "External providers never enforce directly"],
        ["Direct provider enforcement", diagnostics.enforcement_enabled ? "Unexpectedly enabled" : "Disabled", "Influence is evaluated separately by Intelligent Blocking"],
      ]) diagnosticGrid.appendChild(managementStatusCard(label, value, note, String(label).includes("Enforcement") && diagnostics.enforcement_enabled ? "warn" : ""));
      panel.appendChild(diagnosticGrid);
      container.appendChild(panel);
    } catch (error) {
      container.replaceChildren(node("div", "edgewatch-admin-status rolled_back", `Provider health unavailable: ${error.message}`));
    }
  }

  function reputationConfigPayload() {
    const updates = {};
    const clear = [];
    document.querySelectorAll("[data-edgewatch-secret-key]").forEach((card) => {
      const key = card.dataset.edgewatchSecretKey;
      const input = card.querySelector("[data-secret-input]");
      const value = edgewatchText(input?.value);
      if (value) updates[key] = value;
      if (card.dataset.clearPending === "true") clear.push(key);
    });
    return {
      site_toml: document.getElementById("edgewatchAdminSiteToml")?.value || "",
      secret_updates: updates,
      clear_secrets: clear,
      landing_page: null,
    };
  }

  async function renderReputationConfiguration(container) {
    stopReputationPolling();
    container.replaceChildren(node("div", "edgewatch-management-loading", "Loading reputation configuration…"));
    try {
      const payload = await edgewatchAdminRequest("/api/v1/admin/config");
      managementState.adminPayload = payload;
      managementState.initialSiteToml = payload.site_toml || "";
      managementState.initialLanding = null;
      container.replaceChildren();
      const editor = node("textarea", "edgewatch-reputation-hidden-editor");
      editor.id = "edgewatchAdminSiteToml";
      editor.value = payload.site_toml || "";
      editor.hidden = true;
      editor.setAttribute("aria-hidden", "true");
      container.appendChild(editor);
      container.appendChild(renderReputationProvidersPanel(payload));

      const actionBar = node("section", "edgewatch-admin-action-bar");
      const actionCopy = node("div");
      const changeState = node("strong", "edgewatch-admin-change-state", "No pending changes");
      changeState.id = "edgewatchAdminChangeState";
      actionCopy.appendChild(changeState);
      actionCopy.appendChild(node("small", "", "Reputation settings use the same validated backup, restart, health-check, and rollback transaction as Administration."));
      const status = node("div", "edgewatch-admin-status edgewatch-admin-status-inline", "Ready");
      status.id = "edgewatchAdminWorkspaceStatus";
      status.setAttribute("role", "status");
      const buttons = node("div", "edgewatch-admin-action-buttons");
      const validate = node("button", "edgewatch-management-secondary", "Validate changes");
      validate.type = "button";
      const apply = node("button", "edgewatch-management-primary", "Save and apply");
      apply.id = "edgewatchAdminApply";
      apply.type = "button";
      apply.disabled = true;
      validate.addEventListener("click", async () => {
        validate.disabled = true;
        status.textContent = "Validating reputation configuration…";
        status.className = "edgewatch-admin-status edgewatch-admin-status-inline pending";
        try {
          const result = await edgewatchAdminRequest("/api/v1/admin/config/validate", "admin-config-validate", reputationConfigPayload());
          const normalized = String(result.normalized_site_toml || "");
          if (normalized) editor.value = normalized;
          status.textContent = "Reputation configuration is valid.";
          status.className = "edgewatch-admin-status edgewatch-admin-status-inline applied";
        } catch (error) {
          status.textContent = `Validation failed: ${error.message}`;
          status.className = "edgewatch-admin-status edgewatch-admin-status-inline rolled_back";
        } finally {
          validate.disabled = false;
          markAdministrationDirty();
        }
      });
      apply.addEventListener("click", async () => {
        if (!hasAdministrationChanges()) return;
        if (!window.confirm("Save reputation configuration and restart EdgeWatch services? Automatic rollback will run if health validation fails.")) return;
        apply.disabled = validate.disabled = true;
        status.textContent = "Saving reputation configuration…";
        status.className = "edgewatch-admin-status edgewatch-admin-status-inline pending";
        try {
          const result = await edgewatchAdminRequest("/api/v1/admin/config/apply", "admin-config-apply", reputationConfigPayload());
          const completed = await edgewatchPollAdminTransaction(result.transaction_id, status);
          if (completed?.state === "applied") await renderReputationConfiguration(container);
        } catch (error) {
          status.textContent = `Apply failed: ${error.message}`;
          status.className = "edgewatch-admin-status edgewatch-admin-status-inline rolled_back";
        } finally {
          validate.disabled = false;
          markAdministrationDirty();
        }
      });
      buttons.appendChild(validate);
      buttons.appendChild(apply);
      actionBar.appendChild(actionCopy);
      actionBar.appendChild(status);
      actionBar.appendChild(buttons);
      container.appendChild(actionBar);
      markAdministrationDirty();
    } catch (error) {
      container.replaceChildren(node("div", "edgewatch-admin-status rolled_back", `Reputation configuration unavailable: ${error.message}`));
    }
  }

  async function renderReputationWorkspace(container) {
    stopReputationPolling();
    container.replaceChildren();
    const tabs = node("nav", "edgewatch-reputation-tabs");
    tabs.setAttribute("aria-label", "Reputation provider sections");
    const body = node("div", "edgewatch-reputation-tab-body");
    const definitions = [
      ["configuration", "Configuration"],
      ["activity", "Live Activity"],
      ["health", "Provider Health"],
    ];
    async function activate(tab) {
      managementState.reputationTab = tab;
      stopReputationPolling();
      tabs.querySelectorAll("button").forEach((button) => {
        const active = button.dataset.reputationTab === tab;
        button.classList.toggle("active", active);
        button.setAttribute("aria-selected", active ? "true" : "false");
      });
      if (tab === "configuration") await renderReputationConfiguration(body);
      else if (tab === "health") await renderReputationProviderHealth(body);
      else await renderReputationActivity(body);
    }
    for (const [tab, label] of definitions) {
      const button = node("button", "edgewatch-reputation-tab", label);
      button.type = "button";
      button.dataset.reputationTab = tab;
      button.setAttribute("role", "tab");
      button.addEventListener("click", () => activate(tab));
      tabs.appendChild(button);
    }
    container.appendChild(tabs);
    container.appendChild(body);
    await activate(managementState.reputationTab || "activity");
  }

  async function renderProtectionWorkspace(container) {
    container.replaceChildren();
    const intro = node("section", "edgewatch-management-panel edgewatch-protection-intro");
    const refresh = node("button", "edgewatch-management-secondary");
    refresh.type = "button";
    refresh.appendChild(managementIcon("refresh"));
    refresh.appendChild(node("span", "", "Refresh protection state"));
    intro.appendChild(panelHeader(
      "ACTIVE DEFENSE",
      "Policy and enforcement control",
      "Automatic decisions flow through the privileged administration socket to narrowly scoped nftables controls.",
      refresh
    ));
    const flow = node("div", "edgewatch-protection-flow");
    for (const [label, note] of [
      ["Observe", "High-confidence Caddy activity"],
      ["Decide", "Threshold and time-window policy"],
      ["Enforce", "Privileged helper and nftables"],
      ["Audit", "Actor, reason, and outcome"],
    ]) {
      const step = node("div");
      step.appendChild(node("strong", "", label));
      step.appendChild(node("small", "", note));
      flow.appendChild(step);
    }
    intro.appendChild(flow);
    container.appendChild(intro);

    const centerPanel = node("section", "edgewatch-management-panel edgewatch-protection-workspace-panel");
    const center = node("div", "edgewatch-protection-center edgewatch-protection-center-full");
    centerPanel.appendChild(center);
    container.appendChild(centerPanel);
    refresh.addEventListener("click", async () => {
      refresh.disabled = true;
      await renderEdgewatchProtectionCenter(center);
      refresh.disabled = false;
    });
    await renderEdgewatchProtectionCenter(center);
  }

  function renderViewerSettingsDrawer() {
    showInsightDrawer({
      eyebrow: "EDGEWATCH SETTINGS",
      title: "Monitor preferences",
      subtitle: "Session visibility and interface behavior",
      render(body) {
        body.appendChild(insightSection("Active monitor users"));
        const summary = node("div", "edgewatch-active-summary", "Loading active sessions…");
        const list = node("div", "edgewatch-active-user-list");
        body.appendChild(summary);
        body.appendChild(list);
        const refresh = node("button", "edgewatch-users-refresh", "Refresh active users");
        refresh.type = "button";
        refresh.addEventListener("click", async () => {
          refresh.disabled = true;
          refresh.textContent = "Refreshing…";
          await edgewatchMonitorHeartbeat();
          await loadEdgewatchMonitorUsers(summary, list);
          refresh.disabled = false;
          refresh.textContent = "Refresh active users";
        });
        body.appendChild(refresh);
        body.appendChild(node("div", "metric-detail-note edgewatch-session-note", "This activity roster shows browsers that contacted EdgeWatch during the last five minutes."));
        body.appendChild(insightSection("Header"));
        body.appendChild(edgewatchSettingRow("Show account name", "Display your name and email beside the person icon.", "showAccountLabel"));
        body.appendChild(insightSection("Display"));
        body.appendChild(edgewatchSettingRow("Compact dashboard", "Reduce card spacing to show more information at once.", "compactDashboard"));
        body.appendChild(edgewatchSettingRow("Reduce motion", "Disable most interface animations and transitions.", "reduceMotion"));
        body.appendChild(insightSection("Reset"));
        const reset = node("button", "edgewatch-settings-reset", "Restore default interface settings");
        reset.type = "button";
        reset.addEventListener("click", () => {
          edgewatchUiSettings = { ...edgewatchUiDefaults };
          saveEdgewatchUiSettings();
          applyEdgewatchUiSettings();
          reset.textContent = "Defaults restored";
          window.setTimeout(() => { reset.textContent = "Restore default interface settings"; }, 1500);
        });
        body.appendChild(reset);
        edgewatchMonitorHeartbeat().then(() => loadEdgewatchMonitorUsers(summary, list));
      },
    });
  }

  function openSettingsDrawerR13() {
    if (edgewatchIdentity.isAdmin) {
      openManagementWorkspace("administration");
      return;
    }
    renderViewerSettingsDrawer();
  }

  window.edgewatchOpenSettingsDrawerR13 = openSettingsDrawerR13;
  window.edgewatchOpenProtectionWorkspaceR13 = () => openManagementWorkspace("protection");
  window.edgewatchOpenAdministrationWorkspaceR13 = () => openManagementWorkspace("administration");
  window.edgewatchOpenReputationWorkspaceR14 = () => openManagementWorkspace("reputation");
  window.edgewatchCloseManagementWorkspaceR13 = closeManagementWorkspace;
  // Compatibility aliases keep the existing dashboard dispatcher unchanged.
  window.edgewatchOpenSettingsDrawerR12 = window.edgewatchOpenSettingsDrawerR13;
  window.edgewatchOpenProtectionWorkspaceR12 = window.edgewatchOpenProtectionWorkspaceR13;
  window.edgewatchOpenAdministrationWorkspaceR12 = window.edgewatchOpenAdministrationWorkspaceR13;
  window.edgewatchCloseManagementWorkspaceR12 = window.edgewatchCloseManagementWorkspaceR13;
  window.edgewatchOpenSettingsDrawerR11 = openSettingsDrawerR13;
  window.edgewatchOpenProtectionWorkspaceR11 = window.edgewatchOpenProtectionWorkspaceR13;
  window.edgewatchOpenAdministrationWorkspaceR11 = window.edgewatchOpenAdministrationWorkspaceR13;
  window.edgewatchCloseManagementWorkspaceR11 = closeManagementWorkspace;
})();
