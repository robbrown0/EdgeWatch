(() => {
  "use strict";

  const managementState = {
    view: "administration",
    returnFocus: null,
    adminPayload: null,
    initialSiteToml: "",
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
      key: "linode_api_token",
      label: "Linode API token",
      description: "Read-only token used for cloud firewall and transfer verification.",
      placeholder: "Paste a replacement Linode API token",
      autocomplete: "new-password",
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
    railCard.appendChild(node("strong", "", "EdgeWatch 0.5.9 R7"));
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
    managementState.returnFocus = document.activeElement;
    workspace.hidden = false;
    workspace.setAttribute("aria-hidden", "false");
    document.body.classList.add("edgewatch-management-open");
    updateManagementIdentity();
    setManagementView(view || "administration");
    window.requestAnimationFrame(() => {
      workspace.classList.add("open");
      document.getElementById("edgewatchManagementClose")?.focus();
    });
  }

  function closeManagementWorkspace() {
    const workspace = document.getElementById("edgewatchManagementWorkspace");
    if (!workspace || workspace.hidden) return;
    workspace.classList.remove("open");
    workspace.setAttribute("aria-hidden", "true");
    document.body.classList.remove("edgewatch-management-open");
    window.setTimeout(() => {
      workspace.hidden = true;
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
    managementState.view = view === "protection" ? "protection" : "administration";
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

  function storedSecretText(detail, revealed) {
    if (!detail.configured) return "No credential stored";
    if (!revealed) return "••••••••••••••••••••••••";
    const length = detail.length ? `${detail.length} characters` : "Stored value";
    const suffix = detail.suffix ? `ending in ${detail.suffix}` : "fingerprint unavailable";
    return `${length} · ${suffix}`;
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
    const storedValue = node("code", detail.configured ? "" : "missing", storedSecretText(detail, false));
    storedValue.dataset.revealed = "false";
    storedCopy.appendChild(storedValue);
    stored.appendChild(storedCopy);
    if (detail.configured) {
      const inspect = iconButton("Inspect stored credential metadata", "eye", "edgewatch-secret-inspect");
      inspect.addEventListener("click", () => {
        const revealed = storedValue.dataset.revealed !== "true";
        storedValue.dataset.revealed = revealed ? "true" : "false";
        storedValue.textContent = storedSecretText(detail, revealed);
        inspect.replaceChildren(managementIcon(revealed ? "eyeOff" : "eye"));
        inspect.setAttribute("aria-label", revealed ? "Hide stored credential metadata" : "Inspect stored credential metadata");
        inspect.title = inspect.getAttribute("aria-label");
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
    editor.appendChild(node("small", "", "The replacement stays write-only and is never returned by the administration API."));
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
    };
  }

  function hasAdministrationChanges() {
    const editor = document.getElementById("edgewatchAdminSiteToml");
    if (editor && editor.value !== managementState.initialSiteToml) return true;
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

      const vault = node("section", "edgewatch-management-panel edgewatch-credential-vault");
      vault.appendChild(panelHeader(
        "CREDENTIAL VAULT",
        "Integration credentials",
        "Inspect safe metadata, stage replacements, or explicitly clear stored values. Existing credentials are never returned to the browser."
      ));
      const grid = node("div", "edgewatch-credential-grid");
      credentialDefinitions.forEach((definition, index) => {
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
        "The current dashboard host must remain allowed",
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
          status.textContent = `Valid · ${Number(validation.plex_servers || 0)} Plex servers · ${Number(validation.url_checks || 0)} URL checks · ${Number(validation.topology_services || 0)} topology services`;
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
        if (!window.confirm("Save these changes and restart EdgeWatch services? Automatic rollback will run if health validation fails.")) return;
        apply.disabled = validate.disabled = true;
        status.textContent = "Saving configuration…";
        status.className = "edgewatch-admin-status edgewatch-admin-status-inline pending";
        try {
          const result = await edgewatchAdminRequest("/api/v1/admin/config/apply", "admin-config-apply", administrationPayload());
          status.textContent = result.message || "Configuration saved.";
          await edgewatchPollAdminTransaction(result.transaction_id, status);
          if (status.classList.contains("applied")) {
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

  function renderAdminLaunchCard(body) {
    const card = node("section", "edgewatch-settings-admin-launch");
    const icon = node("div", "edgewatch-settings-admin-icon");
    icon.appendChild(managementIcon("settings"));
    const copy = node("div");
    copy.appendChild(node("p", "eyebrow", "EDGEWATCH.ADMIN"));
    copy.appendChild(node("h3", "", "Administration workspace"));
    copy.appendChild(node("p", "", "Open the full control plane for credentials, private configuration, protection policies, and audit history."));
    const actions = node("div", "edgewatch-settings-admin-actions");
    const admin = node("button", "edgewatch-management-primary", "Open Administration");
    admin.type = "button";
    admin.addEventListener("click", () => openManagementWorkspace("administration"));
    const protection = node("button", "edgewatch-management-secondary", "Open Protection Center");
    protection.type = "button";
    protection.addEventListener("click", () => openManagementWorkspace("protection"));
    actions.appendChild(admin);
    actions.appendChild(protection);
    card.appendChild(icon);
    card.appendChild(copy);
    card.appendChild(actions);
    body.appendChild(card);
  }

  function openSettingsDrawerR7() {
    showInsightDrawer({
      eyebrow: "EDGEWATCH SETTINGS",
      title: "Monitor preferences",
      subtitle: "Session visibility and interface behavior",
      render(body) {
        if (edgewatchIdentity.isAdmin) {
          renderAdminLaunchCard(body);
        }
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

  window.edgewatchOpenSettingsDrawerR7 = openSettingsDrawerR7;
  window.edgewatchOpenProtectionWorkspaceR7 = () => openManagementWorkspace("protection");
  window.edgewatchOpenAdministrationWorkspaceR7 = () => openManagementWorkspace("administration");
  window.edgewatchCloseManagementWorkspaceR7 = closeManagementWorkspace;
})();
