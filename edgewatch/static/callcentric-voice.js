"use strict";
(() => {
  const node = (tag, text, cls) => {
    const item = document.createElement(tag);
    if (text) item.textContent = text;
    if (cls) item.className = cls;
    return item;
  };
  async function api(path, action, body) {
    const options = {cache: "no-store", credentials: "same-origin", signal: AbortSignal.timeout(10000)};
    if (action) {
      options.method = "POST";
      options.headers = {"Content-Type": "application/json", "X-EdgeWatch-Action": action};
      options.body = JSON.stringify(body || {});
    }
    const response = await fetch("/api/v1/admin/voice" + path, options);
    const data = await response.json();
    if (!response.ok) throw Error(typeof data.detail === "string" ? data.detail : "Voice settings could not be updated.");
    return data;
  }
  async function mount(panel) {
    const title = node("h2", "Callcentric voice alerts");
    const intro = node("p", "Call your saved number when a confirmed incident stays unacknowledged. Press 1 to acknowledge or 9 to pause voice calls for 15 minutes.");
    const status = node("p", "Loading voice settings…", "voice-status");
    status.setAttribute("role", "status");
    panel.append(title, intro, status);
    try {
      const initial = await api("");
      const form = node("form", "", "voice-form");
      const inputs = {};
      function field(key, label, type, hint, min, max) {
        const wrapper = node("label", "", "voice-field");
        wrapper.append(node("span", label));
        const input = node("input");
        input.type = type;
        input.name = key;
        input.id = "voice-" + key;
        if (type === "checkbox") input.checked = Boolean(initial.settings[key]);
        else input.value = initial.settings[key] ?? "";
        if (min !== undefined) input.min = String(min);
        if (max !== undefined) input.max = String(max);
        if (type === "password") {
          input.value = "";
          input.autocomplete = "new-password";
          input.placeholder = initial.password_configured ? "Saved — enter a new password to replace" : "Extension SIP password";
        }
        if (key === "destination") input.placeholder = "+15551234567";
        if (key === "username") input.autocomplete = "off";
        wrapper.append(input);
        if (hint) wrapper.append(node("small", hint));
        inputs[key] = input;
        form.append(wrapper);
      }
      field("enabled", "Enable automatic voice alerts", "checkbox", "Test calls can be placed while automatic alerts are off.");
      field("username", "Callcentric SIP username", "text", "Full 1777 account number with the extension suffix, when used.");
      field("password", "SIP password", "password", "Stored server-side. A blank field keeps the saved password.");
      field("clear_password", "Remove saved password", "checkbox", "Turn automatic alerts off before removing credentials.");
      field("destination", "Number to call", "tel", "Include + and the country code. Use your mobile or Google Voice number.");
      field("delay_seconds", "Wait before calling (seconds)", "number", "Starts after EdgeWatch reports the confirmed finding.", 30, 3600);
      field("retry_seconds", "Retry after (seconds)", "number", "Unanswered calls and voicemail do not acknowledge an incident.", 60, 3600);
      field("max_attempts", "Maximum calls per incident", "number", "Includes failed attempts. A resolved incident resets its allowance.", 1, 5);
      field("daily_limit", "Maximum calls in 24 hours", "number", "Shared by automatic calls and test calls.", 1, 50);
      const severityLabel = node("label", "", "voice-field");
      severityLabel.append(node("span", "Call for"));
      const severity = node("select");
      severity.name = "minimum_severity";
      severity.id = "voice-minimum_severity";
      for (const [value, text] of [["critical", "Critical incidents"], ["high", "High and critical incidents"]]) {
        const option = node("option", text);
        option.value = value;
        severity.append(option);
      }
      severity.value = initial.settings.minimum_severity;
      inputs.minimum_severity = severity;
      severityLabel.append(severity);
      form.append(severityLabel);
      const actions = node("div", "", "voice-actions");
      const save = node("button", "Save voice settings", "edgewatch-management-primary");
      save.type = "submit";
      const test = node("button", "Call my saved number", "edgewatch-management-secondary");
      test.type = "button";
      actions.append(save, test);
      form.append(actions);
      const history = node("div", "", "voice-history");
      function update(data) {
        const ready = data.configured && Object.values(data.dependencies).every(Boolean);
        status.textContent = data.worker_error || (!data.configured ? "Setup needed — automatic calling is off."
          : !ready ? "Calling runtime unavailable."
          : data.settings.enabled ? "Automatic calling enabled." : "Ready for a test — automatic calling is off.");
        if (data.settings.enabled && !data.snapshot_fresh) status.textContent += " Waiting for fresh monitoring data.";
        test.disabled = !ready;
        history.replaceChildren(node("h3", "Recent voice activity"));
        const list = node("ul");
        for (const entry of data.history) {
          const label = String(entry.result).replaceAll("_", " ");
          list.append(node("li", new Date(entry.ts * 1000).toLocaleString() + " · " + label));
        }
        history.append(data.history.length ? list : node("p", "No voice calls yet."));
      }
      form.addEventListener("submit", async event => {
        event.preventDefault();
        save.disabled = true;
        const body = {};
        for (const [key, input] of Object.entries(inputs)) {
          body[key] = input.type === "checkbox" ? input.checked : input.type === "number" ? Number(input.value) : input.value;
        }
        try {
          const data = await api("/settings", "admin-voice-settings", body);
          inputs.password.value = "";
          inputs.password.placeholder = data.password_configured ? "Saved — enter a new password to replace" : "Extension SIP password";
          inputs.clear_password.checked = false;
          update(data);
          status.textContent = "Voice settings saved. " + status.textContent;
        } catch (error) { status.textContent = error.message; }
        finally { save.disabled = false; }
      });
      test.addEventListener("click", async () => {
        test.disabled = true;
        try {
          const result = await api("/test", "admin-voice-test", {});
          status.textContent = result.detail;
        } catch (error) { status.textContent = error.message; }
        finally { test.disabled = false; }
      });
      panel.append(form, history);
      update(initial);
      const interval = setInterval(async () => {
        if (!panel.isConnected) { clearInterval(interval); return; }
        if (document.getElementById("edgewatchManagementWorkspace")?.hidden) return;
        try { update(await api("")); } catch (error) { status.textContent = error.message; }
      }, 10000);
    } catch (error) { status.textContent = error.message; }
  }
  function scan() {
    const anchor = document.querySelector("#edgewatchManagementContent .edgewatch-notification-panel");
    if (!anchor || anchor.parentElement.querySelector(".callcentric-voice-panel")) return;
    const panel = node("section", "", "edgewatch-management-panel callcentric-voice-panel");
    panel.id = "edgewatchCallcentricVoice";
    anchor.after(panel);
    mount(panel);
  }
  const observer = new MutationObserver(scan);
  observer.observe(document.body, {childList: true, subtree: true});
  scan();
})();
