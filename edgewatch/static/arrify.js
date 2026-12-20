"use strict";
(() => {
  const panel = document.getElementById("arrifyPlayback");
  if (!panel) return;
  const el = (tag, text, cls) => {
    const element = document.createElement(tag);
    if (text !== undefined && text !== null) element.textContent = text;
    if (cls) element.className = cls;
    return element;
  };
  const formatBandwidth = bps => Number.isFinite(bps) ? (bps / 1000000).toFixed(2) + " Mbps" : "Unavailable";
  const time = value => {
    const seconds = Number.isFinite(value) ? Math.max(0, Math.floor(value)) : 0;
    return [Math.floor(seconds / 3600), Math.floor(seconds / 60) % 60, seconds % 60]
      .slice(seconds >= 3600 ? 0 : 1).map((v,i) => i ? String(v).padStart(2,"0") : String(v)).join(":");
  };
  const progress = s => s.duration_seconds > 0
    ? time(s.position_seconds) + " / " + time(s.duration_seconds) : time(s.position_seconds) + " elapsed";
  const listenerName = s => s.display_name;
  const isAlexa = s => s.client_type === "alexa" || s.source === "alexa";
  const isSonos = s => s.client_type === "sonos" || s.source === "sonos";
  const deviceLabel = s => {
    const client = String(s.client_type || "").trim().toLowerCase();
    const device = String(s.device || "").trim();
    let type = "Unknown client";
    if (isAlexa(s)) type = "Alexa";
    else if (isSonos(s)) type = "Sonos";
    else if (["ios", "ios_app"].includes(client) || ["arrify ios", "ios app"].includes(device.toLowerCase())) type = "iOS App";
    else if (client === "web" || ["browser", "web"].includes(device.toLowerCase())) type = "Web";
    return device && device.toLowerCase() !== type.toLowerCase() ? type + " · " + device : type;
  };
  const stateLabel = s => {
    const value = String(s.state || (s.playing ? "playing" : "unconfirmed")).replaceAll("_", " ");
    return value.charAt(0).toUpperCase() + value.slice(1);
  };
  const timestamp = value => {
    const date = new Date(Number(value) * 1000);
    const item = el("time", value > 0 && Number.isFinite(date.getTime()) ? date.toLocaleString() : "Unavailable");
    if (value > 0 && Number.isFinite(date.getTime())) item.dateTime = date.toISOString();
    return item;
  };
  function audioDetails(s) {
    const section = el("div", "", "plex-art-tech");
    for (const [label, value, hint] of [
      ["Encoding", s.encoding, s.encoding_source],
      ["Track bitrate", Number.isFinite(s.bitrate_kbps) ? s.bitrate_kbps + " kbps" : null, s.bitrate_source]
    ]) {
      const row = el("div", "", "plex-art-tech-row");
      const copy = el("div", "", "plex-art-tech-copy");
      copy.append(el("strong", value || "Unavailable"));
      row.append(el("span", label), copy);
      if (typeof hint === "string") row.title = hint.replaceAll("_", " ");
      section.append(row);
    }
    return section;
  }
  const title = el("h2", "Arrify playback");
  const status = el("p", "", "panel-subtitle");
  const grid = el("div", "", "stream-grid");
  panel.append(title, status, grid);
  const activityPanel = el("section", "", "arrify-alexa-activity");
  activityPanel.id = "arrifyAlexaActivity";
  activityPanel.setAttribute("aria-labelledby", "arrifyAlexaActivityTitle");
  const activityTitle = el("h2", "Recent Alexa commands");
  activityTitle.id = "arrifyAlexaActivityTitle";
  const activityStatus = el("p", "", "panel-subtitle");
  const activityList = el("div", "", "arrify-command-list");
  activityPanel.append(activityTitle,
    el("p", "Authenticated command counts, not listening totals or HTTP stream counts. Speaker playback is reported separately above.", "arrify-command-explanation"),
    activityStatus, activityList);
  panel.after(activityPanel);
  let sessions = new Map(), activities = new Map(), state = "waiting", activitySupported = null;
  const cards = new Map(), commandCards = new Map();

  function renderCard(card, s) {
    const content = el("div", "", "plex-art-content");
    const head = el("div", "", "plex-art-head");
    const cover = el("div", "", "plex-art-poster-wrap");
    cover.append(el("div", "♫", "plex-art-fallback"));
    if (s.cover_id) {
      const img = el("img", "", "plex-art-poster");
      img.alt = "";
      img.onload = () => cover.classList.add("has-art");
      img.onerror = () => img.remove();
      img.src = "/api/v1/arrify/artwork/" + encodeURIComponent(s.cover_id);
      cover.append(img);
    }
    const details = el("div", "", "plex-art-title");
    details.append(el("strong", s.title || "Untitled audio"),
      el("span", [s.creator, s.album].filter(Boolean).join(" · ")));
    head.append(cover, details, el("span", (isAlexa(s) ? "Alexa · " : isSonos(s) ? "Sonos · " : "") + (s.media_type || "Audio"), "mode-pill"));
    content.append(head);
    const facts = el("dl", "", "arrify-playback-facts");
    const deviceFact = el("div"), deviceValue = el("dd");
    deviceValue.append(el("strong", s.device || s.output || "Unavailable", "arrify-playback-device"));
    if (s.device && s.output && s.output !== s.device) deviceValue.append(el("small", s.output));
    deviceFact.append(el("dt", isAlexa(s) || isSonos(s) ? "Speaker" : "Device"), deviceValue);
    const positionFact = el("div");
    positionFact.append(el("dt", "Position"), el("dd", progress(s), "arrify-playback-position"));
    facts.append(deviceFact, positionFact); content.append(facts);
    if (s.duration_seconds > 0) {
      const bar = el("div", "", "plex-art-progress");
      const position = Math.max(0, Math.min(s.duration_seconds, s.position_seconds || 0));
      bar.setAttribute("role", "progressbar");
      bar.setAttribute("aria-label", "Playback progress");
      bar.setAttribute("aria-valuemin", "0");
      bar.setAttribute("aria-valuemax", String(s.duration_seconds));
      bar.setAttribute("aria-valuenow", String(position));
      const fill = el("i");
      fill.style.width = (position / s.duration_seconds * 100) + "%";
      bar.append(fill); content.append(bar);
    }
    content.append(audioDetails(s));
    const footer = el("div", "", "plex-art-footer");
    const listener = listenerName(s) || "Unknown listener";
    const viewer = el("div", "", "plex-art-user-copy");
    viewer.append(el("strong", listener), el("span", [deviceLabel(s), s.output].filter(Boolean).join(" → ")));
    const address = el("small", s.client_ip || "IP unavailable");
    address.title = isSonos(s) ? "Observed Sonos group coordinator IP address" : "Playback-reporting device IP address";
    viewer.append(address);
    const playback = el("div", "", "plex-art-bandwidth");
    const bandwidth = el("strong", formatBandwidth(s.bandwidth_bps));
    bandwidth.title = "Arrify bandwidth (10s avg) across this listener’s devices; not a playback detector";
    bandwidth.setAttribute("aria-label", bandwidth.title + ": " + bandwidth.textContent);
    playback.append(bandwidth, el("span", stateLabel(s)));
    footer.append(el("div", listener.charAt(0).toUpperCase(), "plex-art-user"), viewer, playback);
    content.append(footer); card.replaceChildren(content);
  }

  function renderActivity() {
    activityPanel.hidden = false;
    activityStatus.textContent = state !== "available" ? "Command source " + state
      : activitySupported === false ? "This Arrify feed does not include Alexa command activity."
      : activities.size ? activities.size + (activities.size === 1 ? " recent Alexa activity record" : " recent Alexa activity records")
      : "No recent Alexa commands.";
    for (const [id, card] of commandCards) if (!activities.has(id)) { card.remove(); commandCards.delete(id); }
    for (const [id, a] of activities) {
      let card = commandCards.get(id);
      if (!card) { card = el("article", "", "arrify-command"); card.dataset.activityId = id; commandCards.set(id, card); }
      const head = el("div", "", "arrify-command-head");
      head.append(el("h3", a.selection_label || "Unspecified selection"), el("span", a.selection_kind || "Alexa", "mode-pill"));
      if (a.device) head.append(el("span", a.device));
      const facts = el("dl");
      for (const [label, value] of [
        ["Authenticated commands", Number.isFinite(a.control_count) ? String(a.control_count) : "Unavailable"],
        ["Last control", a.last_control || "Unavailable"], ["Control time", timestamp(a.last_control_at)],
        ["Last event", a.last_event || "Unavailable"], ["Event time", timestamp(a.last_event_at)]
      ]) {
        const fact = el("div"), description = el("dd");
        description.append(value instanceof Node ? value : document.createTextNode(value));
        fact.append(el("dt", label), description); facts.append(fact);
      }
      card.replaceChildren(head, facts); activityList.append(card);
    }
  }

  function render() {
    const now = performance.now();
    for (const [id, s] of sessions) if (s.until <= now) sessions.delete(id);
    for (const [id, a] of activities) if (a.until <= now) activities.delete(id);
    const current = [...sessions.values()], playing = current.filter(s => s.playing === true);
    const listening = document.getElementById("overview-listening-list");
    document.getElementById("ops-listeners").textContent = state === "available" ? playing.length : "—";
    document.getElementById("ops-arrify-state").textContent = state === "available"
      ? (current.length ? current.length + (current.length === 1 ? " current session" : " current sessions") : "No current playback")
      : "Playback source " + state;
    if (listening) {
      renderPlaybackTable(listening, current.map(s => [
        s.title || "Untitled audio", listenerName(s) || "Unknown user", s.creator,
        deviceLabel(s), stateLabel(s), progress(s), s.bandwidth_bps
      ]), 6, formatBandwidth);
      listening.closest("section").hidden = current.length === 0;
    }
    panel.hidden = false;
    status.textContent = state === "available" ? (current.length ? playing.length + " playing · " + current.length + " sessions" : "No current playback.")
      : "Playback source " + state + (current.length ? ". Showing unexpired last observations." : ".");
    for (const [id, card] of cards) if (!sessions.has(id)) { card.remove(); cards.delete(id); }
    for (const [id, s] of sessions) {
      let card = cards.get(id);
      if (!card) { card = el("article", "", "plex-art-card"); card.dataset.sessionId = id; cards.set(id, card); }
      renderCard(card, s); grid.append(card);
    }
    renderActivity();
  }

  function records(rows, key, start) {
    if (!Array.isArray(rows)) throw Error("Invalid Arrify records");
    const result = new Map();
    for (const row of rows) {
      if (!row[key] || !Number.isFinite(row.fresh_seconds)) throw Error("Invalid Arrify identity or expiry");
      const until = start + row.fresh_seconds * 1000;
      if (until > performance.now()) result.set(String(row[key]), {...row, until});
    }
    return result;
  }
  async function refresh() {
    const start = performance.now();
    let pollAfter = 5000;
    try {
      const response = await fetch("/api/v1/arrify/now-playing", {cache:"no-store", signal:AbortSignal.timeout(10000)});
      if (!response.ok) {
        if ([401,403].includes(response.status)) { sessions.clear(); activities.clear(); }
        throw Error();
      }
      const data = await response.json();
      const nextSessions = records(data.sessions, "session_id", start);
      const nextActivities = records(data.alexa_activity || [], "activity_id", start);
      state = data.status;
      sessions = nextSessions; activities = nextActivities;
      activitySupported = data.alexa_activity_supported === false ? false : Array.isArray(data.alexa_activity);
      if (state === "authentication failed") { sessions.clear(); activities.clear(); }
      if (Number.isFinite(data.poll_after_seconds) && data.poll_after_seconds > 0) pollAfter = Math.min(5000, data.poll_after_seconds * 1000);
    } catch { state = "unavailable"; }
    render();
    setTimeout(refresh, Math.max(1000, pollAfter));
  }
  setInterval(() => {
    const now = performance.now();
    if ([...sessions.values(), ...activities.values()].some(row => row.until <= now)) render();
  }, 500);
  refresh();
})();
