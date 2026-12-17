"use strict";
(() => {
  const panel = document.getElementById("arrifyPlayback");
  if (!panel) return;
  const el = (tag, text, cls) => {
    const element = document.createElement(tag);
    if (text) element.textContent = text;
    if (cls) element.className = cls;
    return element;
  };
  const formatBandwidth = bps => Number.isFinite(bps) ? (bps / 1000000).toFixed(2) + " Mbps" : "Unavailable";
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
      if (hint) row.title = hint.replaceAll("_", " ");
      section.append(row);
    }
    return section;
  }
  const title = el("h2", "Arrify now playing");
  const status = el("p", "", "panel-subtitle");
  const grid = el("div", "", "stream-grid");
  panel.append(title, status, grid);
  let sessions = [], state = "waiting";
  const time = value => {
    const seconds = Math.floor(value);
    return [Math.floor(seconds / 3600), Math.floor(seconds / 60) % 60, seconds % 60]
      .slice(seconds >= 3600 ? 0 : 1).map((v,i) => i ? String(v).padStart(2,"0") : String(v)).join(":");
  };
  const listenerName = s => s.display_name;
  const deviceLabel = s => {
    const client = String(s.client_type || "").trim().toLowerCase();
    if (["ios", "ios_app"].includes(client)) return "iOS App";
    if (client === "web") return "Web";
    if (client === "alexa") return s.device ? "Alexa (" + s.device + ")" : "Alexa";
    // Legacy client markers are explicit; hardware names such as iPad are not.
    const device = String(s.device || "").trim().toLowerCase();
    if (["arrify ios", "ios app"].includes(device)) return "iOS App";
    if (["browser", "web"].includes(device)) return "Web";
    return "Unknown";
  };
  function render() {
    if (window.edgewatchWhileReading) return window.edgewatchWhileReading(renderSessions);
    renderSessions();
  }
  const confirmationWindow = 30000;
  const recent = new Map();
  function renderSessions() {
    sessions = sessions.filter(s => s.until > performance.now());
    const listening = document.getElementById("overview-listening-list");
    const playing = sessions.filter(s => s.playing === true);
    document.getElementById("ops-listeners").textContent = state === "available" ? playing.length : "—";
    document.getElementById("ops-arrify-state").textContent = state === "available"
      ? (sessions.length ? sessions.length + (sessions.length === 1 ? " current session" : " current sessions") : "No current playback")
      : "Playback source " + state;
    if (listening) {
      renderPlaybackTable(listening, playing.map(s => [
        s.title || "Untitled audio", listenerName(s) || "Unknown user", s.creator, deviceLabel(s), s.bandwidth_bps
      ]), 4, formatBandwidth);
      listening.closest("section").hidden = playing.length === 0;
    }
    panel.hidden = false;
    status.textContent = state === "available" ? (sessions.length ?
      sessions.filter(s => s.playing).length + " playing · " + sessions.length + " sessions" :
      "No current playback.") : "Playback source " + state;
    grid.replaceChildren();
    const displayed = [...sessions];
    for (const s of sessions) recent.set(s.session_id, s);
    for (const [id, last] of recent) {
      if (sessions.some(s => s.session_id === id)) continue;
      if (performance.now() >= last.until + confirmationWindow ||
          sessions.some(s => s.user_id === last.user_id && s.device === last.device)) {
        recent.delete(id);
      } else {
        displayed.push({...last, bandwidth_bps:null, playing:false, state:"Awaiting update"});
      }
    }
    if (!sessions.length && displayed.length && state === "available") status.textContent = "Checking for current playback";
    for (const s of displayed) {
      const card = el("article", "", "plex-art-card");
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
      const position = time(s.position_seconds || 0);
      details.append(el("strong", s.title || "Untitled audio"),
        el("span", [s.creator, s.album].filter(Boolean).join(" · ")),
        el("small", s.duration_seconds > 0 ? position + " / " + time(s.duration_seconds) : position + " elapsed"));
      head.append(cover, details, el("span", s.media_type || "Audio", "mode-pill"));
      content.append(head);
      if (s.duration_seconds > 0) {
        const bar = el("div", "", "plex-art-progress");
        const fill = el("i");
        fill.style.width = Math.max(0, Math.min(100, (s.position_seconds || 0) / s.duration_seconds * 100)) + "%";
        bar.append(fill);
        content.append(bar);
      }
      content.append(audioDetails(s));
      const footer = el("div", "", "plex-art-footer");
      const listener = listenerName(s) || "Unknown listener";
      const viewer = el("div", "", "plex-art-user-copy");
      viewer.append(el("strong", listener), el("span", [deviceLabel(s), s.output].filter(Boolean).join(" → ")));
      const address = el("small", s.client_ip || "IP unavailable");
      address.title = "Playback-reporting device IP address";
      viewer.append(address);
      const playback = el("div", "", "plex-art-bandwidth");
      const bandwidth = el("strong", formatBandwidth(s.bandwidth_bps));
      bandwidth.title = "Arrify bandwidth (10s avg) across this listener’s devices";
      bandwidth.setAttribute("aria-label", bandwidth.title + ": " + bandwidth.textContent);
      playback.append(bandwidth, el("span", s.playing ? "Playing" : s.state || "Unconfirmed"));
      footer.append(el("div", listener.charAt(0).toUpperCase(), "plex-art-user"), viewer, playback);
      content.append(footer);
      card.append(content);
      grid.append(card);
    }
  }
  async function refresh() {
    const start = performance.now();
    try {
      const response = await fetch("/api/v1/arrify/now-playing", {cache:"no-store", signal:AbortSignal.timeout(10000)});
      if (!response.ok) throw Error();
      const data = await response.json();
      state = data.status;
      sessions = data.sessions.map(s => ({...s, until:start + s.fresh_seconds*1000}));
    } catch { state = "unavailable"; }
    render();
    const lifetime = Math.min(...sessions.map(s => s.until - performance.now()));
    const next = state === "available" ? Math.min(5000, lifetime - 500) : 5000;
    setTimeout(refresh, Math.max(1000, next));
  }
  setInterval(() => { if (sessions.some(s => s.until <= performance.now()) || [...recent.values()].some(s => s.until + confirmationWindow <= performance.now())) render(); }, 500);
  refresh();
})();
