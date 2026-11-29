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
  const title = el("h2", "Arrify now playing");
  const status = el("p", "", "panel-subtitle");
  const grid = el("div", "", "stream-grid");
  panel.append(title, status, grid);
  let sessions = [], state = "waiting", received = false;
  const time = value => {
    const seconds = Math.floor(value);
    return [Math.floor(seconds / 3600), Math.floor(seconds / 60) % 60, seconds % 60]
      .slice(seconds >= 3600 ? 0 : 1).map((v,i) => i ? String(v).padStart(2,"0") : String(v)).join(":");
  };
  function render() {
    sessions = sessions.filter(s => s.until > performance.now());
    panel.hidden = state === "unconfigured";
    status.textContent = state === "available" ? (sessions.length ?
      sessions.filter(s => s.playing).length + " playing · " + sessions.length + " sessions" :
      "No current playback.") : "Playback source " + state;
    grid.replaceChildren();
    for (const s of sessions) {
      const card = el("article", "", "stream-card");
      const fallback = el("span", s.media_type === "audiobook" ? "Audiobook cover unavailable" : "Music cover unavailable");
      card.append(fallback);
      if (s.cover_id) {
        const img = el("img");
        img.alt = ""; img.width = img.height = 80; img.style.objectFit = "cover";
        img.hidden = true;
        img.onload = () => { img.hidden = false; fallback.hidden = true; };
        img.onerror = () => img.remove();
        img.src = "/api/v1/arrify/artwork/" + encodeURIComponent(s.cover_id);
        card.append(img);
      }
      card.append(el("h3", s.title), el("p", [s.creator, s.album].filter(Boolean).join(" · ")),
        el("p", [s.display_name, s.media_type, s.playing ? "playing" : s.state || "unconfirmed"].join(" · ")),
        el("p", [s.device, s.output].filter(Boolean).join(" → ")));
      if (s.duration_seconds > 0) {
        const bar = el("progress");
        bar.max = s.duration_seconds; bar.value = s.position_seconds; bar.setAttribute("aria-label","Reported playback position");
        card.append(bar, el("small", time(s.position_seconds) + " / " + time(s.duration_seconds)));
      } else card.append(el("small", time(s.position_seconds) + " elapsed"));
      grid.append(card);
    }
  }
  async function refresh() {
    const start = performance.now();
    try {
      const response = await fetch("/api/v1/arrify/now-playing", {cache:"no-store", signal:AbortSignal.timeout(10000)});
      if (!response.ok) throw Error();
      const data = await response.json();
      received = true;
      state = data.status;
      sessions = data.sessions.map(s => ({...s, until:start + s.fresh_seconds*1000}));
    } catch { state = "unavailable"; }
    if (received) render();
    setTimeout(refresh, 5000);
  }
  setInterval(() => { if (sessions.some(s => s.until <= performance.now())) render(); }, 500);
  refresh();
})();
