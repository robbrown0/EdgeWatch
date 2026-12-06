"use strict";

(() => {
  const VERSION = "0.5.6";

  function threatForPeer(peer) {
    const activity = peerActivity(peer);
    if (activity.threat && typeof activity.threat === "object") {
      return activity.threat;
    }
    return {
      level: "none",
      severity: "info",
      risk_points: 0,
      category: "Unclassified request",
      intent: "Access a public service",
      confidence: "low",
      summary: "No supported attack or information-harvesting pattern was supplied for this request.",
      evidence: [
        "No conservative threat rule matched the sanitized request context.",
        "EdgeWatch does not inspect query strings, request bodies, cookies, authorization values, or packet payloads.",
      ],
      observed: {
        ip: peer.ip || activity.ip || "",
        host: activity.host || "",
        method: activity.method || "",
        path: activity.path || "",
        status: activity.status,
        observed_ts: activity.ts,
      },
      boundary: "No attack conclusion is asserted.",
    };
  }

  function identityState(peer) {
    const profile = peerConnectionProfile(peer);
    if (profile.confidence === "confirmed") {
      return {
        label: "Confirmed",
        className: "confirmed",
        detail: profile.account_name
          ? `Exact Plex client match to account ${profile.account_name}.`
          : "Exact Plex client identifier matched one active session.",
      };
    }
    if (profile.client_identifier) {
      return {
        label: "Observed",
        className: "observed",
        detail: "Plex client identifier observed, but no unique active account match was available.",
      };
    }
    return {
      label: "Unknown",
      className: "unknown",
      detail: "No account or stable client identity was established for this connection.",
    };
  }

  function statByLabel(stats, wanted) {
    return [...stats.querySelectorAll(":scope > .metric-detail-stat")].find((item) => {
      const label = item.querySelector("span");
      return label && label.textContent.trim().toLowerCase() === wanted.toLowerCase();
    });
  }

  function classifyStats(stats) {
    const classes = {
      Connections: "connection-stat-connections",
      Direction: "connection-stat-direction",
      Activity: "connection-stat-activity",
      Host: "connection-stat-host",
      Identity: "connection-stat-identity",
      "Risk impact": "connection-stat-risk",
    };
    for (const [label, className] of Object.entries(classes)) {
      const item = statByLabel(stats, label);
      if (item) item.classList.add(className);
    }
  }

  function confidenceLabel(value) {
    const text = String(value || "low").toLowerCase();
    return text.charAt(0).toUpperCase() + text.slice(1);
  }

  function addAssessment(body, stats, peer) {
    const prior = body.querySelector(".connection-assessment-056");
    if (prior) prior.remove();

    const activity = peerActivity(peer);
    const threat = threatForPeer(peer);
    const points = Math.max(0, number(threat.risk_points));
    const level = String(threat.level || (points ? "medium" : "none")).toLowerCase();
    const identity = identityState(peer);
    const observed = threat.observed && typeof threat.observed === "object"
      ? threat.observed
      : {};

    const section = node("section", `connection-assessment-056 threat-${level}`);
    section.appendChild(insightSection("Connection assessment"));

    const card = node("div", "connection-assessment-card");
    const heading = node("div", "connection-assessment-heading");
    const headingCopy = node("div", "connection-assessment-heading-copy");
    headingCopy.appendChild(node("span", "connection-assessment-kicker", "WHAT IT APPEARS TO BE DOING"));
    headingCopy.appendChild(
      node("strong", "connection-assessment-intent", threat.intent || "Access a public service")
    );
    heading.appendChild(headingCopy);
    heading.appendChild(
      node(
        "span",
        `connection-risk-badge threat-${level}`,
        points ? `+${points} risk` : "No risk impact"
      )
    );
    card.appendChild(heading);

    card.appendChild(
      node(
        "p",
        "connection-assessment-summary",
        threat.summary || "No assessment summary was supplied."
      )
    );

    const chips = node("div", "connection-assessment-chips");
    chips.appendChild(
      node("span", `connection-assessment-chip identity-${identity.className}`, `Identity: ${identity.label}`)
    );
    chips.appendChild(
      node(
        "span",
        "connection-assessment-chip",
        `Confidence: ${confidenceLabel(threat.confidence)}`
      )
    );
    chips.appendChild(
      node(
        "span",
        "connection-assessment-chip",
        `Category: ${threat.category || "Unclassified"}`
      )
    );
    card.appendChild(chips);

    const identityNote = node("p", "connection-identity-context", identity.detail);
    card.appendChild(identityNote);

    card.appendChild(node("h4", "connection-assessment-subhead", "Why EdgeWatch thinks this"));
    const evidence = node("ul", "connection-evidence-list");
    const evidenceItems = Array.isArray(threat.evidence) ? threat.evidence : [];
    for (const item of evidenceItems.slice(0, 8)) {
      const row = node("li");
      row.appendChild(node("span", "connection-evidence-icon", points ? "!" : "✓"));
      row.appendChild(node("span", "", item));
      evidence.appendChild(row);
    }
    if (!evidenceItems.length) {
      const row = node("li");
      row.appendChild(node("span", "connection-evidence-icon", "i"));
      row.appendChild(node("span", "", "No structured evidence was supplied."));
      evidence.appendChild(row);
    }
    card.appendChild(evidence);

    const facts = node("div", "connection-observation-grid");
    const rows = [
      ["Method", observed.method || activity.method],
      ["Path", observed.path || activity.path],
      ["HTTP status", observed.status ?? activity.status],
      ["First seen", insightTime(peer.first_seen_ts)],
      ["Last seen", insightTime(peer.last_seen_ts || observed.observed_ts || activity.ts)],
      ["Host", observed.host || activity.host],
    ];
    for (const [label, value] of rows) {
      if (value === undefined || value === null || value === "") continue;
      const fact = node("div", "connection-observation");
      fact.appendChild(node("span", "", label));
      fact.appendChild(node("strong", "", value));
      facts.appendChild(fact);
    }
    card.appendChild(facts);

    card.appendChild(
      node(
        "p",
        "connection-assessment-boundary",
        threat.boundary ||
          "This is a conservative pattern assessment. It does not prove that exploitation or compromise succeeded."
      )
    );
    section.appendChild(card);
    stats.insertAdjacentElement("afterend", section);
  }

  if (typeof openPeerInsight === "function") {
    const baseOpenPeerInsight = openPeerInsight;
    openPeerInsight = function edgewatch056OpenPeerInsight(peer) {
      baseOpenPeerInsight(peer);
      const body = $("metricDrawerBody");
      const stats = body?.querySelector(".metric-detail-grid");
      if (!body || !stats) return;

      stats.classList.add("connection-insight-grid");
      const identity = identityState(peer);
      const identityStat = statByLabel(stats, "Identity");
      if (identityStat) {
        const value = identityStat.querySelector("strong");
        if (value) value.textContent = identity.label;
        identityStat.title = identity.detail;
        identityStat.classList.remove("metric-detail-stat-fit");
        identityStat.classList.add(`identity-${identity.className}`);
      }

      const threat = threatForPeer(peer);
      const points = Math.max(0, number(threat.risk_points));
      const riskStat = insightStat("Risk impact", points ? `+${points}` : "None");
      riskStat.classList.add(points ? `threat-${threat.level || "medium"}` : "threat-none");
      stats.appendChild(riskStat);
      classifyStats(stats);
      addAssessment(body, stats, peer);
    };
  }

  if (typeof renderPosture === "function") {
    const baseRenderPosture = renderPosture;
    renderPosture = function edgewatch056RenderPosture(snapshot) {
      baseRenderPosture(snapshot);
      const posture = snapshot?.posture || {};
      const insights = Array.isArray(posture.insights) ? posture.insights : [];
      const active = number(posture.active_findings);
      const visibility = insights.filter((item) => number(item?.score) <= 0).length;
      const muted = insights.filter((item) => Boolean(item?.acknowledged)).length;
      const plural = (value, one, many) => `${value} ${value === 1 ? one : many}`;
      const detail = [
        plural(active, "active finding", "active findings"),
        plural(visibility, "visibility notice", "visibility notices"),
        plural(muted, "muted item", "muted items"),
      ].join(" · ");
      const postureDetail = $("postureDetail");
      if (postureDetail) postureDetail.textContent = `${detail}.`;
      const findingSummary = $("findingSummary");
      if (findingSummary) findingSummary.textContent = `${insights.filter(item => !item.acknowledged && number(item.score) > 0).length} need action`;
    };
  }

  if (typeof securityFindingEvidence === "function") {
    const baseSecurityFindingEvidence = securityFindingEvidence;
    securityFindingEvidence = function edgewatch056SecurityFindingEvidence(insight, snapshot) {
      const rows = baseSecurityFindingEvidence(insight, snapshot);
      if (!String(insight?.fingerprint || "").startsWith("http-threat-")) {
        return rows;
      }
      const structured = [];
      const add = (label, value) => {
        if (value === undefined || value === null || value === "") return;
        structured.push([label, value]);
      };
      add("Likely intent", insight.intent);
      add("Assessment confidence", confidenceLabel(insight.confidence));
      add("Recent public sources", insight.source_count);
      const observed = insight.observed && typeof insight.observed === "object" ? insight.observed : {};
      add("Observed source", observed.ip);
      add("Observed host", observed.host);
      add("Observed method", observed.method);
      add("Observed path", observed.path);
      add("Observed HTTP status", observed.status);
      const evidence = Array.isArray(insight.evidence) ? insight.evidence : [];
      evidence.slice(0, 6).forEach((item, index) => add(`Pattern evidence ${index + 1}`, item));
      return structured.concat(rows);
    };
  }

  document.documentElement.dataset.edgewatchEnhancements = VERSION;
})();
