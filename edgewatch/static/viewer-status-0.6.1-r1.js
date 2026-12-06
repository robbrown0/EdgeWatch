"use strict";

(function attachEdgeWatchViewerStatus(global) {
  const TOKENS = Object.freeze({
    blocked: Object.freeze({ key: "blocked", label: "Actively blocked", color: "#dc2626", priority: 800 }),
    malicious: Object.freeze({ key: "malicious", label: "Malicious reputation", color: "#ef4444", priority: 700 }),
    suspicious: Object.freeze({ key: "suspicious", label: "Suspicious", color: "#f97316", priority: 600 }),
    review: Object.freeze({ key: "review", label: "Review recommended", color: "#f59e0b", priority: 500 }),
    administration: Object.freeze({ key: "administration", label: "Administration", color: "#38bdf8", priority: 400 }),
    known: Object.freeze({ key: "known", label: "Known client context", color: "#34d399", priority: 300 }),
    unknown: Object.freeze({ key: "unknown", label: "Unrecognized client context", color: "#94a3b8", priority: 200 }),
    recently_ended: Object.freeze({ key: "recently_ended", label: "Recently ended", color: "#64748b", priority: 100 }),
  });

  const DIRECTIONS = Object.freeze({
    inbound: Object.freeze({ key: "inbound", label: "Inbound", linePattern: "dashed", dashArray: [6, 4] }),
    outbound: Object.freeze({ key: "outbound", label: "Outbound", linePattern: "dotted", dashArray: [1, 4] }),
    mixed: Object.freeze({ key: "mixed", label: "Mixed", linePattern: "dash-dot", dashArray: [7, 3, 1, 3] }),
    recently_ended: Object.freeze({ key: "recently_ended", label: "Recently ended", linePattern: "faded", dashArray: [4, 5] }),
  });

  function token(key) {
    return TOKENS[key] || TOKENS.unknown;
  }

  function direction(key) {
    return DIRECTIONS[key] || DIRECTIONS.mixed;
  }

  function normalize(connection) {
    const value = connection && typeof connection === "object" ? connection : {};
    const display = value.display_state && typeof value.display_state === "object"
      ? value.display_state
      : {};
    const selectedToken = token(String(display.key || "unknown"));
    const directionToken = direction(String(value.connection_direction || value.direction?.key || "mixed"));
    return Object.freeze({
      ...value,
      display_state: Object.freeze({ ...selectedToken, ...display, color: selectedToken.color }),
      direction: Object.freeze({ ...directionToken, ...(value.direction || {}) }),
    });
  }

  function colorExpression(property = "category") {
    const expression = ["match", ["get", property]];
    Object.values(TOKENS).forEach((item) => expression.push(item.key, item.color));
    expression.push(TOKENS.unknown.color);
    return expression;
  }

  global.EdgeWatchViewerStatus = Object.freeze({
    tokens: TOKENS,
    directions: DIRECTIONS,
    token,
    direction,
    normalize,
    colorExpression,
    priority: Object.freeze([
      "blocked",
      "malicious",
      "suspicious",
      "review",
      "administration",
      "known",
      "unknown",
      "recently_ended",
    ]),
  });
})(window);
