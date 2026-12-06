"use strict";

const assert = require("assert");

class MockClassList {
  constructor(initial = []) {
    this.values = new Set(initial);
  }
  add(...names) {
    names.forEach((name) => this.values.add(name));
  }
  remove(...names) {
    names.forEach((name) => this.values.delete(name));
  }
  contains(name) {
    return this.values.has(name);
  }
}

function mockElement(tagName = "div") {
  return {
    tagName: String(tagName).toUpperCase(),
    className: "",
    classList: new MockClassList(["hidden"]),
    style: {},
    children: [],
    attributes: new Map(),
    appendChild(child) {
      this.children.push(child);
      return child;
    },
    addEventListener() {},
    remove() {},
    setAttribute(name, value) {
      this.attributes.set(name, String(value));
    },
  };
}

const mapContainer = mockElement("div");
const elements = new Map([["connectionMapLibre", mapContainer]]);

global.window = global;
global.location = { origin: "https://edgewatch.example.invalid" };
global.document = {
  baseURI: "https://edgewatch.example.invalid/",
  createElement: mockElement,
  getElementById(id) {
    return elements.get(id) || null;
  },
};
global.fetch = async () => ({
  ok: true,
  json: async () => ({
    ready: true,
    archive_url: "/static/maps/edgewatch.pmtiles",
  }),
});
global.requestAnimationFrame = (callback) => {
  callback();
  return 1;
};
global.ResizeObserver = undefined;

class MockSource {
  constructor(definition) {
    this.definition = definition;
    this.data = definition.data || { type: "FeatureCollection", features: [] };
    this.setDataCalls = 0;
  }
  setData(data) {
    this.data = JSON.parse(JSON.stringify(data));
    this.setDataCalls += 1;
    return undefined;
  }
  getClusterExpansionZoom(_clusterId, callback) {
    if (callback) callback(null, 8);
    return Promise.resolve(8);
  }
  getClusterLeaves(_clusterId, _limit, _offset, callback) {
    if (callback) callback(null, []);
    return Promise.resolve([]);
  }
}

class MockBounds {
  constructor() {
    this.coordinates = [];
  }
  extend(coordinate) {
    this.coordinates.push([...coordinate]);
    return this;
  }
  contains() {
    return true;
  }
}

const mapInstances = [];

class MockMap {
  constructor(options) {
    this.options = options;
    this.style = options.style;
    this.sources = new Map(
      Object.entries(options.style.sources).map(([id, definition]) => [
        id,
        new MockSource(definition),
      ])
    );
    this.layers = [...options.style.layers];
    this.handlers = [];
    this.controls = [];
    this.fitBoundsCalls = [];
    this.easeToCalls = [];
    this.resizeCalls = 0;
    this.removed = false;
    mapInstances.push(this);
  }
  addControl(control) {
    this.controls.push(control);
    control.onAdd?.(this);
  }
  once(eventName, callback) {
    if (eventName === "load") {
      queueMicrotask(callback);
    }
  }
  on(...args) {
    this.handlers.push(args);
  }
  getSource(id) {
    return this.sources.get(id);
  }
  queryRenderedFeatures() {
    return this.sources.get("edgewatch-peers")?.data?.features || [];
  }
  getBounds() {
    return new MockBounds();
  }
  getCanvas() {
    return { style: {} };
  }
  getMaxZoom() {
    return 13;
  }
  getZoom() {
    return 4;
  }
  resize() {
    this.resizeCalls += 1;
  }
  fitBounds(bounds, options) {
    this.fitBoundsCalls.push({
      coordinates: bounds.coordinates.map((coordinate) => [...coordinate]),
      options: { ...options },
    });
  }
  easeTo(options) {
    this.easeToCalls.push({ ...options });
  }
  remove() {
    this.removed = true;
  }
}

class MockProtocol {
  constructor() {
    this.tile = () => {};
  }
}

global.maplibregl = {
  Map: MockMap,
  LngLatBounds: MockBounds,
  NavigationControl: class {},
  AttributionControl: class {},
  addProtocol() {},
  removeProtocol() {},
  setWorkerUrl() {},
};
global.pmtiles = { Protocol: MockProtocol };
global.basemaps = {
  namedFlavor() {
    return {};
  },
  layers() {
    return [{ id: "base-background", type: "background", paint: {} }];
  },
};

require("../edgewatch/static/maplibre-edgewatch.js");

async function main() {
  const engine = global.EdgeWatchMapLibre;
  const payload = {
    origin: {
      ip: "192.0.2.10",
      displayName: "EdgeWatch VPS",
      longitude: -74.0,
      latitude: 40.7,
    },
    peers: [
      {
        ip: "198.51.100.10",
        connectionId: "conn_1985110010",
        displayName: "Living Room TV",
        longitude: -84.8,
        latitude: 38.2,
        active: true,
        connections: 1,
        direction: "inbound",
        category: "known",
        accuracyRadiusKm: 5,
      },
      {
        ip: "203.0.113.20",
        connectionId: "conn_203011320",
        displayName: "Remote Client",
        longitude: -118.2,
        latitude: 34.0,
        active: true,
        connections: 4,
        direction: "outbound",
        category: "review",
        accuracyRadiusKm: 25,
      },
    ],
  };

  assert.equal(await engine.render(payload, {}), true);
  assert.equal(mapInstances.length, 1, "MapLibre must have one map instance");

  const map = mapInstances[0];
  const initialSourceCount = map.sources.size;
  const initialLayerCount = map.layers.length;
  const initialHandlerCount = map.handlers.length;
  const initialFitCount = map.fitBoundsCalls.length + map.easeToCalls.length;

  assert.equal(initialFitCount, 1, "Initial data should fit exactly once");

  const routeLayer = map.layers.find((layer) => layer.id === "edgewatch-routes");
  assert(routeLayer, "The single EdgeWatch route layer is missing");
  assert.equal(routeLayer.paint["line-color"], "#22d3ee");
  assert.equal(routeLayer.paint["line-width"], 2);
  assert.deepEqual(routeLayer.paint["line-dasharray"], [6, 4]);

  const peerLayer = map.layers.find((layer) => layer.id === "edgewatch-peer-points");
  const clusterLayer = map.layers.find((layer) => layer.id === "edgewatch-clusters");
  assert.equal(peerLayer.paint["circle-radius"], 7);
  assert.equal(clusterLayer.paint["circle-radius"], 11);

  const accuracySource = map.sources.get("edgewatch-accuracy");
  const accuracyFill = map.layers.find((layer) => layer.id === "edgewatch-accuracy-fill");
  const accuracyLine = map.layers.find((layer) => layer.id === "edgewatch-accuracy-line");
  assert(accuracySource, "The original GeoIP accuracy source is missing");
  assert(accuracyFill, "The original GeoIP accuracy fill layer is missing");
  assert(accuracyLine, "The original GeoIP accuracy outline layer is missing");
  assert(accuracyFill.paint["fill-opacity"].includes(0.07));
  assert.equal(accuracyLine.paint["line-width"], 1);
  assert.deepEqual(accuracyLine.paint["line-dasharray"], [3, 3]);
  assert.equal(accuracySource.data.features.length, 2);
  assert.deepEqual(
    accuracySource.data.features.map((feature) => feature.geometry.coordinates[0].length),
    [49, 49],
    "GeoIP accuracy polygons must retain their closed 49-point rings"
  );

  for (let refresh = 2; refresh <= 20; refresh += 1) {
    const next = JSON.parse(JSON.stringify(payload));
    next.peers[0].connections = refresh;
    next.peers[1].connections = 21 - refresh;
    await engine.render(next, {});

    assert.equal(mapInstances.length, 1, `Refresh ${refresh} created another map`);
    assert.equal(map.sources.size, initialSourceCount, `Refresh ${refresh} changed source count`);
    assert.equal(map.layers.length, initialLayerCount, `Refresh ${refresh} changed layer count`);
    assert.equal(map.handlers.length, initialHandlerCount, `Refresh ${refresh} changed handler count`);
    assert.equal(
      map.fitBoundsCalls.length + map.easeToCalls.length,
      initialFitCount,
      `Refresh ${refresh} moved or refit the camera`
    );
    assert.equal(routeLayer.paint["line-width"], 2);
    assert.deepEqual(routeLayer.paint["line-dasharray"], [6, 4]);
    assert.equal(peerLayer.paint["circle-radius"], 7);
    assert.equal(accuracySource.data.features.length, 2);
    assert.deepEqual(
      accuracySource.data.features.map((feature) => feature.properties.radiusKm),
      [5, 25],
      `Refresh ${refresh} changed GeoIP accuracy radii`
    );
  }

  assert.equal(engine.select("conn_1985110010", { fit: true }), true);
  assert.equal(
    map.fitBoundsCalls.length + map.easeToCalls.length,
    initialFitCount,
    "Selecting a connection must not move the camera"
  );

  engine.fit(true);
  assert.equal(
    map.fitBoundsCalls.length + map.easeToCalls.length,
    initialFitCount + 1,
    "The explicit Fit action must remain available"
  );

  const diagnostics = engine.diagnostics();
  assert.equal(diagnostics.routeLayerId, "edgewatch-routes");
  assert.equal(diagnostics.mapContract.routeWidth, 2);
  assert.deepEqual(diagnostics.mapContract.routeDashArray, [6, 4]);

  console.log(JSON.stringify({
    refreshes: 20,
    mapInstances: mapInstances.length,
    sourceCount: initialSourceCount,
    layerCount: initialLayerCount,
    handlerCount: initialHandlerCount,
    automaticCameraFits: initialFitCount,
    explicitFitVerified: true,
    accuracyFeatures: accuracySource.data.features.length,
    accuracyPolygonPoints: accuracySource.data.features[0].geometry.coordinates[0].length,
  }));
}

main().catch((error) => {
  console.error(error.stack || error);
  process.exitCode = 1;
});
