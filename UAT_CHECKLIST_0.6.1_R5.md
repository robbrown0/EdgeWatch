# EdgeWatch 0.6.1 R5 User Acceptance Checklist

Record pass, fail, and notes for each item after installing R5 through the normal authenticated dashboard.

## Release identity

- [ ] Health reports version 0.6.1, revision R5, build 0.6.1 R5, and cache key 0.6.1-r5.
- [ ] The dashboard build card reports EdgeWatch 0.6.1 R5.

## Refresh stability

- [ ] A manual refresh does not briefly show the old connection-card design.
- [ ] Repeated refreshes do not move the page vertically.
- [ ] Repeated refreshes do not change the map panel height.
- [ ] World Map does not switch to Edge Topology by itself.
- [ ] Edge Topology remains selected after refresh when selected manually.

## World Map

- [ ] Every route is the same thin cyan dashed style.
- [ ] Route width does not change with connection count, state, or selection.
- [ ] Endpoint dots stay small and fixed.
- [ ] Cluster dots stay fixed and do not grow during refreshes.
- [ ] Shaded GeoIP accuracy areas remain visible where accuracy data exists.
- [ ] GeoIP accuracy shading is subtle and does not hide the map.
- [ ] Selecting a connection does not enlarge its GeoIP accuracy area.
- [ ] Normal refreshes preserve the current pan and zoom.
- [ ] The explicit Fit control still works.

## Connections

- [ ] Connected-device cards retain display name, activity, service, location, state, protection, reputation, direction, IP address, and connection count.
- [ ] Selecting a map endpoint opens the same read-only connection details used by the connection cards.
- [ ] No legacy public connection cards appear.

## Streaming Activity

- [ ] Streaming Activity is directly above the map.
- [ ] Playing-content cards appear before statistics.
- [ ] Statistics appear in this order: Streams, Direct Play, Direct Stream, Transcode, Estimated Bandwidth.
- [ ] Empty and active playback states remain correct.
- [ ] Desktop, tablet, and phone layouts have no horizontal overflow.

## Authorization

- [ ] EdgeWatch.Viewer can open the Viewer dashboard and read connection details.
- [ ] EdgeWatch.Admin retains Admin access.
- [ ] An unassigned account remains denied.

## Final decision

- [ ] Accepted for production use.
- [ ] Rejected. Notes and screenshots are attached.
