# EdgeWatch 0.6.1 R1 dashboard architecture

The existing snapshot remains the source for live observations. `ViewerRepository` combines that snapshot with bounded read-only queries against `protection.db` and `reputation.db`. Dashboard requests never call an external reputation provider.

One coordinated Viewer summary request returns connection summaries, display-state metadata, Edge Protection, and bounded Recent Protection Activity. Frontend refresh follows the existing snapshot lifecycle rather than creating another polling timer, and it suspends while the document is hidden.

The card list and map are two views of the same normalized connection array. One `selectedConnectionId` owns selection. Cards, markers, and routes emit the same identifier and consume the same normalized display state.

Remote points remain clustered. Routes are generated for visible or selected clients, the selected route is fully emphasized, unrelated routes are dimmed, and recently ended routes are faded. A reusable read-only drawer renders connection, protection, activity, or cluster details without mutating controls.
