# straumr-ws

WebSocket client and server handshakes, framing, and a sans-IO connection
engine. The blocking driver works with an existing stream. Enable `tokio`
for the async driver or `dial` to open a connection from a WebSocket URL.
Trust-source features select roots for dialing when `dial` is enabled.
