# Diagnostics

## DIAG-026 - Package boundary for the event model

The default diagnostics build now excludes the observer, logger, thread launcher
and process supervisor. Event declarations, component payloads, classification
and delivery live in separate modules. The remaining owner decision is whether
to publish a second crate for the model so it stays independent even when Cargo
unifies runtime features elsewhere in the dependency graph. That changes the
set of public packages and their release order.
