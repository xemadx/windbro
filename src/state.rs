//! Connection state machine. `Connected` is only reachable after the proxy
//! path has been verified, never merely because the engine process started.

use serde::{Deserialize, Serialize};

/// Tunnel connection state shown in the UI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectionState {
    /// No tunnel.
    Disconnected,
    /// Helper is starting the engine.
    Connecting,
    /// Engine is up and the proxy path answered a real probe.
    Connected {
        /// Public IP seen through the proxy, when known.
        public_ip: Option<String>,
    },
    /// Engine died and the helper is restarting it; traffic is blocked or
    /// unprotected depending on the kill-switch setting.
    Reconnecting,
    /// Connection failed or was lost.
    Failed {
        /// User-facing reason (already redacted).
        message: String,
    },
}

/// Events that drive the state machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnectionEvent {
    /// User asked to connect.
    ConnectRequested,
    /// Proxy probe succeeded.
    ProbeSucceeded {
        /// Public IP seen through the proxy.
        public_ip: Option<String>,
    },
    /// Engine process exited unexpectedly.
    EngineDied,
    /// Watchdog declared the connection lost (repeated probe failures
    /// through the pinned host) while the engine was still running.
    ConnectionLost,
    /// User asked to disconnect.
    DisconnectRequested,
    /// Something failed.
    Failed(String),
}

impl ConnectionState {
    /// Applies an event and returns the next state. Invalid transitions are
    /// ignored (the current state is kept) so stray events cannot fake a
    /// `Connected` status.
    #[must_use]
    pub fn transition(self, event: ConnectionEvent) -> Self {
        match (self, event) {
            (Self::Disconnected | Self::Failed { .. }, ConnectionEvent::ConnectRequested) => {
                Self::Connecting
            }
            (
                Self::Connecting | Self::Reconnecting,
                ConnectionEvent::ProbeSucceeded { public_ip },
            ) => Self::Connected { public_ip },
            // Watchdog probe while connected: same state, refreshed
            // public IP (server-side rotation). A probe that could not
            // report an IP keeps the previously displayed one.
            (Self::Connected { public_ip: old }, ConnectionEvent::ProbeSucceeded { public_ip }) => {
                Self::Connected {
                    public_ip: public_ip.or(old),
                }
            }
            (
                Self::Connected { .. },
                ConnectionEvent::EngineDied | ConnectionEvent::ConnectionLost,
            ) => Self::Reconnecting,
            (_, ConnectionEvent::DisconnectRequested) => Self::Disconnected,
            (Self::Connecting | Self::Reconnecting, ConnectionEvent::Failed(message)) => {
                Self::Failed { message }
            }
            (state, _) => state,
        }
    }

    /// Whether the tunnel is believed to be carrying traffic.
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        matches!(self, Self::Connected { .. })
    }

    /// Whether a connect/disconnect action is in flight.
    #[must_use]
    pub const fn is_busy(&self) -> bool {
        matches!(self, Self::Connecting | Self::Reconnecting)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connected_requires_a_successful_probe() {
        let s = ConnectionState::Disconnected
            .transition(ConnectionEvent::ProbeSucceeded { public_ip: None });
        assert_eq!(s, ConnectionState::Disconnected);

        let s = ConnectionState::Disconnected
            .transition(ConnectionEvent::ConnectRequested)
            .transition(ConnectionEvent::ProbeSucceeded {
                public_ip: Some("203.0.113.7".into()),
            });
        assert!(s.is_connected());
    }

    #[test]
    fn engine_death_reconnects_and_disconnect_always_wins() {
        let s =
            ConnectionState::Connected { public_ip: None }.transition(ConnectionEvent::EngineDied);
        assert_eq!(s, ConnectionState::Reconnecting);
        let s = s.transition(ConnectionEvent::DisconnectRequested);
        assert_eq!(s, ConnectionState::Disconnected);
    }

    #[test]
    fn watchdog_ip_update_and_connection_lost() {
        // IP rotation seen by the watchdog updates the display in place.
        let s = ConnectionState::Connected {
            public_ip: Some("203.0.113.7".into()),
        }
        .transition(ConnectionEvent::ProbeSucceeded {
            public_ip: Some("203.0.113.9".into()),
        });
        assert_eq!(
            s,
            ConnectionState::Connected {
                public_ip: Some("203.0.113.9".into())
            }
        );
        // A probe without an IP never blanks the displayed one.
        let s = s.transition(ConnectionEvent::ProbeSucceeded { public_ip: None });
        assert_eq!(
            s,
            ConnectionState::Connected {
                public_ip: Some("203.0.113.9".into())
            }
        );
        // Repeated probe failures: no more fake Connected.
        let s = s.transition(ConnectionEvent::ConnectionLost);
        assert_eq!(s, ConnectionState::Reconnecting);
        // Manual disconnect during reconnect always wins.
        let s = s.transition(ConnectionEvent::DisconnectRequested);
        assert_eq!(s, ConnectionState::Disconnected);
        // A stray probe success after manual disconnect cannot fake it.
        let s = s.transition(ConnectionEvent::ProbeSucceeded {
            public_ip: Some("203.0.113.9".into()),
        });
        assert_eq!(s, ConnectionState::Disconnected);
    }

    #[test]
    fn failure_only_from_busy_states() {
        let s = ConnectionState::Connecting.transition(ConnectionEvent::Failed("boom".into()));
        assert_eq!(
            s,
            ConnectionState::Failed {
                message: "boom".into()
            }
        );
        let s = ConnectionState::Connected { public_ip: None }
            .transition(ConnectionEvent::Failed("boom".into()));
        assert!(s.is_connected());
    }
}
