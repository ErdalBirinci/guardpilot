//! GuardPilot Fleet server library: self-hosted management API, enrollment, mTLS agent listener,
//! policy distribution, central events/correlation, approved remote actions and audit chain.
pub mod api;
pub mod db;
pub mod serve;
pub mod tls;

pub use api::{admin_router, agent_router, AppState};
