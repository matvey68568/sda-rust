//! Rust port of the SteamAuth library (geel9/SteamAuth) plus the pieces of
//! Steam Desktop Authenticator that talk to Steam.
//!
//! Module layout mirrors the original C# code:
//!
//! | C# (SteamAuth)          | Rust module          |
//! |-------------------------|----------------------|
//! | `FileEncryptor.cs`      | [`crypto`]           |
//! | `SteamGuardAccount.cs`  | [`guard`], [`confirmations`] |
//! | `TimeAligner.cs`        | [`time`]             |
//! | `SessionData.cs`        | [`session`]          |
//! | `AuthenticatorLinker.cs`| [`linker`]           |
//! | `Confirmation.cs`       | [`confirmations`]    |
//! | `SteamWeb.cs`           | [`web`]              |
//!
//! Plus two modules that replace external dependencies of the original app:
//!
//! * [`manifest`] – port of `Manifest.cs` (maFiles directory + manifest.json).
//! * [`auth`] – replaces the SteamKit2 `CredentialsAuthSession` used by
//!   `LoginForm.cs`, speaking the `IAuthenticationService` protocol directly
//!   over HTTPS (protobuf request bodies, JSON/protobuf responses).

pub mod auth;
pub mod confirmations;
pub mod crypto;
pub mod error;
pub mod guard;
pub mod linker;
pub mod manifest;
pub mod proto;
pub mod session;
pub mod time;
pub mod util;
pub mod web;

pub use confirmations::{Confirmation, ConfirmationType};
pub use error::{eresult_name, Error, Result};
pub use guard::SteamGuardAccount;
pub use linker::{
    AuthenticatorLinker, FinalizeResult, LinkResult, PhoneLinkResult,
};
pub use manifest::{Manifest, ManifestEntry, ManifestError};
pub use session::SessionData;
