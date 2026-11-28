// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-License-Identifier: Apache-2.0

//! Sentin8:Console:Auth - a loopback forward-authentication front for the
//! pgAdmin console.
//!
//! The component performs a full OpenID Connect authorization-code round
//! trip against Sentin8:Auth using the platform's own FAPI relying-party
//! client, then hands pgAdmin the resulting identity through the webserver
//! authentication source pgAdmin ships for exactly this shape. pgAdmin
//! therefore holds no OIDC client: the whole FAPI handshake lives here.
//!
//! # Quick start
//!
//! ```no_run
//! # async fn run() -> anyhow::Result<()> {
//! let cfg = sentin8_console_auth::Config::from_env()?;
//! sentin8_console_auth::serve(cfg).await
//! # }
//! ```
//!
//! Design: `sentin8-console-auth/DESIGN.md`.

pub mod config;
pub mod flow;
pub mod identity;
pub mod server;
pub mod session;

pub use config::Config;
pub use server::serve;
