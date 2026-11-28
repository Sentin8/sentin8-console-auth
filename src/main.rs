// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-License-Identifier: Apache-2.0

//! Process entry point.
//!
//! Loads the operator environment, initialises tracing, and serves the
//! front. The front is loopback-only by construction and has no hostname -
//! it is never routed through the ingress (DESIGN §1).

use anyhow::Result;
use sentin8_console_auth::Config;

#[tokio::main]
async fn main() -> Result<()> {
    // Install the platform PQ crypto provider before any TLS traffic: the
    // FAPI client's HTTP stack needs a rustls provider, and the platform's
    // assembly is the one that also verifies PQ signatures (DESIGN §5).
    sentin8::tls::crypto::install_platform_provider();

    // The tree-root `.env` is the single source of the operator's settings;
    // dotenvy walks up to it from the process working directory.
    let _ = dotenvy::dotenv();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .json()
        .init();

    let cfg = Config::from_env()?;
    sentin8_console_auth::serve(cfg).await
}
