// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-License-Identifier: Apache-2.0

//! Generate the DPoP private key for the console front.
//!
//! Emits the PKCS#8 PEM on stdout so the seed script can redirect it into
//! `{state_dir}/console-auth/dpop.pem`. Kept as a tiny separate bin rather than a
//! mode of the main binary: the key is generated once at seed time and never
//! by the serving process (DESIGN §3).

use anyhow::Result;

fn main() -> Result<()> {
    let pem = sentin8::auth::fapi::generate_dpop_key_pem()
        .map_err(|e| anyhow::anyhow!("DPoP key generation failed: {e}"))?;
    print!("{pem}");
    Ok(())
}
