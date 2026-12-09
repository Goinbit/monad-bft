//! The devnet epoch-length override must keep parsing as `MonadChainConfig`.
//!
//! `deploy/config/devnet/chain-config.override.toml` is what makes an epoch
//! boundary reachable in a test at all (M-06): mainnet/testnet run 50,000-block
//! epochs, the devnet override runs 64. `monad-node` reads that file with
//! `--devnet-chain-config-override`, and `MonadChainConfig` uses
//! `deny_unknown_fields` *without* `default` — so a renamed or added field is a
//! startup error, and a dropped field is a "missing field" error.
//!
//! None of that would show up in a compile, and the first place anyone notices
//! is a 30-minute devnet run that never boots. This test parses the real file
//! with the real type, so `cargo test` catches the drift instead.
//!
//! It is skipped (loudly) when the file is absent, which happens when this
//! crate is built from a bare monad-bft checkout without the Meritium deploy/
//! tree next to it.

use monad_chain_config::{MonadChainConfig, MERITIUM_DEVNET_CHAIN_ID};

#[test]
fn devnet_override_file_parses_and_applies() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../deploy/config/devnet/chain-config.override.toml"
    );
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("SKIP: cannot read {path} ({err}); standalone monad-bft checkout?");
            return;
        }
    };

    let cfg: MonadChainConfig = toml::from_str(&text)
        .expect("deploy/config/devnet/chain-config.override.toml no longer matches MonadChainConfig");

    assert_eq!(
        cfg.chain_id, MERITIUM_DEVNET_CHAIN_ID,
        "the override's chain_id must be the devnet's own id, or monad-node refuses the file"
    );
    assert!(
        cfg.epoch_length.0 > 0 && cfg.epoch_length.0 <= 1_000,
        "epoch_length {} is too large for a test to reach a boundary",
        cfg.epoch_length.0
    );
    assert!(
        cfg.epoch_start_delay.0 > 0,
        "epoch_start_delay must be positive: the round clock may not enter the new \
         epoch before its validator set has been read and installed"
    );

    // The parser the node runs must reach the override branch for this id.
    let applied = MonadChainConfig::new(MERITIUM_DEVNET_CHAIN_ID, Some(cfg))
        .expect("MonadChainConfig::new must accept an override whose chain_id matches");
    assert_eq!(applied.chain_id, MERITIUM_DEVNET_CHAIN_ID);
    assert_eq!(applied.epoch_length, cfg.epoch_length);
    assert_eq!(applied.epoch_start_delay, cfg.epoch_start_delay);
}

#[test]
fn devnet_override_is_refused_for_other_chain_ids() {
    // The file must not be usable to shorten a real network's epochs. The
    // parser only consults it for devnet ids, but the chain_id *inside* the
    // file is also checked, so a mislabelled copy fails on the devnet too.
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../deploy/config/devnet/chain-config.override.toml"
    );
    let Ok(text) = std::fs::read_to_string(path) else {
        eprintln!("SKIP: {path} not present");
        return;
    };
    let mut cfg: MonadChainConfig = toml::from_str(&text).expect("override must parse");
    cfg.chain_id = 20260401;

    let err = MonadChainConfig::new(MERITIUM_DEVNET_CHAIN_ID, Some(cfg))
        .expect_err("an override labelled with the testnet id must be rejected");
    assert!(
        format!("{err:?}").contains("WrongOverrideChainId"),
        "unexpected error kind: {err:?}"
    );
}
