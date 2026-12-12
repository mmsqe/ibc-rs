use tracing::warn;

use tendermint::Version;

use crate::chain::version::ConsensusVersion;
use crate::config::compat_mode::CompatMode;
use crate::error::Error;

pub fn compat_mode_from_node_version(
    configured_version: &Option<CompatMode>,
    version: Version,
) -> Result<CompatMode, Error> {
    let raw_version = String::from(version.clone());
    let queried_version = CompatMode::from_version(version).or_else(|e| {
        // tendermint-rpc rejects CometBFT versions after v0.38
        semver::Version::parse(raw_version.trim_start_matches('v'))
            .ok()
            .and_then(compat_mode_from_semver)
            .ok_or(e)
    });

    // This will prioritize the use of the CompatMode specified in Hermes configuration file
    match (configured_version, queried_version) {
        (Some(configured), Ok(queried)) if configured != &queried => {
            warn!(
                "potential `compat_mode` misconfiguration! Configured version '{configured}' does not match chain version '{queried}'. \
                Hermes will use the configured `compat_mode` version '{configured}'. \
                If this configuration is done on purpose this message can be ignored.",
            );

            Ok(*configured)
        }
        (Some(configured), _) => Ok(*configured),
        (_, Ok(queried)) => Ok(queried),
        (_, Err(e)) => Err(Error::invalid_compat_mode(e)),
    }
}

pub fn compat_mode_from_version_specs(
    configured_mode: &Option<CompatMode>,
    version: Option<ConsensusVersion>,
) -> Result<CompatMode, Error> {
    let queried_mode = match version {
        Some(ConsensusVersion::Tendermint(v) | ConsensusVersion::Comet(v)) => {
            compat_mode_from_semver(v)
        }
        None => None,
    };

    match (configured_mode, queried_mode) {
        (Some(configured), Some(queried)) if configured == &queried => Ok(queried),
        (Some(configured), Some(queried)) => {
            warn!(
                "potential `compat_mode` misconfiguration! Configured version: {configured}, chain version: {queried}. \
                Hermes will use the configured `compat_mode` version `{configured}`. \
                If this configuration is done on purpose this message can be ignored."
            );

            Ok(*configured)
        }
        (Some(configured), None) => {
            warn!(
                "Hermes could not infer the compatibility mode for this chain, \
                and will use the configured `compat_mode` version `{configured}`."
            );

            Ok(*configured)
        }
        (None, Some(queried)) => Ok(queried),
        (None, None) => {
            warn!(
                "Hermes could not infer the compatibility mode for this chain, and no `compat_mode` was configured, \
                and will use the default compatibility mode `0.37`. \
                Please consider configuring the `compat_mode` in the Hermes configuration file."
            );

            Ok(CompatMode::V0_37)
        }
    }
}

fn compat_mode_from_semver(v: semver::Version) -> Option<CompatMode> {
    match (v.major, v.minor) {
        (0, 34) => Some(CompatMode::V0_34),
        (0, 37) => Some(CompatMode::V0_37),
        // v0.38 is the latest dialect tendermint-rpc has; CometBFT v0.39 and
        // v0.40 are read with it too
        (0, 38..=40) => Some(CompatMode::V0_38),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn comet(v: &str) -> Option<ConsensusVersion> {
        Some(ConsensusVersion::Comet(semver::Version::parse(v).unwrap()))
    }

    // tendermint::Version can only be built by deserializing
    fn node(v: &str) -> Version {
        serde_json::from_value(serde_json::Value::String(v.to_string())).unwrap()
    }

    #[test]
    fn infers_v0_38_dialect_for_later_cometbft() {
        for v in ["0.38.26", "0.39.4", "0.40.1"] {
            assert_eq!(
                compat_mode_from_version_specs(&None, comet(v)).unwrap(),
                CompatMode::V0_38,
                "version specs {v}"
            );
            assert_eq!(
                compat_mode_from_node_version(&None, node(v)).unwrap(),
                CompatMode::V0_38,
                "node version {v}"
            );
        }
        assert_eq!(
            compat_mode_from_version_specs(&None, comet("0.37.15")).unwrap(),
            CompatMode::V0_37
        );
    }

    #[test]
    fn unknown_cometbft_version_still_needs_compat_mode() {
        assert_eq!(
            compat_mode_from_version_specs(&None, comet("0.41.0")).unwrap(),
            CompatMode::V0_37
        );
        assert!(compat_mode_from_node_version(&None, node("0.41.0")).is_err());
        assert_eq!(
            compat_mode_from_node_version(&Some(CompatMode::V0_38), node("0.41.0")).unwrap(),
            CompatMode::V0_38
        );
    }
}
