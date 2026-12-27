//! Mode-neutral capability resolution over `munio-support-profiles`.

use munio_support_profiles::register::{
    IntegrationContext, OperatingMode, SupportProfileId, TargetDescriptor, TargetError,
};
use munio_support_profiles::resolver::{
    ResolutionOutcome, resolve_capability_for_target_with_profile, resolve_capability_with_profile,
};

/// Resolve a `(capability_id, mode, profile_id)` triple with integration context.
///
/// # Errors
///
/// Returns [`TargetError`] when the capability or support profile is unknown or when a required
/// integration prerequisite is missing.
pub fn resolve_capability(
    capability_id: &str,
    mode: OperatingMode,
    profile_id: &str,
    integration: IntegrationContext,
) -> Result<(SupportProfileId, ResolutionOutcome), TargetError> {
    resolve_capability_with_profile(capability_id, mode, profile_id, integration)
}

/// Resolve a capability for a concrete target descriptor and operating mode.
///
/// # Errors
///
/// Returns [`TargetError`] when the target platform cannot be mapped to a supported profile, the
/// capability is unknown, or a required integration prerequisite is missing.
pub fn resolve_capability_for_target(
    capability_id: &str,
    mode: OperatingMode,
    target: &TargetDescriptor,
    integration: IntegrationContext,
) -> Result<(SupportProfileId, ResolutionOutcome), TargetError> {
    resolve_capability_for_target_with_profile(capability_id, mode, target, integration)
}

#[cfg(test)]
mod tests {
    use munio_support_profiles::register::MdmPrerequisiteState;

    use super::*;

    #[test]
    fn capability_resolution_delegates_to_support_profiles() -> Result<(), TargetError> {
        let (profile, outcome) = resolve_capability(
            "MOD-011",
            OperatingMode::SelfMode,
            "SP-LNX-PKG-X64",
            IntegrationContext {
                mdm: MdmPrerequisiteState::Unknown,
            },
        )?;
        assert_eq!(profile, SupportProfileId::SpLnxPkgX64);
        assert!(matches!(outcome, ResolutionOutcome::Supported));

        assert!(
            resolve_capability(
                "MOD-011",
                OperatingMode::SelfMode,
                "SP-UNKNOWN",
                IntegrationContext {
                    mdm: MdmPrerequisiteState::Unknown,
                },
            )
            .is_err()
        );

        let target = TargetDescriptor {
            os_family: "linux".to_owned(),
            release: "debian-12".to_owned(),
            edition: "pkg".to_owned(),
            arch: "x86_64".to_owned(),
        };
        let (target_profile, target_outcome) = resolve_capability_for_target(
            "MOD-011",
            OperatingMode::SelfMode,
            &target,
            IntegrationContext {
                mdm: MdmPrerequisiteState::Unknown,
            },
        )?;
        assert_eq!(target_profile, SupportProfileId::SpLnxPkgX64);
        assert!(matches!(target_outcome, ResolutionOutcome::Supported));

        let unknown_target = TargetDescriptor {
            os_family: "plan9".to_owned(),
            release: "4".to_owned(),
            edition: "base".to_owned(),
            arch: "mips".to_owned(),
        };
        assert!(
            resolve_capability_for_target(
                "MOD-011",
                OperatingMode::SelfMode,
                &unknown_target,
                IntegrationContext {
                    mdm: MdmPrerequisiteState::Unknown,
                },
            )
            .is_err()
        );
        Ok(())
    }
}
