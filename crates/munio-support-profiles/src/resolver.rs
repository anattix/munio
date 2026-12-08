//! Total deterministic capability resolver across `(capability, mode, support_profile)`
//! (see `docs/decisions/0008-support-profiles.md`).

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};

use munio_contracts::mcj1::JsonValue;

use crate::register::{
    IntegrationContext, MdmPrerequisiteState, OperatingMode, OsCell, SupportProfileId,
    TargetDescriptor, TargetError, discover_profile,
};
use crate::table::{CapabilityEntry, CellState, find_capability};

/// Deterministic resolution outcome for a `(capability, mode, support_profile)` triple.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResolutionOutcome {
    /// Fully supported within the named support profile.
    Supported,
    /// Partially supported, qualified by a registered limit ID.
    Partial {
        /// Stable limit identifier explaining the partial boundary.
        limit_id: &'static str,
    },
    /// Explicitly not supported for this `(capability, mode, support_profile)` triple.
    NotSupported {
        /// Optional registered limit identifier explaining why support is absent.
        limit_id: Option<&'static str>,
    },
}

impl ResolutionOutcome {
    /// Wire status label (`supported`, `partial`, `not-supported`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Supported => "supported",
            Self::Partial { .. } => "partial",
            Self::NotSupported { .. } => "not-supported",
        }
    }

    /// Render the resolution outcome as a canonical MCJ-1 JSON object.
    #[must_use]
    pub fn to_json(self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert(
            String::from("outcome"),
            JsonValue::String(self.as_str().to_string()),
        );
        match self {
            Self::Supported => {}
            Self::Partial { limit_id } => {
                obj.insert(
                    String::from("limit_id"),
                    JsonValue::String(limit_id.to_string()),
                );
            }
            Self::NotSupported { limit_id } => {
                if let Some(id) = limit_id {
                    obj.insert(String::from("limit_id"), JsonValue::String(id.to_string()));
                }
            }
        }
        JsonValue::Object(obj)
    }
}

/// Evaluate a known `(capability, mode, support_profile)` triple with runtime integration context.
///
/// Precedence rules are documented in `docs/decisions/0008-support-profiles.md`.
///
/// # Errors
///
/// Returns [`TargetError::MissingIntegrationPrerequisite`] when a capability requires external
/// MDM integration (`INT-007`) in `self` mode on any applicable self-hostable profile (after
/// mode, OS-cell, and host-role exclusions) and `ctx.mdm` is not
/// [`MdmPrerequisiteState::Available`].
pub fn resolve_triple(
    capability: &CapabilityEntry,
    mode: OperatingMode,
    profile: SupportProfileId,
    ctx: IntegrationContext,
) -> Result<ResolutionOutcome, TargetError> {
    let info = profile.info();
    let (mode_cell, mode_limit) = match mode {
        OperatingMode::Server => (capability.server, capability.server_limit),
        OperatingMode::Remote => (capability.remote, capability.remote_limit),
        OperatingMode::SelfMode => (capability.self_mode, capability.self_limit),
    };

    // 1. Mode-level hard exclusions first.
    match mode_cell {
        CellState::NotSupported | CellState::NotApplicable => {
            return Ok(ResolutionOutcome::NotSupported {
                limit_id: mode_limit,
            });
        }
        CellState::Full | CellState::Partial | CellState::Inherited => {}
    }

    // 2. OS-cell check for the named support profile.
    // A capability is OS-independent only when EVERY OS column is `NotApplicable`.
    // Otherwise an OS-specific `NotApplicable` cell means this profile's OS column is excluded.
    let os_independent = capability
        .os_cells
        .iter()
        .all(|c| *c == CellState::NotApplicable);
    let os_cell = capability.os_cells[info.os_cell as usize];
    if os_cell == CellState::NotSupported {
        return Ok(ResolutionOutcome::NotSupported { limit_id: None });
    }
    if !os_independent && os_cell == CellState::NotApplicable {
        return Ok(ResolutionOutcome::NotSupported {
            limit_id: Some("LIM-OS-NOT-APPLICABLE"),
        });
    }

    // 3. Profile host-role exclusions apply regardless of whether a capability is OS-scoped.
    if mode == OperatingMode::SelfMode && !info.supports_self_host {
        return Ok(ResolutionOutcome::NotSupported {
            limit_id: info.profile_limit_id.or(Some("LIM-SP-NO-SELF-HOST")),
        });
    }
    if mode == OperatingMode::Remote && !info.supports_remote_target {
        return Ok(ResolutionOutcome::NotSupported {
            limit_id: info.profile_limit_id.or(Some("LIM-SP-NO-REMOTE-TARGET")),
        });
    }

    // 4. External MDM (`INT-007`) prerequisite check in `self` mode for every applicable profile.
    if capability.requires_mdm && mode == OperatingMode::SelfMode {
        match ctx.mdm {
            MdmPrerequisiteState::Available => {}
            MdmPrerequisiteState::Unknown => {
                return Err(TargetError::MissingIntegrationPrerequisite {
                    integration: "INT-007",
                    code: "mdm-prerequisite-unknown",
                });
            }
            MdmPrerequisiteState::ConnectorUnreachableOrOffline => {
                return Err(TargetError::MissingIntegrationPrerequisite {
                    integration: "INT-007",
                    code: "mdm-channel-unreachable",
                });
            }
            MdmPrerequisiteState::TargetUnenrolled => {
                return Err(TargetError::MissingIntegrationPrerequisite {
                    integration: "INT-007",
                    code: "mdm-enrolment-missing",
                });
            }
            MdmPrerequisiteState::PushCertificateExpired => {
                return Err(TargetError::MissingIntegrationPrerequisite {
                    integration: "INT-007",
                    code: "mdm-push-certificate-expired",
                });
            }
        }
    }

    // 5. Inherited or partial mode cells carry their registered mode limit ID.
    if matches!(mode_cell, CellState::Inherited | CellState::Partial) {
        return Ok(ResolutionOutcome::Partial {
            limit_id: mode_limit.unwrap_or("LIM-MODE-PARTIAL"),
        });
    }

    // 6. Profile-wide limit (e.g. SP-MAC-X64 unclaimed runtime support or agent-only profile),
    //    applied regardless of whether a capability is OS-scoped.
    if let Some(profile_limit) = info.profile_limit_id {
        return Ok(ResolutionOutcome::Partial {
            limit_id: profile_limit,
        });
    }

    // 7. OS-cell partial qualification.
    if os_cell == CellState::Partial {
        return Ok(ResolutionOutcome::Partial {
            limit_id: os_partial_limit(info.os_cell),
        });
    }

    Ok(ResolutionOutcome::Supported)
}

const fn os_partial_limit(cell: OsCell) -> &'static str {
    match cell {
        OsCell::WCl => "LIM-OS-WIN-CL-PARTIAL",
        OsCell::WSv => "LIM-OS-WIN-SV-PARTIAL",
        OsCell::WSc => "LIM-OS-WIN-SC-NO-UI",
        OsCell::Vdi => "LIM-OS-VDI-GOLDEN-IMAGE",
        OsCell::LPkg => "LIM-OS-LNX-PKG-PARTIAL",
        OsCell::LImg => "LIM-OS-LNX-IMG-STAGING",
        OsCell::Mac => "LIM-OS-MAC-MDM-PARTIAL",
        OsCell::K8s => "LIM-OS-K8S-API-ONLY",
        OsCell::Pre => "LIM-OS-PRE-UEFI-PARTIAL",
    }
}

/// Resolve a `(capability_id, mode, profile_id)` triple by wire identifiers, returning both the
/// validated canonical [`SupportProfileId`] and the [`ResolutionOutcome`].
///
/// # Errors
///
/// Returns [`TargetError::UnknownCapability`] if `capability_id` is not registered,
/// [`TargetError::UnknownProfile`] if `profile_id` is not a recognized support profile, or
/// [`TargetError::MissingIntegrationPrerequisite`] if a required integration prerequisite fails.
pub fn resolve_capability_with_profile(
    capability_id: &str,
    mode: OperatingMode,
    profile_id: &str,
    ctx: IntegrationContext,
) -> Result<(SupportProfileId, ResolutionOutcome), TargetError> {
    let Some(cap) = find_capability(capability_id) else {
        return Err(TargetError::UnknownCapability {
            capability: capability_id.to_string(),
        });
    };
    let Some(profile) = SupportProfileId::parse(profile_id) else {
        return Err(TargetError::UnknownProfile {
            profile: profile_id.to_string(),
        });
    };
    let outcome = resolve_triple(cap, mode, profile, ctx)?;
    Ok((profile, outcome))
}

/// Resolve a `(capability_id, mode, profile_id)` triple by wire identifiers.
///
/// # Errors
///
/// Returns [`TargetError::UnknownCapability`] if `capability_id` is not registered,
/// [`TargetError::UnknownProfile`] if `profile_id` is not a recognized support profile, or
/// [`TargetError::MissingIntegrationPrerequisite`] if a required integration prerequisite fails.
pub fn resolve_capability(
    capability_id: &str,
    mode: OperatingMode,
    profile_id: &str,
    ctx: IntegrationContext,
) -> Result<ResolutionOutcome, TargetError> {
    resolve_capability_with_profile(capability_id, mode, profile_id, ctx)
        .map(|(_, outcome)| outcome)
}

/// Discover the support profile for a raw [`TargetDescriptor`] and resolve `capability_id`,
/// returning both the discovered canonical [`SupportProfileId`] and the [`ResolutionOutcome`].
///
/// # Errors
///
/// Returns typed [`TargetError`] for unknown capability, unknown OS family/release/edition/architecture,
/// or missing integration prerequisite.
pub fn resolve_capability_for_target_with_profile(
    capability_id: &str,
    mode: OperatingMode,
    target: &TargetDescriptor,
    ctx: IntegrationContext,
) -> Result<(SupportProfileId, ResolutionOutcome), TargetError> {
    let Some(cap) = find_capability(capability_id) else {
        return Err(TargetError::UnknownCapability {
            capability: capability_id.to_string(),
        });
    };
    let profile = discover_profile(target)?;
    let outcome = resolve_triple(cap, mode, profile, ctx)?;
    Ok((profile, outcome))
}

/// Discover the support profile for a raw [`TargetDescriptor`] and resolve `capability_id`.
///
/// # Errors
///
/// Returns typed [`TargetError`] for unknown capability, unknown OS family/release/edition/architecture,
/// or missing integration prerequisite.
pub fn resolve_capability_for_target(
    capability_id: &str,
    mode: OperatingMode,
    target: &TargetDescriptor,
    ctx: IntegrationContext,
) -> Result<ResolutionOutcome, TargetError> {
    resolve_capability_for_target_with_profile(capability_id, mode, target, ctx)
        .map(|(_, outcome)| outcome)
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;
    use crate::table::CAPABILITIES;

    #[test]
    fn totality_over_all_capability_mode_profile_triples() -> Result<(), TargetError> {
        assert_eq!(CAPABILITIES.len(), 257);
        assert_eq!(OperatingMode::ALL.len(), 3);
        assert_eq!(SupportProfileId::ALL.len(), 13);

        let ctx = IntegrationContext {
            mdm: MdmPrerequisiteState::Available,
        };
        let mut supported = 0usize;
        let mut partial = 0usize;
        let mut not_supported = 0usize;

        for cap in CAPABILITIES {
            let os_independent = cap.os_cells.iter().all(|c| *c == CellState::NotApplicable);
            for mode in OperatingMode::ALL {
                for profile in SupportProfileId::ALL {
                    let info = profile.info();
                    let os_cell = cap.os_cells[info.os_cell as usize];
                    let outcome = resolve_triple(cap, mode, profile, ctx)?;
                    if !os_independent && os_cell == CellState::NotApplicable {
                        assert!(
                            matches!(outcome, ResolutionOutcome::NotSupported { .. }),
                            "OS-scoped capability {} with NotApplicable cell on {} ({}) must resolve to NotSupported, got {:?}",
                            cap.id,
                            profile.as_str(),
                            mode.as_str(),
                            outcome
                        );
                    }
                    match outcome {
                        ResolutionOutcome::Supported => supported += 1,
                        ResolutionOutcome::Partial { limit_id } => {
                            assert!(!limit_id.is_empty());
                            partial += 1;
                        }
                        ResolutionOutcome::NotSupported { .. } => not_supported += 1,
                    }
                }
            }
        }
        assert_eq!(supported + partial + not_supported, 257 * 3 * 13);
        assert!(supported > 0 && partial > 0 && not_supported > 0);
        Ok(())
    }

    #[test]
    fn agt017_resolves_mode_specific_partial_limits_without_cross_mode_bleed()
    -> Result<(), TargetError> {
        let ctx = IntegrationContext::default();
        let server = resolve_capability("AGT-017", OperatingMode::Server, "SP-WIN-CL-X64", ctx)?;
        assert_eq!(
            server,
            ResolutionOutcome::Partial {
                limit_id: "LIM-MODE-PARTIAL",
            }
        );

        let remote = resolve_capability("AGT-017", OperatingMode::Remote, "SP-WIN-CL-X64", ctx)?;
        assert_eq!(
            remote,
            ResolutionOutcome::Partial {
                limit_id: "LIM-R-P-LEGACY",
            }
        );

        let self_mode =
            resolve_capability("AGT-017", OperatingMode::SelfMode, "SP-WIN-CL-X64", ctx)?;
        assert_eq!(
            self_mode,
            ResolutionOutcome::NotSupported {
                limit_id: Some("LIM-L-N-REACH"),
            }
        );
        Ok(())
    }

    #[test]
    fn external_mdm_four_state_table_is_identical_for_discovery_and_dependents()
    -> Result<(), TargetError> {
        let int007 = find_capability("INT-007");
        assert!(int007.is_some_and(|c| c.requires_mdm));

        let caps = ["INT-007", "PAT-005", "POL-018"];
        for cap_id in caps {
            // Default context is fail-closed (`MdmPrerequisiteState::Unknown`).
            let unknown = resolve_capability(
                cap_id,
                OperatingMode::SelfMode,
                "SP-MAC-ARM64",
                IntegrationContext::default(),
            );
            assert_eq!(
                unknown,
                Err(TargetError::MissingIntegrationPrerequisite {
                    integration: "INT-007",
                    code: "mdm-prerequisite-unknown",
                })
            );

            let ok = resolve_capability(
                cap_id,
                OperatingMode::SelfMode,
                "SP-MAC-ARM64",
                IntegrationContext {
                    mdm: MdmPrerequisiteState::Available,
                },
            )?;
            assert!(matches!(ok, ResolutionOutcome::Partial { .. }));

            let unreachable = resolve_capability(
                cap_id,
                OperatingMode::SelfMode,
                "SP-MAC-ARM64",
                IntegrationContext {
                    mdm: MdmPrerequisiteState::ConnectorUnreachableOrOffline,
                },
            );
            assert_eq!(
                unreachable,
                Err(TargetError::MissingIntegrationPrerequisite {
                    integration: "INT-007",
                    code: "mdm-channel-unreachable",
                })
            );

            let unenrolled = resolve_capability(
                cap_id,
                OperatingMode::SelfMode,
                "SP-MAC-ARM64",
                IntegrationContext {
                    mdm: MdmPrerequisiteState::TargetUnenrolled,
                },
            );
            assert_eq!(
                unenrolled,
                Err(TargetError::MissingIntegrationPrerequisite {
                    integration: "INT-007",
                    code: "mdm-enrolment-missing",
                })
            );

            let expired = resolve_capability(
                cap_id,
                OperatingMode::SelfMode,
                "SP-MAC-ARM64",
                IntegrationContext {
                    mdm: MdmPrerequisiteState::PushCertificateExpired,
                },
            );
            assert_eq!(
                expired,
                Err(TargetError::MissingIntegrationPrerequisite {
                    integration: "INT-007",
                    code: "mdm-push-certificate-expired",
                })
            );
        }
        Ok(())
    }

    #[test]
    fn unknown_profile_capability_and_targets_return_typed_outcomes() -> Result<(), TargetError> {
        assert_eq!(
            resolve_capability(
                "MOD-011",
                OperatingMode::SelfMode,
                "SP-IOS-ARM64",
                IntegrationContext::default()
            ),
            Err(TargetError::UnknownProfile {
                profile: "SP-IOS-ARM64".to_string(),
            })
        );
        assert_eq!(
            resolve_capability(
                "NOPE-999",
                OperatingMode::Server,
                "SP-LNX-PKG-X64",
                IntegrationContext::default()
            ),
            Err(TargetError::UnknownCapability {
                capability: "NOPE-999".to_string(),
            })
        );

        let ios = TargetDescriptor {
            os_family: "ios".to_string(),
            release: "ios-18".to_string(),
            edition: "mobile".to_string(),
            arch: "aarch64".to_string(),
        };
        assert!(matches!(
            resolve_capability_for_target(
                "MOD-011",
                OperatingMode::Server,
                &ios,
                IntegrationContext::default()
            ),
            Err(TargetError::UnknownOsFamily { .. })
        ));

        let arm_bare_metal = TargetDescriptor {
            os_family: "pre-uefi".to_string(),
            release: "uefi-secure-boot".to_string(),
            edition: "bare-metal".to_string(),
            arch: "aarch64".to_string(),
        };
        assert!(matches!(
            discover_profile(&arm_bare_metal),
            Err(TargetError::UnknownArchitecture { .. })
        ));

        let suse = TargetDescriptor {
            os_family: "linux".to_string(),
            release: "sles-15".to_string(),
            edition: "pkg".to_string(),
            arch: "x86_64".to_string(),
        };
        assert!(matches!(
            discover_profile(&suse),
            Err(TargetError::UnknownOsRelease { .. })
        ));

        let lnx = TargetDescriptor {
            os_family: "linux".to_string(),
            release: "ubuntu-24.04".to_string(),
            edition: "pkg".to_string(),
            arch: "x86_64".to_string(),
        };
        assert_eq!(
            resolve_capability_for_target(
                "MOD-011",
                OperatingMode::SelfMode,
                &lnx,
                IntegrationContext::default()
            )?,
            ResolutionOutcome::Supported
        );

        assert_eq!(ResolutionOutcome::Supported.as_str(), "supported");
        assert_eq!(
            ResolutionOutcome::Partial { limit_id: "L" }.as_str(),
            "partial"
        );
        assert_eq!(
            ResolutionOutcome::NotSupported { limit_id: None }.as_str(),
            "not-supported"
        );
        assert_eq!(
            format!(
                "{}",
                TargetError::UnknownProfile {
                    profile: "X".to_string()
                }
            ),
            "unknown support profile `X`"
        );

        // Host-role exclusions, profile-wide limits, and MDM scope boundaries.
        // DLV-005 (OS-scoped): Full on Windows client, NotSupported as self/remote on agent-only i686.
        assert_eq!(
            resolve_capability(
                "DLV-005",
                OperatingMode::SelfMode,
                SupportProfileId::SpWinAgentI686.as_str(),
                IntegrationContext::default()
            )?,
            ResolutionOutcome::NotSupported {
                limit_id: Some("LIM-SP-AGENT-ONLY")
            }
        );
        assert_eq!(
            resolve_capability(
                "DLV-005",
                OperatingMode::Remote,
                SupportProfileId::SpWinAgentI686.as_str(),
                IntegrationContext::default()
            )?,
            ResolutionOutcome::NotSupported {
                limit_id: Some("LIM-SP-AGENT-ONLY")
            }
        );
        // Profile host-role exclusions and profile-wide limits apply equally to OS-scoped
        // capabilities (DLV-005) and OS-independent capabilities (MOD-011).
        assert_eq!(
            resolve_capability(
                "DLV-005",
                OperatingMode::Server,
                SupportProfileId::SpMacX64.as_str(),
                IntegrationContext::default()
            )?,
            ResolutionOutcome::Partial {
                limit_id: "LIM-SP-MAC-X64-UNCLAIMED"
            }
        );
        assert_eq!(
            resolve_capability(
                "MOD-011",
                OperatingMode::SelfMode,
                SupportProfileId::SpWinAgentI686.as_str(),
                IntegrationContext::default()
            )?,
            ResolutionOutcome::NotSupported {
                limit_id: Some("LIM-SP-AGENT-ONLY")
            }
        );
        assert_eq!(
            resolve_capability(
                "MOD-011",
                OperatingMode::Remote,
                SupportProfileId::SpWinAgentI686.as_str(),
                IntegrationContext::default()
            )?,
            ResolutionOutcome::NotSupported {
                limit_id: Some("LIM-SP-AGENT-ONLY")
            }
        );
        assert_eq!(
            resolve_capability(
                "MOD-011",
                OperatingMode::Server,
                SupportProfileId::SpMacX64.as_str(),
                IntegrationContext::default()
            )?,
            ResolutionOutcome::Partial {
                limit_id: "LIM-SP-MAC-X64-UNCLAIMED"
            }
        );
        assert_eq!(
            resolve_capability(
                "MOD-011",
                OperatingMode::Server,
                SupportProfileId::SpWinAgentI686.as_str(),
                IntegrationContext::default()
            )?,
            ResolutionOutcome::Partial {
                limit_id: "LIM-SP-AGENT-ONLY"
            }
        );

        // Exhaustive host-role and profile-limit invariants across all 257 capabilities.
        let avail_ctx = IntegrationContext {
            mdm: MdmPrerequisiteState::Available,
        };
        for &profile in &SupportProfileId::ALL {
            let info = profile.info();
            for cap in CAPABILITIES {
                if !info.supports_self_host {
                    let out = resolve_triple(cap, OperatingMode::SelfMode, profile, avail_ctx)?;
                    assert!(
                        matches!(out, ResolutionOutcome::NotSupported { .. }),
                        "profile {} (supports_self_host=false) must reject {} in self mode, got {:?}",
                        info.code,
                        cap.id,
                        out
                    );
                }
                if !info.supports_remote_target {
                    let out = resolve_triple(cap, OperatingMode::Remote, profile, avail_ctx)?;
                    assert!(
                        matches!(out, ResolutionOutcome::NotSupported { .. }),
                        "profile {} (supports_remote_target=false) must reject {} in remote mode, got {:?}",
                        info.code,
                        cap.id,
                        out
                    );
                }
                if info.profile_limit_id.is_some() {
                    for mode in OperatingMode::ALL {
                        let out = resolve_triple(cap, mode, profile, avail_ctx)?;
                        assert_ne!(
                            out,
                            ResolutionOutcome::Supported,
                            "profile {} with profile_limit_id must never resolve Supported for {} in {:?}",
                            info.code,
                            cap.id,
                            mode
                        );
                    }
                }
            }
        }

        // Cover OsCell::Pre partial mapping explicitly (no static row currently marks PRE Partial).
        let synthetic_pre_partial = CapabilityEntry {
            id: "SYN-PRE-PARTIAL",
            server: CellState::Full,
            remote: CellState::Full,
            self_mode: CellState::Full,
            server_limit: None,
            remote_limit: None,
            self_limit: None,
            os_cells: [
                CellState::NotApplicable,
                CellState::NotApplicable,
                CellState::NotApplicable,
                CellState::NotApplicable,
                CellState::NotApplicable,
                CellState::NotApplicable,
                CellState::NotApplicable,
                CellState::NotApplicable,
                CellState::Partial,
            ],
            requires_mdm: false,
        };
        assert_eq!(
            resolve_triple(
                &synthetic_pre_partial,
                OperatingMode::Server,
                SupportProfileId::SpPreUefi,
                IntegrationContext::default(),
            )?,
            ResolutionOutcome::Partial {
                limit_id: "LIM-OS-PRE-UEFI-PARTIAL"
            }
        );

        // OS-scoped capabilities with NotApplicable OS cell resolve to NotSupported (never Supported).
        for prof in [
            SupportProfileId::SpPreUefi,
            SupportProfileId::SpK8s,
            SupportProfileId::SpLnxPkgX64,
        ] {
            assert_eq!(
                resolve_capability(
                    "INT-007",
                    OperatingMode::SelfMode,
                    prof.as_str(),
                    IntegrationContext {
                        mdm: MdmPrerequisiteState::Available,
                    }
                )?,
                ResolutionOutcome::NotSupported {
                    limit_id: Some("LIM-OS-NOT-APPLICABLE"),
                }
            );
            assert_eq!(
                resolve_capability(
                    "PAT-005",
                    OperatingMode::Server,
                    prof.as_str(),
                    IntegrationContext::default()
                )?,
                ResolutionOutcome::NotSupported {
                    limit_id: Some("LIM-OS-NOT-APPLICABLE"),
                }
            );
        }
        // PAT-005 is macOS-only: Windows 32-bit agent profile is NotApplicable -> NotSupported.
        assert_eq!(
            resolve_capability(
                "PAT-005",
                OperatingMode::Server,
                SupportProfileId::SpWinAgentI686.as_str(),
                IntegrationContext::default()
            )?,
            ResolutionOutcome::NotSupported {
                limit_id: Some("LIM-OS-NOT-APPLICABLE"),
            }
        );
        assert_eq!(
            resolve_capability(
                "PAT-005",
                OperatingMode::SelfMode,
                SupportProfileId::SpWinAgentI686.as_str(),
                IntegrationContext {
                    mdm: MdmPrerequisiteState::Available,
                }
            )?,
            ResolutionOutcome::NotSupported {
                limit_id: Some("LIM-OS-NOT-APPLICABLE"),
            }
        );
        // INT-007 applies to Windows clients, so SP-WIN-AGENT-I686 hits its agent-only profile limit.
        assert_eq!(
            resolve_capability(
                "INT-007",
                OperatingMode::Server,
                SupportProfileId::SpWinAgentI686.as_str(),
                IntegrationContext::default()
            )?,
            ResolutionOutcome::Partial {
                limit_id: "LIM-SP-AGENT-ONLY",
            }
        );
        assert_eq!(
            resolve_capability(
                "INT-007",
                OperatingMode::SelfMode,
                SupportProfileId::SpWinAgentI686.as_str(),
                IntegrationContext {
                    mdm: MdmPrerequisiteState::Available,
                }
            )?,
            ResolutionOutcome::NotSupported {
                limit_id: Some("LIM-SP-AGENT-ONLY"),
            }
        );

        // INT-007 MDM prerequisite error applies in SelfMode across all applicable self-hostable profiles,
        // NOT only SpMacArm64; non-self-hostable profiles (SP-VDI-MS) and non-applicable OSes (Linux)
        // resolve to NotSupported before the MDM prerequisite check.
        let unenrolled = IntegrationContext {
            mdm: MdmPrerequisiteState::TargetUnenrolled,
        };
        assert!(
            resolve_capability(
                "INT-007",
                OperatingMode::Server,
                SupportProfileId::SpMacArm64.as_str(),
                unenrolled
            )
            .is_ok()
        );
        for applicable_self_prof in [
            SupportProfileId::SpMacArm64,
            SupportProfileId::SpWinClX64,
            SupportProfileId::SpWinClArm64,
            SupportProfileId::SpWinSvX64,
        ] {
            assert_eq!(
                resolve_capability(
                    "INT-007",
                    OperatingMode::SelfMode,
                    applicable_self_prof.as_str(),
                    IntegrationContext::default(),
                ),
                Err(TargetError::MissingIntegrationPrerequisite {
                    integration: "INT-007",
                    code: "mdm-prerequisite-unknown",
                }),
                "profile {} must fail closed on unknown MDM state",
                applicable_self_prof.as_str()
            );
            assert_eq!(
                resolve_capability(
                    "INT-007",
                    OperatingMode::SelfMode,
                    applicable_self_prof.as_str(),
                    unenrolled,
                ),
                Err(TargetError::MissingIntegrationPrerequisite {
                    integration: "INT-007",
                    code: "mdm-enrolment-missing",
                }),
                "profile {} must fail closed on unenrolled MDM state",
                applicable_self_prof.as_str()
            );
        }
        assert_eq!(
            resolve_capability(
                "INT-007",
                OperatingMode::SelfMode,
                SupportProfileId::SpMacX64.as_str(),
                unenrolled,
            )?,
            ResolutionOutcome::NotSupported {
                limit_id: Some("LIM-SP-MAC-X64-UNCLAIMED"),
            }
        );
        assert_eq!(
            resolve_capability(
                "INT-007",
                OperatingMode::SelfMode,
                SupportProfileId::SpVdiMs.as_str(),
                unenrolled,
            )?,
            ResolutionOutcome::NotSupported {
                limit_id: Some("LIM-SP-NO-SELF-HOST"),
            }
        );
        assert_eq!(
            resolve_capability(
                "INT-007",
                OperatingMode::SelfMode,
                SupportProfileId::SpLnxPkgX64.as_str(),
                unenrolled,
            )?,
            ResolutionOutcome::NotSupported {
                limit_id: Some("LIM-OS-NOT-APPLICABLE"),
            }
        );
        Ok(())
    }

    #[test]
    fn documented_profile_mode_boundaries_match_register_and_decisions() -> Result<(), TargetError>
    {
        let ctx = IntegrationContext {
            mdm: MdmPrerequisiteState::Available,
        };
        // SP-LNX-IMG is agent + remote-target only (not a self-mode host).
        assert_eq!(
            resolve_capability("DLV-005", OperatingMode::SelfMode, "SP-LNX-IMG", ctx)?,
            ResolutionOutcome::NotSupported {
                limit_id: Some("LIM-SP-NO-SELF-HOST"),
            }
        );
        assert_eq!(
            resolve_capability("DLV-005", OperatingMode::Remote, "SP-LNX-IMG", ctx)?,
            ResolutionOutcome::Partial {
                limit_id: "LIM-R-I-AUTHORITY",
            }
        );

        // SP-MAC-X64 is agent-only (not a self-mode host and not an agentless remote target).
        assert_eq!(
            resolve_capability("DLV-005", OperatingMode::SelfMode, "SP-MAC-X64", ctx)?,
            ResolutionOutcome::NotSupported {
                limit_id: Some("LIM-SP-MAC-X64-UNCLAIMED"),
            }
        );
        assert_eq!(
            resolve_capability("DLV-005", OperatingMode::Remote, "SP-MAC-X64", ctx)?,
            ResolutionOutcome::NotSupported {
                limit_id: Some("LIM-SP-MAC-X64-UNCLAIMED"),
            }
        );
        assert_eq!(
            resolve_capability("DLV-005", OperatingMode::Server, "SP-MAC-X64", ctx)?,
            ResolutionOutcome::Partial {
                limit_id: "LIM-SP-MAC-X64-UNCLAIMED",
            }
        );

        // SP-K8S discovers on both x86_64 and aarch64.
        for arch in ["x86_64", "aarch64"] {
            let discovered = discover_profile(&TargetDescriptor {
                os_family: "kubernetes".to_string(),
                release: "k8s-1.32".to_string(),
                edition: "cluster-api".to_string(),
                arch: arch.to_string(),
            })?;
            assert_eq!(discovered, SupportProfileId::SpK8s);
        }
        Ok(())
    }
}
