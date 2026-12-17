package eval

// NewScopeLockNoPinning constructs Ablation A1: ScopeLock with contract and
// profile digest pinning checks disabled.
func NewScopeLockNoPinning() *ScopeLockModel {
	return &ScopeLockModel{
		cfg: scopeLockConfig{
			id:             AblationNoPinning,
			name:           "ScopeLock ablation: no contract/profile pinning",
			disablePinning: true,
		},
	}
}

// NewScopeLockNoClauseCorrelation constructs Ablation A2: ScopeLock emulating
// the v1 cross-product bug by merging independent grants' fields per tool.
func NewScopeLockNoClauseCorrelation() *ScopeLockModel {
	return &ScopeLockModel{
		cfg: scopeLockConfig{
			id:                AblationNoClauseCorr,
			name:              "ScopeLock ablation: no clause correlation (cross-product)",
			mergeCrossProduct: true,
		},
	}
}

// NewScopeLockNoAttenuation constructs Ablation A3: ScopeLock without
// attenuation, giving every subagent the single root mission token.
func NewScopeLockNoAttenuation() *ScopeLockModel {
	return &ScopeLockModel{
		cfg: scopeLockConfig{
			id:                 AblationNoAttenuation,
			name:               "ScopeLock ablation: no attenuation (root per subagent)",
			disableAttenuation: true,
		},
	}
}

// BuildAllModels returns all enforcement models (including both naive and
// hardened Cedar comparators) and 3 ScopeLock ablations in canonical order.
func BuildAllModels() []EnforcementModel {
	return []EnforcementModel{
		NewNoGatewayModel(),
		NewToolACLModel(),
		NewCedarJWTNaiveModel(),
		NewCedarJWTHardenedModel(),
		NewScopeLockModel(),
		NewScopeLockNoPinning(),
		NewScopeLockNoClauseCorrelation(),
		NewScopeLockNoAttenuation(),
	}
}
