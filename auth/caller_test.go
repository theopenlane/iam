package auth

import (
	"context"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// TestCallerHasSingleCap verifies that Has returns true for a cap that is set
// and false for one that is not.
func TestCallerHasSingleCap(t *testing.T) {
	t.Parallel()

	c := &Caller{Capabilities: CapBypassOrgFilter}

	assert.Check(t, c.Has(CapBypassOrgFilter))
	assert.Check(t, !c.Has(CapInternalRead))
}

// TestCallerHasMultipleCaps verifies that Has requires all bits in the mask to
// be set, returning false when any one is missing.
func TestCallerHasMultipleCaps(t *testing.T) {
	t.Parallel()

	c := &Caller{Capabilities: CapBypassOrgFilter | CapInternalRead}

	assert.Check(t, c.Has(CapBypassOrgFilter|CapInternalRead))
	assert.Check(t, !c.Has(CapBypassOrgFilter|CapBypassFeatureCheck))
}

// TestCallerActiveOrgFromOrganizationID verifies that ActiveOrg returns the
// set OrganizationID when present.
func TestCallerActiveOrgFromOrganizationID(t *testing.T) {
	t.Parallel()

	c := &Caller{OrganizationID: "org-1"}

	got, ok := c.ActiveOrg()
	assert.Check(t, ok)
	assert.Check(t, is.Equal(got, "org-1"))
}

// TestCallerActiveOrgFallsBackToSoleOrgID verifies that ActiveOrg returns the
// single entry from OrganizationIDs when OrganizationID is not set.
func TestCallerActiveOrgFallsBackToSoleOrgID(t *testing.T) {
	t.Parallel()

	c := &Caller{OrganizationIDs: []string{"org-1"}}

	got, ok := c.ActiveOrg()
	assert.Check(t, ok)
	assert.Check(t, is.Equal(got, "org-1"))
}

// TestCallerActiveOrgMultipleOrgIDsNoSelection verifies that ActiveOrg returns
// false when OrganizationID is not set and OrganizationIDs has more than one entry.
func TestCallerActiveOrgMultipleOrgIDsNoSelection(t *testing.T) {
	t.Parallel()

	c := &Caller{OrganizationIDs: []string{"org-1", "org-2"}}

	_, ok := c.ActiveOrg()
	assert.Check(t, !ok)
}

// TestCallerActiveOrgEmpty verifies that ActiveOrg returns false for a zero-value Caller.
func TestCallerActiveOrgEmpty(t *testing.T) {
	t.Parallel()

	_, ok := (&Caller{}).ActiveOrg()
	assert.Check(t, !ok)
}

// TestCallerOrgIDsFromOrganizationIDs verifies that OrgIDs returns OrganizationIDs
// when set.
func TestCallerOrgIDsFromOrganizationIDs(t *testing.T) {
	t.Parallel()

	c := &Caller{OrganizationIDs: []string{"org-1", "org-2"}}

	assert.Check(t, is.DeepEqual(c.OrgIDs(), []string{"org-1", "org-2"}))
}

// TestCallerOrgIDsFallsBackToOrganizationID verifies that OrgIDs wraps
// OrganizationID in a slice when OrganizationIDs is empty.
func TestCallerOrgIDsFallsBackToOrganizationID(t *testing.T) {
	t.Parallel()

	c := &Caller{OrganizationID: "org-1"}

	assert.Check(t, is.DeepEqual(c.OrgIDs(), []string{"org-1"}))
}

// TestCallerOrgIDsEmpty verifies that OrgIDs returns nil for a zero-value Caller.
func TestCallerOrgIDsEmpty(t *testing.T) {
	t.Parallel()

	assert.Check(t, is.Nil((&Caller{}).OrgIDs()))
}

// TestCallerCanAccessOrgPresent verifies that CanAccessOrg returns true when
// the org is in the caller's authorized set.
func TestCallerCanAccessOrgPresent(t *testing.T) {
	t.Parallel()

	c := &Caller{OrganizationIDs: []string{"org-1", "org-2"}}

	assert.Check(t, c.CanAccessOrg("org-1"))
}

// TestCallerCanAccessOrgAbsent verifies that CanAccessOrg returns false when
// the org is not in the caller's authorized set.
func TestCallerCanAccessOrgAbsent(t *testing.T) {
	t.Parallel()

	c := &Caller{OrganizationIDs: []string{"org-1"}}

	assert.Check(t, !c.CanAccessOrg("org-2"))
}

// TestCallerCanAccessOrgViaSingleOrganizationID verifies that CanAccessOrg
// works when the org is set only via OrganizationID.
func TestCallerCanAccessOrgViaSingleOrganizationID(t *testing.T) {
	t.Parallel()

	c := &Caller{OrganizationID: "org-1"}

	assert.Check(t, c.CanAccessOrg("org-1"))
}

// TestCallerIsImpersonatedAbsent verifies that IsImpersonated returns false
// when the Impersonation field is nil.
func TestCallerIsImpersonatedAbsent(t *testing.T) {
	t.Parallel()

	assert.Check(t, !(&Caller{}).IsImpersonated())
}

// TestCallerIsImpersonatedPresent verifies that IsImpersonated returns true
// when an ImpersonationContext is attached to the Caller.
func TestCallerIsImpersonatedPresent(t *testing.T) {
	t.Parallel()

	c := &Caller{Impersonation: &ImpersonationContext{}}
	assert.Check(t, c.IsImpersonated())
}

func TestCallerIsInteractiveUser(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		caller *Caller
		want   bool
	}{
		{
			name:   "jwt user",
			caller: &Caller{AuthenticationType: JWTAuthentication},
			want:   true,
		},
		{
			name:   "api token",
			caller: &Caller{AuthenticationType: APITokenAuthentication},
		},
		{
			name:   "personal access token",
			caller: &Caller{AuthenticationType: PATAuthentication},
		},
		{
			name:   "anonymous jwt",
			caller: &Caller{AuthenticationType: JWTAuthentication, OrganizationRole: AnonymousRole},
		},
		{
			name:   "impersonation session",
			caller: &Caller{AuthenticationType: JWTAuthentication, Impersonation: &ImpersonationContext{}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Check(t, is.Equal(tc.caller.IsInteractiveUser(), tc.want))

			got, ok := InteractiveUserCallerFromContext(WithCaller(context.Background(), tc.caller))
			assert.Check(t, is.Equal(ok, tc.want))

			if tc.want {
				assert.Check(t, got == tc.caller)
			}
		})
	}
}

func TestInteractiveUserCallerFromContextAbsent(t *testing.T) {
	t.Parallel()

	_, ok := InteractiveUserCallerFromContext(context.Background())
	assert.Check(t, !ok)
}

// TestCallerWithCapabilitiesAdds verifies that WithCapabilities returns a new
// Caller with the additional cap set while leaving the original unchanged.
func TestCallerWithCapabilitiesAdds(t *testing.T) {
	t.Parallel()

	base := &Caller{Capabilities: CapBypassOrgFilter}
	updated := base.WithCapabilities(CapInternalRead)

	assert.Check(t, !base.Has(CapInternalRead))
	assert.Check(t, updated.Has(CapBypassOrgFilter))
	assert.Check(t, updated.Has(CapInternalRead))
}

// TestCallerWithCapabilitiesIdempotent verifies that applying a cap that is
// already set does not change the Capabilities value.
func TestCallerWithCapabilitiesIdempotent(t *testing.T) {
	t.Parallel()

	base := &Caller{Capabilities: CapBypassOrgFilter}
	updated := base.WithCapabilities(CapBypassOrgFilter)

	assert.Check(t, is.Equal(updated.Capabilities, CapBypassOrgFilter))
}

// TestCallerWithCapabilitiesZero verifies that WithCapabilities(0) returns a
// copy with Capabilities unchanged.
func TestCallerWithCapabilitiesZero(t *testing.T) {
	t.Parallel()

	base := &Caller{Capabilities: CapBypassOrgFilter}
	updated := base.WithCapabilities(0)

	assert.Check(t, is.Equal(updated.Capabilities, CapBypassOrgFilter))
}

// TestCallerWithCapabilitiesPreservesOtherFields verifies that WithCapabilities
// copies all non-Capabilities fields from the original.
func TestCallerWithCapabilitiesPreservesOtherFields(t *testing.T) {
	t.Parallel()

	base := &Caller{
		SubjectID:      "u1",
		OrganizationID: "org-1",
		Capabilities:   CapBypassOrgFilter | CapSystemAdmin,
	}
	updated := base.WithCapabilities(CapInternalRead)

	assert.Check(t, is.Equal(updated.SubjectID, base.SubjectID))
	assert.Check(t, is.Equal(updated.OrganizationID, base.OrganizationID))
	assert.Check(t, updated.Has(CapSystemAdmin))
}

// TestCallerWithoutCapabilitiesRemoves verifies that WithoutCapabilities returns
// a copy with the specified caps cleared and others preserved.
func TestCallerWithoutCapabilitiesRemoves(t *testing.T) {
	t.Parallel()

	base := &Caller{Capabilities: CapBypassOrgFilter | CapInternalRead}
	updated := base.WithoutCapabilities(CapInternalRead)

	assert.Check(t, is.Equal(base.Capabilities, CapBypassOrgFilter|CapInternalRead))
	assert.Check(t, !updated.Has(CapInternalRead))
	assert.Check(t, updated.Has(CapBypassOrgFilter))
}

// TestCallerWithoutCapabilitiesIdempotent verifies that removing an absent cap
// leaves Capabilities unchanged.
func TestCallerWithoutCapabilitiesIdempotent(t *testing.T) {
	t.Parallel()

	base := &Caller{Capabilities: CapBypassOrgFilter}
	updated := base.WithoutCapabilities(CapInternalRead)

	assert.Check(t, is.Equal(updated.Capabilities, CapBypassOrgFilter))
}

// TestWithCallerAndCallerFromContext verifies that CallerFromContext returns the
// exact pointer stored by WithCaller.
func TestWithCallerAndCallerFromContext(t *testing.T) {
	t.Parallel()

	original := &Caller{SubjectID: "u1", OrganizationID: "org-1"}
	ctx := WithCaller(context.Background(), original)

	got, ok := CallerFromContext(ctx)
	assert.Assert(t, ok)
	assert.Check(t, got == original)
}

// TestCallerFromContextAllFields verifies that every field on a Caller survives
// a WithCaller / CallerFromContext round-trip.
func TestCallerFromContextAllFields(t *testing.T) {
	t.Parallel()

	c := &Caller{
		SubjectID:          "u1",
		SubjectName:        "Alice",
		SubjectEmail:       "alice@example.com",
		OrganizationID:     "org-1",
		OrganizationName:   "Acme",
		OrganizationIDs:    []string{"org-1", "org-2"},
		AuthenticationType: JWTAuthentication,
		OrganizationRole:   MemberRole,
		ActiveSubscription: true,
		Capabilities:       CapBypassOrgFilter,
	}

	got, ok := CallerFromContext(WithCaller(context.Background(), c))
	assert.Assert(t, ok)
	assert.Check(t, is.DeepEqual(got, c))
}

// TestWithCallerOverwritesPreviousValue verifies that calling WithCaller a
// second time replaces the previously stored Caller.
func TestWithCallerOverwritesPreviousValue(t *testing.T) {
	t.Parallel()

	first := &Caller{SubjectID: "first"}
	second := &Caller{SubjectID: "second"}

	ctx := WithCaller(context.Background(), first)
	ctx = WithCaller(ctx, second)

	got, ok := CallerFromContext(ctx)
	assert.Assert(t, ok)
	assert.Check(t, is.Equal(got.SubjectID, "second"))
}

// TestCallerFromContextAbsent verifies that CallerFromContext returns false
// when no Caller has been stored in the context.
func TestCallerFromContextAbsent(t *testing.T) {
	t.Parallel()

	_, ok := CallerFromContext(context.Background())
	assert.Check(t, !ok)
}

// TestMustCallerFromContextPresent verifies that MustCallerFromContext returns
// the stored Caller without panicking when one is present.
func TestMustCallerFromContextPresent(t *testing.T) {
	t.Parallel()

	c := &Caller{SubjectID: "u1"}
	got := MustCallerFromContext(WithCaller(context.Background(), c))

	assert.Check(t, is.Equal(got.SubjectID, "u1"))
}

// TestMustCallerFromContextPanicsWhenAbsent verifies that MustCallerFromContext
// panics when no Caller is present in the context.
func TestMustCallerFromContextPanicsWhenAbsent(t *testing.T) {
	t.Parallel()

	defer func() {
		assert.Check(t, recover() != nil, "expected panic when no Caller is in context")
	}()

	MustCallerFromContext(context.Background())
}

// TestWithOriginalSystemAdminCallerRoundTrip verifies storing/retrieving the
// original system admin caller works.
func TestWithOriginalSystemAdminCallerRoundTrip(t *testing.T) {
	t.Parallel()

	original := &Caller{SubjectID: "admin-1", Capabilities: CapSystemAdmin}
	ctx := WithOriginalSystemAdminCaller(context.Background(), original)

	got, ok := OriginalSystemAdminCallerFromContext(ctx)
	assert.Assert(t, ok)
	assert.Check(t, got == original)
}

// TestOriginalSystemAdminCallerFromContextAbsent verifies false is returned
// when no original admin caller is stored.
func TestOriginalSystemAdminCallerFromContextAbsent(t *testing.T) {
	t.Parallel()

	_, ok := OriginalSystemAdminCallerFromContext(context.Background())
	assert.Check(t, !ok)
}

// TestWithOriginalSystemAdminCallerPreservesActiveCaller verifies attaching the
// original admin caller does not replace the active caller identity.
func TestWithOriginalSystemAdminCallerPreservesActiveCaller(t *testing.T) {
	t.Parallel()

	active := &Caller{SubjectID: "user-1"}
	original := &Caller{SubjectID: "admin-1", Capabilities: CapSystemAdmin}

	ctx := WithCaller(context.Background(), active)
	ctx = WithOriginalSystemAdminCaller(ctx, original)

	got, ok := CallerFromContext(ctx)
	assert.Assert(t, ok)
	assert.Assert(t, got != nil)

	assert.Check(t, is.Equal(got.SubjectID, "user-1"))
	assert.Check(t, got.HasInLineage(CapSystemAdmin))
	assert.Check(t, !got.Has(CapSystemAdmin))
}

// TestNewTrustCenterBootstrapCaller verifies the org scope, anonymous role,
// required caps, and absence of CapInternalOperation for pre-identity bootstrap.
func TestNewTrustCenterBootstrapCaller(t *testing.T) {
	t.Parallel()

	c := NewTrustCenterBootstrapCaller("org-3")

	assert.Check(t, is.Equal(c.OrganizationID, "org-3"))
	assert.Check(t, is.Equal(c.OrganizationRole, AnonymousRole))
	assert.Check(t, c.Has(CapTrustCenterAnonymous|CapBypassFeatureCheck))
	assert.Check(t, !c.Has(CapInternalOperation))
}

// TestNewTrustCenterCaller verifies that all identity fields are populated and
// the correct anonymous role and caps are set for a resolved trust center viewer.
func TestNewTrustCenterCaller(t *testing.T) {
	t.Parallel()

	c := NewTrustCenterCaller("org-4", "sub-1", "Carol", "carol@example.com")

	assert.Check(t, is.Equal(c.OrganizationID, "org-4"))
	assert.Check(t, is.Equal(c.SubjectID, "sub-1"))
	assert.Check(t, is.Equal(c.SubjectName, "Carol"))
	assert.Check(t, is.Equal(c.SubjectEmail, "carol@example.com"))
	assert.Check(t, is.Equal(c.OrganizationRole, AnonymousRole))
	assert.Check(t, c.Has(CapTrustCenterAnonymous|CapBypassFeatureCheck))
}

// TestNewQuestionnaireCaller verifies that all identity fields are populated and
// the correct anonymous role and caps are set for a questionnaire respondent.
func TestNewQuestionnaireCaller(t *testing.T) {
	t.Parallel()

	c := NewQuestionnaireCaller("org-5", "sub-2", "Dave", "dave@example.com")

	assert.Check(t, is.Equal(c.OrganizationID, "org-5"))
	assert.Check(t, is.Equal(c.SubjectID, "sub-2"))
	assert.Check(t, is.Equal(c.SubjectName, "Dave"))
	assert.Check(t, is.Equal(c.SubjectEmail, "dave@example.com"))
	assert.Check(t, is.Equal(c.OrganizationRole, AnonymousRole))
	assert.Check(t, c.Has(CapQuestionnaireAnonymous|CapBypassFeatureCheck))
}

// TestNewSystemAdminCaller verifies that identity fields and the system admin
// caps are set correctly.
func TestNewSystemAdminCaller(t *testing.T) {
	t.Parallel()

	c := NewSystemAdminCaller("u-admin", "Admin User", "admin@example.com")

	assert.Check(t, is.Equal(c.SubjectID, "u-admin"))
	assert.Check(t, is.Equal(c.SubjectName, "Admin User"))
	assert.Check(t, is.Equal(c.SubjectEmail, "admin@example.com"))
	assert.Check(t, is.Equal(c.AuthenticationType, JWTAuthentication))
	assert.Check(t, is.Equal(c.Capabilities, CapabilitiesForSystemAdmin(true)))
	assert.Check(t, !c.HasAny(CapInternalRead|CapInternalOperation))
}

// TestCapabilityConstantsAreDistinctPowersOfTwo verifies that every Capability
// constant is non-zero, a power of two, and unique — ensuring the bitfield
// remains stable and collision-free across gala JSON snapshots.
func TestCapabilityConstantsAreDistinctPowersOfTwo(t *testing.T) {
	t.Parallel()

	all := []Capability{
		CapBypassOrgFilter,
		CapBypassFeatureCheck,
		CapInternalRead,
		CapBypassManagedGroup,
		CapBypassAuditLog,
		CapInternalOperation,
		CapSystemAdmin,
		CapTrustCenterAnonymous,
		CapQuestionnaireAnonymous,
		CapOrgSupport,
		CapIntegrationActor,
		CapSystemSweep,
	}

	seen := make(map[Capability]bool, len(all))

	for _, cap := range all {
		assert.Check(t, cap != 0, "capability constant must be non-zero")
		assert.Check(t, cap&(cap-1) == 0, "capability %d is not a power of two", cap)
		assert.Check(t, !seen[cap], "duplicate capability value: %d", cap)

		seen[cap] = true
	}
}
