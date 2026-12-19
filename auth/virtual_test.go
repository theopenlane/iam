package auth

import (
	"context"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// TestEnsureCallerOrg verifies the org is filled only when the caller has none
func TestEnsureCallerOrg(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		ctx     func() context.Context
		orgID   string
		wantOrg string
		wantCap Capability
	}{
		{
			name:  "sets org on caller without one",
			orgID: "org-123",
			ctx: func() context.Context {
				return WithCaller(context.Background(), &Caller{
					Capabilities: CapBypassOrgFilter | CapInternalOperation,
				})
			},
			wantOrg: "org-123",
			wantCap: CapBypassOrgFilter | CapInternalOperation,
		},
		{
			name:  "preserves existing org",
			orgID: "org-override",
			ctx: func() context.Context {
				return WithCaller(context.Background(), &Caller{
					OrganizationID: "org-original",
					Capabilities:   CapInternalOperation,
				})
			},
			wantOrg: "org-original",
			wantCap: CapInternalOperation,
		},
		{
			name:  "preserves org from OrganizationIDs",
			orgID: "org-override",
			ctx: func() context.Context {
				return WithCaller(context.Background(), &Caller{
					OrganizationIDs: []string{"org-from-ids"},
				})
			},
			wantOrg: "org-from-ids",
		},
		{
			name:  "no-op for empty orgID",
			orgID: "",
			ctx: func() context.Context {
				return WithCaller(context.Background(), &Caller{
					Capabilities: CapInternalOperation,
				})
			},
		},
		{
			name:  "no-op when no caller in context",
			orgID: "org-123",
			ctx:   context.Background,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			result := EnsureCallerOrg(tc.ctx(), tc.orgID)
			caller, ok := CallerFromContext(result)

			if tc.wantOrg == "" {
				if ok && caller != nil {
					orgID, _ := caller.ActiveOrg()
					assert.Check(t, is.Equal(orgID, ""))
				}

				return
			}

			assert.Assert(t, ok)
			assert.Assert(t, caller != nil)

			orgID, hasOrg := caller.ActiveOrg()
			assert.Assert(t, hasOrg)
			assert.Check(t, is.Equal(orgID, tc.wantOrg))

			if tc.wantCap != 0 {
				assert.Check(t, caller.Has(tc.wantCap))
			}
		})
	}
}

// TestNewIntegrationCaller verifies the identity, org scope, and capability set
func TestNewIntegrationCaller(t *testing.T) {
	t.Parallel()

	c := NewIntegrationCaller("org-1")

	assert.Check(t, is.Equal(c.SubjectID, IntegrationSubjectID))
	assert.Check(t, is.Equal(c.SubjectName, IntegrationDisplayName))
	assert.Check(t, is.Equal(c.SubjectEmail, IntegrationEmail))
	assert.Check(t, is.Equal(c.OrganizationID, "org-1"))
	assert.Check(t, c.Has(CapIntegrationActor|CapBypassOrgFilter|CapInternalOperation|CapBypassAuditLog))
	assert.Check(t, !c.HasAny(CapBypassFeatureCheck|CapSystemSweep|CapSystemAdmin))
}

// TestEnsureIntegrationCaller verifies every caller is replaced by the integration actor pinned to the org
func TestEnsureIntegrationCaller(t *testing.T) {
	t.Parallel()

	t.Run("no caller sets the full integration caller", func(t *testing.T) {
		t.Parallel()

		got, ok := CallerFromContext(EnsureIntegrationCaller(context.Background(), "org-1"))
		assert.Assert(t, ok)
		assert.Assert(t, got != nil)

		assert.Check(t, is.Equal(got.SubjectID, IntegrationSubjectID))
		assert.Check(t, is.Equal(got.OrganizationID, "org-1"))
	})

	t.Run("caller with subject is replaced by integration actor", func(t *testing.T) {
		t.Parallel()

		ctx := WithCaller(context.Background(), &Caller{
			SubjectID:        "user-1",
			SubjectName:      "Real User",
			OrganizationID:   "org-2",
			OrganizationIDs:  []string{"org-2", "org-1"},
			OrganizationRole: AdminRole,
			Capabilities:     CapBypassFeatureCheck,
		})
		got, ok := CallerFromContext(EnsureIntegrationCaller(ctx, "org-1"))
		assert.Assert(t, ok)

		assert.Check(t, is.Equal(got.SubjectID, IntegrationSubjectID))
		assert.Check(t, is.Equal(got.SubjectName, IntegrationDisplayName))
		assert.Check(t, is.Equal(got.OrganizationRole, OrganizationRoleType("")))
		assert.Check(t, got.Has(CapIntegrationActor|CapInternalOperation|CapBypassAuditLog))
		assert.Check(t, !got.Has(CapBypassOrgFilter))
		assert.Check(t, is.Equal(got.OrganizationID, "org-1"))
		assert.Check(t, is.DeepEqual(got.OrganizationIDs, []string{"org-1"}))
	})

	t.Run("subject-less caller gains integration actor identity", func(t *testing.T) {
		t.Parallel()

		original := &Caller{OrganizationID: "org-1", Capabilities: CapBypassOrgFilter | CapInternalOperation}
		ctx := WithCaller(context.Background(), original)
		got, ok := CallerFromContext(EnsureIntegrationCaller(ctx, "org-1"))
		assert.Assert(t, ok)

		assert.Check(t, is.Equal(got.SubjectID, IntegrationSubjectID))
		assert.Check(t, is.Equal(got.SubjectName, IntegrationDisplayName))
		assert.Check(t, is.Equal(got.SubjectEmail, IntegrationEmail))
		assert.Check(t, is.Equal(got.OrganizationID, "org-1"))
		assert.Check(t, got.Has(CapIntegrationActor))
		assert.Check(t, got.Has(CapBypassOrgFilter|CapInternalOperation))
		assert.Check(t, is.Equal(original.SubjectID, ""))
	})
}
