package auth_test

import (
	"context"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/theopenlane/iam/auth"
)

func TestCallerHasAny(t *testing.T) {
	t.Parallel()

	c := &auth.Caller{Capabilities: auth.CapBypassOrgFilter}

	assert.Check(t, c.HasAny(auth.CapBypassOrgFilter|auth.CapSystemAdmin))
	assert.Check(t, !c.HasAny(auth.CapSystemAdmin|auth.CapInternalRead))
}

func TestCallerHasInLineage(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		caller *auth.Caller
		want   bool
	}{
		{name: "nil caller", caller: nil, want: false},
		{name: "held directly", caller: &auth.Caller{Capabilities: auth.CapSystemAdmin}, want: true},
		{name: "held by original system admin", caller: &auth.Caller{OriginalSystemAdmin: &auth.Caller{Capabilities: auth.CapSystemAdmin}}, want: true},
		{name: "not held", caller: &auth.Caller{Capabilities: auth.CapInternalRead}, want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Check(t, is.Equal(tc.caller.HasInLineage(auth.CapSystemAdmin), tc.want))
		})
	}
}

func TestWithCapabilitiesReturnsCopy(t *testing.T) {
	t.Parallel()

	original := &auth.Caller{SubjectID: "user-1", Capabilities: auth.CapInternalRead}

	updated := original.WithCapabilities(auth.CapInternalOperation)

	assert.Check(t, !original.Has(auth.CapInternalOperation))
	assert.Check(t, updated.Has(auth.CapInternalRead|auth.CapInternalOperation))
	assert.Check(t, is.Equal(updated.SubjectID, "user-1"))
}

func TestWithoutCapabilitiesReturnsCopy(t *testing.T) {
	t.Parallel()

	original := &auth.Caller{Capabilities: auth.CapInternalRead | auth.CapInternalOperation}

	updated := original.WithoutCapabilities(auth.CapInternalOperation)

	assert.Check(t, original.Has(auth.CapInternalOperation))
	assert.Check(t, !updated.Has(auth.CapInternalOperation))
	assert.Check(t, updated.Has(auth.CapInternalRead))
}

func TestWithCallerCapabilitiesCreatesCallerWhenMissing(t *testing.T) {
	t.Parallel()

	c, ok := auth.CallerFromContext(auth.WithCallerCapabilities(context.Background(), auth.CapInternalOperation))
	assert.Assert(t, ok)

	assert.Check(t, c.Has(auth.CapInternalOperation))
	assert.Check(t, is.Len(c.SubjectID, 0))
}

func TestWithInternalOperationContextKeepsCallerIdentity(t *testing.T) {
	t.Parallel()

	original := &auth.Caller{SubjectID: "user-1", OrganizationID: "org-1", OrganizationIDs: []string{"org-1"}}

	c, ok := auth.CallerFromContext(auth.WithInternalOperationContext(auth.WithCaller(context.Background(), original)))
	assert.Assert(t, ok)

	assert.Check(t, is.Equal(c.SubjectID, "user-1"))
	assert.Check(t, is.Equal(c.OrganizationID, "org-1"))
	assert.Check(t, c.Has(auth.CapInternalOperation))
	assert.Check(t, !c.Has(auth.CapBypassOrgFilter))
	assert.Check(t, !original.Has(auth.CapInternalOperation))
}

func TestWithInternalCrossOrgContext(t *testing.T) {
	t.Parallel()

	c, ok := auth.CallerFromContext(auth.WithInternalCrossOrgContext(auth.WithCaller(context.Background(), &auth.Caller{SubjectID: "user-1"})))
	assert.Assert(t, ok)

	assert.Check(t, c.Has(auth.CapInternalOperation|auth.CapBypassOrgFilter))
}

func TestWithInternalReadContext(t *testing.T) {
	t.Parallel()

	original := &auth.Caller{SubjectID: "user-1", OrganizationID: "org-1", OrganizationIDs: []string{"org-1"}}

	ctx := auth.WithInternalReadContext(auth.WithCaller(context.Background(), original))

	c, ok := auth.CallerFromContext(ctx)
	assert.Assert(t, ok)

	assert.Check(t, is.Equal(c.SubjectID, "user-1"))
	assert.Check(t, is.Equal(c.OrganizationID, "org-1"))
	assert.Check(t, is.Equal(c.Capabilities, auth.CapInternalRead))
	assert.Check(t, auth.IsInternalReadRequest(ctx))
	assert.Check(t, !auth.IsInternalRequest(ctx))
	assert.Check(t, !auth.HasCrossOrgCapabilities(ctx))
	assert.Check(t, !original.Has(auth.CapInternalRead))
}

func TestWithInternalReadCrossOrgContext(t *testing.T) {
	t.Parallel()

	ctx := auth.WithInternalReadCrossOrgContext(auth.WithCaller(context.Background(), &auth.Caller{SubjectID: "user-1"}))

	c, ok := auth.CallerFromContext(ctx)
	assert.Assert(t, ok)

	assert.Check(t, is.Equal(c.SubjectID, "user-1"))
	assert.Check(t, is.Equal(c.Capabilities, auth.CapInternalRead|auth.CapBypassOrgFilter))
	assert.Check(t, auth.IsInternalReadRequest(ctx))
	assert.Check(t, auth.HasCrossOrgCapabilities(ctx))
	assert.Check(t, !auth.IsInternalRequest(ctx))
}

func TestWithCallerReplacesCapabilities(t *testing.T) {
	t.Parallel()

	ctx := auth.WithInternalOperationContext(context.Background())
	ctx = auth.WithCaller(ctx, &auth.Caller{SubjectID: "user-1"})

	assert.Check(t, !auth.IsInternalRequest(ctx))
}

func TestWithOrganizationBootstrapCapabilities(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		ctx         context.Context
		wantSubject string
	}{
		{name: "no caller", ctx: context.Background(), wantSubject: ""},
		{name: "existing caller", ctx: auth.WithCaller(context.Background(), &auth.Caller{SubjectID: "user-1"}), wantSubject: "user-1"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c, ok := auth.CallerFromContext(auth.WithOrganizationBootstrapCapabilities(tc.ctx))
			assert.Assert(t, ok)

			assert.Check(t, c.Has(auth.CapabilitiesForOrgBootstrap()))
			assert.Check(t, is.Equal(c.SubjectID, tc.wantSubject))
		})
	}
}

func TestWithOrgInternalCallerDropsUser(t *testing.T) {
	t.Parallel()

	ctx := auth.WithCaller(context.Background(), &auth.Caller{SubjectID: "user-1", Capabilities: auth.CapSystemAdmin})

	c, ok := auth.CallerFromContext(auth.WithOrgInternalCaller(ctx, "org-1"))
	assert.Assert(t, ok)

	assert.Check(t, is.Len(c.SubjectID, 0))
	assert.Check(t, is.Equal(c.OrganizationID, "org-1"))
	assert.Check(t, is.Equal(c.Capabilities, auth.CapInternalOperation))
}

func TestWithSystemSweepContext(t *testing.T) {
	t.Parallel()

	c, ok := auth.CallerFromContext(auth.WithSystemSweepContext(context.Background()))
	assert.Assert(t, ok)

	assert.Check(t, is.Equal(c.Capabilities, auth.CapBypassOrgFilter|auth.CapInternalOperation|auth.CapSystemSweep))
}

func TestCapabilitiesForSystemAdmin(t *testing.T) {
	t.Parallel()

	assert.Check(t, is.Equal(auth.CapabilitiesForSystemAdmin(true), auth.CapSystemAdmin|auth.CapBypassOrgFilter|auth.CapBypassFeatureCheck))
	assert.Check(t, is.Equal(auth.CapabilitiesForSystemAdmin(false), auth.Capability(0)))
}

func TestContextCapabilityChecks(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name             string
		ctx              context.Context
		wantInternal     bool
		wantInternalRead bool
		wantCrossOrg     bool
		wantFullSystem   bool
		wantLineageAdmin bool
	}{
		{
			name: "no caller",
			ctx:  context.Background(),
		},
		{
			name:             "internal operation",
			ctx:              auth.WithCaller(context.Background(), &auth.Caller{Capabilities: auth.CapInternalOperation}),
			wantInternal:     true,
			wantInternalRead: true,
		},
		{
			name:             "fga bypass",
			ctx:              auth.WithCaller(context.Background(), &auth.Caller{Capabilities: auth.CapInternalRead}),
			wantInternalRead: true,
		},
		{
			name:         "org filter bypass",
			ctx:          auth.WithCaller(context.Background(), &auth.Caller{Capabilities: auth.CapBypassOrgFilter}),
			wantCrossOrg: true,
		},
		{
			name:             "system admin",
			ctx:              auth.WithCaller(context.Background(), &auth.Caller{Capabilities: auth.CapSystemAdmin}),
			wantCrossOrg:     true,
			wantLineageAdmin: true,
		},
		{
			name:             "system sweep",
			ctx:              auth.WithSystemSweepContext(context.Background()),
			wantInternal:     true,
			wantInternalRead: true,
			wantCrossOrg:     true,
			wantFullSystem:   true,
		},
		{
			name:             "impersonating system admin",
			ctx:              auth.WithCaller(context.Background(), &auth.Caller{OriginalSystemAdmin: &auth.Caller{Capabilities: auth.CapSystemAdmin}}),
			wantLineageAdmin: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Check(t, is.Equal(auth.IsInternalRequest(tc.ctx), tc.wantInternal))
			assert.Check(t, is.Equal(auth.IsInternalReadRequest(tc.ctx), tc.wantInternalRead))
			assert.Check(t, is.Equal(auth.HasCrossOrgCapabilities(tc.ctx), tc.wantCrossOrg))
			assert.Check(t, is.Equal(auth.HasFullSystemCapabilities(tc.ctx), tc.wantFullSystem))
			assert.Check(t, is.Equal(auth.HasInLineageContextCaller(tc.ctx, auth.CapSystemAdmin), tc.wantLineageAdmin))
		})
	}
}

func TestIsInternalRequestDoesNotCreateCaller(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	auth.IsInternalRequest(ctx)

	_, ok := auth.CallerFromContext(ctx)
	assert.Check(t, !ok)
}

func TestCallerFromContextNilCaller(t *testing.T) {
	t.Parallel()

	_, ok := auth.CallerFromContext(auth.WithCaller(context.Background(), nil))

	assert.Check(t, !ok)
}

func TestWithCallerScopedToOrg(t *testing.T) {
	t.Parallel()

	original := &auth.Caller{SubjectID: "user-1", OrganizationID: "org-1", OrganizationIDs: []string{"org-1", "org-2"}}
	ctx := auth.WithCaller(context.Background(), original)

	scoped, ok := auth.CallerFromContext(auth.WithCallerScopedToOrg(ctx, "org-2"))
	assert.Assert(t, ok)

	assert.Check(t, is.Equal(scoped.SubjectID, "user-1"))
	assert.Check(t, is.Equal(scoped.OrganizationID, "org-2"))
	assert.Check(t, is.DeepEqual(scoped.OrganizationIDs, []string{"org-2"}))

	assert.Check(t, is.Equal(original.OrganizationID, "org-1"))
	assert.Check(t, is.Len(original.OrganizationIDs, 2))

	assert.Check(t, is.Equal(auth.WithCallerScopedToOrg(ctx, ""), ctx))

	_, ok = auth.CallerFromContext(auth.WithCallerScopedToOrg(context.Background(), "org-1"))
	assert.Check(t, !ok)
}

func TestIsTrustCenterUserCaller(t *testing.T) {
	t.Parallel()

	visitor := auth.NewTrustCenterCaller("org-1", "anon-1", "Visitor", "visitor@example.com")

	tests := []struct {
		name   string
		ctx    context.Context
		wantOK bool
		wantTC string
	}{
		{
			name:   "valid visitor",
			ctx:    auth.ActiveTrustCenterIDKey.Set(auth.WithCaller(context.Background(), visitor), "tc-1"),
			wantOK: true,
			wantTC: "tc-1",
		},
		{
			name: "missing trust center id",
			ctx:  auth.WithCaller(context.Background(), visitor),
		},
		{
			name: "missing email",
			ctx:  auth.ActiveTrustCenterIDKey.Set(auth.WithCaller(context.Background(), auth.NewTrustCenterCaller("org-1", "anon-1", "Visitor", "")), "tc-1"),
		},
		{
			name: "missing org",
			ctx:  auth.ActiveTrustCenterIDKey.Set(auth.WithCaller(context.Background(), auth.NewTrustCenterCaller("", "anon-1", "Visitor", "visitor@example.com")), "tc-1"),
		},
		{
			name: "not a trust center caller",
			ctx:  auth.ActiveTrustCenterIDKey.Set(auth.WithCaller(context.Background(), &auth.Caller{SubjectID: "user-1", SubjectEmail: "user@example.com", OrganizationID: "org-1"}), "tc-1"),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c, tcID, ok := auth.GetTrustCenterUserCaller(tc.ctx)

			assert.Check(t, is.Equal(ok, tc.wantOK))
			assert.Check(t, is.Equal(tcID, tc.wantTC))

			if tc.wantOK {
				assert.Check(t, c != nil)
			}
		})
	}
}

func TestGetTrustCenterUserCaller(t *testing.T) {
	t.Parallel()

	visitor := auth.NewTrustCenterCaller("org-1", "anon-1", "Visitor", "visitor@example.com")
	ctx := auth.ActiveTrustCenterIDKey.Set(auth.WithCaller(context.Background(), visitor), "tc-1")

	_, ok := auth.GetVerifiedTrustCenterUserCaller(ctx, "tc-1")
	assert.Check(t, ok)

	_, ok = auth.GetVerifiedTrustCenterUserCaller(ctx, "tc-2")
	assert.Check(t, !ok)
}

func TestHasOrgAdminAccess(t *testing.T) {
	t.Parallel()

	tests := []struct {
		role auth.OrganizationRoleType
		want bool
	}{
		{role: auth.OwnerRole, want: true},
		{role: auth.SuperAdminRole, want: true},
		{role: auth.AdminRole, want: true},
		{role: auth.MemberRole, want: false},
		{role: auth.AnonymousRole, want: false},
	}

	for _, tc := range tests {
		t.Run(string(tc.role), func(t *testing.T) {
			t.Parallel()

			assert.Check(t, is.Equal(tc.role.HasOrgAdminAccess(), tc.want))
		})
	}
}

func TestIsUserlessContext(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		ctx  context.Context
		want bool
	}{
		{name: "no caller", ctx: context.Background(), want: false},
		{name: "user", ctx: auth.WithCaller(context.Background(), &auth.Caller{SubjectID: "user-1", AuthenticationType: auth.JWTAuthentication}), want: false},
		{name: "api token", ctx: auth.WithCaller(context.Background(), &auth.Caller{SubjectID: "token-1", AuthenticationType: auth.APITokenAuthentication}), want: true},
		{name: "oauth app", ctx: auth.WithCaller(context.Background(), &auth.Caller{SubjectID: "grant-1", AuthenticationType: auth.OAuthAppAuthentication}), want: true},
		{name: "oauth", ctx: auth.WithCaller(context.Background(), &auth.Caller{SubjectID: "user-1", AuthenticationType: auth.OAuthAuthentication}), want: false},
		{name: "org support", ctx: auth.WithCaller(context.Background(), auth.NewOrgSupportCaller("org-1", "support-1", "Support", "support@example.com")), want: true},
		{name: "integration actor", ctx: auth.EnsureIntegrationCaller(auth.WithCaller(context.Background(), &auth.Caller{SubjectID: "user-1", AuthenticationType: auth.JWTAuthentication}), "org-1"), want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Check(t, is.Equal(auth.IsUserlessContext(tc.ctx), tc.want))
		})
	}
}

func TestIsImpersonatedCallerContext(t *testing.T) {
	t.Parallel()

	impersonated := &auth.Caller{SubjectID: "user-1", Impersonation: &auth.ImpersonationContext{ImpersonatorID: "admin-1"}}

	id, ok := auth.IsImpersonatedCallerContext(auth.WithCaller(context.Background(), impersonated))
	assert.Check(t, ok)
	assert.Check(t, is.Equal(id, "admin-1"))

	_, ok = auth.IsImpersonatedCallerContext(auth.WithCaller(context.Background(), &auth.Caller{SubjectID: "user-1"}))
	assert.Check(t, !ok)

	_, ok = auth.IsImpersonatedCallerContext(context.Background())
	assert.Check(t, !ok)
}
