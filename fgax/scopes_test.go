package fgax

import (
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

var testRelations = []string{
	"can_view_control",
	"can_edit_control",
	"can_delete_control",
	"can_view_organization",
	"can_edit_organization",
	"can_view_api_token",
	"can_delete_api_token",
	"can_create_control",
	"can_create_risk",
	"can_view",
	"audit_log_viewer",
}

func TestNormalizeScope(t *testing.T) {
	t.Parallel()

	tests := []struct {
		scope string
		want  string
	}{
		{scope: ReadScope, want: CanView},
		{scope: WriteScope, want: CanEdit},
		{scope: DeleteScope, want: CanDelete},
		{scope: "control:write", want: "can_edit_control"},
		{scope: "evidence:read", want: "can_view_evidence"},
		{scope: "api_token:read", want: "can_view_api_token"},
		{scope: "api_token:write", want: "can_edit_api_token"},
		{scope: " Risk:Delete ", want: "can_delete_risk"},
		{scope: "can_view_control", want: "can_view_control"},
		{scope: "control:", want: "control:"},
		{scope: "", want: ""},
	}

	for _, tc := range tests {
		t.Run(tc.scope, func(t *testing.T) {
			t.Parallel()

			assert.Check(t, is.Equal(NormalizeScope(tc.scope), tc.want))
		})
	}
}

func TestScopeAliasesIsACopy(t *testing.T) {
	t.Parallel()

	aliases := ScopeAliases()
	aliases[ReadScope] = "changed"

	assert.Check(t, is.Equal(NormalizeScope(ReadScope), CanView))
}

func TestScopeRelation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		relation string
		object   string
		want     string
	}{
		{relation: CanView, object: "control", want: "can_view_control"},
		{relation: CanEdit, object: "vendor_risk_score", want: "can_edit_vendor_risk_score"},
		{relation: CanDelete, object: "api_token", want: "can_delete_api_token"},
		{relation: CanCreate, object: "risk", want: "can_create_risk"},
	}

	for _, tc := range tests {
		t.Run(tc.want, func(t *testing.T) {
			t.Parallel()

			assert.Check(t, is.Equal(ScopeRelation(tc.relation, tc.object), tc.want))
		})
	}
}

func TestParseScopeRelation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		scope        string
		wantRelation string
		wantObject   string
		wantOK       bool
	}{
		{scope: "control:read", wantRelation: CanView, wantObject: "control", wantOK: true},
		{scope: "vendor_risk_score:write", wantRelation: CanEdit, wantObject: "vendor_risk_score", wantOK: true},
		{scope: "Risk:Delete", wantRelation: CanDelete, wantObject: "risk", wantOK: true},
		{scope: "control:admin"},
		{scope: ReadScope},
		{scope: ""},
	}

	for _, tc := range tests {
		t.Run(tc.scope, func(t *testing.T) {
			t.Parallel()

			relation, object, ok := ParseScopeRelation(tc.scope)
			assert.Check(t, is.Equal(ok, tc.wantOK))
			assert.Check(t, is.Equal(relation, tc.wantRelation))
			assert.Check(t, is.Equal(object, tc.wantObject))
		})
	}
}

func TestScopeOptions(t *testing.T) {
	t.Parallel()

	assert.Check(t, is.DeepEqual(ScopeOptions(testRelations), map[string][]string{
		"control":      {DeleteScope, ReadScope, WriteScope},
		"organization": {ReadScope, WriteScope},
		"api_token":    {DeleteScope, ReadScope},
	}))
	assert.Check(t, is.Len(ScopeOptions(nil), 0))
}

func TestScopeList(t *testing.T) {
	t.Parallel()

	assert.Check(t, is.DeepEqual(ScopeList(testRelations), []string{
		"api_token:delete",
		"api_token:read",
		"control:delete",
		"control:read",
		"control:write",
		"organization:read",
		"organization:write",
	}))
	assert.Check(t, is.Len(ScopeList(nil), 0))
}

func TestCreateOptions(t *testing.T) {
	t.Parallel()

	assert.Check(t, is.DeepEqual(CreateOptions(testRelations), []string{"control", "risk"}))
	assert.Check(t, is.Len(CreateOptions(nil), 0))
}
