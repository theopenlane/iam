package fgax

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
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
			assert.Equal(t, tc.want, NormalizeScope(tc.scope))
		})
	}
}

func TestScopeAliasesIsACopy(t *testing.T) {
	aliases := ScopeAliases()
	aliases[ReadScope] = "changed"

	assert.Equal(t, CanView, NormalizeScope(ReadScope))
}

func TestScopeRelation(t *testing.T) {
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
			assert.Equal(t, tc.want, ScopeRelation(tc.relation, tc.object))
		})
	}
}

func TestParseScopeRelation(t *testing.T) {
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
			relation, object, ok := ParseScopeRelation(tc.scope)
			assert.Equal(t, tc.wantOK, ok)
			assert.Equal(t, tc.wantRelation, relation)
			assert.Equal(t, tc.wantObject, object)
		})
	}
}

func TestScopeOptions(t *testing.T) {
	opts := ScopeOptions(testRelations)

	assert.Equal(t, []string{DeleteScope, ReadScope, WriteScope}, opts["control"])
	assert.Equal(t, []string{ReadScope, WriteScope}, opts["organization"])
	assert.Equal(t, []string{DeleteScope, ReadScope}, opts["api_token"])
	assert.NotContains(t, opts, "")
	assert.Empty(t, ScopeOptions(nil))
}

func TestScopeList(t *testing.T) {
	scopes := ScopeList(testRelations)

	assert.Contains(t, scopes, "control:read")
	assert.Contains(t, scopes, "api_token:delete")
	assert.NotContains(t, scopes, "control:create")
	assert.True(t, slices.IsSorted(scopes))
	assert.Empty(t, ScopeList(nil))
}

func TestCreateOptions(t *testing.T) {
	assert.Equal(t, []string{"control", "risk"}, CreateOptions(testRelations))
	assert.Empty(t, CreateOptions(nil))
}
