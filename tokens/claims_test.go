package tokens_test

import (
	"testing"

	"github.com/theopenlane/utils/ulids"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/theopenlane/iam/tokens"
)

func TestClaimsParseOrgID(t *testing.T) {
	claims := &tokens.Claims{}
	assert.Check(t, is.Equal(claims.ParseOrgID(), ulids.Null))

	claims.OrgID = "notvalid"
	assert.Check(t, is.Equal(claims.ParseOrgID(), ulids.Null))

	orgID := ulids.New()
	claims.OrgID = orgID.String()
	assert.Check(t, is.Equal(claims.ParseOrgID(), orgID))
}

func TestClaimsParseUserID(t *testing.T) {
	claims := &tokens.Claims{}
	assert.Check(t, is.Equal(claims.ParseUserID(), ulids.Null))

	claims.UserID = "notvalid"
	assert.Check(t, is.Equal(claims.ParseUserID(), ulids.Null))

	userID := ulids.New()
	claims.UserID = userID.String()
	assert.Check(t, is.Equal(claims.ParseUserID(), userID))
}

func TestClaimsHasScope(t *testing.T) {
	claims := &tokens.Claims{}
	assert.Check(t, !claims.HasScope("read", "programs"))

	claims.Scopes = tokens.PermissionScopes{
		Read:  []string{"programs"},
		Write: []string{"tasks"},
		Admin: []string{"controls"},
	}

	assert.Check(t, claims.HasScope("read", "programs"))
	assert.Check(t, !claims.HasScope("read", "tasks"))

	assert.Check(t, claims.HasScope("write", "tasks"))
	assert.Check(t, !claims.HasScope("write", "programs"))

	assert.Check(t, claims.HasScope("admin", "controls"))
	assert.Check(t, !claims.HasScope("admin", "programs"))
}

func TestClaimsHasModule(t *testing.T) {
	claims := &tokens.Claims{}
	assert.Check(t, !claims.HasModule("trust_center_module"))

	claims.Modules = []string{"base", "compliance_module", "trust_center_module"}

	assert.Check(t, claims.HasModule("base"))
	assert.Check(t, claims.HasModule("compliance_module"))
	assert.Check(t, claims.HasModule("trust_center_module"))
	assert.Check(t, !claims.HasModule("risk_management_module"))
}

func TestClaimsGetModules(t *testing.T) {
	claims := &tokens.Claims{}
	assert.Check(t, is.Len(claims.GetModules(), 0))

	claims.Modules = []string{"trust_center_module", "compliance_module", "base"}
	assert.Check(t, is.DeepEqual(claims.GetModules(), []string{"base", "compliance_module", "trust_center_module"}))
}
