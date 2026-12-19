package fgax

import (
	"testing"

	openfga "github.com/openfga/go-sdk"
	typesystem "github.com/openfga/openfga/pkg/typesystem"
	"google.golang.org/protobuf/testing/protocmp"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

func TestNewDirectRelation(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name        string
		role        string
		expectedRes openfga.Userset
	}{
		{
			name: "new admin role",
			role: "admin",
			expectedRes: openfga.Userset{
				This: &map[string]any{
					"admin": typesystem.This(),
				},
			},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			userset := newDirectRelation(tc.role)

			assert.Check(t, is.DeepEqual(userset, tc.expectedRes, protocmp.Transform()))
		})
	}
}

func TestNewComputedUsersetRelation(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name        string
		relation    string
		expectedRes openfga.Userset
	}{
		{
			name:     "new relation",
			relation: "meow",
			expectedRes: openfga.Userset{
				ComputedUserset: &openfga.ObjectRelation{
					Relation: new("meow"),
				},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			userset := newComputedUsersetRelation(tc.relation)

			assert.Check(t, is.DeepEqual(userset, tc.expectedRes))
		})
	}
}

func TestNewTupleUsersetRelation(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name         string
		relation     string
		fromRelation string
		expectedRes  openfga.Userset
	}{
		{
			name:         "new tuple userset relation",
			relation:     "relation",
			fromRelation: "fromRelation",
			expectedRes: openfga.Userset{
				TupleToUserset: &openfga.TupleToUserset{
					Tupleset: openfga.ObjectRelation{
						Relation: new("fromRelation"),
					},
					ComputedUserset: openfga.ObjectRelation{
						Relation: new("relation"),
					},
				},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			userset := newTupleUsersetRelation(tc.relation, tc.fromRelation)

			assert.Check(t, is.DeepEqual(userset, tc.expectedRes))
		})
	}
}

func TestCreateNewMetadata(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name       string
		relation   string
		userType   string
		expectedRD map[string]openfga.RelationMetadata
	}{
		{
			name:     "empty user type, not direct",
			relation: "relation",
			userType: "",
			expectedRD: map[string]openfga.RelationMetadata{
				"relation": {
					DirectlyRelatedUserTypes: &[]openfga.RelationReference{},
				},
			},
		},
		{
			name:     "non-empty user type, direct relation",
			relation: "relation",
			userType: "user",
			expectedRD: map[string]openfga.RelationMetadata{
				"relation": {
					DirectlyRelatedUserTypes: &[]openfga.RelationReference{
						{
							Type: "user",
						},
					},
				},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rd := createNewMetadata(tc.relation, tc.userType)

			assert.Check(t, is.DeepEqual(rd, tc.expectedRD))
		})
	}
}

func TestCreateUsersets(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name           string
		role           string
		relations      []RelationSetting
		expectedUses   []openfga.Userset
		expectedDirect string
	}{
		{
			name: "direct relation",
			role: "admin",
			relations: []RelationSetting{
				{
					IsDirect: true,
					Relation: "admin",
				},
			},
			expectedUses: []openfga.Userset{
				{
					This: &map[string]any{
						"admin": typesystem.This(),
					},
				},
			},
			expectedDirect: "admin",
		},
		{
			name: "tuple set for a from relation",
			role: "user",
			relations: []RelationSetting{
				{
					Relation:     "relation",
					FromRelation: "fromRelation",
				},
			},
			expectedUses: []openfga.Userset{
				{
					TupleToUserset: &openfga.TupleToUserset{
						Tupleset: openfga.ObjectRelation{
							Relation: new("fromRelation"),
						},
						ComputedUserset: openfga.ObjectRelation{
							Relation: new("relation"),
						},
					},
				},
			},
			expectedDirect: "",
		},
		{
			name: "computed userset",
			role: "user",
			relations: []RelationSetting{
				{
					Relation: "relation",
				},
			},
			expectedUses: []openfga.Userset{
				{
					ComputedUserset: &openfga.ObjectRelation{
						Relation: new("relation"),
					},
				},
			},
			expectedDirect: "",
		},
		{
			name: "multiple relations with direct",
			role: "user",
			relations: []RelationSetting{
				{
					Relation: "relation",
				},
				{
					IsDirect: true,
					Relation: "admin",
				},
			},
			expectedUses: []openfga.Userset{
				{
					ComputedUserset: &openfga.ObjectRelation{
						Relation: new("relation"),
					},
				},
				{
					This: &map[string]any{
						"user": typesystem.This(),
					},
				},
			},
			expectedDirect: "admin",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			uses, directRelation := createUsersets(RoleRequest{
				Role:      tc.role,
				Relations: tc.relations,
			})

			assert.Check(t, is.DeepEqual(uses, tc.expectedUses, protocmp.Transform()))
			assert.Check(t, is.Equal(directRelation, tc.expectedDirect))
		})
	}
}

func TestGenerateUserset(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name                string
		role                string
		relations           []RelationSetting
		relationCombination RelationCombination
		expectedUserset     openfga.Userset
		expectedMetadata    *openfga.Metadata
	}{
		{
			name: "intersection combination",
			role: "admin",
			relations: []RelationSetting{
				{
					IsDirect: true,
					Relation: "user",
				},
				{
					Relation: "member",
				},
			},
			relationCombination: Intersection,
			expectedUserset: openfga.Userset{
				Intersection: &openfga.Usersets{
					Child: []openfga.Userset{
						{
							This: &map[string]any{
								"admin": typesystem.This(),
							},
						},
						{
							ComputedUserset: &openfga.ObjectRelation{
								Relation: new("member"),
							},
						},
					},
				},
			},
			expectedMetadata: &openfga.Metadata{
				Relations: &map[string]openfga.RelationMetadata{
					"admin": {
						DirectlyRelatedUserTypes: &[]openfga.RelationReference{
							{
								Type: "user",
							},
						},
					},
				},
			},
		},
		{
			name: "union combination",
			role: "user",
			relations: []RelationSetting{
				{
					Relation:     "relation",
					FromRelation: "fromRelation",
				},
				{
					Relation: "member",
				},
			},
			relationCombination: Union,
			expectedUserset: openfga.Userset{
				Union: &openfga.Usersets{
					Child: []openfga.Userset{
						{
							TupleToUserset: &openfga.TupleToUserset{
								Tupleset: openfga.ObjectRelation{
									Relation: new("fromRelation"),
								},
								ComputedUserset: openfga.ObjectRelation{
									Relation: new("relation"),
								},
							},
						},
						{
							ComputedUserset: &openfga.ObjectRelation{
								Relation: new("member"),
							},
						},
					},
				},
			},
			expectedMetadata: &openfga.Metadata{
				Relations: &map[string]openfga.RelationMetadata{
					"user": {
						DirectlyRelatedUserTypes: &[]openfga.RelationReference{},
					},
				},
			},
		},
		{
			name: "default combination with one userset",
			role: "user",
			relations: []RelationSetting{
				{
					Relation: "relation",
				},
			},
			relationCombination: "",
			expectedUserset: openfga.Userset{
				ComputedUserset: &openfga.ObjectRelation{
					Relation: new("relation"),
				},
			},
			expectedMetadata: &openfga.Metadata{
				Relations: &map[string]openfga.RelationMetadata{
					"user": {
						DirectlyRelatedUserTypes: &[]openfga.RelationReference{},
					},
				},
			},
		},
		{
			name: "default combination with multiple usersets",
			role: "user",
			relations: []RelationSetting{
				{
					Relation: "relation",
				},
				{
					IsDirect: true,
					Relation: "admin",
				},
			},
			relationCombination: "",
			expectedUserset: openfga.Userset{
				Union: &openfga.Usersets{
					Child: []openfga.Userset{
						{
							ComputedUserset: &openfga.ObjectRelation{
								Relation: new("relation"),
							},
						},
						{
							This: &map[string]any{
								"user": typesystem.This(),
							},
						},
					},
				},
			},
			expectedMetadata: &openfga.Metadata{
				Relations: &map[string]openfga.RelationMetadata{
					"user": {
						DirectlyRelatedUserTypes: &[]openfga.RelationReference{
							{
								Type: "admin",
							},
						},
					},
				},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			userset, metadata := generateUserset(RoleRequest{
				Role:                tc.role,
				Relations:           tc.relations,
				RelationCombination: tc.relationCombination,
			})

			assert.Check(t, is.DeepEqual(userset, tc.expectedUserset, protocmp.Transform()))
			assert.Check(t, is.DeepEqual(metadata, tc.expectedMetadata))
		})
	}
}
