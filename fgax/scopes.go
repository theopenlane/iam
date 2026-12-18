package fgax

import (
	"maps"
	"slices"
	"strings"
)

const (
	// ReadScope is the scope verb for can_view
	ReadScope = "read"
	// WriteScope is the scope verb for can_edit
	WriteScope = "write"
	// DeleteScope is the scope verb for can_delete
	DeleteScope = "delete"

	// scopePartsCount is the expected number of parts when splitting a scope like "control:write"
	scopePartsCount = 2
)

// aliasToRelation maps the read, write, and delete verbs to their relations
var aliasToRelation = map[string]string{
	ReadScope:   CanView,
	WriteScope:  CanEdit,
	DeleteScope: CanDelete,
}

// ScopeRelation returns the relation for a base relation on an object, such as can_edit_control
func ScopeRelation(relation, object string) string {
	return relation + "_" + object
}

// NormalizeScope returns the relation name for a provided scope, handling common aliases
// Accepts object:verb (e.g., control:write) and simple verbs (read/write/delete)
func NormalizeScope(scope string) string {
	normalized := strings.ToLower(strings.TrimSpace(scope))
	if normalized == "" {
		return ""
	}

	if parts := strings.SplitN(normalized, ":", scopePartsCount); len(parts) == scopePartsCount && parts[1] != "" {
		return ScopeRelation(relationForVerb(parts[1]), parts[0])
	}

	return relationForVerb(normalized)
}

// ScopeAliases returns a copy of the read, write, and delete aliases and the relations they map to
func ScopeAliases() map[string]string {
	return maps.Clone(aliasToRelation)
}

// ParseScopeRelation returns the base relation and object of a read, write, or delete scope,
// such as can_edit and control for control:write
func ParseScopeRelation(scope string) (relation, object string, ok bool) {
	normalized := NormalizeScope(scope)

	for _, rel := range aliasToRelation {
		if obj, found := strings.CutPrefix(normalized, rel+"_"); found && obj != "" {
			return rel, obj, true
		}
	}

	return "", "", false
}

// ScopeOptions groups the read, write, and delete verbs of the given relations by object
func ScopeOptions(relations []string) map[string][]string {
	relToVerb := make(map[string]string, len(aliasToRelation))
	for verb, rel := range aliasToRelation {
		relToVerb[rel] = verb
	}

	opts := make(map[string][]string)

	for _, scope := range relations {
		relation, object, ok := ParseScopeRelation(scope)
		if !ok {
			continue
		}

		opts[object] = append(opts[object], relToVerb[relation])
	}

	for object := range opts {
		slices.Sort(opts[object])
	}

	return opts
}

// ScopeList returns every object:verb scope among the given relations, sorted
func ScopeList(relations []string) []string {
	var scopes []string

	for object, verbs := range ScopeOptions(relations) {
		for _, verb := range verbs {
			scopes = append(scopes, object+":"+verb)
		}
	}

	slices.Sort(scopes)

	return scopes
}

// CreateOptions returns the objects with a can_create relation among the given relations, sorted
func CreateOptions(relations []string) []string {
	var objects []string

	for _, scope := range relations {
		if object, ok := strings.CutPrefix(scope, CanCreate+"_"); ok && object != "" {
			objects = append(objects, object)
		}
	}

	slices.Sort(objects)

	return objects
}

// relationForVerb returns the relation a verb alias maps to, or the verb unchanged
func relationForVerb(verb string) string {
	if rel, ok := aliasToRelation[verb]; ok {
		return rel
	}

	return verb
}
