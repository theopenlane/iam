package entfga

import (
	"strings"
	"text/template"

	"entgo.io/ent/entc/gen"
	"github.com/stoewer/go-strcase"
)

// extractObjectType gets the key that is used for the object type
func extractObjectType(val any) string {
	if val == nil {
		return ""
	}

	objectType, ok := val.(string)
	if !ok {
		return ""
	}

	return objectType
}

// extractDefaultObjectType gets the key that is used for the object type
// based on the schema name
func extractDefaultObjectType(val any) string {
	if val == nil {
		return ""
	}

	schemaName, ok := val.(string)
	if !ok {
		return ""
	}

	schemaName = strcase.SnakeCase(schemaName)

	return strings.Trim(strings.ReplaceAll(schemaName, "history", ""), "_")
}

// hasMutationInputSet checks if the annotation for MutationInputs is set on the schema
// this annotation would look like:
// `entgql.Mutations(entgql.MutationCreate(), entgql.MutationUpdate()),`
// on an ent schema
func hasMutationInputSet(val any) bool {
	annotation, ok := val.(map[string]any)
	if !ok {
		return false
	}

	if res, ok := annotation["MutationInputs"]; ok && res != nil {
		return true
	}

	return false
}

// extractIncludeHooks gets the key that is used to determine if the hooks should be included
func extractIncludeHooks(val any) bool {
	includeHooks, ok := val.(bool)
	if !ok {
		return true
	}

	return includeHooks
}

// parseTemplate parses the template and sets values in the template
func parseTemplate(name, path string) *gen.Template {
	t := gen.NewTemplate(name)
	t.Funcs(template.FuncMap{
		"extractObjectType":   extractObjectType,
		"extractIncludeHooks": extractIncludeHooks,
		"ToUpperCamel":        strcase.UpperCamelCase,
		"ToLower":             strings.ToLower,
	})

	return gen.MustParse(t.ParseFS(_templates, path))
}
