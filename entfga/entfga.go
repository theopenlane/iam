package entfga

import (
	"embed"

	"entgo.io/ent/entc"
	"entgo.io/ent/entc/gen"
)

var (
	//go:embed templates/*
	_templates embed.FS
)

type Config struct {
	// SoftDeletes is used to determine if the schema uses soft deletes
	SoftDeletes bool
}

func (c Config) Name() string {
	return "AuthzConfig"
}

// AuthzExtension implements entc.Extension.
type AuthzExtension struct {
	entc.DefaultExtension
	config *Config
}

type ConfigOption = func(*Config)

// New creates a new fga extension with the provided config options
func New(opts ...ConfigOption) *AuthzExtension {
	extension := &AuthzExtension{config: &Config{}}

	for _, opt := range opts {
		opt(extension.config)
	}

	return extension
}

// WithSoftDeletes ensure the delete hook is still used even when soft deletes
// change the Op to Update
func WithSoftDeletes() ConfigOption {
	return func(c *Config) {
		c.SoftDeletes = true
	}
}

// Templates returns the generated templates which include the client and authz from mutation
func (e *AuthzExtension) Templates() []*gen.Template {
	templates := []*gen.Template{
		parseTemplate("authzFromMutation", "templates/authzFromMutation.tmpl"),
		parseTemplate("client", "templates/client.tmpl"),
	}

	return templates
}

// Annotations of the AuthzExtension
func (e *AuthzExtension) Annotations() []entc.Annotation {
	return []entc.Annotation{
		e.config,
	}
}
