package config

import "testing"

// The empty-key case is the reason Validate exists: sha256("") is a valid AES-256
// key, so encryption succeeds silently and every credential is protected by a
// constant anyone can compute. This is the exact failure that reached production
// in fleet-lite-app.
func TestValidate_RejectsEmptyEncKeyOutsideLocal(t *testing.T) {
	for _, env := range []string{"prod", "dev", "staging"} {
		s := &Settings{Environment: env, TenantSecretEncKey: ""}
		if err := s.Validate(); err == nil {
			t.Errorf("environment %q: expected an error for an empty TENANT_SECRET_ENC_KEY, got nil", env)
		}
	}
}

func TestValidate_AllowsEmptyEncKeyLocally(t *testing.T) {
	s := &Settings{Environment: "local", TenantSecretEncKey: ""}
	if err := s.Validate(); err != nil {
		t.Errorf("environment %q: expected no error locally, got %v", s.Environment, err)
	}
}

// An unset ENVIRONMENT must NOT be treated as local. A deployment that forgets
// the variable would otherwise start with an empty key and encrypt tenant
// credentials under sha256("") — the exact silent failure Validate exists to
// block. Only the explicit "local" value unlocks an empty key.
func TestValidate_RejectsEmptyEncKeyWhenEnvironmentUnset(t *testing.T) {
	for _, env := range []string{"", "localdev", "development"} {
		s := &Settings{Environment: env, TenantSecretEncKey: ""}
		if err := s.Validate(); err == nil {
			t.Errorf("environment %q: expected an error for an empty TENANT_SECRET_ENC_KEY, got nil", env)
		}
	}
}

func TestValidate_AllowsSetEncKey(t *testing.T) {
	s := &Settings{Environment: "prod", TenantSecretEncKey: "a-real-key"}
	if err := s.Validate(); err != nil {
		t.Errorf("expected no error with a key set, got %v", err)
	}
}
