package main

import "testing"

func TestAPIAuthenticatorInterfacesPreserveDisabledNil(t *testing.T) {
	if apiOIDCAuthenticator(nil) != nil {
		t.Fatal("disabled OIDC authenticator must remain a nil API interface")
	}
	if apiLDAPAuthenticator(nil) != nil {
		t.Fatal("disabled LDAP authenticator must remain a nil API interface")
	}
}
