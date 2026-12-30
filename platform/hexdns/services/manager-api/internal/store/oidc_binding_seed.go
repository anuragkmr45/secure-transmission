package store

import (
	"context"
	"strings"

	"hexdns.local/manager-api/internal/audit"
)

func (s *SeedStore) GetUserByOIDCIdentity(ctx context.Context, issuer string, subject string) (AuthUser, error) {
	if err := ctx.Err(); err != nil {
		return AuthUser{}, err
	}
	issuer = strings.TrimSpace(issuer)
	subject = strings.TrimSpace(subject)
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, binding := range s.oidcIdentityBindings {
		if binding.Issuer != issuer || binding.Subject != subject || binding.Status != "active" {
			continue
		}
		if user, found := s.userByIDLocked(binding.UserID); found {
			return cloneAuthUser(user), nil
		}
		return AuthUser{}, ErrNotFound
	}
	return AuthUser{}, ErrNotFound
}

func (s *SeedStore) CreateOIDCIdentityBinding(ctx context.Context, input OIDCIdentityBindingCreate, event audit.Event) (OIDCIdentityBinding, error) {
	if err := ctx.Err(); err != nil {
		return OIDCIdentityBinding{}, err
	}
	input.Issuer = strings.TrimSpace(input.Issuer)
	input.Subject = strings.TrimSpace(input.Subject)
	s.mu.Lock()
	defer s.mu.Unlock()
	user, found := s.userByIDLocked(input.UserID)
	if !found || user.Status != "active" {
		return OIDCIdentityBinding{}, ErrNotFound
	}
	for _, binding := range s.oidcIdentityBindings {
		if binding.Issuer == input.Issuer && (binding.Subject == input.Subject || binding.UserID == input.UserID) {
			return OIDCIdentityBinding{}, ErrDuplicate
		}
	}
	binding := OIDCIdentityBinding{
		ID:          nextID("oidc-binding", len(s.oidcIdentityBindings)+1),
		Issuer:      input.Issuer,
		Subject:     input.Subject,
		UserID:      user.ID,
		Username:    user.Username,
		DisplayName: user.DisplayName,
		Status:      "active",
		CreatedAt:   nowString(),
	}
	s.oidcIdentityBindings = append(s.oidcIdentityBindings, binding)
	event.ObjectID = binding.ID
	event.AfterValue = binding
	s.appendAuditLocked(event)
	return binding, nil
}

func (s *SeedStore) ListOIDCIdentityBindings(ctx context.Context) ([]OIDCIdentityBinding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	bindings := make([]OIDCIdentityBinding, len(s.oidcIdentityBindings))
	copy(bindings, s.oidcIdentityBindings)
	return bindings, nil
}

func (s *SeedStore) RevokeOIDCIdentityBinding(ctx context.Context, id string, event audit.Event) (OIDCIdentityBinding, error) {
	if err := ctx.Err(); err != nil {
		return OIDCIdentityBinding{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for index, binding := range s.oidcIdentityBindings {
		if binding.ID != id {
			continue
		}
		if binding.Status != "active" {
			return OIDCIdentityBinding{}, ErrConflict
		}
		before := binding
		binding.Status = "revoked"
		binding.RevokedAt = nowString()
		s.oidcIdentityBindings[index] = binding
		event.ObjectID = binding.ID
		event.BeforeValue = before
		event.AfterValue = binding
		s.appendAuditLocked(event)
		return binding, nil
	}
	return OIDCIdentityBinding{}, ErrNotFound
}
