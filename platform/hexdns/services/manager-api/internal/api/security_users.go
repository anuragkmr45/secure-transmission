package api

import (
	"context"
	"net/http"
	"net/mail"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/store"
)

const maxSecurityUserBodyBytes int64 = 16 * 1024

var usernamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,62}[a-z0-9]$`)

type securityUserCreateRequest struct {
	Username               string   `json:"username"`
	DisplayName            string   `json:"displayName"`
	Email                  string   `json:"email"`
	Enabled                *bool    `json:"enabled"`
	Roles                  []string `json:"roles"`
	AuthenticationProvider string   `json:"authenticationProvider"`
	TemporaryPassword      string   `json:"temporaryPassword"`
	ForcePasswordChange    *bool    `json:"forcePasswordChange"`
}

type securityUserPatchRequest struct {
	DisplayName     *string `json:"displayName"`
	Email           *string `json:"email"`
	Enabled         *bool   `json:"enabled"`
	ExpectedVersion *int    `json:"expectedVersion"`
}

type securityUserRolesRequest struct {
	Roles           []string `json:"roles"`
	ExpectedVersion *int     `json:"expectedVersion"`
}

type securityUserResponse struct {
	ID                string                 `json:"id"`
	Username          string                 `json:"username"`
	DisplayName       string                 `json:"displayName"`
	Email             string                 `json:"email,omitempty"`
	Enabled           bool                   `json:"enabled"`
	Status            string                 `json:"status"`
	Roles             []string               `json:"roles"`
	Version           int                    `json:"version"`
	ProvisioningState string                 `json:"provisioningState"`
	Identity          map[string]string      `json:"identity"`
	Links             map[string]string      `json:"links,omitempty"`
	Metadata          map[string]interface{} `json:"metadata,omitempty"`
}

type securityRoleResponse struct {
	ID                  string   `json:"id"`
	Name                string   `json:"name"`
	Description         string   `json:"description"`
	Permissions         []string `json:"permissions"`
	HighPrivilege       bool     `json:"highPrivilege"`
	Assignable          bool     `json:"assignable"`
	AssignmentWarning   string   `json:"assignmentWarning,omitempty"`
	ProviderRoleExposed bool     `json:"providerRoleExposed"`
}

func (s *Server) listSecurityUsers(w http.ResponseWriter, r *http.Request) {
	filter, ok := securityUserListFilter(w, r)
	if !ok {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	users, err := s.store.ListUsers(r.Context(), filter)
	if err != nil {
		s.writeStoreError(w, r, err, "USER_LIST_FAILED", "could not list users")
		return
	}
	response := make([]securityUserResponse, 0, len(users))
	for _, user := range users {
		response = append(response, securityUserProjection(user))
	}
	writeJSON(w, r, http.StatusOK, response)
}

func (s *Server) createSecurityUser(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityMutationQuery(w, r, "security user", "creation") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload securityUserCreateRequest
	if !decodeRequiredJSON(w, r, &payload, maxSecurityUserBodyBytes) {
		return
	}
	username, ok := canonicalUsernameOrWrite(w, r, payload.Username)
	if !ok {
		return
	}
	email, ok := canonicalEmailOrWrite(w, r, payload.Email, false)
	if !ok {
		return
	}
	roles, ok := canonicalUserRolesOrWrite(w, r, payload.Roles, true)
	if !ok {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	if !s.authorizeRoleAssignment(w, r, actor, "", nil, roles) {
		return
	}
	provider := strings.TrimSpace(payload.AuthenticationProvider)
	if provider == "" {
		provider = "local"
	}
	if provider != "local" {
		writeFieldError(w, r, http.StatusUnprocessableEntity, "USER_PROVIDER_UNSUPPORTED", "user provisioning provider is not enabled for this Manager", "authenticationProvider")
		return
	}
	status := "active"
	if payload.Enabled != nil && !*payload.Enabled {
		status = "disabled"
	}
	hash, algorithm := "", ""
	if strings.TrimSpace(payload.TemporaryPassword) != "" {
		var err error
		if !s.validatePasswordOrWrite(w, r, username, payload.TemporaryPassword) {
			return
		}
		hash, algorithm, err = auth.HashPassword(payload.TemporaryPassword)
		if err != nil {
			writeFieldError(w, r, http.StatusBadRequest, "PASSWORD_INVALID", err.Error(), "temporaryPassword")
			return
		}
	}
	user, err := s.store.CreateUser(r.Context(), store.UserCreate{
		Username:          username,
		DisplayName:       strings.TrimSpace(payload.DisplayName),
		Email:             email,
		PasswordHash:      hash,
		PasswordAlgorithm: algorithm,
		Status:            status,
		Roles:             roles,
	}, s.auditEventForActor(r, actor, idempotencyKey, "security.user.created", "user", ""))
	if err != nil {
		s.writeStoreError(w, r, err, "USER_CREATE_FAILED", "could not create user")
		return
	}
	writeJSON(w, r, http.StatusCreated, securityUserProjection(user))
}

func (s *Server) getSecurityUser(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityReadQuery(w, r, "security user detail") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	user, err := s.store.GetUserByID(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "USER_GET_FAILED", "could not get user")
		return
	}
	writeJSON(w, r, http.StatusOK, securityUserProjection(user))
}

func (s *Server) updateSecurityUser(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityUserMutationQuery(w, r, "profile update") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload securityUserPatchRequest
	if !decodeRequiredJSON(w, r, &payload, maxSecurityUserBodyBytes) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	current, err := s.store.GetUserByID(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "USER_GET_FAILED", "could not get user")
		return
	}
	if !expectedUserVersionMatches(w, r, current, payload.ExpectedVersion) {
		return
	}
	if payload.Enabled != nil && !*payload.Enabled {
		if !s.authorizeDisableUser(w, r, current) {
			return
		}
	}
	update := store.UserProfileUpdate{DisplayName: payload.DisplayName}
	if payload.Email != nil {
		email, ok := canonicalEmailOrWrite(w, r, *payload.Email, true)
		if !ok {
			return
		}
		update.Email = &email
	}
	if payload.Enabled != nil {
		status := "disabled"
		if *payload.Enabled {
			status = "active"
		}
		update.Status = &status
	}
	updated, err := s.store.UpdateUserProfile(r.Context(), current.ID, update, s.auditEventForActor(r, actor, idempotencyKey, "security.user.updated", "user", current.ID))
	if err != nil {
		s.writeStoreError(w, r, err, "USER_UPDATE_FAILED", "could not update user")
		return
	}
	writeJSON(w, r, http.StatusOK, securityUserProjection(updated))
}

func (s *Server) replaceSecurityUserRoles(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityUserMutationQuery(w, r, "role replacement") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload securityUserRolesRequest
	if !decodeRequiredJSON(w, r, &payload, maxSecurityUserBodyBytes) {
		return
	}
	roles, ok := canonicalUserRolesOrWrite(w, r, payload.Roles, false)
	if !ok {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	current, err := s.store.GetUserByID(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "USER_GET_FAILED", "could not get user")
		return
	}
	if !expectedUserVersionMatches(w, r, current, payload.ExpectedVersion) {
		return
	}
	if !s.authorizeRoleAssignment(w, r, actor, current.ID, current.Roles, roles) {
		return
	}
	if containsSecurityString(current.Roles, rbac.RolePlatformAdmin) && !containsSecurityString(roles, rbac.RolePlatformAdmin) && !s.hasAnotherActivePlatformAdmin(r.Context(), current.ID) {
		writeError(w, r, http.StatusConflict, "LAST_PLATFORM_ADMIN", "at least one active Platform Admin must remain")
		return
	}
	updated, err := s.store.ReplaceUserRoles(r.Context(), current.ID, roles, s.auditEventForActor(r, actor, idempotencyKey, "security.user.roles_changed", "user", current.ID))
	if err != nil {
		s.writeStoreError(w, r, err, "USER_ROLES_UPDATE_FAILED", "could not update user roles")
		return
	}
	writeJSON(w, r, http.StatusOK, securityUserProjection(updated))
}

func (s *Server) enableSecurityUser(w http.ResponseWriter, r *http.Request) {
	s.setSecurityUserEnabled(w, r, true)
}

func (s *Server) disableSecurityUser(w http.ResponseWriter, r *http.Request) {
	s.setSecurityUserEnabled(w, r, false)
}

func (s *Server) setSecurityUserEnabled(w http.ResponseWriter, r *http.Request, enabled bool) {
	operation := "enable"
	if !enabled {
		operation = "disable"
	}
	if rejectSecurityUserMutationQuery(w, r, operation) {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	current, err := s.store.GetUserByID(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "USER_GET_FAILED", "could not get user")
		return
	}
	if !enabled && !s.authorizeDisableUser(w, r, current) {
		return
	}
	status := "disabled"
	action := "security.user.disabled"
	if enabled {
		status = "active"
		action = "security.user.enabled"
	}
	updated, err := s.store.SetUserStatus(r.Context(), current.ID, status, s.auditEventForActor(r, actor, idempotencyKey, action, "user", current.ID))
	if err != nil {
		s.writeStoreError(w, r, err, "USER_STATUS_UPDATE_FAILED", "could not update user status")
		return
	}
	writeJSON(w, r, http.StatusOK, securityUserProjection(updated))
}

func (s *Server) listSecurityRoles(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityReadQuery(w, r, "security role catalog") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	roles := rbac.DefaultRoles()
	response := make([]securityRoleResponse, 0, len(roles))
	for _, role := range roles {
		permissions := make([]string, 0, len(role.Permissions))
		for _, permission := range role.Permissions {
			permissions = append(permissions, string(permission))
		}
		sort.Strings(permissions)
		item := securityRoleResponse{
			ID:                  role.Name,
			Name:                role.Name,
			Description:         role.Description,
			Permissions:         permissions,
			HighPrivilege:       role.Name == rbac.RolePlatformAdmin,
			Assignable:          true,
			ProviderRoleExposed: false,
		}
		if item.HighPrivilege {
			item.AssignmentWarning = "Grants full platform administration including security administration."
		}
		response = append(response, item)
	}
	writeJSON(w, r, http.StatusOK, response)
}

func securityUserListFilter(w http.ResponseWriter, r *http.Request) (store.UserListFilter, bool) {
	query := r.URL.Query()
	filter := store.UserListFilter{Limit: 50}
	if raw := strings.TrimSpace(query.Get("search")); raw != "" {
		if !validBoundedVisibleText(raw, 128, true) {
			writeFieldError(w, r, http.StatusBadRequest, "USER_SEARCH_INVALID", "search is invalid", "search")
			return filter, false
		}
		filter.Search = raw
	}
	if raw := strings.TrimSpace(query.Get("role")); raw != "" {
		if _, ok := rbac.RoleByName(raw); !ok {
			writeFieldError(w, r, http.StatusBadRequest, "USER_ROLE_UNKNOWN", "role is not assignable", "role")
			return filter, false
		}
		filter.Role = raw
	}
	if raw := strings.TrimSpace(query.Get("status")); raw != "" {
		if !validUserStatus(raw) {
			writeFieldError(w, r, http.StatusBadRequest, "USER_STATUS_INVALID", "status is invalid", "status")
			return filter, false
		}
		filter.Status = raw
	}
	if raw := strings.TrimSpace(query.Get("enabled")); raw != "" {
		enabled, err := strconv.ParseBool(raw)
		if err != nil {
			writeFieldError(w, r, http.StatusBadRequest, "USER_ENABLED_INVALID", "enabled must be true or false", "enabled")
			return filter, false
		}
		filter.Enabled = &enabled
	}
	if raw := strings.TrimSpace(query.Get("limit")); raw != "" {
		limit, err := strconv.Atoi(raw)
		if err != nil || limit < 1 || limit > 200 {
			writeFieldError(w, r, http.StatusBadRequest, "USER_LIMIT_INVALID", "limit must be between 1 and 200", "limit")
			return filter, false
		}
		filter.Limit = limit
	}
	if raw := strings.TrimSpace(query.Get("offset")); raw != "" {
		offset, err := strconv.Atoi(raw)
		if err != nil || offset < 0 {
			writeFieldError(w, r, http.StatusBadRequest, "USER_OFFSET_INVALID", "offset must be zero or greater", "offset")
			return filter, false
		}
		filter.Offset = offset
	}
	for name := range query {
		switch name {
		case "search", "role", "status", "enabled", "limit", "offset":
		default:
			writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "unsupported user query parameter", name)
			return filter, false
		}
	}
	return filter, true
}

func canonicalUsernameOrWrite(w http.ResponseWriter, r *http.Request, raw string) (string, bool) {
	username := strings.ToLower(strings.TrimSpace(raw))
	if !usernamePattern.MatchString(username) {
		writeFieldError(w, r, http.StatusBadRequest, "USERNAME_INVALID", "username must be 3 to 64 lowercase letters, digits, dots, underscores or hyphens", "username")
		return "", false
	}
	return username, true
}

func canonicalEmailOrWrite(w http.ResponseWriter, r *http.Request, raw string, allowEmpty bool) (string, bool) {
	email := strings.ToLower(strings.TrimSpace(raw))
	if email == "" && allowEmpty {
		return "", true
	}
	if email == "" {
		return "", true
	}
	if len(email) > 254 || strings.ContainsFunc(email, unicode.IsControl) {
		writeFieldError(w, r, http.StatusBadRequest, "EMAIL_INVALID", "email is invalid", "email")
		return "", false
	}
	parsed, err := mail.ParseAddress(email)
	if err != nil || parsed.Address != email {
		writeFieldError(w, r, http.StatusBadRequest, "EMAIL_INVALID", "email is invalid", "email")
		return "", false
	}
	return email, true
}

func canonicalUserRolesOrWrite(w http.ResponseWriter, r *http.Request, raw []string, requireOne bool) ([]string, bool) {
	if requireOne && len(raw) == 0 {
		writeFieldError(w, r, http.StatusBadRequest, "USER_ROLES_REQUIRED", "at least one role is required", "roles")
		return nil, false
	}
	seen := map[string]struct{}{}
	roles := make([]string, 0, len(raw))
	for _, value := range raw {
		role := strings.TrimSpace(value)
		if _, ok := rbac.RoleByName(role); !ok {
			writeFieldError(w, r, http.StatusBadRequest, "USER_ROLE_UNKNOWN", "role is not assignable", "roles")
			return nil, false
		}
		if _, exists := seen[role]; exists {
			writeFieldError(w, r, http.StatusBadRequest, "USER_ROLE_DUPLICATE", "roles must not contain duplicates", "roles")
			return nil, false
		}
		seen[role] = struct{}{}
		roles = append(roles, role)
	}
	sort.Strings(roles)
	return roles, true
}

func (s *Server) authorizeRoleAssignment(w http.ResponseWriter, r *http.Request, actor auth.Actor, targetID string, before []string, after []string) bool {
	if actor.Type != auth.ActorTypeUser {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", "actor is not authorized")
		return false
	}
	if containsSecurityString(after, rbac.RolePlatformAdmin) && !containsSecurityString(actor.Roles, rbac.RolePlatformAdmin) {
		writeError(w, r, http.StatusForbidden, "PLATFORM_ADMIN_ASSIGNMENT_FORBIDDEN", "Platform Admin assignment requires Platform Admin")
		return false
	}
	if targetID != "" && actor.ID == targetID {
		for _, role := range after {
			if !containsSecurityString(before, role) {
				writeError(w, r, http.StatusForbidden, "SELF_ROLE_ESCALATION_FORBIDDEN", "users cannot grant themselves additional roles")
				return false
			}
		}
	}
	return true
}

func (s *Server) authorizeDisableUser(w http.ResponseWriter, r *http.Request, user store.AuthUser) bool {
	actor, _ := auth.ActorFromContext(r.Context())
	if actor.ID == user.ID {
		writeError(w, r, http.StatusForbidden, "SELF_DISABLE_FORBIDDEN", "users cannot disable their own account")
		return false
	}
	if containsSecurityString(user.Roles, rbac.RolePlatformAdmin) && !s.hasAnotherActivePlatformAdmin(r.Context(), user.ID) {
		writeError(w, r, http.StatusConflict, "LAST_PLATFORM_ADMIN", "at least one active Platform Admin must remain")
		return false
	}
	return true
}

func (s *Server) hasAnotherActivePlatformAdmin(ctx context.Context, excludedID string) bool {
	users, err := s.store.ListUsers(ctx, store.UserListFilter{Role: rbac.RolePlatformAdmin, Enabled: securityBoolPtr(true), Limit: 200})
	if err != nil {
		return false
	}
	for _, user := range users {
		if user.ID != excludedID && user.Status == "active" {
			return true
		}
	}
	return false
}

func expectedUserVersionMatches(w http.ResponseWriter, r *http.Request, user store.AuthUser, expected *int) bool {
	if expected == nil {
		return true
	}
	if user.Version != *expected {
		writeError(w, r, http.StatusConflict, "USER_VERSION_STALE", "user version is stale")
		return false
	}
	return true
}

func securityUserProjection(user store.AuthUser) securityUserResponse {
	version := user.Version
	if version == 0 {
		version = 1
	}
	provisioningState := "active"
	if user.Status == "disabled" {
		provisioningState = "disabled"
	}
	return securityUserResponse{
		ID:                user.ID,
		Username:          user.Username,
		DisplayName:       user.DisplayName,
		Email:             user.Email,
		Enabled:           user.Status == "active",
		Status:            user.Status,
		Roles:             append([]string(nil), user.Roles...),
		Version:           version,
		ProvisioningState: provisioningState,
		Identity: map[string]string{
			"provider": "local",
			"issuer":   "",
			"subject":  user.ID,
		},
		Links: map[string]string{
			"self":          "/api/v1/security/users/" + user.ID,
			"roles":         "/api/v1/security/users/" + user.ID + "/roles",
			"resetPassword": "/api/v1/security/users/" + user.ID + "/reset-password",
			"unlock":        "/api/v1/security/users/" + user.ID + "/unlock",
		},
	}
}

func validUserStatus(status string) bool {
	switch status {
	case "active", "disabled", "locked":
		return true
	default:
		return false
	}
}

func validBoundedVisibleText(value string, maxRunes int, allowSpace bool) bool {
	if value == "" || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) || utf8.RuneCountInString(value) > maxRunes {
		return false
	}
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return false
		}
		if !allowSpace && unicode.IsSpace(character) {
			return false
		}
	}
	return true
}

func containsSecurityString(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func securityBoolPtr(value bool) *bool {
	return &value
}
