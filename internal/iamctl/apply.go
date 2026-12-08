package iamctl

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/org/identity-service/internal/identity"
	"github.com/org/identity-service/internal/rbac"
)

// ActionStatus describes the reconciliation outcome for a single resource.
type ActionStatus string

const (
	StatusCreated   ActionStatus = "created"
	StatusUpdated   ActionStatus = "updated"
	StatusUnchanged ActionStatus = "unchanged"
	StatusPlanned   ActionStatus = "planned"
)

// ApplyOptions controls runtime flags for Apply.
type ApplyOptions struct {
	PublicURL    string
	DryRun       bool
	RotateSecret bool
}

// ResourceAction records a single reconciled resource step.
type ResourceAction struct {
	Kind   string       `json:"kind"`
	Name   string       `json:"name"`
	Status ActionStatus `json:"status"`
	Detail string       `json:"detail,omitempty"`
}

// GeneratedCredential reports a one-time generated bootstrap password.
type GeneratedCredential struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

// EnvSnippet holds the ready-to-paste client configuration variables.
type EnvSnippet struct {
	Issuer             string `json:"IAM_ISSUER"`
	ClientID           string `json:"IAM_CLIENT_ID"`
	ClientSecret       string `json:"IAM_CLIENT_SECRET"`
	ClientSecretStatus string `json:"client_secret_status"` // "issued" | "rotated" | "unchanged" | "public" | "dry-run" | "none"
	JWKSURL            string `json:"IAM_JWKS_URL"`
}

// ApplyResult summarizes all reconciled resources, warnings, and emitted .env snippet.
type ApplyResult struct {
	DryRun             bool                  `json:"dry_run"`
	TenantID           string                `json:"tenant_id,omitempty"`
	TenantSlug         string                `json:"tenant_slug,omitempty"`
	ApplicationID      string                `json:"application_id,omitempty"`
	Actions            []ResourceAction      `json:"actions"`
	GeneratedPasswords []GeneratedCredential `json:"generated_passwords,omitempty"`
	Warnings           []string              `json:"warnings,omitempty"`
	Env                EnvSnippet            `json:"env"`
}

// Apply idempotently reconciles an AppManifest against the identity-service Admin API.
func Apply(ctx context.Context, api AdminAPI, manifest AppManifest, opts ApplyOptions) (ApplyResult, error) {
	if err := ValidateManifest(&manifest); err != nil {
		return ApplyResult{}, err
	}
	res := ApplyResult{
		DryRun: opts.DryRun,
	}

	tenantID, tenantSlug, err := reconcileTenant(ctx, api, manifest.Tenant, opts.DryRun, &res)
	if err != nil {
		return res, err
	}
	res.TenantID = tenantID
	res.TenantSlug = tenantSlug

	appID, clientSecret, secretStatus, err := reconcileClient(ctx, api, manifest.Client, tenantID, opts, &res)
	if err != nil {
		return res, err
	}
	res.ApplicationID = appID

	if err := reconcilePermissions(ctx, api, manifest.Permissions, opts.DryRun, &res); err != nil {
		return res, err
	}

	if err := reconcileRoles(ctx, api, manifest.Roles, tenantID, appID, opts.DryRun, &res); err != nil {
		return res, err
	}

	if manifest.Client != nil && len(manifest.Client.Roles) > 0 {
		if err := reconcileClientRoles(ctx, api, manifest.Client, opts.DryRun, &res); err != nil {
			return res, err
		}
	}

	if err := reconcileGroups(ctx, api, manifest.Groups, tenantID, opts.DryRun, &res); err != nil {
		return res, err
	}

	allUsers := collectUsers(manifest)
	if err := reconcileUsers(ctx, api, allUsers, tenantID, appID, opts.DryRun, &res); err != nil {
		return res, err
	}

	res.Env = resolveEnvOutput(ctx, api, manifest, opts, clientSecret, secretStatus, &res)
	return res, nil
}

func reconcileTenant(ctx context.Context, api AdminAPI, spec *TenantSpec, dryRun bool, res *ApplyResult) (string, string, error) {
	if spec == nil || spec.Slug == "" || spec.Slug == "default" {
		return identity.DefaultTenantID, "default", nil
	}
	tenants, err := api.ListTenants(ctx)
	if err != nil {
		return "", "", fmt.Errorf("list tenants: %w", err)
	}
	for _, t := range tenants {
		if strings.EqualFold(t.Slug, spec.Slug) {
			if spec.Name != "" && t.Name != spec.Name {
				res.Warnings = append(res.Warnings, fmt.Sprintf("tenant %q already exists with name %q (desired %q); tenant updates are not supported via admin API", spec.Slug, t.Name, spec.Name))
			}
			res.Actions = append(res.Actions, ResourceAction{
				Kind:   "tenant",
				Name:   spec.Slug,
				Status: StatusUnchanged,
				Detail: t.ID,
			})
			return t.ID, t.Slug, nil
		}
	}
	if dryRun {
		res.Actions = append(res.Actions, ResourceAction{
			Kind:   "tenant",
			Name:   spec.Slug,
			Status: StatusCreated,
			Detail: "dry-run",
		})
		return spec.Slug, spec.Slug, nil
	}
	created, err := api.CreateTenant(ctx, spec.Slug, spec.Name)
	if err != nil {
		return "", "", fmt.Errorf("create tenant %q: %w", spec.Slug, err)
	}
	res.Actions = append(res.Actions, ResourceAction{
		Kind:   "tenant",
		Name:   created.Slug,
		Status: StatusCreated,
		Detail: created.ID,
	})
	return created.ID, created.Slug, nil
}

func reconcileClient(ctx context.Context, api AdminAPI, spec *ClientSpec, tenantID string, opts ApplyOptions, res *ApplyResult) (appID, plainSecret, secretStatus string, err error) {
	if spec == nil {
		return "", "", "none", nil
	}
	existingClients, err := api.ListClients(ctx)
	if err != nil {
		return "", "", "", fmt.Errorf("list clients: %w", err)
	}
	var existing *identity.OAuthClient
	for i := range existingClients {
		if existingClients[i].ClientID == spec.ClientID {
			existing = &existingClients[i]
			break
		}
	}

	if existing == nil {
		payload := buildCreateClientPayload(spec, tenantID)
		if opts.DryRun {
			res.Actions = append(res.Actions, ResourceAction{
				Kind:   "client",
				Name:   spec.ClientID,
				Status: StatusCreated,
				Detail: spec.ClientType + " (" + payload.AuthMethod + ")",
			})
			if spec.ClientType == "public" {
				return "", "", "public", nil
			}
			return "", "", "dry-run", nil
		}
		created, err := api.CreateClient(ctx, payload)
		if err != nil {
			return "", "", "", fmt.Errorf("create client %q: %w", spec.ClientID, err)
		}
		res.Actions = append(res.Actions, ResourceAction{
			Kind:   "client",
			Name:   created.Client.ClientID,
			Status: StatusCreated,
			Detail: string(created.Client.ClientType) + " (app=" + created.Client.ApplicationID + ")",
		})
		if created.Client.ClientType == identity.ClientTypePublic {
			return created.Client.ApplicationID, "", "public", nil
		}
		return created.Client.ApplicationID, created.PlainSecret, "issued", nil
	}

	if string(existing.ClientType) != spec.ClientType {
		return "", "", "", fmt.Errorf("client %q exists as client_type=%q and cannot be changed in-place to %q", spec.ClientID, existing.ClientType, spec.ClientType)
	}

	patch, changed := diffClientUpdate(*existing, spec)
	if changed {
		if opts.DryRun {
			res.Actions = append(res.Actions, ResourceAction{
				Kind:   "client",
				Name:   spec.ClientID,
				Status: StatusUpdated,
				Detail: "dry-run",
			})
		} else {
			updated, err := api.UpdateClient(ctx, spec.ClientID, patch)
			if err != nil {
				return "", "", "", fmt.Errorf("update client %q: %w", spec.ClientID, err)
			}
			existing = &updated
			res.Actions = append(res.Actions, ResourceAction{
				Kind:   "client",
				Name:   spec.ClientID,
				Status: StatusUpdated,
				Detail: "app=" + updated.ApplicationID,
			})
		}
	} else {
		res.Actions = append(res.Actions, ResourceAction{
			Kind:   "client",
			Name:   spec.ClientID,
			Status: StatusUnchanged,
			Detail: "app=" + existing.ApplicationID,
		})
	}

	if existing.ClientType == identity.ClientTypePublic {
		if opts.RotateSecret {
			res.Warnings = append(res.Warnings, fmt.Sprintf("client %q is public; --rotate-secret ignored", spec.ClientID))
		}
		return existing.ApplicationID, "", "public", nil
	}

	if opts.RotateSecret {
		if opts.DryRun {
			res.Actions = append(res.Actions, ResourceAction{
				Kind:   "client_secret",
				Name:   spec.ClientID,
				Status: StatusPlanned,
				Detail: "rotate",
			})
			return existing.ApplicationID, "", "dry-run", nil
		}
		newSecret, err := api.RotateClientSecret(ctx, spec.ClientID, true)
		if err != nil {
			return "", "", "", fmt.Errorf("rotate client secret for %q: %w", spec.ClientID, err)
		}
		res.Actions = append(res.Actions, ResourceAction{
			Kind:   "client_secret",
			Name:   spec.ClientID,
			Status: StatusUpdated,
			Detail: "rotated",
		})
		return existing.ApplicationID, newSecret, "rotated", nil
	}

	return existing.ApplicationID, "", "unchanged", nil
}

func buildCreateClientPayload(spec *ClientSpec, tenantID string) CreateClientPayload {
	var redirectURIs []string
	if spec.RedirectURIs != nil {
		redirectURIs = append([]string(nil), (*spec.RedirectURIs)...)
	}
	var grants []string
	if spec.AllowedGrantTypes != nil {
		grants = append([]string(nil), (*spec.AllowedGrantTypes)...)
	} else if len(redirectURIs) > 0 {
		grants = []string{"authorization_code", "refresh_token"}
	} else if spec.ClientType == "confidential" {
		grants = []string{"client_credentials", "refresh_token"}
	}
	var allowedScopes []string
	if spec.AllowedScopes != nil {
		allowedScopes = append([]string(nil), (*spec.AllowedScopes)...)
	} else {
		allowedScopes = []string{"openid", "profile", "email"}
	}
	var defaultScopes []string
	if spec.DefaultScopes != nil {
		defaultScopes = append([]string(nil), (*spec.DefaultScopes)...)
	}
	var allowedAudiences []string
	if spec.AllowedAudiences != nil {
		allowedAudiences = append([]string(nil), (*spec.AllowedAudiences)...)
	}

	payload := CreateClientPayload{
		TenantID:          tenantID,
		ApplicationSlug:   spec.ApplicationSlug,
		ApplicationName:   spec.ApplicationName,
		ClientID:          spec.ClientID,
		Name:              spec.Name,
		ClientType:        spec.ClientType,
		AuthMethod:        spec.AuthMethod,
		AllowedGrantTypes: grants,
		AllowedScopes:     allowedScopes,
		DefaultScopes:     defaultScopes,
		AllowedAudiences:  allowedAudiences,
		RedirectURIs:      redirectURIs,
	}
	if spec.AccessTokenTTLSeconds != nil {
		payload.AccessTokenTTLSeconds = *spec.AccessTokenTTLSeconds
	}
	if spec.RefreshTokenTTLSeconds != nil {
		payload.RefreshTokenTTLSeconds = *spec.RefreshTokenTTLSeconds
	}
	if spec.RateLimitPerMin != nil {
		payload.RateLimitPerMin = *spec.RateLimitPerMin
	}
	if spec.RequireMFA != nil {
		payload.RequireMFA = *spec.RequireMFA
	}
	if spec.RequireVerifiedEmail != nil {
		payload.RequireVerifiedEmail = *spec.RequireVerifiedEmail
	}
	if spec.RequireDPoP != nil {
		payload.RequireDPoP = *spec.RequireDPoP
	}
	payload.AllowRefreshRotation = spec.AllowRefreshRotation
	return payload
}

func diffClientUpdate(existing identity.OAuthClient, spec *ClientSpec) (UpdateClientPayload, bool) {
	var p UpdateClientPayload
	changed := false

	if spec.Name != "" && existing.Name != spec.Name {
		v := spec.Name
		p.Name = &v
		changed = true
	}
	if spec.AuthMethod != "" && existing.AuthMethod != spec.AuthMethod {
		v := spec.AuthMethod
		p.AuthMethod = &v
		changed = true
	}
	if spec.AllowedGrantTypes != nil && !stringSetsEqual(existing.AllowedGrantTypes, *spec.AllowedGrantTypes) {
		s := nonNilStrings(*spec.AllowedGrantTypes)
		p.AllowedGrantTypes = &s
		changed = true
	}
	if spec.AllowedScopes != nil && !stringSetsEqual(existing.AllowedScopes, *spec.AllowedScopes) {
		s := nonNilStrings(*spec.AllowedScopes)
		p.AllowedScopes = &s
		changed = true
	}
	if spec.DefaultScopes != nil && !stringSetsEqual(existing.DefaultScopes, *spec.DefaultScopes) {
		s := nonNilStrings(*spec.DefaultScopes)
		p.DefaultScopes = &s
		changed = true
	}
	if spec.AllowedAudiences != nil && !stringSetsEqual(existing.AllowedAudiences, *spec.AllowedAudiences) {
		s := nonNilStrings(*spec.AllowedAudiences)
		p.AllowedAudiences = &s
		changed = true
	}
	if spec.RedirectURIs != nil && !stringSetsEqual(existing.RedirectURIs, *spec.RedirectURIs) {
		s := nonNilStrings(*spec.RedirectURIs)
		p.RedirectURIs = &s
		changed = true
	}
	if spec.AccessTokenTTLSeconds != nil && existing.AccessTokenTTLSeconds != *spec.AccessTokenTTLSeconds {
		v := *spec.AccessTokenTTLSeconds
		p.AccessTokenTTLSeconds = &v
		changed = true
	}
	if spec.RefreshTokenTTLSeconds != nil && existing.RefreshTokenTTLSeconds != *spec.RefreshTokenTTLSeconds {
		v := *spec.RefreshTokenTTLSeconds
		p.RefreshTokenTTLSeconds = &v
		changed = true
	}
	if spec.RateLimitPerMin != nil && existing.RateLimitPerMin != *spec.RateLimitPerMin {
		v := *spec.RateLimitPerMin
		p.RateLimitPerMin = &v
		changed = true
	}
	if spec.RequireMFA != nil && existing.RequireMFA != *spec.RequireMFA {
		v := *spec.RequireMFA
		p.RequireMFA = &v
		changed = true
	}
	if spec.RequireVerifiedEmail != nil && existing.RequireVerifiedEmail != *spec.RequireVerifiedEmail {
		v := *spec.RequireVerifiedEmail
		p.RequireVerifiedEmail = &v
		changed = true
	}
	if spec.RequireDPoP != nil && existing.RequireDPoP != *spec.RequireDPoP {
		v := *spec.RequireDPoP
		p.RequireDPoP = &v
		changed = true
	}
	if spec.AllowRefreshRotation != nil && existing.AllowRefreshRotation != *spec.AllowRefreshRotation {
		v := *spec.AllowRefreshRotation
		p.AllowRefreshRotation = &v
		changed = true
	}
	return p, changed
}

func reconcilePermissions(ctx context.Context, api AdminAPI, specs []PermissionSpec, dryRun bool, res *ApplyResult) error {
	if len(specs) == 0 {
		return nil
	}
	existing, err := api.ListPermissions(ctx)
	if err != nil {
		return fmt.Errorf("list permissions: %w", err)
	}
	byName := make(map[string]identity.Permission, len(existing))
	for _, p := range existing {
		byName[p.Name] = p
	}
	for _, sp := range specs {
		if p, ok := byName[sp.Name]; ok {
			res.Actions = append(res.Actions, ResourceAction{
				Kind:   "permission",
				Name:   sp.Name,
				Status: StatusUnchanged,
				Detail: p.ID,
			})
			continue
		}
		if dryRun {
			res.Actions = append(res.Actions, ResourceAction{
				Kind:   "permission",
				Name:   sp.Name,
				Status: StatusCreated,
				Detail: "dry-run",
			})
			continue
		}
		created, err := api.CreatePermission(ctx, sp.Name, sp.Description)
		if err != nil {
			return fmt.Errorf("create permission %q: %w", sp.Name, err)
		}
		res.Actions = append(res.Actions, ResourceAction{
			Kind:   "permission",
			Name:   created.Name,
			Status: StatusCreated,
			Detail: created.ID,
		})
	}
	return nil
}

func reconcileRoles(ctx context.Context, api AdminAPI, specs []RoleSpec, tenantID, appID string, dryRun bool, res *ApplyResult) error {
	if len(specs) == 0 {
		return nil
	}
	existing, err := api.ListRoles(ctx)
	if err != nil {
		return fmt.Errorf("list roles: %w", err)
	}
	byName := make(map[string]identity.Role, len(existing))
	for _, r := range existing {
		byName[r.Name] = r
	}

	for _, sp := range specs {
		desiredGrants := buildRoleGrants(sp)
		desiredAppPtr, desiredTenantPtr := resolveRoleScope(sp.Scope, appID, tenantID)

		curr, exists := byName[sp.Name]
		if !exists {
			if dryRun {
				res.Actions = append(res.Actions, ResourceAction{
					Kind:   "role",
					Name:   sp.Name,
					Status: StatusCreated,
					Detail: "dry-run",
				})
				continue
			}
			created, err := api.CreateRole(ctx, sp.Name, sp.Description, desiredAppPtr, desiredTenantPtr, desiredGrants)
			if err != nil {
				return fmt.Errorf("create role %q: %w", sp.Name, err)
			}
			res.Actions = append(res.Actions, ResourceAction{
				Kind:   "role",
				Name:   created.Name,
				Status: StatusCreated,
				Detail: created.ID,
			})
			continue
		}

		if curr.IsSystem {
			res.Warnings = append(res.Warnings, fmt.Sprintf("role %q is a system role and cannot be modified", curr.Name))
			res.Actions = append(res.Actions, ResourceAction{
				Kind:   "role",
				Name:   curr.Name,
				Status: StatusUnchanged,
				Detail: curr.ID,
			})
			continue
		}

		metaChanged := curr.Description != sp.Description || !optionalStringEqual(curr.ApplicationID, desiredAppPtr)
		toAttach, toDetach := diffRoleGrants(curr, sp)
		if !metaChanged && len(toAttach) == 0 && len(toDetach) == 0 {
			res.Actions = append(res.Actions, ResourceAction{
				Kind:   "role",
				Name:   curr.Name,
				Status: StatusUnchanged,
				Detail: curr.ID,
			})
			continue
		}
		if dryRun {
			res.Actions = append(res.Actions, ResourceAction{
				Kind:   "role",
				Name:   curr.Name,
				Status: StatusUpdated,
				Detail: "dry-run",
			})
			continue
		}
		if metaChanged {
			if _, err := api.UpdateRole(ctx, curr.ID, sp.Description, desiredAppPtr); err != nil {
				return fmt.Errorf("update role %q: %w", curr.Name, err)
			}
		}
		for _, perm := range toDetach {
			if _, err := api.DetachRolePermission(ctx, curr.ID, perm); err != nil {
				return fmt.Errorf("detach permission %q from role %q: %w", perm, curr.Name, err)
			}
		}
		if len(toAttach) > 0 {
			if _, err := api.AttachRolePermissions(ctx, curr.ID, toAttach); err != nil {
				return fmt.Errorf("attach permissions to role %q: %w", curr.Name, err)
			}
		}
		res.Actions = append(res.Actions, ResourceAction{
			Kind:   "role",
			Name:   curr.Name,
			Status: StatusUpdated,
			Detail: curr.ID,
		})
	}
	return nil
}

func resolveRoleScope(scope, appID, tenantID string) (appPtr, tenantPtr *string) {
	effectiveScope := scope
	if effectiveScope == "" {
		if appID != "" {
			effectiveScope = "app"
		} else if tenantID != "" && tenantID != identity.DefaultTenantID {
			effectiveScope = "tenant"
		} else {
			effectiveScope = "global"
		}
	}
	switch effectiveScope {
	case "app":
		if appID != "" {
			v := appID
			appPtr = &v
		}
		if tenantID != "" && tenantID != identity.DefaultTenantID {
			t := tenantID
			tenantPtr = &t
		}
	case "tenant":
		if tenantID != "" && tenantID != identity.DefaultTenantID {
			t := tenantID
			tenantPtr = &t
		}
	}
	return appPtr, tenantPtr
}

func buildRoleGrants(sp RoleSpec) []rbac.PermissionGrantInput {
	grants := make([]rbac.PermissionGrantInput, 0, len(sp.Permissions)+len(sp.DeniedPermissions))
	for _, p := range sp.Permissions {
		grants = append(grants, rbac.PermissionGrantInput{Permission: strings.TrimSpace(p), Effect: "allow"})
	}
	for _, dp := range sp.DeniedPermissions {
		grants = append(grants, rbac.PermissionGrantInput{Permission: strings.TrimSpace(dp), Effect: "deny"})
	}
	return grants
}

func diffRoleGrants(curr identity.Role, sp RoleSpec) (attach []rbac.PermissionGrantInput, detach []string) {
	currMap := make(map[string]string, len(curr.Permissions)+len(curr.DeniedPermissions))
	for _, p := range curr.Permissions {
		currMap[p] = "allow"
	}
	for _, dp := range curr.DeniedPermissions {
		currMap[dp] = "deny"
	}

	desiredMap := make(map[string]string, len(sp.Permissions)+len(sp.DeniedPermissions))
	for _, p := range sp.Permissions {
		desiredMap[strings.TrimSpace(p)] = "allow"
	}
	for _, dp := range sp.DeniedPermissions {
		desiredMap[strings.TrimSpace(dp)] = "deny"
	}

	for perm, eff := range desiredMap {
		if currEff, ok := currMap[perm]; !ok || currEff != eff {
			attach = append(attach, rbac.PermissionGrantInput{Permission: perm, Effect: eff})
		}
	}
	for perm := range currMap {
		if _, ok := desiredMap[perm]; !ok {
			detach = append(detach, perm)
		}
	}
	slices.Sort(detach)
	slices.SortFunc(attach, func(a, b rbac.PermissionGrantInput) int {
		return strings.Compare(a.Permission, b.Permission)
	})
	return attach, detach
}

func reconcileClientRoles(ctx context.Context, api AdminAPI, spec *ClientSpec, dryRun bool, res *ApplyResult) error {
	held := make(map[string]bool)
	if !dryRun || res.ApplicationID != "" {
		summary, err := api.GetClientAuthorization(ctx, spec.ClientID)
		if err == nil {
			for _, r := range summary.Roles {
				held[r] = true
			}
		}
	}
	for _, roleName := range spec.Roles {
		roleName = strings.TrimSpace(roleName)
		if roleName == "" || held[roleName] {
			continue
		}
		if dryRun {
			res.Actions = append(res.Actions, ResourceAction{
				Kind:   "client_role",
				Name:   spec.ClientID + " -> " + roleName,
				Status: StatusPlanned,
			})
			continue
		}
		if err := api.AssignClientRole(ctx, spec.ClientID, roleName); err != nil {
			return fmt.Errorf("assign role %q to client %q: %w", roleName, spec.ClientID, err)
		}
		res.Actions = append(res.Actions, ResourceAction{
			Kind:   "client_role",
			Name:   spec.ClientID + " -> " + roleName,
			Status: StatusCreated,
		})
	}
	return nil
}

func reconcileGroups(ctx context.Context, api AdminAPI, specs []GroupSpec, tenantID string, dryRun bool, res *ApplyResult) error {
	if len(specs) == 0 {
		return nil
	}
	existing, err := api.ListGroups(ctx)
	if err != nil {
		return fmt.Errorf("list groups: %w", err)
	}
	byName := make(map[string]identity.Group, len(existing))
	for _, g := range existing {
		byName[g.Name] = g
	}

	for _, sp := range specs {
		curr, exists := byName[sp.Name]
		groupID := curr.ID
		status := StatusUnchanged

		if !exists {
			if dryRun {
				res.Actions = append(res.Actions, ResourceAction{Kind: "group", Name: sp.Name, Status: StatusCreated, Detail: "dry-run"})
				continue
			}
			created, err := api.CreateGroup(ctx, tenantID, sp.Name, sp.Description)
			if err != nil {
				return fmt.Errorf("create group %q: %w", sp.Name, err)
			}
			groupID = created.ID
			curr = created
			status = StatusCreated
		} else if curr.Description != sp.Description {
			if dryRun {
				res.Actions = append(res.Actions, ResourceAction{Kind: "group", Name: sp.Name, Status: StatusUpdated, Detail: "dry-run"})
				continue
			}
			updated, err := api.UpdateGroup(ctx, curr.ID, curr.Name, sp.Description)
			if err != nil {
				return fmt.Errorf("update group %q: %w", sp.Name, err)
			}
			curr = updated
			status = StatusUpdated
		}

		heldRoles := make(map[string]bool, len(curr.Roles))
		for _, r := range curr.Roles {
			heldRoles[r] = true
		}
		for _, r := range sp.Roles {
			r = strings.TrimSpace(r)
			if r == "" || heldRoles[r] {
				continue
			}
			if dryRun {
				status = StatusUpdated
				continue
			}
			if err := api.AssignGroupRole(ctx, groupID, r); err != nil {
				return fmt.Errorf("assign role %q to group %q: %w", r, sp.Name, err)
			}
			if status == StatusUnchanged {
				status = StatusUpdated
			}
		}

		res.Actions = append(res.Actions, ResourceAction{
			Kind:   "group",
			Name:   sp.Name,
			Status: status,
			Detail: groupID,
		})
	}
	return nil
}

func collectUsers(m AppManifest) []UserSpec {
	var out []UserSpec
	if m.AdminUser != nil {
		out = append(out, *m.AdminUser)
	}
	out = append(out, m.Users...)
	return out
}

func reconcileUsers(ctx context.Context, api AdminAPI, specs []UserSpec, defaultTenantID, appID string, dryRun bool, res *ApplyResult) error {
	if len(specs) == 0 {
		return nil
	}
	existing, err := api.ListAllUsers(ctx)
	if err != nil {
		return fmt.Errorf("list users: %w", err)
	}
	byEmail := make(map[string]identity.User, len(existing))
	for _, u := range existing {
		byEmail[identity.NormalizeEmail(u.Email)] = u
	}

	for _, sp := range specs {
		norm := identity.NormalizeEmail(sp.Email)
		user, exists := byEmail[norm]

		if !exists {
			pw, generated, err := resolveNewUserPassword(sp)
			if err != nil {
				return err
			}
			if dryRun {
				res.Actions = append(res.Actions, ResourceAction{
					Kind:   "user",
					Name:   sp.Email,
					Status: StatusCreated,
					Detail: "dry-run",
				})
				continue
			}
			targetTenant := defaultTenantID
			if strings.TrimSpace(sp.Tenant) != "" {
				targetTenant = strings.TrimSpace(sp.Tenant)
			}
			created, err := api.CreateUser(ctx, CreateUserPayload{
				TenantID:    targetTenant,
				Email:       sp.Email,
				Password:    pw,
				DisplayName: sp.DisplayName,
				GivenName:   sp.GivenName,
				FamilyName:  sp.FamilyName,
			})
			if err != nil {
				return fmt.Errorf("create user %q: %w", sp.Email, err)
			}
			user = created
			if generated {
				res.GeneratedPasswords = append(res.GeneratedPasswords, GeneratedCredential{
					Email:    created.Email,
					Password: pw,
				})
			}
			res.Actions = append(res.Actions, ResourceAction{
				Kind:   "user",
				Name:   created.Email,
				Status: StatusCreated,
				Detail: created.ID,
			})
		} else {
			res.Actions = append(res.Actions, ResourceAction{
				Kind:   "user",
				Name:   user.Email,
				Status: StatusUnchanged,
				Detail: user.ID,
			})
		}

		if err := reconcileUserMembershipsAndAttrs(ctx, api, user, sp, appID, dryRun, res); err != nil {
			return err
		}
	}
	return nil
}

func reconcileUserMembershipsAndAttrs(ctx context.Context, api AdminAPI, user identity.User, sp UserSpec, appID string, dryRun bool, res *ApplyResult) error {
	var heldRoles map[string]bool
	var heldGroups map[string]bool
	if len(sp.Roles) > 0 || len(sp.Groups) > 0 {
		summary, err := api.GetUserAuthorization(ctx, user.ID, appID)
		if err != nil {
			return fmt.Errorf("get authorization for user %q: %w", user.Email, err)
		}
		heldRoles = make(map[string]bool, len(summary.Roles))
		for _, r := range summary.Roles {
			heldRoles[r] = true
		}
		heldGroups = make(map[string]bool, len(summary.Groups))
		for _, g := range summary.Groups {
			heldGroups[g] = true
		}
	}

	for _, roleName := range sp.Roles {
		roleName = strings.TrimSpace(roleName)
		if roleName == "" || heldRoles[roleName] {
			continue
		}
		if dryRun {
			res.Actions = append(res.Actions, ResourceAction{
				Kind:   "user_role",
				Name:   user.Email + " -> " + roleName,
				Status: StatusPlanned,
			})
			continue
		}
		if err := api.AssignUserRole(ctx, user.ID, roleName); err != nil {
			return fmt.Errorf("assign role %q to user %q: %w", roleName, user.Email, err)
		}
		heldRoles[roleName] = true
		res.Actions = append(res.Actions, ResourceAction{
			Kind:   "user_role",
			Name:   user.Email + " -> " + roleName,
			Status: StatusCreated,
		})
	}

	for _, groupName := range sp.Groups {
		groupName = strings.TrimSpace(groupName)
		if groupName == "" || heldGroups[groupName] {
			continue
		}
		if dryRun {
			res.Actions = append(res.Actions, ResourceAction{
				Kind:   "group_member",
				Name:   groupName + " <- " + user.Email,
				Status: StatusPlanned,
			})
			continue
		}
		if err := api.AddGroupMember(ctx, groupName, user.ID); err != nil {
			return fmt.Errorf("add user %q to group %q: %w", user.Email, groupName, err)
		}
		heldGroups[groupName] = true
		res.Actions = append(res.Actions, ResourceAction{
			Kind:   "group_member",
			Name:   groupName + " <- " + user.Email,
			Status: StatusCreated,
		})
	}

	if len(sp.Attributes) > 0 {
		currAttrs, err := api.GetUserAttributes(ctx, user.ID)
		if err != nil {
			return fmt.Errorf("get attributes for user %q: %w", user.Email, err)
		}
		if !mapsJSONEqual(currAttrs, sp.Attributes) {
			if dryRun {
				res.Actions = append(res.Actions, ResourceAction{
					Kind:   "user_attributes",
					Name:   user.Email,
					Status: StatusPlanned,
				})
			} else {
				if err := api.SetUserAttributes(ctx, user.ID, sp.Attributes); err != nil {
					return fmt.Errorf("set attributes for user %q: %w", user.Email, err)
				}
				res.Actions = append(res.Actions, ResourceAction{
					Kind:   "user_attributes",
					Name:   user.Email,
					Status: StatusUpdated,
				})
			}
		}
	}
	return nil
}

func resolveNewUserPassword(sp UserSpec) (password string, generated bool, err error) {
	if envName := strings.TrimSpace(sp.PasswordEnv); envName != "" {
		val := os.Getenv(envName)
		if val == "" {
			return "", false, fmt.Errorf("environment variable %q for user %q is empty or unset", envName, sp.Email)
		}
		return val, false, nil
	}
	if sp.Password != "" {
		return sp.Password, false, nil
	}
	pw, err := generateStrongPassword()
	if err != nil {
		return "", false, err
	}
	return pw, true, nil
}

func generateStrongPassword() (string, error) {
	buf := make([]byte, 18)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate bootstrap password: %w", err)
	}
	return "Iam!" + base64.RawURLEncoding.EncodeToString(buf) + "9a", nil
}

func resolveEnvOutput(ctx context.Context, api AdminAPI, manifest AppManifest, opts ApplyOptions, clientSecret, secretStatus string, res *ApplyResult) EnvSnippet {
	probeURL := strings.TrimRight(strings.TrimSpace(opts.PublicURL), "/")
	if probeURL == "" {
		probeURL = strings.TrimRight(strings.TrimSpace(manifest.Issuer), "/")
	}
	if probeURL == "" {
		probeURL = "http://localhost:8080"
	}

	var issuer, jwksURL string
	if disc, err := api.DiscoverOIDC(ctx, probeURL); err == nil && strings.TrimSpace(disc.Issuer) != "" {
		issuer = strings.TrimRight(strings.TrimSpace(disc.Issuer), "/")
		jwksURL = strings.TrimSpace(disc.JWKSURI)
	} else {
		if strings.TrimSpace(opts.PublicURL) != "" {
			res.Warnings = append(res.Warnings, fmt.Sprintf("could not query %s/.well-known/openid-configuration (%v); using fallback issuer", probeURL, err))
		}
		if manifest.Issuer != "" {
			issuer = manifest.Issuer
		} else {
			issuer = probeURL
		}
	}
	if jwksURL == "" {
		jwksURL = strings.TrimRight(issuer, "/") + "/.well-known/jwks.json"
	}

	var clientID string
	if manifest.Client != nil {
		clientID = manifest.Client.ClientID
	}

	return EnvSnippet{
		Issuer:             issuer,
		ClientID:           clientID,
		ClientSecret:       clientSecret,
		ClientSecretStatus: secretStatus,
		JWKSURL:            jwksURL,
	}
}

// FormatEnvSnippet renders the ready-to-paste .env block.
// If existingEnvSecret is non-empty and the client secret is unchanged, existingEnvSecret is preserved.
func FormatEnvSnippet(env EnvSnippet, existingEnvSecret string) string {
	var b strings.Builder
	b.WriteString("IAM_ISSUER=" + env.Issuer + "\n")
	if env.ClientID != "" {
		b.WriteString("IAM_CLIENT_ID=" + env.ClientID + "\n")
	} else {
		b.WriteString("IAM_CLIENT_ID=\n")
	}
	switch env.ClientSecretStatus {
	case "issued", "rotated":
		b.WriteString("IAM_CLIENT_SECRET=" + env.ClientSecret + "\n")
	case "public":
		b.WriteString("# Public client (PKCE; no client_secret)\n")
		b.WriteString("IAM_CLIENT_SECRET=\n")
	case "dry-run":
		b.WriteString("IAM_CLIENT_SECRET=<generated-on-apply>\n")
	case "unchanged":
		if existingEnvSecret != "" {
			b.WriteString("IAM_CLIENT_SECRET=" + existingEnvSecret + "\n")
		} else {
			b.WriteString("# Confidential client already provisioned; pass --rotate-secret to issue a new secret\n")
			b.WriteString("IAM_CLIENT_SECRET=<unchanged>\n")
		}
	default:
		b.WriteString("IAM_CLIENT_SECRET=\n")
	}
	b.WriteString("IAM_JWKS_URL=" + env.JWKSURL + "\n")
	return b.String()
}

// WriteEnvFile writes the .env snippet to path, preserving an existing real IAM_CLIENT_SECRET when unchanged.
func WriteEnvFile(path string, env EnvSnippet) error {
	existingSecret := ""
	if env.ClientSecretStatus == "unchanged" {
		existingSecret = readExistingEnvSecret(path)
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create output directory %q: %w", dir, err)
		}
	}
	content := FormatEnvSnippet(env, existingSecret)
	return os.WriteFile(path, []byte(content), 0o600)
}

func readExistingEnvSecret(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "IAM_CLIENT_SECRET=") {
			val := strings.TrimPrefix(line, "IAM_CLIENT_SECRET=")
			val = strings.TrimSpace(val)
			if val != "" && val != "<unchanged>" && val != "<generated-on-apply>" {
				return val
			}
		}
	}
	return ""
}

// FormatSummary renders human-readable reconciliation output followed by the .env snippet.
func FormatSummary(res ApplyResult) string {
	var b strings.Builder
	if res.DryRun {
		b.WriteString("Dry-run plan (no changes applied):\n")
	} else {
		b.WriteString("Applied manifest successfully:\n")
	}
	for _, act := range res.Actions {
		if act.Detail != "" {
			fmt.Fprintf(&b, "  [%-9s] %-16s %s (%s)\n", act.Status, act.Kind, act.Name, act.Detail)
		} else {
			fmt.Fprintf(&b, "  [%-9s] %-16s %s\n", act.Status, act.Kind, act.Name)
		}
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(&b, "  [warning  ] %s\n", w)
	}
	if len(res.GeneratedPasswords) > 0 {
		b.WriteString("\nGenerated one-time bootstrap user passwords:\n")
		for _, gp := range res.GeneratedPasswords {
			fmt.Fprintf(&b, "  %s -> %s\n", gp.Email, gp.Password)
		}
	}
	b.WriteString("\n# --- Ready-to-paste .env snippet ---\n")
	b.WriteString(FormatEnvSnippet(res.Env, ""))
	return b.String()
}

func stringSetsEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	ca := append([]string(nil), a...)
	cb := append([]string(nil), b...)
	slices.Sort(ca)
	slices.Sort(cb)
	return slices.Equal(ca, cb)
}

func nonNilStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func optionalStringEqual(a, b *string) bool {
	va, vb := "", ""
	if a != nil {
		va = *a
	}
	if b != nil {
		vb = *b
	}
	return va == vb
}

func mapsJSONEqual(a, b map[string]any) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	rawA, errA := json.Marshal(a)
	rawB, errB := json.Marshal(b)
	if errA != nil || errB != nil {
		return reflect.DeepEqual(a, b)
	}
	var decA, decB any
	_ = json.Unmarshal(rawA, &decA)
	_ = json.Unmarshal(rawB, &decB)
	return reflect.DeepEqual(decA, decB)
}
