package httpapi

import (
	"crypto/subtle"
	"errors"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/org/identity-service/internal/authentication"
	"github.com/org/identity-service/internal/identity"
	"github.com/org/identity-service/pkg/cryptography"
	"github.com/org/identity-service/pkg/middleware"
)

type authorizePageData struct {
	ClientName string
	Scopes     []string
	ErrorMsg   string
	SealedTx   string
	CSRFToken  string
	StepMFA    bool
	EmailHint  string
}

var authorizeTmpl = template.Must(template.New("authorize").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in — {{.ClientName}}</title>
<style>
body{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}
.card{background:#1e293b;border:1px solid #334155;border-radius:12px;padding:28px;width:100%;max-width:380px;box-shadow:0 12px 32px rgba(0,0,0,.35)}
h1{font-size:1.25rem;margin:0 0 6px}
.sub{font-size:.9rem;color:#94a3b8;margin:0 0 18px}
.scopes{font-size:.82rem;background:#0f172a;border:1px solid #334155;border-radius:8px;padding:8px 10px;margin-bottom:16px;color:#cbd5e1}
.err{background:#7f1d1d;border:1px solid #ef4444;color:#fecaca;border-radius:8px;padding:10px;font-size:.88rem;margin-bottom:14px}
label{display:block;font-size:.85rem;margin-bottom:6px;color:#cbd5e1}
input{width:100%;box-sizing:border-box;padding:10px 12px;border-radius:8px;border:1px solid #475569;background:#0f172a;color:#f8fafc;margin-bottom:14px;font-size:.95rem}
button{width:100%;padding:11px;border:0;border-radius:8px;background:#2563eb;color:#fff;font-weight:600;font-size:.95rem;cursor:pointer}
.deny{margin-top:8px;background:#334155;color:#cbd5e1}
</style>
</head>
<body>
<div class="card">
<h1>{{if .StepMFA}}Two-Factor Verification{{else}}Sign in to {{.ClientName}}{{end}}</h1>
<p class="sub">{{if .StepMFA}}Enter your authenticator TOTP code or single-use recovery code.{{else}}Authenticate to authorize access to your account.{{end}}</p>
{{if .Scopes}}<div class="scopes">Requested scopes: {{range $i, $s := .Scopes}}{{if $i}}, {{end}}{{$s}}{{end}}</div>{{end}}
{{if .ErrorMsg}}<div class="err">{{.ErrorMsg}}</div>{{end}}
<form method="POST" action="/authorize" autocomplete="off">
<input type="hidden" name="tx" value="{{.SealedTx}}">
<input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
{{if .StepMFA}}
<label for="mfa_code">MFA / Recovery Code</label>
<input id="mfa_code" name="mfa_code" type="text" required autofocus>
<button type="submit" name="action" value="mfa">Verify &amp; Continue</button>
{{else}}
<label for="email">Email</label>
<input id="email" name="email" type="email" value="{{.EmailHint}}" required autofocus>
<label for="password">Password</label>
<input id="password" name="password" type="password" required>
<button type="submit" name="action" value="login">Sign in &amp; Authorize</button>
{{end}}
<button class="deny" type="submit" name="action" value="deny" formnovalidate>Cancel</button>
</form>
</div>
</body>
</html>`))

func (s *Server) csrfCookieName() string {
	if s.opts.TLSEnabled {
		return "__Host-iam_authz_csrf"
	}
	return "iam_authz_csrf"
}

func (s *Server) setBrowserAuthHeaders(w http.ResponseWriter, redirectURI string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Referrer-Policy", "no-referrer")
	formTarget := "'self'"
	if u, err := url.Parse(redirectURI); err == nil && u.Scheme != "" && u.Host != "" {
		formTarget = "'self' " + u.Scheme + "://" + u.Host
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; form-action "+formTarget+"; frame-ancestors 'none'; base-uri 'none'")
}

func (s *Server) renderAuthorizeErrorPage(w http.ResponseWriter, status int, msg string) {
	s.setBrowserAuthHeaders(w, "")
	w.WriteHeader(status)
	_ = authorizeTmpl.Execute(w, authorizePageData{
		ClientName: "Authorization Error",
		ErrorMsg:   msg,
	})
}

func (s *Server) redirectAuthorizeError(w http.ResponseWriter, r *http.Request, redirectURI, code, desc, state string) {
	s.clearAuthorizeCSRFCookie(w)
	u, err := url.Parse(redirectURI)
	if err != nil {
		s.renderAuthorizeErrorPage(w, http.StatusBadRequest, "Invalid redirect URI")
		return
	}
	q := u.Query()
	q.Set("error", code)
	if desc != "" {
		q.Set("error_description", desc)
	}
	if state != "" {
		q.Set("state", state)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (s *Server) redirectAuthorizeCode(w http.ResponseWriter, r *http.Request, redirectURI, code, state string) {
	s.clearAuthorizeCSRFCookie(w)
	u, err := url.Parse(redirectURI)
	if err != nil {
		s.renderAuthorizeErrorPage(w, http.StatusInternalServerError, "Invalid redirect URI")
		return
	}
	q := u.Query()
	q.Set("code", code)
	if state != "" {
		q.Set("state", state)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (s *Server) setAuthorizeCSRFCookie(w http.ResponseWriter, csrfToken string) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.csrfCookieName(),
		Value:    csrfToken,
		Path:     "/authorize",
		MaxAge:   600,
		HttpOnly: true,
		Secure:   s.opts.TLSEnabled,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearAuthorizeCSRFCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.csrfCookieName(),
		Value:    "",
		Path:     "/authorize",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.opts.TLSEnabled,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) handleBrowserAuthorizeGet(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	clientID := q.Get("client_id")
	redirectURI := q.Get("redirect_uri")
	responseType := q.Get("response_type")
	scopes := normalizeScopes(q.Get("scope"), nil)
	codeChallenge := q.Get("code_challenge")
	codeChallengeMethod := q.Get("code_challenge_method")
	nonce := q.Get("nonce")
	state := q.Get("state")

	val, err := s.authSvc.ValidateBrowserAuthorize(
		r.Context(),
		clientID,
		redirectURI,
		responseType,
		scopes,
		codeChallenge,
		codeChallengeMethod,
		nonce,
		state,
	)
	if err != nil {
		// Unregistered/invalid client_id or redirect_uri MUST NOT trigger a 302 redirect (open-redirect defense).
		s.renderAuthorizeErrorPage(w, http.StatusBadRequest, "Invalid authorization request: client or redirect_uri is not authorized.")
		return
	}
	if val.RedirectError != "" {
		s.redirectAuthorizeError(w, r, val.RedirectURI, val.RedirectError, val.ErrorDesc, val.State)
		return
	}

	csrfToken, err := cryptography.GenerateOpaqueToken(32)
	if err != nil {
		s.renderAuthorizeErrorPage(w, http.StatusInternalServerError, "Failed to initialize authorization transaction.")
		return
	}
	clientName := val.Client.Name
	if strings.TrimSpace(clientName) == "" {
		clientName = val.Client.ClientID
	}
	tx := authentication.BrowserAuthorizeTx{
		ClientID:      val.Client.ClientID,
		ClientUUID:    val.Client.ID,
		ClientName:    clientName,
		RedirectURI:   val.RedirectURI,
		Scopes:        val.Scopes,
		CodeChallenge: val.CodeChallenge,
		Nonce:         val.Nonce,
		State:         val.State,
		ExpiresAt:     time.Now().UTC().Add(10 * time.Minute).Unix(),
	}
	sealed, err := s.authSvc.SealBrowserAuthorizeTx(tx, csrfToken)
	if err != nil {
		s.renderAuthorizeErrorPage(w, http.StatusInternalServerError, "Failed to seal authorization transaction.")
		return
	}

	s.setAuthorizeCSRFCookie(w, csrfToken)
	s.setBrowserAuthHeaders(w, val.RedirectURI)
	w.WriteHeader(http.StatusOK)
	_ = authorizeTmpl.Execute(w, authorizePageData{
		ClientName: clientName,
		Scopes:     val.Scopes,
		SealedTx:   sealed,
		CSRFToken:  csrfToken,
	})
}

func (s *Server) handleBrowserAuthorizePost(w http.ResponseWriter, r *http.Request) {
	rawBody, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		s.renderAuthorizeErrorPage(w, http.StatusBadRequest, "Malformed authorization submission.")
		return
	}
	form, err := url.ParseQuery(string(rawBody))
	if err != nil {
		s.renderAuthorizeErrorPage(w, http.StatusBadRequest, "Malformed form encoding.")
		return
	}

	cookie, err := r.Cookie(s.csrfCookieName())
	formCSRF := form.Get("csrf_token")
	if err != nil || cookie.Value == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(formCSRF)) != 1 {
		s.renderAuthorizeErrorPage(w, http.StatusForbidden, "Invalid or missing CSRF verification token.")
		return
	}

	sealedTx := form.Get("tx")
	tx, err := s.authSvc.UnsealBrowserAuthorizeTx(sealedTx, cookie.Value)
	if err != nil {
		s.renderAuthorizeErrorPage(w, http.StatusForbidden, "Authorization session expired or tampered.")
		return
	}

	if form.Get("action") == "deny" {
		s.redirectAuthorizeError(w, r, tx.RedirectURI, "access_denied", "user denied authorization request", tx.State)
		return
	}

	ip := middleware.ExtractClientIP(r)
	ua := r.UserAgent()

	if tx.MFAChallengeToken != "" {
		out, err := s.authSvc.SubmitBrowserAuthorizeMFA(r.Context(), tx, form.Get("mfa_code"), ip, ua)
		if err != nil {
			status := http.StatusUnauthorized
			msg := "Invalid MFA or recovery code."
			switch {
			case errors.Is(err, identity.ErrChallengeInvalid):
				s.redirectAuthorizeError(w, r, tx.RedirectURI, "access_denied", "MFA challenge expired or attempts exhausted", tx.State)
				return
			case errors.Is(err, identity.ErrRateLimited):
				status = http.StatusTooManyRequests
				msg = "Too many MFA attempts. Please wait and try again."
			}
			s.setBrowserAuthHeaders(w, tx.RedirectURI)
			w.WriteHeader(status)
			_ = authorizeTmpl.Execute(w, authorizePageData{
				ClientName: tx.ClientName,
				Scopes:     tx.Scopes,
				ErrorMsg:   msg,
				SealedTx:   sealedTx,
				CSRFToken:  cookie.Value,
				StepMFA:    true,
			})
			return
		}
		s.redirectAuthorizeCode(w, r, out.RedirectURI, out.Code, out.State)
		return
	}

	email := form.Get("email")
	out, err := s.authSvc.SubmitBrowserAuthorizePassword(r.Context(), tx, cookie.Value, email, form.Get("password"), ip, ua)
	if err != nil {
		switch {
		case errors.Is(err, identity.ErrEmailNotVerified):
			s.redirectAuthorizeError(w, r, tx.RedirectURI, "access_denied", "email verification required", tx.State)
			return
		case errors.Is(err, identity.ErrMFAEnrollmentRequired):
			s.redirectAuthorizeError(w, r, tx.RedirectURI, "access_denied", "mfa enrollment required by client policy", tx.State)
			return
		case errors.Is(err, identity.ErrClientDisabled):
			s.renderAuthorizeErrorPage(w, http.StatusForbidden, "Client is disabled.")
			return
		}
		status := http.StatusUnauthorized
		msg := "Invalid email or password."
		if errors.Is(err, identity.ErrRateLimited) {
			status = http.StatusTooManyRequests
			msg = "Too many login attempts. Please wait and try again."
		}
		s.setBrowserAuthHeaders(w, tx.RedirectURI)
		w.WriteHeader(status)
		_ = authorizeTmpl.Execute(w, authorizePageData{
			ClientName: tx.ClientName,
			Scopes:     tx.Scopes,
			ErrorMsg:   msg,
			SealedTx:   sealedTx,
			CSRFToken:  cookie.Value,
			EmailHint:  email,
		})
		return
	}

	if out.MFARequired {
		s.setBrowserAuthHeaders(w, tx.RedirectURI)
		w.WriteHeader(http.StatusOK)
		_ = authorizeTmpl.Execute(w, authorizePageData{
			ClientName: tx.ClientName,
			Scopes:     tx.Scopes,
			SealedTx:   out.SealedTx,
			CSRFToken:  cookie.Value,
			StepMFA:    true,
		})
		return
	}

	s.redirectAuthorizeCode(w, r, out.RedirectURI, out.Code, out.State)
}
