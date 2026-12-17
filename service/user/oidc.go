package user

import (
	"context"
	"crypto/sha256"
	"encoding/gob"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cloudreve/Cloudreve/v4/application/constants"
	"github.com/cloudreve/Cloudreve/v4/application/dependency"
	"github.com/cloudreve/Cloudreve/v4/ent"
	"github.com/cloudreve/Cloudreve/v4/ent/user"
	"github.com/cloudreve/Cloudreve/v4/inventory"
	"github.com/cloudreve/Cloudreve/v4/pkg/serializer"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/gin-gonic/gin"
	"golang.org/x/oauth2"
)

const oidcCookie = "__Host-cloudreve-oidc"

var errOIDCLogin = errors.New("OIDC authentication failed")

// OIDCLogin is an optional relying party. It never provisions Cloudreve accounts.
type OIDCLogin struct {
	issuer   *url.URL
	redirect *url.URL
	subject  string
	email    string
	oauth    oauth2.Config
	client   *http.Client

	mu       sync.Mutex
	provider *oidc.Provider
}

type oidcFlow struct {
	Nonce    string
	Verifier string
}

func init() {
	gob.Register(oidcFlow{})
}

func secureURL(raw string) *url.URL {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil
	}
	return u
}

// NewOIDCLogin leaves all existing login methods available on unconfigured sites.
func NewOIDCLogin() *OIDCLogin {
	issuer := secureURL(os.Getenv("CR_OIDC_ISSUER"))
	redirect := secureURL(os.Getenv("CR_OIDC_REDIRECT_URI"))
	clientID := strings.TrimSpace(os.Getenv("CR_OIDC_CLIENT_ID"))
	secret := os.Getenv("CR_OIDC_CLIENT_SECRET")
	subject := strings.TrimSpace(os.Getenv("CR_OIDC_ALLOWED_SUBJECT"))
	email := strings.TrimSpace(os.Getenv("CR_OIDC_ALLOWED_EMAIL"))
	address, err := mail.ParseAddress(email)
	if issuer == nil || redirect == nil || redirect.EscapedPath() != constants.APIPrefix+"/session/oidc/callback" ||
		clientID == "" || strings.TrimSpace(secret) == "" || subject == "" || err != nil || address.Address != email {
		return nil
	}
	return &OIDCLogin{
		issuer: issuer, redirect: redirect, subject: subject, email: email,
		oauth: oauth2.Config{
			ClientID: clientID, ClientSecret: secret, RedirectURL: redirect.String(),
			Scopes: []string{oidc.ScopeOpenID, "profile", "email"},
		},
		client: &http.Client{
			Timeout:       10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// Discover lazily so an unavailable identity provider cannot block startup.
// Only the configured issuer may receive credentials or serve verification keys.
func (s *OIDCLogin) discover(ctx context.Context) (*oidc.Provider, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.provider != nil {
		return s.provider, nil
	}
	p, err := oidc.NewProvider(ctx, s.issuer.String())
	if err != nil {
		return nil, errOIDCLogin
	}
	var metadata struct {
		JWKS    string   `json:"jwks_uri"`
		Methods []string `json:"token_endpoint_auth_methods_supported"`
	}
	if err := p.Claims(&metadata); err != nil {
		return nil, errOIDCLogin
	}
	endpoint := p.Endpoint()
	for _, raw := range []string{endpoint.AuthURL, endpoint.TokenURL, p.UserInfoEndpoint(), metadata.JWKS} {
		u := secureURL(raw)
		if u == nil || !strings.EqualFold(u.Host, s.issuer.Host) {
			return nil, errOIDCLogin
		}
	}
	endpoint.AuthStyle = oauth2.AuthStyleInHeader
	if len(metadata.Methods) != 0 && !slices.Contains(metadata.Methods, "client_secret_basic") {
		if !slices.Contains(metadata.Methods, "client_secret_post") {
			return nil, errOIDCLogin
		}
		endpoint.AuthStyle = oauth2.AuthStyleInParams
	}
	s.oauth.Endpoint = endpoint
	s.provider = p
	return p, nil
}

func setOIDCCookie(c *gin.Context, value string, age int) {
	http.SetCookie(c.Writer, &http.Cookie{
		Name: oidcCookie, Value: value, Path: "/", MaxAge: age,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
}

// Bind both one-time tickets to this exact relying party and identity. No
// provider access token or Cloudreve token is sent through a redirect.
func (s *OIDCLogin) key(cookie, state string) string {
	binding := strings.Join([]string{s.issuer.String(), s.oauth.ClientID, s.subject, s.email, s.oauth.RedirectURL, cookie, state}, "\x00")
	return fmt.Sprintf("oidc:%x", sha256.Sum256([]byte(binding)))
}

func (s *OIDCLogin) Start(c *gin.Context) (string, error) {
	if !strings.EqualFold(c.Request.Host, s.redirect.Host) {
		return "", errOIDCLogin
	}
	if _, err := s.discover(oidc.ClientContext(c.Request.Context(), s.client)); err != nil {
		return "", err
	}
	cookie, state := oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
	flow := oidcFlow{Nonce: oauth2.GenerateVerifier(), Verifier: oauth2.GenerateVerifier()}
	if err := dependency.FromContext(c).KV().Set(s.key(cookie, state), flow, 300); err != nil {
		return "", errOIDCLogin
	}
	setOIDCCookie(c, cookie, 300)
	return s.oauth.AuthCodeURL(state, oidc.Nonce(flow.Nonce), oauth2.S256ChallengeOption(flow.Verifier)), nil
}

func (s *OIDCLogin) verify(ctx context.Context, code string, flow oidcFlow) error {
	provider, err := s.discover(ctx)
	if err != nil {
		return err
	}
	token, err := s.oauth.Exchange(ctx, code, oauth2.VerifierOption(flow.Verifier))
	if err != nil || !token.Valid() || !strings.EqualFold(token.Type(), "Bearer") {
		return errOIDCLogin
	}
	raw, _ := token.Extra("id_token").(string)
	verifier := provider.Verifier(&oidc.Config{ClientID: s.oauth.ClientID, SupportedSigningAlgs: []string{oidc.RS256}})
	id, err := verifier.Verify(ctx, raw)
	if err != nil || id.Issuer != s.issuer.String() || id.Subject != s.subject || id.Nonce != flow.Nonce ||
		len(id.Audience) != 1 || id.Audience[0] != s.oauth.ClientID || id.IssuedAt.IsZero() ||
		id.IssuedAt.After(time.Now().Add(time.Minute)) {
		return errOIDCLogin
	}
	var claims struct {
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		AuthorizedBy  string `json:"azp"`
	}
	if id.Claims(&claims) != nil || !claims.EmailVerified || !strings.EqualFold(claims.Email, s.email) ||
		(claims.AuthorizedBy != "" && claims.AuthorizedBy != s.oauth.ClientID) {
		return errOIDCLogin
	}
	if id.AccessTokenHash != "" && id.VerifyAccessToken(token.AccessToken) != nil {
		return errOIDCLogin
	}
	info, err := provider.UserInfo(ctx, oauth2.StaticTokenSource(token))
	if err != nil || info.Subject != id.Subject || !info.EmailVerified || !strings.EqualFold(info.Email, s.email) {
		return errOIDCLogin
	}
	return nil
}

func (s *OIDCLogin) Callback(c *gin.Context) error {
	cookie, err := c.Cookie(oidcCookie)
	query := c.Request.URL.Query()
	if err != nil || cookie == "" || !strings.EqualFold(c.Request.Host, s.redirect.Host) ||
		len(query["state"]) != 1 || query.Get("state") == "" {
		return errOIDCLogin
	}
	dep := dependency.FromContext(c)
	pending, ok := dep.KV().Take(s.key(cookie, query.Get("state")))
	flow, valid := pending.(oidcFlow)
	if !ok || !valid {
		return errOIDCLogin
	}
	setOIDCCookie(c, "", -1)
	if query.Has("error") || len(query["code"]) != 1 || query.Get("code") == "" {
		return errOIDCLogin
	}
	ctx := oidc.ClientContext(c.Request.Context(), s.client)
	if err := s.verify(ctx, query.Get("code"), flow); err != nil {
		return err
	}
	u, err := dep.UserClient().GetByEmail(ctx, s.email)
	if err != nil || u.ID <= 0 || u.Status != user.StatusActive || !strings.EqualFold(u.Email, s.email) {
		return errOIDCLogin
	}
	ticket := oauth2.GenerateVerifier()
	if err := dep.KV().Set(s.key(ticket, ""), u.ID, 60); err != nil {
		return errOIDCLogin
	}
	setOIDCCookie(c, ticket, 60)
	return nil
}

func (s *OIDCLogin) Finish(c *gin.Context) (*ent.User, string, error) {
	// CredentialInvalid tells the frontend to sign out the current Cloudreve
	// account. A rejected handoff only invalidates this new login attempt.
	denied := serializer.NewError(serializer.CodeNoPermissionErr, "Invalid or expired login", nil)
	cookie, err := c.Cookie(oidcCookie)
	if err != nil || cookie == "" || !strings.EqualFold(c.Request.Host, s.redirect.Host) ||
		c.GetHeader("Origin") != "https://"+s.redirect.Host {
		return nil, "", denied
	}
	dep := dependency.FromContext(c)
	id, ok := dep.KV().Take(s.key(cookie, ""))
	uid, valid := id.(int)
	if !ok || !valid || uid <= 0 {
		return nil, "", denied
	}
	setOIDCCookie(c, "", -1)
	ctx := context.WithValue(c, inventory.LoadUserGroup{}, true)
	u, err := dep.UserClient().GetActiveByID(ctx, uid)
	if err != nil || !strings.EqualFold(u.Email, s.email) {
		return nil, "", denied
	}
	return prepareSecondFactor(c, u)
}
