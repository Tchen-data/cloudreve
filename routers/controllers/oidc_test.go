package controllers

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/cloudreve/Cloudreve/v4/application/dependency"
	"github.com/cloudreve/Cloudreve/v4/ent"
	"github.com/cloudreve/Cloudreve/v4/ent/user"
	"github.com/cloudreve/Cloudreve/v4/inventory"
	"github.com/cloudreve/Cloudreve/v4/inventory/types"
	"github.com/cloudreve/Cloudreve/v4/pkg/auth"
	"github.com/cloudreve/Cloudreve/v4/pkg/cache"
	"github.com/cloudreve/Cloudreve/v4/pkg/hashid"
	"github.com/cloudreve/Cloudreve/v4/pkg/logging"
	"github.com/cloudreve/Cloudreve/v4/pkg/serializer"
	"github.com/cloudreve/Cloudreve/v4/pkg/setting"
	"github.com/cloudreve/Cloudreve/v4/pkg/util"
	usersvc "github.com/cloudreve/Cloudreve/v4/service/user"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

const (
	testOrigin = "https://drive.example.test"
	testOIDC   = testOrigin + "/api/v4/session/oidc"
	testEmail  = "owner@example.test"
)

type oidcTestSettings struct{ setting.Provider }

func (oidcTestSettings) SiteBasic(context.Context) *setting.SiteBasic { return &setting.SiteBasic{} }
func (oidcTestSettings) TokenAuth(context.Context) *setting.TokenAuth {
	return &setting.TokenAuth{AccessTokenTTL: time.Minute, RefreshTokenTTL: time.Hour}
}

type oidcTestUsers struct {
	inventory.UserClient
	account *ent.User
}

func (u *oidcTestUsers) GetByEmail(_ context.Context, email string) (*ent.User, error) {
	if u.account == nil || u.account.Email != email {
		return nil, errors.New("missing account")
	}
	return u.account, nil
}

func (u *oidcTestUsers) GetActiveByID(_ context.Context, id int) (*ent.User, error) {
	if u.account == nil || u.account.ID != id || u.account.Status != user.StatusActive {
		return nil, errors.New("inactive account")
	}
	return u.account, nil
}

// The test issuer accepts a code containing the test nonce and S256 challenge.
// This keeps the fixture stateless and checks the actual verifier sent at exchange.
func testIssuer(t *testing.T) *httptest.Server {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	badKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		issuer := "https://" + r.Host
		enc := json.NewEncoder(w)
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			enc.Encode(gin.H{
				"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
				"token_endpoint": issuer + "/token", "userinfo_endpoint": issuer + "/userinfo",
				"jwks_uri": issuer + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case "/keys":
			enc.Encode(gin.H{"keys": []gin.H{{
				"kid": "test", "kty": "RSA", "alg": "RS256", "use": "sig",
				"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": "AQAB",
			}}})
		case "/token":
			name, secret, ok := r.BasicAuth()
			code := strings.Split(r.FormValue("code"), ".")
			if !ok || name != "drive" || secret != "test-secret" || len(code) != 3 ||
				r.FormValue("redirect_uri") != testOIDC+"/callback" ||
				oauth2.S256ChallengeFromVerifier(r.FormValue("code_verifier")) != code[1] {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			claims := jwt.MapClaims{
				"iss": issuer, "aud": "drive", "sub": "owner", "nonce": code[0],
				"exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix(),
				"email": testEmail, "email_verified": true,
			}
			signer := key
			switch code[2] {
			case "bad-signature":
				signer = badKey
			case "iss", "aud", "azp", "sub", "nonce", "email":
				claims[code[2]] = "mismatch"
			case "unverified":
				claims["email_verified"] = false
			case "expired":
				claims["exp"] = time.Now().Add(-time.Hour).Unix()
			}
			id := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
			id.Header["kid"] = "test"
			raw, err := id.SignedString(signer)
			if err != nil {
				t.Error(err)
				return
			}
			enc.Encode(gin.H{"access_token": code[2], "token_type": "Bearer", "id_token": raw, "expires_in": 600})
		case "/userinfo":
			info := gin.H{"sub": "owner", "email": testEmail, "email_verified": true}
			switch r.Header.Get("Authorization") {
			case "Bearer info-sub":
				info["sub"] = "different"
			case "Bearer info-email":
				info["email"] = "different@example.test"
			case "Bearer info-unverified":
				info["email_verified"] = false
			}
			enc.Encode(info)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func TestOIDCLogin(t *testing.T) {
	issuer := testIssuer(t)
	defer issuer.Close()
	// Trust only our test server's TLS certificate for this isolated test.
	oldTransport := http.DefaultTransport
	http.DefaultTransport = issuer.Client().Transport
	defer func() { http.DefaultTransport = oldTransport }()
	t.Setenv("CR_OIDC_CLIENT_ID", "drive")
	t.Setenv("CR_OIDC_CLIENT_SECRET", "test-secret")
	t.Setenv("CR_OIDC_ISSUER", issuer.URL)
	t.Setenv("CR_OIDC_REDIRECT_URI", testOIDC+"/callback")
	t.Setenv("CR_OIDC_ALLOWED_EMAIL", testEmail)
	t.Setenv("CR_OIDC_ALLOWED_SUBJECT", "")
	disabled := gin.New()
	RegisterOIDC(disabled.Group("/api/v4/session"))
	status := httptest.NewRecorder()
	disabled.ServeHTTP(status, httptest.NewRequest("GET", testOIDC+"/status", nil))
	require.Contains(t, status.Body.String(), `"enabled":false`)
	t.Setenv("CR_OIDC_ALLOWED_SUBJECT", "owner")

	logger := logging.NewConsoleLogger(logging.LevelError)
	kv := cache.NewMemoStore("", logger)
	encoder, err := hashid.New("oidc-test")
	require.NoError(t, err)
	account := &ent.User{ID: 29, Email: testEmail, Status: user.StatusActive, Settings: &types.UserSetting{}}
	users := &oidcTestUsers{account: account}
	tokens := auth.NewTokenAuth(encoder, oidcTestSettings{}, []byte("test-only-signing-secret"), users, logger, kv, nil)
	dep := dependency.NewDependency(dependency.WithKV(kv), dependency.WithUserClient(users),
		dependency.WithHashIDEncoder(encoder), dependency.WithTokenAuth(tokens))
	router := gin.New()
	router.ContextWithFallback = true
	router.Use(func(c *gin.Context) { util.WithValue(c, dependency.DepCtx{}, dep) })
	RegisterOIDC(router.Group("/api/v4/session"))
	router.POST("/api/v4/session/token/2fa", FromJSON[usersvc.OtpValidationService](usersvc.OtpValidationParameterCtx{}), UserLogin2FAValidation, UserIssueToken)
	request := func(method, endpoint string, cookie *http.Cookie, origin, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, testOrigin+"/api/v4/session/"+endpoint, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}
	begin := func(testCase string) (string, *http.Cookie) {
		t.Helper()
		res := request("GET", "oidc/start", nil, "", "")
		require.Equal(t, http.StatusSeeOther, res.Code)
		location, err := url.Parse(res.Header().Get("Location"))
		require.NoError(t, err)
		q := location.Query()
		require.Equal(t, issuer.URL+"/authorize", location.Scheme+"://"+location.Host+location.Path)
		require.Equal(t, "S256", q.Get("code_challenge_method"))
		for _, field := range []string{"state", "nonce", "code_challenge"} {
			require.NotEmpty(t, q.Get(field))
		}
		require.Len(t, res.Result().Cookies(), 1)
		cookie := res.Result().Cookies()[0]
		require.True(t, cookie.HttpOnly && cookie.Secure && cookie.SameSite == http.SameSiteLaxMode)
		code := strings.Join([]string{q.Get("nonce"), q.Get("code_challenge"), testCase}, ".")
		return "oidc/callback?code=" + code + "&state=" + q.Get("state"), cookie
	}
	approved := func() *http.Cookie {
		t.Helper()
		url, cookie := begin("ok")
		res := request("GET", url, cookie, "", "")
		require.Equal(t, "/session?oidc=finish", res.Header().Get("Location"))
		require.Equal(t, "/session?oidc=error", request("GET", url, cookie, "", "").Header().Get("Location"))
		cookies := res.Result().Cookies()
		require.NotEmpty(t, cookies)
		grant := cookies[len(cookies)-1]
		require.NotEmpty(t, grant.Value)
		require.NotEqual(t, cookie.Value, grant.Value)
		return grant
	}
	reply := func(r *httptest.ResponseRecorder) serializer.Response {
		t.Helper()
		var response serializer.Response
		require.NoError(t, json.Unmarshal(r.Body.Bytes(), &response))
		return response
	}

	t.Run("state and browser binding", func(t *testing.T) {
		url, cookie := begin("ok")
		_, other := begin("ok")
		require.Equal(t, "/session?oidc=error", request("GET", url, other, "", "").Header().Get("Location"))
		require.Equal(t, "/session?oidc=error", request("GET", url+"other", cookie, "", "").Header().Get("Location"))
		require.Equal(t, "/session?oidc=error", request("GET", url+"&error=access_denied", cookie, "", "").Header().Get("Location"))
		require.Equal(t, "/session?oidc=error", request("GET", url, cookie, "", "").Header().Get("Location"))
	})
	for _, tc := range []string{"bad-signature", "iss", "aud", "azp", "nonce", "sub", "email", "unverified", "expired", "info-sub", "info-email", "info-unverified"} {
		t.Run("reject "+tc, func(t *testing.T) {
			url, cookie := begin(tc)
			require.Equal(t, "/session?oidc=error", request("GET", url, cookie, "", "").Header().Get("Location"))
		})
	}
	t.Run("no provisioning and no inactive user", func(t *testing.T) {
		users.account = nil
		url, cookie := begin("ok")
		res := request("GET", url, cookie, "", "")
		require.Equal(t, "/session?oidc=error", res.Header().Get("Location"))
		users.account = account
		grant := approved()
		account.Status = user.StatusManualBanned
		require.Equal(t, serializer.CodeNoPermissionErr, reply(request("POST", "oidc/finish", grant, testOrigin, "")).Code)
		account.Status = user.StatusActive
	})
	t.Run("stale finish does not signal logout of an existing session", func(t *testing.T) {
		grant := approved()
		valid := reply(request("POST", "oidc/finish", grant, testOrigin, ""))
		require.Zero(t, valid.Code)
		pair := valid.Data.(map[string]any)["token"].(map[string]any)
		for _, cookie := range []*http.Cookie{nil, grant} {
			res := request("POST", "oidc/finish", cookie, testOrigin, "")
			require.Equal(t, http.StatusOK, res.Code)
			body := reply(res)
			require.Equal(t, serializer.CodeNoPermissionErr, body.Code)
			require.Nil(t, body.Data)
		}
		_, err := tokens.Refresh(context.Background(), pair["refresh_token"].(string))
		require.NoError(t, err)
	})
	t.Run("only one same-origin finish can receive native tokens", func(t *testing.T) {
		grant := approved()
		require.Equal(t, serializer.CodeNoPermissionErr, reply(request("POST", "oidc/finish", grant, "https://another.example", "")).Code)
		results := make(chan *httptest.ResponseRecorder, 2)
		for range 2 {
			go func() { results <- request("POST", "oidc/finish", grant, testOrigin, "") }()
		}
		successes := 0
		for range 2 {
			resp := reply(<-results)
			if resp.Code == 0 {
				successes++
				data := resp.Data.(map[string]any)
				require.Equal(t, testEmail, data["user"].(map[string]any)["email"])
				pair := data["token"].(map[string]any)
				require.NotEmpty(t, pair["access_token"])
				require.NotEmpty(t, pair["refresh_token"])
			} else {
				require.Equal(t, serializer.CodeNoPermissionErr, resp.Code)
			}
		}
		require.Equal(t, 1, successes)
	})
	t.Run("continue with local second factor", func(t *testing.T) {
		account.TwoFactorSecret = "JBSWY3DPEHPK3PXP"
		grant := approved()
		challenge := reply(request("POST", "oidc/finish", grant, testOrigin, ""))
		require.Equal(t, serializer.CodeNotFullySuccess, challenge.Code)
		otp, err := totp.GenerateCode(account.TwoFactorSecret, time.Now())
		require.NoError(t, err)
		body := fmt.Sprintf(`{"otp":"%s","session_id":"%s"}`, otp, challenge.Data.(string))
		require.Zero(t, reply(request("POST", "token/2fa", nil, testOrigin, body)).Code)
		require.NotZero(t, reply(request("POST", "token/2fa", nil, testOrigin, body)).Code)
	})
}
