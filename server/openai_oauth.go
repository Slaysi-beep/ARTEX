package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/golang-jwt/jwt/v5"
)

const (
	openAIAuthorizeURL = "https://auth.openai.com/api/accounts/authorize"
	openAITokenURL     = "https://auth.openai.com/api/accounts/oauth/token"
	openAIJWKSURL      = "https://auth.openai.com/.well-known/jwks.json"
	openAIOAuthScope   = "openid profile email offline_access api.responses.write"
	openAIOAuthTTL     = 10 * time.Minute
)

type openAIOAuthTransaction struct {
	profileID   int64
	redirectURI string
	verifier    string
	nonce       string
	expiresAt   time.Time
}

type openAIOAuthTokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	Scope        string `json:"scope"`
}

type openAIJWKS struct {
	Keys []struct {
		Kid string `json:"kid"`
		Kty string `json:"kty"`
		Use string `json:"use"`
		Alg string `json:"alg"`
		N   string `json:"n"`
		E   string `json:"e"`
	} `json:"keys"`
}

func randomOAuthValue(bytes int) (string, error) {
	raw := make([]byte, bytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func validOpenAIRedirectURI(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	return u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")
}

func (s *Server) openAIClientID() string {
	return strings.TrimSpace(os.Getenv("ARTEX_OPENAI_OAUTH_CLIENT_ID"))
}

func (s *Server) openAIRedirectURI() string {
	return strings.TrimSpace(os.Getenv("ARTEX_OPENAI_OAUTH_REDIRECT_URL"))
}

func (s *Server) startOpenAIOAuth(w http.ResponseWriter, r *http.Request) {
	if s.openAIClientID() == "" || !validOpenAIRedirectURI(s.openAIRedirectURI()) {
		writeErr(w, http.StatusServiceUnavailable, "ChatGPT OAuth is not configured; set ARTEX_OPENAI_OAUTH_CLIENT_ID and ARTEX_OPENAI_OAUTH_REDIRECT_URL")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid LLM profile id")
		return
	}
	profile, err := pg.ProfileByID(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not load LLM profile")
		return
	}
	if profile == nil {
		writeErr(w, http.StatusNotFound, "LLM profile not found")
		return
	}
	if profile.Format != "openai-responses" {
		writeErr(w, http.StatusBadRequest, "ChatGPT OAuth requires the OpenAI Responses API profile format")
		return
	}
	if profile.BaseURL != "" && profile.BaseURL != "https://api.openai.com/v1" {
		writeErr(w, http.StatusBadRequest, "ChatGPT OAuth can only be used with OpenAI's official API endpoint")
		return
	}

	state, err := randomOAuthValue(32)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not initialize OAuth")
		return
	}
	nonce, err := randomOAuthValue(32)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not initialize OAuth")
		return
	}
	verifier, err := randomOAuthValue(32)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not initialize OAuth")
		return
	}
	challenge := sha256.Sum256([]byte(verifier))
	tx := openAIOAuthTransaction{
		profileID: id, redirectURI: s.openAIRedirectURI(), verifier: verifier,
		nonce: nonce, expiresAt: time.Now().Add(openAIOAuthTTL),
	}
	s.openAIOAuthMu.Lock()
	now := time.Now()
	for k, pending := range s.openAIOAuthPending {
		if !pending.expiresAt.After(now) {
			delete(s.openAIOAuthPending, k)
		}
	}
	if len(s.openAIOAuthPending) >= 1000 {
		s.openAIOAuthMu.Unlock()
		writeErr(w, http.StatusTooManyRequests, "too many OAuth attempts; retry shortly")
		return
	}
	s.openAIOAuthPending[state] = tx
	s.openAIOAuthMu.Unlock()

	authURL, err := url.Parse(openAIAuthorizeURL)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not initialize OAuth")
		return
	}
	q := authURL.Query()
	q.Set("client_id", s.openAIClientID())
	q.Set("redirect_uri", tx.redirectURI)
	q.Set("response_type", "code")
	q.Set("scope", openAIOAuthScope)
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(challenge[:]))
	q.Set("code_challenge_method", "S256")
	authURL.RawQuery = q.Encode()
	writeJSON(w, http.StatusOK, map[string]string{"authorization_url": authURL.String()})
}

func (s *Server) openAIOAuthCallback(w http.ResponseWriter, r *http.Request) {
	fail := func(stage string, err error) {
		if err != nil {
			slog.Warn("ChatGPT OAuth callback failed", "stage", stage, "error", err)
		} else {
			slog.Warn("ChatGPT OAuth callback failed", "stage", stage)
		}
		writeOAuthResult(w, false)
	}
	state := r.URL.Query().Get("state")
	s.openAIOAuthMu.Lock()
	tx, exists := s.openAIOAuthPending[state]
	delete(s.openAIOAuthPending, state)
	s.openAIOAuthMu.Unlock()
	if state == "" || !exists || !tx.expiresAt.After(time.Now()) {
		fail("state validation", nil)
		return
	}
	if r.URL.Query().Get("error") != "" {
		fail("authorization denied", nil)
		return
	}
	code := strings.TrimSpace(r.URL.Query().Get("code"))
	if code == "" {
		fail("authorization code missing", nil)
		return
	}
	token, err := exchangeOpenAICode(r.Context(), s.openAIClientID(), tx, code)
	if err != nil {
		fail("code exchange", err)
		return
	}
	if token.AccessToken == "" || token.RefreshToken == "" || token.IDToken == "" ||
		(token.TokenType != "" && !strings.EqualFold(token.TokenType, "bearer")) || token.ExpiresIn <= 0 {
		fail("token response validation", nil)
		return
	}
	if token.Scope != "" && !hasOAuthScope(token.Scope, "api.responses.write") {
		fail("required scope missing", nil)
		return
	}
	if err := verifyOpenAIIDToken(r.Context(), token.IDToken, s.openAIClientID(), tx.nonce); err != nil {
		fail("ID token verification", err)
		return
	}
	expires := time.Now().Add(time.Duration(token.ExpiresIn) * time.Second)
	lock := s.openAIProfileLock(tx.profileID)
	lock.Lock()
	if s.m == nil || s.m.pg == nil {
		lock.Unlock()
		fail("database unavailable", nil)
		return
	}
	if err := s.m.pg.SaveOpenAIOAuthTokens(tx.profileID, token.AccessToken, token.RefreshToken, expires); err != nil {
		lock.Unlock()
		fail("credential persistence", err)
		return
	}
	lock.Unlock()
	s.invalidateProfileAgents()
	s.reapplyActiveProfile()
	writeOAuthResult(w, true)
}

func writeOAuthResult(w http.ResponseWriter, connected bool) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if connected {
		_, _ = io.WriteString(w, `<!doctype html><meta charset="utf-8"><title>ChatGPT connected</title><p>ChatGPT connected. Return to ARTEX.</p><a href="/system/llm">Open LLM profiles</a>`)
		return
	}
	w.WriteHeader(http.StatusBadRequest)
	_, _ = io.WriteString(w, `<!doctype html><meta charset="utf-8"><title>ChatGPT connection failed</title><p>ChatGPT connection did not complete. Return to ARTEX and try again.</p><a href="/system/llm">Open LLM profiles</a>`)
}

func exchangeOpenAICode(ctx context.Context, clientID string, tx openAIOAuthTransaction, code string) (openAIOAuthTokenResponse, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {tx.redirectURI},
		"client_id":     {clientID},
		"code_verifier": {tx.verifier},
	}
	var token openAIOAuthTokenResponse
	if err := postOpenAIToken(ctx, form, &token); err != nil {
		return token, err
	}
	return token, nil
}

func (s *Server) refreshOpenAIToken(ctx context.Context, id int64) (string, time.Time, error) {
	lock := s.openAIProfileLock(id)
	lock.Lock()
	defer lock.Unlock()
	profile, err := s.m.pg.ProfileByID(id)
	if err != nil {
		return "", time.Time{}, err
	}
	if profile == nil || !profile.OAuthConnected || profile.OAuthRefreshToken == "" {
		return "", time.Time{}, errors.New("ChatGPT OAuth connection is no longer available")
	}
	if profile.OAuthExpiresAt.After(time.Now().Add(time.Minute)) {
		return profile.APIKey, profile.OAuthExpiresAt, nil
	}
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {profile.OAuthRefreshToken},
		"client_id":     {s.openAIClientID()},
	}
	var token openAIOAuthTokenResponse
	if err := postOpenAIToken(ctx, form, &token); err != nil {
		return "", time.Time{}, err
	}
	if token.AccessToken == "" || token.ExpiresIn <= 0 ||
		(token.TokenType != "" && !strings.EqualFold(token.TokenType, "bearer")) {
		return "", time.Time{}, errors.New("OpenAI returned an invalid refresh response")
	}
	if token.RefreshToken == "" {
		token.RefreshToken = profile.OAuthRefreshToken
	}
	expires := time.Now().Add(time.Duration(token.ExpiresIn) * time.Second)
	if err := s.m.pg.SaveOpenAIOAuthTokens(id, token.AccessToken, token.RefreshToken, expires); err != nil {
		return "", time.Time{}, err
	}
	return token.AccessToken, expires, nil
}

func postOpenAIToken(ctx context.Context, form url.Values, out *openAIOAuthTokenResponse) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, openAITokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("OpenAI token endpoint returned HTTP %d", resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out); err != nil {
		return fmt.Errorf("decode OpenAI token response: %w", err)
	}
	return nil
}

func hasOAuthScope(scopes, expected string) bool {
	for _, scope := range strings.Fields(scopes) {
		if scope == expected {
			return true
		}
	}
	return false
}

func verifyOpenAIIDToken(ctx context.Context, raw, clientID, nonce string) error {
	keySet, err := fetchOpenAIJWKS(ctx)
	if err != nil {
		return err
	}
	parsed, err := jwt.Parse(raw, func(token *jwt.Token) (any, error) {
		if token.Method.Alg() != jwt.SigningMethodRS256.Alg() {
			return nil, errors.New("unexpected ID token signing algorithm")
		}
		kid, _ := token.Header["kid"].(string)
		key, ok := keySet[kid]
		if !ok {
			return nil, errors.New("unknown OpenAI ID token key")
		}
		return key, nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}),
		jwt.WithIssuer("https://auth.openai.com"),
		jwt.WithAudience(clientID),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(time.Minute))
	if err != nil || parsed == nil || !parsed.Valid {
		return errors.New("OpenAI ID token verification failed")
	}
	claims, ok := parsed.Claims.(jwt.MapClaims)
	if !ok || claims["nonce"] != nonce {
		return errors.New("OpenAI ID token nonce mismatch")
	}
	return nil
}

func fetchOpenAIJWKS(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, openAIJWKSURL, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OpenAI JWKS endpoint returned HTTP %d", resp.StatusCode)
	}
	var set openAIJWKS
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&set); err != nil {
		return nil, err
	}
	out := make(map[string]*rsa.PublicKey, len(set.Keys))
	for _, key := range set.Keys {
		if key.Kty != "RSA" || (key.Alg != "" && key.Alg != "RS256") || key.Kid == "" {
			continue
		}
		n, err := base64.RawURLEncoding.DecodeString(key.N)
		if err != nil {
			continue
		}
		e, err := base64.RawURLEncoding.DecodeString(key.E)
		if err != nil || len(e) == 0 || len(e) > 4 {
			continue
		}
		var exponent int
		for _, b := range e {
			exponent = exponent<<8 | int(b)
		}
		if exponent < 3 {
			continue
		}
		out[key.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: exponent}
	}
	if len(out) == 0 {
		return nil, errors.New("OpenAI JWKS contained no usable RSA keys")
	}
	return out, nil
}

func (s *Server) disconnectOpenAIOAuthProfile(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid LLM profile id")
		return
	}
	lock := s.openAIProfileLock(id)
	lock.Lock()
	err := pg.DisconnectOpenAIOAuth(id)
	lock.Unlock()
	if err != nil {
		if errors.Is(err, db.ErrLLMProfileNotFound) {
			writeErr(w, http.StatusNotFound, "ChatGPT OAuth connection not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, "could not disconnect ChatGPT account")
		return
	}
	s.invalidateProfileAgents()
	s.reapplyActiveProfile()
	writeJSON(w, http.StatusOK, map[string]bool{"disconnected": true})
}

func (s *Server) openAITokenSource(profileID int64, profile *db.LLMProfile) *agent.OAuthTokenSource {
	s.openAIOAuthMu.Lock()
	defer s.openAIOAuthMu.Unlock()
	if s.openAIOAuthSources == nil {
		s.openAIOAuthSources = make(map[int64]*agent.OAuthTokenSource)
	}
	if source := s.openAIOAuthSources[profileID]; source != nil {
		return source
	}
	source := agent.NewOAuthTokenSource(profile.APIKey, profile.OAuthExpiresAt, func(ctx context.Context) (string, time.Time, error) {
		return s.refreshOpenAIToken(ctx, profileID)
	})
	s.openAIOAuthSources[profileID] = source
	return source
}

func (s *Server) openAIProfileLock(id int64) *sync.Mutex {
	s.openAIOAuthMu.Lock()
	defer s.openAIOAuthMu.Unlock()
	if s.openAIOAuthLocks == nil {
		s.openAIOAuthLocks = make(map[int64]*sync.Mutex)
	}
	lock := s.openAIOAuthLocks[id]
	if lock == nil {
		lock = &sync.Mutex{}
		s.openAIOAuthLocks[id] = lock
	}
	return lock
}

func (s *Server) clearOpenAITokenSources() {
	s.openAIOAuthMu.Lock()
	s.openAIOAuthSources = make(map[int64]*agent.OAuthTokenSource)
	s.openAIOAuthMu.Unlock()
}
