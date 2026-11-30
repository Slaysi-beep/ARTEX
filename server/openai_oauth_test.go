package server

import "testing"

func TestValidOpenAIRedirectURI(t *testing.T) {
	for _, tc := range []struct {
		url  string
		want bool
	}{
		{"https://artex.example/api/llm/oauth/openai/callback", true},
		{"http://localhost:8787/api/llm/oauth/openai/callback", true},
		{"http://127.0.0.1:8787/api/llm/oauth/openai/callback", true},
		{"http://artex.example/api/llm/oauth/openai/callback", false},
		{"file:///tmp/callback", false},
		{"https://user:pass@artex.example/callback", false},
		{"https://artex.example/callback#fragment", false},
	} {
		if got := validOpenAIRedirectURI(tc.url); got != tc.want {
			t.Errorf("validOpenAIRedirectURI(%q)=%t, want %t", tc.url, got, tc.want)
		}
	}
}

func TestHasOAuthScope(t *testing.T) {
	if !hasOAuthScope("openid profile api.responses.write", "api.responses.write") {
		t.Fatal("expected scope to match")
	}
	if hasOAuthScope("openid profile api.responses.write.extra", "api.responses.write") {
		t.Fatal("scope matching must be exact")
	}
}
