package config

import (
	"strings"
	"testing"
)

func TestMaskedHidesSecrets(t *testing.T) {
	c := Default()
	c.ShodanKey = "abcdefghijklmnop1234"
	c.HIBPKey = "short"
	c.TelegramChatID = "12345" // not a secret
	m := c.Masked()
	if m.ShodanKey != MaskPrefix+"1234" {
		t.Fatalf("long key: got %q", m.ShodanKey)
	}
	if m.HIBPKey != MaskPrefix {
		t.Fatalf("short key must not leak any characters: %q", m.HIBPKey)
	}
	if m.GitHubToken != "" {
		t.Fatalf("empty stays empty: %q", m.GitHubToken)
	}
	if m.TelegramChatID != "12345" {
		t.Fatalf("non-secret changed: %q", m.TelegramChatID)
	}
	if c.ShodanKey != "abcdefghijklmnop1234" {
		t.Fatal("Masked must not modify the receiver")
	}
	if strings.Contains(m.ShodanKey, "abcd") {
		t.Fatal("prefix leaked")
	}
}

func TestKeepSecretsRoundTrip(t *testing.T) {
	prev := Default()
	prev.ShodanKey = "abcdefghijklmnop1234"
	prev.GitHubToken = "ghp_secret_token_value"
	prev.HIBPKey = "old-hibp-key-value"

	in := prev.Masked()               // what the UI got
	in.GitHubToken = ""               // user cleared it
	in.HIBPKey = "new-hibp-key-value" // user replaced it
	in.KeepSecrets(prev)

	if in.ShodanKey != prev.ShodanKey {
		t.Fatalf("unchanged masked secret not restored: %q", in.ShodanKey)
	}
	if in.GitHubToken != "" {
		t.Fatalf("cleared secret came back: %q", in.GitHubToken)
	}
	if in.HIBPKey != "new-hibp-key-value" {
		t.Fatalf("replaced secret lost: %q", in.HIBPKey)
	}
}
