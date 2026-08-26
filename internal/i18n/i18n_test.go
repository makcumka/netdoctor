package i18n

import (
	"context"
	"testing"
)

func TestParseLanguages(t *testing.T) {
	for raw, want := range map[string]Language{"en": English, "English": English, "ru": Russian, "РУССКИЙ": Russian} {
		got, err := Parse(raw)
		if err != nil || got != want {
			t.Fatalf("Parse(%q)=(%q,%v), want %q", raw, got, err, want)
		}
	}
	if _, err := Parse("de"); err == nil {
		t.Fatal("unsupported language accepted")
	}
}

func TestContextTranslation(t *testing.T) {
	if got := T(context.Background(), "hello", "привет"); got != "hello" {
		t.Fatalf("default language=%q", got)
	}
	ctx := WithLanguage(context.Background(), Russian)
	if got := T(ctx, "hello", "привет"); got != "привет" {
		t.Fatalf("Russian translation=%q", got)
	}
	if got := Tf(ctx, "count=%d", "количество=%d", 3); got != "количество=3" {
		t.Fatalf("Tf=%q", got)
	}
}
