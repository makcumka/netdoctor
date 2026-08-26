package i18n

import (
	"context"
	"fmt"
	"strings"
)

type Language string

const (
	English Language = "en"
	Russian Language = "ru"
)

type languageContextKey struct{}

func Parse(raw string) (Language, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "en", "eng", "english":
		return English, nil
	case "ru", "rus", "russian", "русский":
		return Russian, nil
	default:
		return "", fmt.Errorf("unsupported language %q; available languages: en, ru", raw)
	}
}

func WithLanguage(ctx context.Context, lang Language) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, languageContextKey{}, lang)
}

func FromContext(ctx context.Context) Language {
	if ctx != nil {
		if lang, ok := ctx.Value(languageContextKey{}).(Language); ok && (lang == English || lang == Russian) {
			return lang
		}
	}
	return English
}

func IsRussian(ctx context.Context) bool { return FromContext(ctx) == Russian }

func T(ctx context.Context, english, russian string) string {
	if IsRussian(ctx) {
		return russian
	}
	return english
}

func Tf(ctx context.Context, english, russian string, args ...any) string {
	return fmt.Sprintf(T(ctx, english, russian), args...)
}
