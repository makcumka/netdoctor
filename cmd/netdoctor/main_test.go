package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/maxim/netdoctor/internal/i18n"
	"github.com/spf13/cobra"
)

func TestLocalizedHelpRussian(t *testing.T) {
	root := &cobra.Command{Use: "netdoctor", Short: "English root"}
	root.PersistentFlags().String("lang", "en", "English language help")
	sub := &cobra.Command{Use: "diagnose", Short: "English diagnose"}
	sub.Flags().Bool("json", false, "English JSON help")
	root.AddCommand(sub)
	var out bytes.Buffer
	sub.SetOut(&out)
	renderLocalizedHelp(sub, i18n.Russian)
	for _, want := range []string{"Запустить полную диагностику сети", "Использование:", "Флаги:", "Вывести результат в формате JSON", "Глобальные флаги:", "Язык вывода"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("Russian help missing %q:\n%s", want, out.String())
		}
	}
}
