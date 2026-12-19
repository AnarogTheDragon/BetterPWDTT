package core

import (
	"fmt"
	"strings"
	"sync/atomic"
)

var logLangRU atomic.Bool

// SetLogLanguage configures the active log output language across core ("en" default, or "ru").
func SetLogLanguage(lang string) {
	logLangRU.Store(strings.EqualFold(strings.TrimSpace(lang), "ru"))
}

// IsLogLanguageRU reports whether core logs should currently be emitted in Russian.
func IsLogLanguageRU() bool {
	return logLangRU.Load()
}

func tr(en, ru string) string {
	if logLangRU.Load() {
		return ru
	}
	return en
}

func trf(enFmt, ruFmt string, args ...any) string {
	if logLangRU.Load() {
		return fmt.Sprintf(ruFmt, args...)
	}
	return fmt.Sprintf(enFmt, args...)
}
