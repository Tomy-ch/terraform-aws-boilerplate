package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_projectName(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct{ id, attempt, want string }{
		"run の ID を36進にし、試行の1桁を続ける": {"12345678901", "1", "itsb5o6aqt11"},
		"試行の9": {"12345678901", "9", "itsb5o6aqt19"},
		"36進で11文字の上限（全体で16文字）": {"131621703842267135", "1", "itsbzzzzzzzzzzz1"},
		"36進で1文字（全体で6文字）":      {"1", "2", "itsb12"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := projectName(testDecl(t), c.id, c.attempt)
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}

	for name, c := range map[string]struct{ id, attempt string }{
		"36進で12文字（全体で17文字）": {"131621703842267136", "1"},
		"試行の10":                  {"12345678901", "10"},
		"試行の0":                   {"12345678901", "0"},
		"試行が空":                   {"12345678901", ""},
		"試行が数でない":                {"12345678901", "a"},
		"run の ID の0":            {"0", "1"},
		"run の ID が負":            {"-1", "1"},
		"run の ID が数でない":         {"abc", "1"},
		"run の ID が空":            {"", "1"},
		"run の ID が uint64 を超える": {"18446744073709551616", "1"},
	} {
		t.Run(name+"は errUsage", func(t *testing.T) {
			t.Parallel()

			_, err := projectName(testDecl(t), c.id, c.attempt)
			require.ErrorIs(t, err, errUsage)
		})
	}
}
