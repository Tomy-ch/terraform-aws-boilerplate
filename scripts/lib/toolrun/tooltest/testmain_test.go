package tooltest

import (
	"os"
	"testing"

	"terraform-aws-boilerplate/scripts/lib/testenv"
)

func TestMain(m *testing.M) {
	os.Exit(testenv.RunGitIsolated(m))
}
