package main

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

const bwDataDir = work + "/backend-write"

func Test_backendWrite(t *testing.T) {
	t.Parallel()

	opts := replica.Args{Step: "backend-write", Decl: "decl.json", Run: thisRun, Work: work, Fixture: bwFixture}
	steps := func() []replicatest.TFStep {
		return []replicatest.TFStep{
			{Dir: bwFixture, DataDir: bwDataDir, Args: []string{
				"init", "-input=false", "-lockfile=readonly", "-no-color", "-reconfigure",
				"-backend-config=bucket=" + stateBucket, "-backend-config=key=workload/terraform.tfstate", "-backend-config=region=" + region,
				"-backend-config=kms_key_id=" + ownKeyARN, "-backend-config=use_lockfile=true", "-backend-config=encrypt=true",
			}},
			{Dir: bwFixture, DataDir: bwDataDir, Args: []string{"apply", "-auto-approve", "-input=false", "-json"}},
		}
	}

	t.Run("複製の state Bucket と鍵で init し、apply する", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		require.NoError(t, newHarness(t, nil, steps()...).withRecord(t, testRecord()).run(t, opts, &out, backendWrite))
		assert.Equal(t, "✅ backend-write の state を、複製の state Bucket の workload の key へ書いた\n", out.String())
	})

	t.Run("init の失敗で止まる", func(t *testing.T) {
		t.Parallel()

		s := steps()[:1]
		s[0].Code = 1

		require.ErrorIs(t, newHarness(t, nil, s...).withRecord(t, testRecord()).run(t, opts, &bytes.Buffer{}, backendWrite), replica.ErrTerraform)
	})

	t.Run("apply の失敗は replica.ErrTerraform", func(t *testing.T) {
		t.Parallel()

		s := steps()
		s[1].Code = 1

		require.ErrorIs(t, newHarness(t, nil, s...).withRecord(t, testRecord()).run(t, opts, &bytes.Buffer{}, backendWrite), replica.ErrTerraform)
	})

	t.Run("記録が無ければ terraform を起動せず replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, newHarness(t, nil).run(t, opts, &bytes.Buffer{}, backendWrite), replica.ErrPrecondition)
	})
}
