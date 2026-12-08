package replica_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
)

func TestDeclaration_DeclaredKinds(t *testing.T) {
	t.Parallel()

	t.Run("宣言した種類を、種類の表の順で返す", func(t *testing.T) {
		t.Parallel()

		d := testDecl(t)
		delete(d.Kinds, "kms-alias")

		assert.Equal(t, []string{"s3-bucket", "kms-key", "iam-role"}, d.DeclaredKinds())
	})

	t.Run("何も宣言しなければ空", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, replica.Declaration{}.DeclaredKinds())
	})
}
