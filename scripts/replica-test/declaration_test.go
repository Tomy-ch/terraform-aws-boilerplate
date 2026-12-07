package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_readDeclaration(t *testing.T) {
	t.Parallel()

	t.Run("宣言の欄を読む", func(t *testing.T) {
		t.Parallel()

		d := testDecl(t)

		assert.Equal(t, "state-backend", d.Usecase)
		assert.Equal(t, "itsb", d.NamePrefix)
		assert.Equal(t, 16, d.ProjectMaxLength)
		assert.Equal(t, []string{"s3-bucket", "kms-key", "kms-alias", "iam-role"}, declaredKinds(d))
	})

	t.Run("読めない file は errDeclaration", func(t *testing.T) {
		t.Parallel()

		_, err := readDeclaration(func(string) ([]byte, error) { return nil, errors.New("x") }, "decl.json")
		require.ErrorIs(t, err, errDeclaration)
	})

	t.Run("形に当たらない宣言は errDeclaration", func(t *testing.T) {
		t.Parallel()

		_, err := readDeclaration(func(string) ([]byte, error) { return []byte(`{"usecase":"state-backend"}`), nil }, "decl.json")
		require.ErrorIs(t, err, errDeclaration)
	})

	// テストの合成の宣言が実物と食い違うと、固定した行が実物の run の行を表さなくなる（写しと正本のずれの検査）。
	t.Run("テストの宣言は、実物の state-backend の宣言と同じ値", func(t *testing.T) {
		t.Parallel()

		actual, err := readDeclaration(os.ReadFile, filepath.Join("expected", "state-backend.json"))
		require.NoError(t, err)
		assert.Equal(t, actual, testDecl(t))
	})
}

func Test_declaredKinds(t *testing.T) {
	t.Parallel()

	t.Run("宣言した種類を、種類の表の順で返す", func(t *testing.T) {
		t.Parallel()

		d := testDecl(t)
		delete(d.Kinds, "kms-alias")

		assert.Equal(t, []string{"s3-bucket", "kms-key", "iam-role"}, declaredKinds(d))
	})

	t.Run("何も宣言しなければ空", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, declaredKinds(declaration{}))
	})
}

func Test_namedKinds(t *testing.T) {
	t.Parallel()

	names := func(d declaration) []string {
		var out []string
		for _, k := range namedKinds(d) {
			out = append(out, k.Name)
		}

		return out
	}

	t.Run("名前で見分ける種類を、列挙する順（Bucket・alias・role）で返す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{"s3-bucket", "kms-alias", "iam-role"}, names(testDecl(t)))
	})

	t.Run("宣言に無い種類を返さない", func(t *testing.T) {
		t.Parallel()

		d := testDecl(t)
		delete(d.Kinds, "s3-bucket")

		assert.Equal(t, []string{"kms-alias", "iam-role"}, names(d))
	})

	t.Run("列挙の関数は、種類の表の名前で見分ける種類とちょうど同じ種類に在る", func(t *testing.T) {
		t.Parallel()

		var want []string

		for _, k := range replica.Kinds() {
			if k.Identity == replica.ByName {
				want = append(want, k.Name)
			}
		}

		var got []string
		for name := range listers {
			got = append(got, name)
		}

		assert.ElementsMatch(t, want, got)
		assert.ElementsMatch(t, want, names(testDecl(t)), "列挙する順の一覧")
	})
}

func Test_keyResidue(t *testing.T) {
	t.Parallel()

	t.Run("鍵の期待残存を返す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, replica.Residue{Kind: "kms-key", State: "PendingDeletion", DeletionAfterDays: 30, ToleranceHours: 24}, keyResidue(testDecl(t)))
	})

	t.Run("鍵を宣言しなければ零値", func(t *testing.T) {
		t.Parallel()

		assert.Zero(t, keyResidue(declaration{}))
	})
}

func Test_keyTags(t *testing.T) {
	t.Parallel()

	t.Run("tag の key の定数と、宣言の usecase・name_prefix・複製の project の長さの上限を写す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, declTags(), keyTags(testDecl(t)))
	})

	t.Run("作業ファイルの run の値の形は、RunPattern と同じ値を通す", func(t *testing.T) {
		t.Parallel()

		for _, prefix := range []string{"it", "itsb", "itsbabcd"} {
			d := testDecl(t)
			d.NamePrefix = prefix

			for _, s := range []string{
				"", prefix, prefix + "a", prefix + "ab", prefix + "AB", prefix + "a-b", "x" + prefix + "ab",
				prefix + strings.Repeat("a", d.ProjectMaxLength-len(prefix)), prefix + strings.Repeat("a", d.ProjectMaxLength-len(prefix)+1),
			} {
				assert.Equal(t, d.RunPattern().MatchString(s), keyTags(d).RunMatches(s), prefix+" / "+s)
			}
		}
	})
}
