package replica_test

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/fakeexec"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

func TestAWSError_Error(t *testing.T) {
	t.Parallel()

	t.Run("replica.ErrAWS の文と呼び出しだけで、欄を入れない", func(t *testing.T) {
		t.Parallel()

		e := &replica.AWSError{Call: "kms list-keys", Fields: []publicdiag.Field{{Name: "code", Value: "AccessDenied"}}}
		assert.Equal(t, replica.ErrAWS.Error()+": kms list-keys", e.Error())
	})
}

func TestAWSError_Unwrap(t *testing.T) {
	t.Parallel()

	t.Run("replica.ErrAWS に当たる", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, &replica.AWSError{Call: "kms list-keys"}, replica.ErrAWS)
	})
}

func TestHostAWS(t *testing.T) {
	t.Parallel()

	tool := func(t *testing.T, body string) string {
		t.Helper()

		path := filepath.Join(t.TempDir(), "aws")
		fakeexec.Write(t, path, body, 0o755)

		return path
	}

	t.Run("引数をそのまま渡し、stdout を返す", func(t *testing.T) {
		t.Parallel()

		out, err := replica.HostAWS(tool(t, "#!/bin/sh\necho \"$@\"\n"))("kms", "list-keys")
		require.NoError(t, err)
		assert.Equal(t, "kms list-keys\n", string(out))
	})

	t.Run("失敗は awsError で、stderr を入れない", func(t *testing.T) {
		t.Parallel()

		_, err := replica.HostAWS(tool(t, "#!/bin/sh\necho 'arn:aws:iam::111111111111:role/x' >&2\nexit 254\n"))("kms", "list-keys", "--region", region)
		require.ErrorIs(t, err, replica.ErrAWS)

		var ae *replica.AWSError
		require.ErrorAs(t, err, &ae)
		assert.Empty(t, ae.Fields)
		assert.NotContains(t, err.Error(), "111111111111")
		assert.Contains(t, err.Error(), "kms list-keys")
		assert.NotContains(t, err.Error(), region)
	})

	t.Run("失敗の stderr から許可の文法の欄だけを取る", func(t *testing.T) {
		t.Parallel()

		body := "#!/bin/sh\nprintf '%s' '" + replicatest.ExplicitDenyStderr("AccessDenied", "GetRole", "iam:GetRole", "identity-based") + "' >&2\nexit 254\n"

		_, err := replica.HostAWS(tool(t, body))("iam", "get-role")

		var ae *replica.AWSError
		require.ErrorAs(t, err, &ae)
		assert.Equal(t, []publicdiag.Field{
			{Name: "kind", Value: "cli"}, {Name: "code", Value: "AccessDenied"}, {Name: "operation", Value: "GetRole"},
			{Name: "action", Value: "iam:GetRole"}, {Name: "reason", Value: "explicit:identity-based"},
		}, ae.Fields)
	})

	t.Run("aws が無ければ replica.ErrAWS で、awsError でない", func(t *testing.T) {
		t.Parallel()

		_, err := replica.HostAWS(filepath.Join(t.TempDir(), "absent"))("kms", "list-keys")
		require.ErrorIs(t, err, replica.ErrAWS)

		var ae *replica.AWSError
		assert.False(t, errors.As(err, &ae))
	})
}

func TestTry(t *testing.T) {
	t.Parallel()

	call := func(t *testing.T, r replicatest.Result) ([]byte, *replica.Rejection, error) {
		t.Helper()

		return replica.Try(replicatest.NewFakeAWS(t, map[string]replicatest.Result{"kms list-keys": r}).Run, "kms", "list-keys")
	}

	t.Run("成功は stdout を返す", func(t *testing.T) {
		t.Parallel()

		out, ae, err := call(t, replicatest.Result{Out: "x"})
		require.NoError(t, err)
		assert.Nil(t, ae)
		assert.Equal(t, "x", string(out))
	})

	t.Run("要求の失敗は2つ目の値で返す", func(t *testing.T) {
		t.Parallel()

		_, ae, err := call(t, s3Denied("PutObject", "s3:PutObject"))
		require.NoError(t, err)
		require.NotNil(t, ae)
		assert.Equal(t, "AccessDenied", replica.Field(ae.Fields, "code"))
	})

	t.Run("起動の失敗は error で返す", func(t *testing.T) {
		t.Parallel()

		_, ae, err := call(t, replicatest.Result{Err: replica.ErrAWS})
		require.ErrorIs(t, err, replica.ErrAWS)
		assert.Nil(t, ae)
	})
}

func TestField(t *testing.T) {
	t.Parallel()

	fields := []publicdiag.Field{{Name: "code", Value: "a"}, {Name: "code", Value: "b"}}

	t.Run("最初の同名の欄の値を返す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "a", replica.Field(fields, "code"))
	})

	t.Run("無ければ空文字", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, replica.Field(fields, "reason"))
	})
}

func TestExplicitDeny(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		stderr string
		reason string
		want   bool
	}{
		"S3 の resource-based の明示の Deny":        {replicatest.ExplicitDenyStderr("AccessDenied", "PutObject", "s3:PutObject", "resource-based"), replica.ResourceDeny, true},
		"KMS の identity-based の明示の Deny":       {replicatest.ExplicitDenyStderr("AccessDeniedException", "UntagResource", "kms:UntagResource", "identity-based"), replica.IdentityDeny, true},
		"種類を問わない明示の Deny":                      {replicatest.ExplicitDenyStderr("AccessDenied", "GetRole", "iam:GetRole", "permissions boundary"), "explicit:", true},
		"resource-based を期待した identity-based":  {replicatest.ExplicitDenyStderr("AccessDenied", "PutObject", "s3:PutObject", "identity-based"), replica.ResourceDeny, false},
		"identity-based を期待した service control": {replicatest.ExplicitDenyStderr("AccessDeniedException", "UntagResource", "kms:UntagResource", "service control"), replica.IdentityDeny, false},
		"明示でない拒否":                              {"An error occurred (AccessDenied) when calling the GetRole operation: User: x is not authorized to perform: iam:GetRole on resource: y because no identity-based policy allows the iam:GetRole action", "explicit:", false},
		"理由の無い AccessDenied":                   {"An error occurred (AccessDenied) when calling the GetRole operation: Access Denied", "explicit:", false},
		"別の code の明示の Deny の形の文":               {replicatest.ExplicitDenyStderr("KMSInvalidStateException", "UntagResource", "kms:UntagResource", "identity-based"), replica.IdentityDeny, false},
		"読めない stderr":                          {"x", "explicit:", false},
	} {
		t.Run(name+"の判定", func(t *testing.T) {
			t.Parallel()

			fields, _ := publicdiag.CLI(c.stderr)
			assert.Equal(t, c.want, replica.ExplicitDeny(fields, c.reason))
		})
	}
}

func TestS3Args(t *testing.T) {
	t.Parallel()

	t.Run("Bucket・extra・region・出力の形の順", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{"s3api", "head-object", "--bucket", "b", "--key", "k", "--region", region, "--output", "json"}, replica.S3Args("head-object", "b", region, "--key", "k"))
		assert.Equal(t, []string{"s3api", "list-object-versions", "--bucket", "b", "--region", region, "--output", "json"}, replica.S3Args("list-object-versions", "b", region))
	})
}

func TestParseVersions(t *testing.T) {
	t.Parallel()

	t.Run("版と delete marker を分けて返す", func(t *testing.T) {
		t.Parallel()

		v, m, err := replica.ParseVersions([]byte(`{"Versions":[{"Key":"a","VersionId":"1"}],"DeleteMarkers":[{"Key":"b","VersionId":"2"}]}`), false)
		require.NoError(t, err)
		assert.Equal(t, []replica.ObjectVersion{{"a", "1"}}, v)
		assert.Equal(t, []replica.ObjectVersion{{"b", "2"}}, m)
	})

	t.Run("欄が無ければ空", func(t *testing.T) {
		t.Parallel()

		v, m, err := replica.ParseVersions([]byte(`{"RequestCharged":null}`), false)
		require.NoError(t, err)
		assert.Empty(t, v)
		assert.Empty(t, m)
	})

	for name, raw := range map[string]string{
		"空の stdout":    ``,
		"空白だけの stdout": " \n",
	} {
		t.Run(name+"は、allowEmpty なら空", func(t *testing.T) {
			t.Parallel()

			v, m, err := replica.ParseVersions([]byte(raw), true)
			require.NoError(t, err)
			assert.Empty(t, v)
			assert.Empty(t, m)
		})

		t.Run(name+"は、allowEmpty でなければ replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, _, err := replica.ParseVersions([]byte(raw), false)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	for name, raw := range map[string]string{
		"JSON でない":                    `x`,
		"Key の無い版":                    `{"Versions":[{"VersionId":"1"}]}`,
		"VersionId の無い delete marker": `{"DeleteMarkers":[{"Key":"a"}]}`,
	} {
		t.Run(name+"は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, _, err := replica.ParseVersions([]byte(raw), true)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}
}

func TestDescribeKey(t *testing.T) {
	t.Parallel()

	call := func(t *testing.T, body string) (replica.KeyMetadata, error) {
		t.Helper()

		return replica.DescribeKey(replicatest.NewFakeAWS(t, map[string]replicatest.Result{"kms describe-key " + ownKey: {Out: body}}).Run, region, ownKey)
	}

	t.Run("ID・管理者・状態・multi-Region・削除の予定日を読む", func(t *testing.T) {
		t.Parallel()

		got, err := call(t, `{"KeyMetadata":{"KeyId":"`+ownKey+`","KeyManager":"CUSTOMER","KeyState":"PendingDeletion","MultiRegion":true,"DeletionDate":"2027-01-04T09:00:00+09:00"}}`)
		require.NoError(t, err)
		assert.Equal(t, replica.KeyMetadata{ID: ownKey, Manager: "CUSTOMER", State: "PendingDeletion", Multi: true, Deletion: time.Date(2027, 1, 4, 0, 0, 0, 0, time.UTC)}, replica.KeyMetadata{
			ID: got.ID, Manager: got.Manager, State: got.State, Multi: got.Multi, Deletion: got.Deletion.UTC(),
		})
	})

	t.Run("削除の予定日が無ければ零値", func(t *testing.T) {
		t.Parallel()

		got, err := call(t, `{"KeyMetadata":{"KeyId":"`+ownKey+`","KeyManager":"CUSTOMER","KeyState":"Enabled","MultiRegion":false}}`)
		require.NoError(t, err)
		assert.True(t, got.Deletion.IsZero())
	})

	for name, body := range map[string]string{
		"KeyMetadata が無い":     `{}`,
		"KeyId が空":            `{"KeyMetadata":{"KeyManager":"CUSTOMER","KeyState":"Enabled","MultiRegion":false}}`,
		"KeyId が要求した鍵と違う":     `{"KeyMetadata":{"KeyId":"` + otherKey + `","KeyManager":"CUSTOMER","KeyState":"Enabled","MultiRegion":false}}`,
		"KeyManager が空":       `{"KeyMetadata":{"KeyId":"` + ownKey + `","KeyState":"Enabled","MultiRegion":false}}`,
		"KeyManager が空白":      `{"KeyMetadata":{"KeyId":"` + ownKey + `","KeyManager":" ","KeyState":"Enabled","MultiRegion":false}}`,
		"KeyManager が未知の値":    `{"KeyMetadata":{"KeyId":"` + ownKey + `","KeyManager":"PARTNER","KeyState":"Enabled","MultiRegion":false}}`,
		"KeyState が空":         `{"KeyMetadata":{"KeyId":"` + ownKey + `","KeyManager":"CUSTOMER","MultiRegion":false}}`,
		"削除の予定日が読めない":         `{"KeyMetadata":{"KeyId":"` + ownKey + `","KeyManager":"CUSTOMER","KeyState":"PendingDeletion","MultiRegion":false,"DeletionDate":"tomorrow"}}`,
		"削除の予定日が範囲の外":         `{"KeyMetadata":{"KeyId":"` + ownKey + `","KeyManager":"CUSTOMER","KeyState":"PendingDeletion","MultiRegion":false,"DeletionDate":1e30}}`,
		"空の出力":                ``,
		"MultiRegion が無い":     `{"KeyMetadata":{"KeyId":"` + ownKey + `","KeyManager":"CUSTOMER","KeyState":"Enabled"}}`,
		"MultiRegion が真偽値でない": `{"KeyMetadata":{"KeyId":"` + ownKey + `","KeyManager":"CUSTOMER","KeyState":"Enabled","MultiRegion":"false"}}`,
	} {
		t.Run(name+"なら replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, err := call(t, body)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}
}

func TestKeyTags(t *testing.T) {
	t.Parallel()

	t.Run("tag を key から value への表で返す", func(t *testing.T) {
		t.Parallel()

		got, err := replica.KeyTags(replicatest.NewFakeAWS(t, map[string]replicatest.Result{
			"kms list-resource-tags " + ownKey: {Out: `{"Tags":[{"TagKey":"tabp:run","TagValue":"` + thisRun + `"}]}`},
		}).Run, region, ownKey)
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"tabp:run": thisRun}, got)
	})

	t.Run("値が空文字の tag は、空文字の値として返す", func(t *testing.T) {
		t.Parallel()

		got, err := replica.KeyTags(replicatest.NewFakeAWS(t, map[string]replicatest.Result{
			"kms list-resource-tags " + ownKey: {Out: `{"Tags":[{"TagKey":"tabp:run","TagValue":""}],"Truncated":false}`},
		}).Run, region, ownKey)
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"tabp:run": ""}, got)
	})

	for name, body := range map[string]string{
		"Tags の欄が無い":          `{}`,
		"空の出力":                ``,
		"Tags が null":         `{"Tags":null}`,
		"key の欠けた tag":        `{"Tags":[{"TagValue":"` + thisRun + `"}]}`,
		"値の欠けた tag":           `{"Tags":[{"TagKey":"tabp:run"}]}`,
		"同じ key の tag が2つ":    `{"Tags":[{"TagKey":"tabp:run","TagValue":"` + thisRun + `"},{"TagKey":"tabp:run","TagValue":"` + pastRun + `"}]}`,
		"続きの頁が在る（Truncated）":  `{"Tags":[{"TagKey":"tabp:run","TagValue":"` + thisRun + `"}],"Truncated":true}`,
		"続きの頁が在る（NextMarker）": `{"Tags":[{"TagKey":"tabp:run","TagValue":"` + thisRun + `"}],"NextMarker":"m"}`,
	} {
		t.Run(name+"なら replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, err := replica.KeyTags(replicatest.NewFakeAWS(t, map[string]replicatest.Result{"kms list-resource-tags " + ownKey: {Out: body}}).Run, region, ownKey)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("aws の失敗はそのまま返す", func(t *testing.T) {
		t.Parallel()

		_, err := replica.KeyTags(replicatest.NewFakeAWS(t, map[string]replicatest.Result{"kms list-resource-tags " + ownKey: {Err: replica.ErrAWS}}).Run, region, ownKey)
		require.ErrorIs(t, err, replica.ErrAWS)
	})
}
