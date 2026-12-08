package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/leftover"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
)

func parseLines(text string) nukeOutput {
	return parseNukeOutput(splitLines([]byte(text)), region, false, nukeTypes)
}

func parseRemove(text string) nukeOutput {
	return parseNukeOutput(splitLines([]byte(text)), region, true, nukeTypes)
}

func Test_splitLines(t *testing.T) {
	t.Parallel()

	t.Run("改行で分け、空の行も残す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{"a", "", "b", ""}, splitLines([]byte("a\n\nb\n")))
	})
}

func Test_parseNukeOutput(t *testing.T) {
	t.Parallel()

	t.Run("dry-run の出力から型ごとの消す識別子と列挙の数を読む", func(t *testing.T) {
		t.Parallel()

		out := parseLines(okRun())
		assert.Equal(t, map[string][]string{"S3Bucket": {bucket, bucket2}, "IAMRole": {role}, "KMSAlias": {aliasName}}, out.remove)
		assert.Equal(t, map[string]int{"S3Bucket": 2, "IAMRole": 2, "KMSAlias": 3}, out.listed)
		assert.Equal(t, 4, out.removes)
		assert.Equal(t, 3, out.filtered)
		assert.Equal(t, 1, out.versions)
		assert.Len(t, out.scans, 1)
		assert.Equal(t, []string{msgDryRun}, out.ends)
		assert.Zero(t, out.unparsed)
		assert.Empty(t, out.findings)
	})

	t.Run("空の行は数えない", func(t *testing.T) {
		t.Parallel()

		assert.Zero(t, parseLines("\n  \n").unparsed)
	})

	t.Run("削除の mode の出力から、削除の段の識別子ごとの最後の状態と終わりの行を読む", func(t *testing.T) {
		t.Parallel()

		out := parseRemove(removedRun())
		assert.Zero(t, out.unparsed)
		assert.Equal(t, map[string]map[string]string{
			"S3Bucket": {bucket: "finished", bucket2: "finished"}, "IAMRole": {role: "finished"}, "KMSAlias": {aliasName: "finished"},
		}, out.states)
		assert.Len(t, out.requests, 3)
		assert.Len(t, out.completes, 1)
		assert.Zero(t, out.markers)
		assert.Empty(t, out.ends)
	})

	t.Run("削除の mode の失敗の出力から、失敗の行の後の資源・理由・fatal を読む", func(t *testing.T) {
		t.Parallel()

		out := parseRemove(failedRun("DeleteConflict: x"))
		assert.Zero(t, out.unparsed)
		assert.Equal(t, "failed", out.states["IAMRole"][role])
		assert.Equal(t, 1, out.markers)
		assert.Equal(t, 1, out.tail)
		assert.Equal(t, [][]publicdiag.Field{{{Name: "kind", Value: "api-error"}, {Name: "code", Value: "DeleteConflict"}}}, out.reasons)
		assert.Equal(t, 1, out.fatal)
	})

	for name, text := range map[string]string{"すべて消えた": removedRun(), "消せないものが残った": failedRun("x")} {
		t.Run("dry-run として読めば、削除の mode の"+name+"出力の削除の段の行は読めない", func(t *testing.T) {
			t.Parallel()

			out := parseLines(text)
			assert.Positive(t, out.unparsed)
			assert.Empty(t, out.states)
		})
	}

	for name, line := range map[string]string{
		"JSON でない行":           "aws-nuke - 3.69.1",
		"壊れた JSON":            `{"level":"info"`,
		"null":                "null",
		"知らない info の文":        info("something new", nil),
		"知らない warning の文":     logLine("warning", "deprecated configuration key", nil),
		"知らない fatal の文":       logLine("fatal", "failed get caller identity: x", nil),
		"includes に無い型の行":     item("S3Object", region, "x", "new"),
		"別の版の行":               info("aws-nuke - v3.70.0 - abc", nil),
		"includes に無い型の列挙の失敗": logLine("error", "listing failed:\n x", map[string]any{"resource_type": "EC2Instance"}),
	} {
		t.Run(name+"は読めない行と数える", func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, 1, parseLines(line).unparsed)
		})
	}
}

func Test_nukeOutput_read(t *testing.T) {
	t.Parallel()

	read := func(line string) (nukeOutput, bool) {
		out := nukeOutput{types: nukeTypes, listed: map[string]int{}, remove: map[string][]string{}, denials: map[string]*denial{}, denied: map[[2]string]int{}}

		var l nukeLine
		if err := jsonUnmarshal(line, &l); err != nil {
			panic(err)
		}

		ok := out.read(l, region)

		return out, ok
	}

	t.Run("Scan complete と終わりの行と版の行を控える", func(t *testing.T) {
		t.Parallel()

		out, ok := read(info("Scan complete: 1 total, 0 nukeable, 1 filtered.", map[string]any{"total": 1, "nukeable": 0, "filtered": 1}))
		assert.True(t, ok)
		assert.Len(t, out.scans, 1)

		out, ok = read(info(msgNone, nil))
		assert.True(t, ok)
		assert.Equal(t, []string{msgNone}, out.ends)

		out, ok = read(info("aws-nuke - 3.69.1 - dirty", nil))
		assert.True(t, ok)
		assert.Equal(t, 1, out.versions)
	})

	t.Run("件数の欄の無い Scan complete は読めない", func(t *testing.T) {
		t.Parallel()

		_, ok := read(info("Scan complete: 1 total", map[string]any{"total": 1}))
		assert.False(t, ok)
	})

	t.Run("型の列挙の失敗は、型と error の欄を持つ判定できないこと", func(t *testing.T) {
		t.Parallel()

		out, ok := read(logLine("error", "listing failed:\n    x", map[string]any{
			"resource_type": "S3Bucket", "owner": region,
			"error": "operation error S3: ListBuckets, https response error StatusCode: 403, RequestID: X, HostID: Y, api error AccessDenied: User: arn:aws:sts::" +
				sandbox + ":assumed-role/x/y is not authorized to perform: s3:ListAllMyBuckets because no identity-based policy allows the s3:ListAllMyBuckets action",
		}))
		assert.True(t, ok)
		require.Len(t, out.findings, 1)
		assert.Equal(t, []publicdiag.Field{
			{Name: "resource", Value: "s3-bucket"}, {Name: "kind", Value: "iam-deny"}, {Name: "service", Value: "S3"}, {Name: "operation", Value: "ListBuckets"},
			{Name: "status", Value: "403"}, {Name: "code", Value: "AccessDenied"}, {Name: "action", Value: "s3:ListAllMyBuckets"}, {Name: "reason", Value: "implicit:identity-based"},
		}, out.findings[0].fields)
	})

	t.Run("lister の無い型も判定できないこと", func(t *testing.T) {
		t.Parallel()

		out, ok := read(logLine("error", msgNoLister, map[string]any{"resource_type": "KMSAlias"}))
		assert.True(t, ok)
		assert.Len(t, out.findings, 1)
	})

	t.Run("既知の fatal は固定の文の判定できないこと", func(t *testing.T) {
		t.Parallel()

		out, ok := read(logLine("fatal", "you are trying to nuke an account with the alias '"+alias+"', but it contains the blocklisted keyword 'prd'. Aborting", nil))
		assert.True(t, ok)
		require.Len(t, out.findings, 1)
		assert.Equal(t, "aws-nuke が設定かアカウントの確認で止まった: account alias が blocklist の語を含む", out.findings[0].text)
	})

	t.Run("補助の要求の拒否は、要求ごとに数える", func(t *testing.T) {
		t.Parallel()

		out, ok := read(logLine("warning", "unknown failure during get object lock configuration", map[string]any{
			"error": "operation error S3: GetObjectLockConfiguration, https response error StatusCode: 403, RequestID: X, HostID: Y, api error AccessDenied: User: arn:aws:sts::" +
				sandbox + ":assumed-role/x/y is not authorized to perform: s3:GetBucketObjectLockConfiguration on resource: \"arn:aws:s3:::" + resBucket + "\" with an explicit deny in an identity-based policy",
		}))
		assert.True(t, ok)
		assert.Empty(t, out.findings)
		assert.Equal(t, map[[2]string]int{{"s3-bucket", "GetObjectLockConfiguration"}: 1}, out.denied)
		require.Len(t, out.denials, 1)

		for _, d := range out.denials {
			assert.Equal(t, 1, d.count)
			line, masked := publicdiag.Format(d.fields...)
			assert.Zero(t, masked)
			assert.Equal(t, publicdiag.Prefix+"kind=iam-deny; resource=s3-bucket; service=S3; operation=GetObjectLockConfiguration; status=403; code=AccessDenied; action=s3:GetBucketObjectLockConfiguration; reason=explicit:identity-based", line)
		}
	})

	t.Run("補助の要求の拒否でない失敗は判定できないこと", func(t *testing.T) {
		t.Parallel()

		out, ok := read(logLine("error", "Failed to get listed role", map[string]any{"error": "Throttling: Rate exceeded\n\tstatus code: 400, request id: x"}))
		assert.True(t, ok)
		assert.Empty(t, out.denials)
		require.Len(t, out.findings, 1)
		assert.Contains(t, out.findings[0].fields, publicdiag.Field{Name: "code", Value: "Throttling"})
	})

	t.Run("補助の要求の文でも info の行は読めない", func(t *testing.T) {
		t.Parallel()

		_, ok := read(info("Failed to get listed role", nil))
		assert.False(t, ok)
	})

	removeLines := map[string]string{
		"Removal requested": info("Removal requested: 0 waiting, 0 failed, 4 skipped, 4 finished\n\n", map[string]any{"waiting": 0, "failed": 0, "skipped": 4, "finished": 4}),
		"Nuke complete":     completeLine(0, 4, 4),
		"失敗の行の前置き":          logLine("error", msgFailedMarker, nil),
		"fatal の failed":    logLine("fatal", "failed", nil),
	}

	for name, line := range removeLines {
		t.Run("削除の mode では "+name+" を読み、dry-run では読めない", func(t *testing.T) {
			t.Parallel()

			_, ok := read(line)
			assert.False(t, ok)

			out := nukeOutput{types: nukeTypes, listed: map[string]int{}, remove: map[string][]string{}, denials: map[string]*denial{}, denied: map[[2]string]int{}, removing: true, states: map[string]map[string]string{}}

			var l nukeLine
			require.NoError(t, jsonUnmarshal(line, &l))
			assert.True(t, out.read(l, region))
			assert.Equal(t, 1, len(out.requests)+len(out.completes)+out.markers+out.fatal)
		})
	}

	t.Run("削除の mode では、列挙が消すとした Bucket の中身の削除の進みの行だけを読む", func(t *testing.T) {
		t.Parallel()

		out := nukeOutput{types: nukeTypes, listed: map[string]int{}, remove: map[string][]string{"S3Bucket": {bucket}}, denials: map[string]*denial{}, denied: map[[2]string]int{}, removing: true, states: map[string]map[string]string{}}
		progress := func(name string) nukeLine {
			var l nukeLine
			require.NoError(t, jsonUnmarshal(info("S3Bucket: "+name+" - empty bucket operation in progress, this could take a while, please be patient", nil), &l))

			return l
		}

		assert.True(t, out.read(progress(bucket), region))
		assert.False(t, out.read(progress(resBucket), region), "列挙が消すとしていない Bucket")

		_, ok := read(info("S3Bucket: "+bucket+" - empty bucket operation in progress, this could take a while, please be patient", nil))
		assert.False(t, ok, "dry-run では読めない")
	})

	for name, line := range map[string]string{
		"件数の欄の無い Removal requested": info("Removal requested: x", map[string]any{"waiting": 0}),
		"件数の欄の無い Nuke complete":     info("Nuke complete: x", map[string]any{"failed": 0}),
	} {
		t.Run("削除の mode でも、"+name+"は読めない", func(t *testing.T) {
			t.Parallel()

			out := nukeOutput{types: nukeTypes, listed: map[string]int{}, remove: map[string][]string{}, denials: map[string]*denial{}, denied: map[[2]string]int{}, removing: true, states: map[string]map[string]string{}}

			var l nukeLine
			require.NoError(t, jsonUnmarshal(line, &l))
			assert.False(t, out.read(l, region))
		})
	}

	t.Run("削除の mode では、待ちの周の上限を超えた fatal を判定できないことにし、上限の違う文と dry-run では読めない", func(t *testing.T) {
		t.Parallel()

		parse := func(line string, removing bool) (nukeOutput, bool) {
			out := nukeOutput{types: nukeTypes, listed: map[string]int{}, remove: map[string][]string{}, denials: map[string]*denial{}, denied: map[[2]string]int{}, removing: removing, states: map[string]map[string]string{}}

			var l nukeLine
			require.NoError(t, jsonUnmarshal(line, &l))

			return out, out.read(l, region)
		}

		out, ok := parse(logLine("fatal", "max wait retries of 36 exceeded", nil), true)
		assert.True(t, ok)
		require.Len(t, out.findings, 1)
		assert.Equal(t, "aws-nuke が、消えるのを待つ周の上限（36 周）を超えて止まった", out.findings[0].text)

		for _, line := range []string{logLine("fatal", "max wait retries of 35 exceeded", nil), logLine("fatal", "max wait retries of 0 exceeded", nil), logLine("error", "max wait retries of 36 exceeded", nil)} {
			_, ok := parse(line, true)
			assert.False(t, ok, line)
		}

		_, ok = parse(logLine("fatal", "max wait retries of 36 exceeded", nil), false)
		assert.False(t, ok)
	})

	t.Run("失敗の行の前置きの後は readTail で読む（型を持たない error の行を理由にする）", func(t *testing.T) {
		t.Parallel()

		out := nukeOutput{types: nukeTypes, listed: map[string]int{}, remove: map[string][]string{}, denials: map[string]*denial{}, denied: map[[2]string]int{}, removing: true, states: map[string]map[string]string{}, markers: 1}

		var l nukeLine
		require.NoError(t, jsonUnmarshal(logLine("error", "Failed to get listed role", nil), &l))
		assert.True(t, out.read(l, region))
		assert.Len(t, out.reasons, 1)
		assert.Empty(t, out.denied)
	})
}

func Test_nukeOutput_readTail(t *testing.T) {
	t.Parallel()

	read := func(line string) (nukeOutput, bool) {
		out := nukeOutput{types: nukeTypes, listed: map[string]int{}, remove: map[string][]string{}, removing: true, states: map[string]map[string]string{}, markers: 1}

		var l nukeLine
		if err := jsonUnmarshal(line, &l); err != nil {
			panic(err)
		}

		ok := out.readTail(l, region)

		return out, ok
	}

	t.Run("失敗した資源の行を数える", func(t *testing.T) {
		t.Parallel()

		out, ok := read(stateItem("IAMRole", globalRegion, role, "failed"))
		assert.True(t, ok)
		assert.Equal(t, 1, out.tail)
		assert.Equal(t, "failed", out.states["IAMRole"][role])
	})

	t.Run("型を持たない error の行は理由として、文から許可の欄だけを取る", func(t *testing.T) {
		t.Parallel()

		out, ok := read(logLine("error", "operation error S3: DeleteBucket, https response error StatusCode: 409, RequestID: R, HostID: H, api error BucketNotEmpty: "+bucket, nil))
		assert.True(t, ok)
		require.Len(t, out.reasons, 1)
		line, _ := publicdiag.Format(out.reasons[0]...)
		assert.NotContains(t, line, bucket)
		assert.Contains(t, line, "code=BucketNotEmpty")
	})

	t.Run("fatal の failed を数える", func(t *testing.T) {
		t.Parallel()

		out, ok := read(logLine("fatal", "failed", nil))
		assert.True(t, ok)
		assert.Equal(t, 1, out.fatal)
	})

	for name, line := range map[string]string{
		"失敗でない資源の行":   stateItem("IAMRole", globalRegion, role, "finished"),
		"消すとした資源の行":   item("IAMRole", globalRegion, role, "new"),
		"info の行":     info("Removal requested: x", map[string]any{"waiting": 0, "failed": 1, "skipped": 0, "finished": 0}),
		"別の fatal の文": logLine("fatal", "max wait retries of 3 exceeded", nil),
		"warning の行":  logLine("warning", "x", nil),
		"型の読めない失敗の行":  stateItem("EC2Instance", region, "i-1", "failed"),
	} {
		t.Run(name+"は読めない", func(t *testing.T) {
			t.Parallel()

			_, ok := read(line)
			assert.False(t, ok)
		})
	}
}

func Test_nukeOutput_readItem(t *testing.T) {
	t.Parallel()

	read := func(line string) (nukeOutput, bool) {
		out := nukeOutput{types: nukeTypes, listed: map[string]int{}, remove: map[string][]string{}}

		var l nukeLine
		if err := jsonUnmarshal(line, &l); err != nil {
			panic(err)
		}

		ok := out.readItem(l, region)

		return out, ok
	}

	t.Run("would remove は消す識別子として控える", func(t *testing.T) {
		t.Parallel()

		out, ok := read(item("IAMRole", globalRegion, role, "new"))
		assert.True(t, ok)
		assert.Equal(t, map[string][]string{"IAMRole": {role}}, out.remove)
		assert.Equal(t, 1, out.listed["IAMRole"])
	})

	t.Run("filtered は列挙の数にだけ入れる", func(t *testing.T) {
		t.Parallel()

		out, ok := read(item("KMSAlias", region, awsAlias, "filtered"))
		assert.True(t, ok)
		assert.Empty(t, out.remove)
		assert.Equal(t, 1, out.filtered)
		assert.Equal(t, 1, out.listed["KMSAlias"])
	})

	t.Run("同じ識別子を2回消すとすれば重なりを数える", func(t *testing.T) {
		t.Parallel()

		out := nukeOutput{types: nukeTypes, listed: map[string]int{}, remove: map[string][]string{}}

		var l nukeLine
		require.NoError(t, jsonUnmarshal(item("S3Bucket", region, bucket, "new"), &l))
		assert.True(t, out.readItem(l, region))
		assert.True(t, out.readItem(l, region))
		assert.Equal(t, 1, out.duplicate)
	})

	t.Run("削除の mode では、削除の段の状態を識別子ごとの最後の状態として控え、列挙の数に入れない", func(t *testing.T) {
		t.Parallel()

		out := nukeOutput{types: nukeTypes, listed: map[string]int{}, remove: map[string][]string{}, removing: true, states: map[string]map[string]string{}}

		for _, state := range []string{"pending", "waiting", "failed", "finished"} {
			var l nukeLine
			require.NoError(t, jsonUnmarshal(stateItem("S3Bucket", region, bucket, state), &l))
			assert.True(t, out.readItem(l, region), state)
			assert.Equal(t, state, out.states["S3Bucket"][bucket])
		}

		assert.Zero(t, out.listed["S3Bucket"])
		assert.Empty(t, out.remove)
	})

	for name, line := range map[string]string{
		"削除の mode の状態と文が合わない":            strings.Replace(stateItem("S3Bucket", region, bucket, "finished"), `"msg":"removed"`, `"msg":"failed"`, 1),
		"includes の型の Remove が返さない hold": strings.Replace(stateItem("S3Bucket", region, bucket, "pending"), `"state":"pending"`, `"state":"hold"`, 1),
	} {
		t.Run("削除の mode でも、"+name+"なら読めない", func(t *testing.T) {
			t.Parallel()

			out := nukeOutput{types: nukeTypes, listed: map[string]int{}, remove: map[string][]string{}, removing: true, states: map[string]map[string]string{}}

			var l nukeLine
			require.NoError(t, jsonUnmarshal(line, &l))
			assert.False(t, out.readItem(l, region))
		})
	}

	for name, line := range map[string]string{
		"IAM を region で列挙した":       item("IAMRole", region, role, "new"),
		"S3 を global で列挙した":        item("S3Bucket", globalRegion, bucket, "new"),
		"S3 を別の region で列挙した":      item("S3Bucket", "us-east-1", bucket, "new"),
		"name と prop:Name が違う":     strings.Replace(item("S3Bucket", region, bucket, "new"), `"prop:Name":"`+bucket, `"prop:Name":"`+bucket2, 1),
		"S3 の name に s3:// が無い":    strings.Replace(item("S3Bucket", region, bucket, "new"), `"name":"s3://`+bucket, `"name":"`+bucket, 1),
		"role の name に s3:// が付く":  strings.Replace(item("IAMRole", globalRegion, role, "new"), `"name":"`+role, `"name":"s3://`+role, 1),
		"name が空":                  item("S3Bucket", region, "", "new"),
		"dry-run でない状態（triggered）": strings.Replace(item("S3Bucket", region, bucket, "new"), `"state":"new"`, `"state":"pending"`, 1),
		"状態と文が合わない":                strings.Replace(item("S3Bucket", region, bucket, "new"), msgWouldRemove, "removed", 1),
		"知らない型":                    item("EC2Instance", region, "i-1", "new"),
	} {
		t.Run(name+"なら読めない", func(t *testing.T) {
			t.Parallel()

			_, ok := read(line)
			assert.False(t, ok)
		})
	}
}

func Test_nukeType_owner(t *testing.T) {
	t.Parallel()

	t.Run("global の型は global、ほかは region", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, globalRegion, nukeType{global: true}.owner(region))
		assert.Equal(t, region, nukeType{}.owner(region))
	})
}

func Test_findType(t *testing.T) {
	t.Parallel()

	t.Run("includes の型を名前で引く", func(t *testing.T) {
		t.Parallel()

		typ, ok := findType(nukeTypes, "IAMRole")
		assert.True(t, ok)
		assert.Equal(t, "iam-role", typ.resource)
		assert.True(t, typ.global)
	})

	t.Run("includes に無い型は false", func(t *testing.T) {
		t.Parallel()

		_, ok := findType(nukeTypes, "KMSKey")
		assert.False(t, ok)
	})

	t.Run("起動していない型は、nukeTypes に在っても false", func(t *testing.T) {
		t.Parallel()

		_, ok := findType([]nukeType{nukeTypes[0], nukeTypes[2]}, "IAMRole")
		assert.False(t, ok)

		_, ok = findType(nil, "S3Bucket")
		assert.False(t, ok)
	})
}

func Test_typeResource(t *testing.T) {
	t.Parallel()

	t.Run("型を照合の語彙へ写す", func(t *testing.T) {
		t.Parallel()

		for typ, want := range map[string]string{"S3Bucket": "s3-bucket", "IAMRole": "iam-role", "KMSAlias": "kms-alias"} {
			got, ok := typeResource(nukeTypes, typ)
			assert.True(t, ok)
			assert.Equal(t, want, got)
		}
	})

	t.Run("includes に無い型は false", func(t *testing.T) {
		t.Parallel()

		_, ok := typeResource(nukeTypes, "")
		assert.False(t, ok)

		_, ok = typeResource([]nukeType{nukeTypes[0]}, "IAMRole")
		assert.False(t, ok, "起動していない型")
	})
}

func Test_errorFields(t *testing.T) {
	t.Parallel()

	t.Run("aws-sdk-go（v1）の拒否から code と Action と理由を取る", func(t *testing.T) {
		t.Parallel()

		got := errorFields("AccessDenied: User: arn:aws:sts::" + sandbox + ":assumed-role/x/y is not authorized to perform: iam:GetRole on resource: role " + resRole +
			" because no identity-based policy allows the iam:GetRole action\n\tstatus code: 403, request id: x")
		assert.Equal(t, []publicdiag.Field{
			{Name: "kind", Value: "iam-deny"}, {Name: "code", Value: "AccessDenied"}, {Name: "action", Value: "iam:GetRole"}, {Name: "reason", Value: "implicit:identity-based"},
		}, got)
	})

	t.Run("aws-sdk-go（v1）の拒否でない失敗は api-error と code", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []publicdiag.Field{{Name: "kind", Value: "api-error"}, {Name: "code", Value: "NoSuchEntity"}}, errorFields("NoSuchEntity: role x not found"))
	})

	t.Run("aws-sdk-go-v2 の文は publicdiag.SDK で読む", func(t *testing.T) {
		t.Parallel()

		got := errorFields("operation error KMS: ListAliases, https response error StatusCode: 400, RequestID: X, api error ThrottlingException: Rate exceeded")
		assert.Equal(t, []publicdiag.Field{
			{Name: "kind", Value: "api-error"}, {Name: "service", Value: "KMS"}, {Name: "operation", Value: "ListAliases"}, {Name: "status", Value: "400"}, {Name: "code", Value: "ThrottlingException"},
		}, got)
	})

	for name, text := range map[string]string{"空": "", "形の無い文": "runtime error: invalid memory address", "識別子から始まる文": bucket + " is gone"} {
		t.Run(name+"は kind=unparsed だけ", func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, []publicdiag.Field{{Name: "kind", Value: "unparsed"}}, errorFields(text))
		})
	}
}

func Test_isDeny(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name   string
		fields []publicdiag.Field
		want   bool
	}{
		{"AccessDenied と Action が在れば true", []publicdiag.Field{{Name: "code", Value: "AccessDenied"}, {Name: "action", Value: "iam:GetRole"}}, true},
		{"AccessDeniedException も拒否", []publicdiag.Field{{Name: "code", Value: "AccessDeniedException"}, {Name: "action", Value: "kms:ListResourceTags"}}, true},
		{"Action が無ければ false", []publicdiag.Field{{Name: "code", Value: "AccessDenied"}}, false},
		{"拒否でない code は false", []publicdiag.Field{{Name: "code", Value: "Throttling"}, {Name: "action", Value: "iam:GetRole"}}, false},
		{"欄が無ければ false", nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, isDeny(c.fields))
		})
	}
}

func Test_withoutField(t *testing.T) {
	t.Parallel()

	t.Run("名前の欄だけを除き、元を変えない", func(t *testing.T) {
		t.Parallel()

		fields := []publicdiag.Field{{Name: "kind", Value: "x"}, {Name: "operation", Value: "y"}}
		assert.Equal(t, []publicdiag.Field{{Name: "kind", Value: "x"}}, withoutField(fields, "operation"))
		assert.Len(t, fields, 2)
	})
}

func Test_nukeOutput_report(t *testing.T) {
	t.Parallel()

	reportWith := func(text string, s leftover.Set) (string, bool) {
		var out bytes.Buffer

		undecided := parseLines(text).report(&report{out: &out}, s)

		return out.String(), undecided
	}
	reportOf := func(text string) (string, bool) { return reportWith(text, validSet()) }

	t.Run("揃った出力は判定できる", func(t *testing.T) {
		t.Parallel()

		out, undecided := reportOf(okRun())
		assert.False(t, undecided)
		assert.Empty(t, out)
	})

	t.Run("何も消さない出力も判定できる", func(t *testing.T) {
		t.Parallel()

		out, undecided := reportWith(dryRun(append(residents(), residentLockDeny())...), emptySet())
		assert.False(t, undecided, out)
	})

	t.Run("削除の mode の出力は、dry-run の終わりの行を求めない（終わりの形は judgeRemoval が見る）", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		assert.False(t, parseRemove(removedRun()).report(&report{out: &out}, validSet()), out.String())
		assert.NotContains(t, out.String(), "❌")
	})

	t.Run("削除の mode の出力でも、版の行が無ければ判定できない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		text := strings.Replace(removedRun(), info("aws-nuke - v3.69.1 - 0123abc", nil)+"\n", "", 1)
		assert.True(t, parseRemove(text).report(&report{out: &out}, validSet()))
		assert.Contains(t, out.String(), "❌ aws-nuke の版の行が")
	})

	cases := map[string]struct {
		text string
		line string
	}{
		"空の出力":   {"", "❌ aws-nuke の版の行が、写像を確かめた版（3.69.1）の1行でない"},
		"版の行が2つ": {okRun() + info("aws-nuke - 3.69.1 - x", nil), "❌ aws-nuke の版の行が"},
		"Scan complete が無い": {
			strings.Join(strings.Split(okRun(), "\n")[:11], "\n") + "\n" + info(msgDryRun, nil),
			"❌ Scan complete の行が 0 行",
		},
		"Scan complete の件数が行の数と合わない": {
			strings.Replace(okRun(), `"total":7`, `"total":8`, 1),
			"❌ Scan complete の件数が、読んだ資源の行の数と合わない",
		},
		"Scan complete の nukeable が合わない": {
			strings.Replace(okRun(), `"nukeable":4`, `"nukeable":3`, 1),
			"❌ Scan complete の件数が",
		},
		"終わりの行が無い": {
			strings.Replace(okRun(), info(msgDryRun, nil), "", 1),
			"❌ dry-run の終わりの行が 0 行",
		},
		"消す行があるのに No resource to delete": {
			strings.Replace(okRun(), info(msgDryRun, nil), info(msgNone, nil), 1),
			"❌ dry-run の終わりの行が、消すとした行の有無と合わない",
		},
		"型の行が1つも無い（列挙の退化）": {
			dryRun(item("S3Bucket", region, resBucket, "filtered"), item("IAMRole", globalRegion, resRole, "filtered")),
			"❌ 列挙された資源が0件の型がある（列挙の退化）\n診断: resource=kms-alias\n",
		},
		"同じ識別子を2回消す": {
			dryRun(append(residents(), item("S3Bucket", region, bucket, "new"), item("S3Bucket", region, bucket, "new"))...),
			"❌ 同じ型の同じ資源を2回消すとした行が 1 行在る",
		},
		"読めない行": {okRun() + "garbage\n", "❌ 読めない aws-nuke の出力の行が 1 行在る"},
		"Scan complete が2行": {
			okRun() + info("Scan complete: x", map[string]any{"total": 7, "nukeable": 4, "filtered": 3}) + "\n",
			"❌ Scan complete の行が 2 行（1行でない）",
		},
		"終わりの行が2行": {okRun() + info(msgDryRun, nil) + "\n", "❌ dry-run の終わりの行が 2 行（1行でない）"},
		"Scan complete の filtered だけが合わない（total と nukeable は合う）": {
			strings.Replace(okRun(), `"filtered":3`, `"filtered":4`, 1),
			"❌ Scan complete の件数が、読んだ資源の行の数と合わない",
		},
		"消す行が無いのに dry-run の終わりの文": {
			strings.Replace(dryRun(append(residents(), item("S3Bucket", region, bucket, "filtered"))...), info(msgNone, nil), info(msgDryRun, nil), 1),
			"❌ dry-run の終わりの行が、消すとした行の有無と合わない",
		},
	}

	for name, c := range cases {
		t.Run(name+"は判定できない", func(t *testing.T) {
			t.Parallel()

			out, undecided := reportOf(c.text)
			assert.True(t, undecided)
			assert.Contains(t, out, c.line)
			assertPublic(t, out)
		})
	}

	getRoleDeny := logLine("error", "Failed to get listed role", map[string]any{
		"error": "AccessDenied: User: x is not authorized to perform: iam:GetRole on resource: role y with an explicit deny in an identity-based policy",
	})
	noRoles := []string{item("S3Bucket", region, resBucket, "filtered"), item("KMSAlias", region, resAlias, "filtered")}

	t.Run("IAMRole が0件でも GetRole の拒否の行が在れば、退化と読まない", func(t *testing.T) {
		t.Parallel()

		out, undecided := reportOf(dryRun(append(noRoles, getRoleDeny)...))
		assert.False(t, undecided, out)
		assert.Contains(t, out, "⚠️ 列挙された資源が0件だが、資源を一覧から落とす補助の要求の拒否の行が在る（拒まれた資源の0件と読む）\n診断: resource=iam-role\n")
		assertPublic(t, out)
	})

	t.Run("IAMRole が0件で GetRole の拒否の行も無ければ、退化", func(t *testing.T) {
		t.Parallel()

		out, undecided := reportOf(dryRun(noRoles...))
		assert.True(t, undecided)
		assert.Contains(t, out, "❌ 列挙された資源が0件の型がある（列挙の退化）\n診断: resource=iam-role\n")
	})

	t.Run("ほかの要求の拒否は、IAMRole の0件を退化から外さない", func(t *testing.T) {
		t.Parallel()

		lockDeny := logLine("warning", "unknown failure during get object lock configuration", map[string]any{
			"error": "operation error S3: GetObjectLockConfiguration, https response error StatusCode: 403, RequestID: X, HostID: Y, api error AccessDenied: User: x is not authorized to perform: s3:GetBucketObjectLockConfiguration on resource: \"arn:aws:s3:::y\" with an explicit deny in an identity-based policy",
		})
		out, undecided := reportOf(dryRun(append(noRoles, lockDeny)...))
		assert.True(t, undecided)
		assert.Contains(t, out, "診断: resource=iam-role\n")
	})

	t.Run("拒否でない GetRole の失敗は、IAMRole の0件を退化から外さない", func(t *testing.T) {
		t.Parallel()

		throttled := logLine("error", "Failed to get listed role", map[string]any{"error": "Throttling: Rate exceeded\n\tstatus code: 400, request id: x"})
		out, undecided := reportOf(dryRun(append(noRoles, throttled)...))
		assert.True(t, undecided)
		assert.Contains(t, out, "❌ 列挙された資源が0件の型がある（列挙の退化）\n診断: resource=iam-role\n")
	})

	t.Run("GetRole の拒否は、ほかの型の0件を退化から外さない", func(t *testing.T) {
		t.Parallel()

		out, undecided := reportOf(dryRun(item("S3Bucket", region, resBucket, "filtered"), item("IAMRole", globalRegion, resRole, "filtered"), getRoleDeny))
		assert.True(t, undecided)
		assert.Contains(t, out, "❌ 列挙された資源が0件の型がある（列挙の退化）\n診断: resource=kms-alias\n")
	})

	noBuckets := []string{item("IAMRole", globalRegion, resRole, "filtered"), item("KMSAlias", region, resAlias, "filtered")}

	t.Run("S3Bucket が0件でも、照合の余剰に Bucket が無ければ退化と読まない", func(t *testing.T) {
		t.Parallel()

		out, undecided := reportWith(dryRun(append(noBuckets, residentLockDeny())...), emptySet())
		assert.False(t, undecided, out)
		assert.Contains(t, out, "⚠️ 列挙された資源が0件だが、この型は拒まれた資源を黙って一覧から落とし、列挙の拒否の行が在り、照合の独立の列挙でも余剰が0件\n診断: resource=s3-bucket\n")
		assertPublic(t, out)
	})

	t.Run("S3Bucket が0件で、照合の余剰に Bucket が無くても、列挙の拒否の行が無ければ退化（aws-nuke が S3 を列挙した証拠が無い）", func(t *testing.T) {
		t.Parallel()

		out, undecided := reportWith(dryRun(noBuckets...), emptySet())
		assert.True(t, undecided)
		assert.Contains(t, out, "❌ 列挙された資源が0件の型がある（列挙の退化）\n診断: resource=s3-bucket\n")
	})

	t.Run("S3Bucket が0件で、照合の余剰に Bucket が在れば退化", func(t *testing.T) {
		t.Parallel()

		s := emptySet()
		s.Deletable["s3-bucket"] = []string{bucket}
		out, undecided := reportWith(dryRun(append(noBuckets, residentLockDeny())...), s)
		assert.True(t, undecided)
		assert.Contains(t, out, "❌ 列挙された資源が0件の型がある（列挙の退化）\n診断: resource=s3-bucket\n")
	})

	t.Run("照合の余剰に Bucket が無くても、黙って落とさない型の0件は退化", func(t *testing.T) {
		t.Parallel()

		out, undecided := reportWith(dryRun(item("IAMRole", globalRegion, resRole, "filtered"), residentLockDeny()), emptySet())
		assert.True(t, undecided)
		assert.Contains(t, out, "❌ 列挙された資源が0件の型がある（列挙の退化）\n診断: resource=kms-alias\n")
		assert.NotContains(t, out, "❌ 列挙された資源が0件の型がある（列挙の退化）\n診断: resource=s3-bucket\n")
	})

	t.Run("拒否は ⚠️ で、判定を妨げない", func(t *testing.T) {
		t.Parallel()

		deny := logLine("error", "Failed to get listed role", map[string]any{
			"error": "AccessDenied: User: x is not authorized to perform: iam:GetRole on resource: role y with an explicit deny in an identity-based policy",
		})

		out, undecided := reportOf(okRun() + deny + "\n")
		assert.False(t, undecided)
		assert.Equal(t, "⚠️ 列挙の補助の要求が拒まれた（1 件。その資源は一覧から落ちうる。消す集合の一致で確かめる）\n"+
			"診断: kind=iam-deny; resource=iam-role; operation=GetRole; code=AccessDenied; action=iam:GetRole; reason=explicit:identity-based\n", out)
	})
}
