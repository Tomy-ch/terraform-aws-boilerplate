package main

import (
	"bytes"
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"terraform-aws-boilerplate/scripts/lib/cientry"
	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

func Test_commonFlags_validate(t *testing.T) {
	t.Parallel()

	ok := commonFlags{Env: "stg", ExecutionID: "e-1", Control: "c.json", Bucket: testBucket, Region: testRegion, RoleARN: planRole}
	t.Run("形の合う値は通る", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, ok.validate())
	})

	for name, mutate := range map[string]func(*commonFlags){
		"env が空": func(f *commonFlags) { f.Env = "" },
		"実行 ID が1文字（STS の下限の2文字に満たない）": func(f *commonFlags) { f.ExecutionID = "e" },
		"実行 ID が大文字":     func(f *commonFlags) { f.ExecutionID = "E-1" },
		"control が空":     func(f *commonFlags) { f.Control = "" },
		"Bucket の名前が大文字": func(f *commonFlags) { f.Bucket = "Ledger" },
		"region の形でない":   func(f *commonFlags) { f.Region = "tokyo" },
		"role の ARN でない": func(f *commonFlags) { f.RoleARN = "arn:aws:iam::" + testAccount + ":user/u" },
	} {
		t.Run(name+"なら errUsage", func(t *testing.T) {
			t.Parallel()

			f := ok
			mutate(&f)
			require.ErrorIs(t, f.validate(), errUsage)
		})
	}
}

func Test_loadControl(t *testing.T) {
	t.Parallel()

	t.Run("検査を通る制御ファイルの照合の形と digest を返す", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		got, err := loadControl(w.dir, "control.json", testNow)
		require.NoError(t, err)
		assert.Len(t, got.rules, 7)
		assert.Equal(t, digestOf([]byte(testControl)), got.digest)
	})

	for name, c := range map[string]struct {
		body string
		want error
	}{
		"検査が落ちる制御ファイルは errViolation": {`{"version":1,"rules":[{"id":"a","match":["kms","describe-key","--key-id","*"],"action":"allow","reason":" "}]}`, errViolation},
		"解釈できない制御ファイルは errShape":     {`{"version":1`, errShape},
		"ルール0件は errNoRules":          {`{"version":1,"rules":[]}`, errNoRules},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			w := newWorld(t)
			w.write(t, "control.json", c.body)
			_, err := loadControl(w.dir, "control.json", testNow)
			require.ErrorIs(t, err, c.want)
		})
	}

	t.Run("読めないファイルは errRead", func(t *testing.T) {
		t.Parallel()

		_, err := loadControl(t.TempDir(), "none.json", testNow)
		require.ErrorIs(t, err, errRead)
	})
}

func fixedClock() time.Time { return testNow }

func Test_planLines(t *testing.T) {
	t.Parallel()

	rules := func(t *testing.T, w *world) []compiledRule {
		t.Helper()
		ctl, err := loadControl(w.dir, "control.json", testNow)
		require.NoError(t, err)

		return ctl.rules
	}
	svc := func(w *world) services { return services{kms: w.kms, sns: w.sns} }
	mig := func(lines ...[]string) migration {
		return migration{Version: 1, Basis: basis{RemovedBy: 1}, Lines: lines}
	}
	delKey := []string{"kms", "schedule-key-deletion", "--key-id", "k1", "--pending-window-in-days", "7"}

	t.Run("写しと正本のずれ: 実物の制御ファイルと受け入れの移行の組にずれが無い", func(t *testing.T) {
		t.Parallel()

		// 移行のファイルと、それを許す制御ファイルのルールの組を確かめるので、実物を読む（ADR-0702 決定17 の但し書き）。
		assert.Empty(t, acceptanceDrift(t, filepath.Join("..", "..")))
	})

	for name, c := range map[string]struct {
		control   string
		migration bool
		drift     bool
	}{
		"後片付けの後（移行あり・受け入れのルール無し）は、ずれが無く dev も stg も拒む": {testAcceptBaseControl, true, false},
		"受け入れの最中（移行あり・dev に限った approve と読み直し）は、ずれが無い":  {testAcceptActiveControl, true, false},
		"移行が無いのに受け入れのルールが残れば、ずれを報告する":                  {testAcceptActiveControl, false, true},
		"移行も受け入れのルールも無ければ、ずれが無い":                       {testAcceptBaseControl, false, false},
		"削除のルールだけが残り読み直しのルールが無ければ、ずれを報告する":             {testAcceptDeleteOnlyControl, true, true},
	} {
		t.Run("受け入れの組の検査: "+name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(dir, "ops"), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "ops", "control.json"), []byte(c.control), 0o600))
			if c.migration {
				require.NoError(t, os.WriteFile(filepath.Join(dir, testAcceptMigrationPath), []byte(testAcceptMigration), 0o600))
			}
			assert.Equal(t, c.drift, len(acceptanceDrift(t, dir)) > 0, "%v", acceptanceDrift(t, dir))
		})
	}

	t.Run("デプロイブランチの merge を承認とする env では、approve のルールに当たる行を、前提を読まずに errMergeApprove", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		_, err := planLines(context.Background(), svc(w), rules(t, w), mig(delKey, []string{"sns", "delete-topic", "--topic-arn", testTopic}), "dev", testAccount, fixedClock)
		require.ErrorIs(t, err, errMergeApprove)
		assert.Equal(t, 1, w.kms.reads, "前の行だけを読む")
		assert.Zero(t, w.sns.reads, "approve の行の前提の topic を読まない")
		_, err = planLines(context.Background(), svc(w), rules(t, w), mig(delKey, []string{"sns", "delete-topic", "--topic-arn", testTopic}), "stg", testAccount, fixedClock)
		require.NoError(t, err, "承認者を持つ env では approve の行になる")
	})

	t.Run("行ごとに前提を観測で埋め、照合の結果・再開の型・公開の要約を持つ", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		got, err := planLines(context.Background(), svc(w), rules(t, w), mig(delKey, []string{"kms", "delete-alias", "--alias-name", "alias/a"}), "stg", testAccount, fixedClock)
		require.NoError(t, err)
		require.Len(t, got, 2)
		assert.Equal(t, 1, got[0].N)
		assert.Equal(t, []precondition{{
			Op: operation{"kms", "describe-key", map[string]any{"key-id": "k1"}}, Argv: []string{"kms", "describe-key", "--key-id", "k1"}, Expect: "key-id=k1;key-state=Enabled",
		}}, got[0].Preconditions)
		assert.Equal(t, actionAllow, got[0].Action)
		assert.Equal(t, "del-key", got[0].Rule)
		assert.Equal(t, resumePostcondition, got[0].Resume)
		assert.Equal(t, "診断: service=kms; operation=ScheduleKeyDeletion", got[0].PublicSummary)
		assert.Equal(t, []string{"kms", "describe-key", "--key-id", "alias/a"}, got[1].Preconditions[0].Argv, "alias の前提は alias の名前で鍵を読む")
		assert.Empty(t, w.kms.sends, "plan は書き込みを送らない")
	})

	for name, c := range map[string]struct {
		line   []string
		states map[string]string
		want   error
	}{
		"書き込める状態でない鍵（削除の予約済み）は errPrecondition": {delKey, map[string]string{"k1": "PendingDeletion"}, errPrecondition},
		"無い鍵は errPrecondition":          {delKey, map[string]string{}, errPrecondition},
		"apply の段で許されない書き込みは errDenied": {[]string{"kms", "schedule-key-deletion", "--key-id", "k1"}, nil, errDenied},
		"読み取りの行は errMigration":          {[]string{"kms", "describe-key", "--key-id", "k1"}, nil, errMigration},
		"組み込みの拒否に当たる行は errBuiltin":      {[]string{"kms", "schedule-key-deletion", "--key-id", "file://k"}, nil, errBuiltin},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			w := newWorld(t)
			if c.states != nil {
				w.kms.states = c.states
			}
			_, err := planLines(context.Background(), svc(w), rules(t, w), mig(c.line), "stg", testAccount, fixedClock)
			require.ErrorIs(t, err, c.want)
			assert.Empty(t, w.kms.sends)
		})
	}

	t.Run("前提の読み取りが plan の段で許されなければ、読まずに errDenied", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.write(t, "control.json", strings.Replace(testControl, `{"id":"read-key","match":["kms","describe-key","--key-id","*"],"action":"allow","reason":"鍵を読む"},`, "", 1))
		_, err := planLines(context.Background(), svc(w), rules(t, w), mig(delKey), "stg", testAccount, fixedClock)
		require.ErrorIs(t, err, errDenied)
		assert.Zero(t, w.kms.reads)
	})

	t.Run("前提の読み取りが apply の段で許されなければ errDenied（apply が読み直せない）", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.write(t, "control.json", strings.Replace(testControl, `{"id":"reread-key","match":["kms","describe-key","--key-id","*"],"action":"allow","phase":"apply","reason":"鍵を読み直す"},`, "", 1))
		_, err := planLines(context.Background(), svc(w), rules(t, w), mig(delKey), "stg", testAccount, fixedClock)
		require.ErrorIs(t, err, errDenied)
	})

	t.Run("前の行を読む間に plan の段の読み取りのルールが期限を過ぎれば、後の行を読まずに errDenied", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.write(t, "control.json", strings.Replace(testControl, `"action":"allow","reason":"鍵を読む"}`, `"action":"allow","reason":"鍵を読む","expires":"2026-12-15T00:00:01Z"}`, 1))
		calls := 0
		clock := func() time.Time {
			calls++
			if calls > 3 {
				return testNow.Add(time.Second)
			}

			return testNow
		}
		ctl, err := loadControl(w.dir, "control.json", testNow)
		require.NoError(t, err)
		_, err = planLines(context.Background(), svc(w), ctl.rules, mig(delKey, []string{"kms", "schedule-key-deletion", "--key-id", "alias/a", "--pending-window-in-days", "7"}), "stg", testAccount, clock)
		require.ErrorIs(t, err, errDenied)
		assert.Equal(t, 1, w.kms.reads, "1行目だけを読む")
	})

	t.Run("読み取りの AWS のエラーは errAWS", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		_, err := planLines(context.Background(), services{sns: &fakeSNS{}, kms: errKMS{apiErr{code: "AccessDeniedException", status: 400}}}, rules(t, w), mig(delKey), "stg", testAccount, fixedClock)
		require.ErrorIs(t, err, errAWS)
	})
}

type errKMS struct{ err error }

func (e errKMS) DescribeKey(context.Context, *kms.DescribeKeyInput, ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	return nil, e.err
}

func (e errKMS) ScheduleKeyDeletion(context.Context, *kms.ScheduleKeyDeletionInput, ...func(*kms.Options)) (*kms.ScheduleKeyDeletionOutput, error) {
	return nil, e.err
}

func (e errKMS) DeleteAlias(context.Context, *kms.DeleteAliasInput, ...func(*kms.Options)) (*kms.DeleteAliasOutput, error) {
	return nil, e.err
}

func Test_runPlan(t *testing.T) {
	t.Parallel()

	t.Run("manifest を AssumedRoleId の下に If-None-Match で置き、key・digest・版 ID・実行 ID・approve の行の digest と公開の要約だけを出す", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		var out bytes.Buffer
		require.NoError(t, runPlan(context.Background(), w.planFlags(), w.dir, &out, w.deps()))

		body := w.ledger.body(t, testManifestKey)
		m := w.manifest(t)
		approveDigest, err := lineDigest(m.Lines[1])
		require.NoError(t, err)
		assert.Equal(t, "診断: service=kms; operation=ScheduleKeyDeletion\n診断: service=sns; operation=DeleteTopic\n"+
			"manifest_key="+testManifestKey+"\nmanifest_digest="+digestOf(body)+"\nmanifest_version_id=v1\n"+
			"execution_id="+testExecution+"\napprove_line_digests="+approveDigest+"\n", out.String())
		_, approve := w.titles(t)
		assert.True(t, strings.HasSuffix(approve, " "+approveDigest), "approve の run の題の行の digest と同じ")
		assert.Equal(t, testAccount, m.Account)
		assert.Equal(t, "aws", m.Partition)
		assert.Equal(t, applyRole, m.ExpectedRole)
		assert.Equal(t, "md", m.MechanismDigest)
		assert.Equal(t, digestOf([]byte(testControl)), m.ControlDigest)
		assert.Equal(t, "sha256:"+digestOf([]byte(testMigration)), m.MigrationBlob)
		assert.Equal(t, "2026-12-15T00:00:00Z", m.Created)
		assert.Equal(t, "2026-12-16T00:00:00Z", m.Expires)
		assert.Equal(t, planSessionRecord{
			SessionARN:    "arn:aws:sts::" + testAccount + ":assumed-role/proj-stg-ci-ops-plan/e-1",
			AssumedRoleID: "AROAPROJSTGCIOPSPLAN:e-1",
			AccessKeyID:   "AK-proj-stg-ci-ops-plan", Started: "2026-12-15T00:00:00Z", CredentialExpiry: "2026-12-15T01:00:00Z",
		}, m.PlanSession)
		assert.NotContains(t, string(body), "secret", "資格情報を含めない")
		assert.Equal(t, []string{testManifestKey}, w.ledger.keys())
		assert.Empty(t, w.kms.sends)
		assert.Empty(t, w.sns.sends)
	})

	t.Run("approve の行が無ければ、approve の行の digest を空の値で出す", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.write(t, "ops/migration.json", `{"version":1,"basis":{"removed_by":1},"lines":[["kms","delete-alias","--alias-name","alias/a"]]}`)
		var out bytes.Buffer
		require.NoError(t, runPlan(context.Background(), w.planFlags(), w.dir, &out, w.deps()))
		assert.True(t, strings.HasSuffix(out.String(), "\nexecution_id="+testExecution+"\napprove_line_digests=\n"), out.String())
	})

	t.Run("approve の行が複数なら、行の順に空白で区切って出す", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		other := strings.TrimSuffix(testTopic, ":t") + ":u"
		w.sns.topics[other] = true
		w.write(t, "ops/migration.json", `{"version":1,"basis":{"removed_by":1},"lines":[
["sns","delete-topic","--topic-arn","`+testTopic+`"],
["kms","delete-alias","--alias-name","alias/a"],
["sns","delete-topic","--topic-arn","`+other+`"]
]}`)
		var out bytes.Buffer
		require.NoError(t, runPlan(context.Background(), w.planFlags(), w.dir, &out, w.deps()))
		m := w.manifest(t)
		d1, err := lineDigest(m.Lines[0])
		require.NoError(t, err)
		d3, err := lineDigest(m.Lines[2])
		require.NoError(t, err)
		assert.True(t, strings.HasSuffix(out.String(), "\napprove_line_digests="+d1+" "+d3+"\n"), out.String())
	})

	t.Run("行の ${account_id} を plan の session の account に置き換えて、照合し manifest に置く", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		control := strings.ReplaceAll(testControl, `"--topic-arn","*"]`, `"--topic-arn","`+testTopic+`"]`)
		require.Equal(t, 3, strings.Count(control, `"--topic-arn","`+testTopic+`"]`), "topic の読み取り・読み直し・削除の3つのルールを literal にする")
		w.write(t, "control.json", control)
		raw := `{"version":1,"basis":{"removed_by":1},"lines":[["sns","delete-topic","--topic-arn","arn:aws:sns:` + testRegion + `:${account_id}:t"]]}`
		w.write(t, "ops/migration.json", raw)
		require.NoError(t, runPlan(context.Background(), w.planFlags(), w.dir, &bytes.Buffer{}, w.deps()), "読み取りと書き込みのルールは置き換えの後の ARN の literal だけを許す")
		m := w.manifest(t)
		assert.Equal(t, "sha256:"+digestOf([]byte(raw)), m.MigrationBlob, "blob の digest は置き換えの前の元のファイル")
		assert.Equal(t, []string{"sns", "delete-topic", "--topic-arn", testTopic}, m.Lines[0].Argv)
		assert.Equal(t, []string{"sns", "get-topic-attributes", "--topic-arn", testTopic}, m.Lines[0].Preconditions[0].Argv)
		assert.Equal(t, "del-topic", m.Lines[0].Rule, "照合は置き換えの後の argv に当てる")
	})

	t.Run("plan の session の account を変えると、manifest の account と置き換えた ARN がともに変わる", func(t *testing.T) {
		t.Parallel()

		const other = "222233334444"
		w := newWorld(t)
		f := w.planFlags()
		f.RoleARN = strings.Replace(f.RoleARN, testAccount, other, 1)
		w.sts.arn = "arn:aws:sts::" + other + ":assumed-role/proj-stg-ci-ops-plan/" + testExecution
		topic := strings.Replace(testTopic, testAccount, other, 1)
		w.sns.topics[topic] = true
		w.write(t, "ops/migration.json", `{"version":1,"basis":{"removed_by":1},"lines":[["sns","delete-topic","--topic-arn","arn:aws:sns:`+testRegion+`:${account_id}:t"]]}`)
		require.NoError(t, runPlan(context.Background(), f, w.dir, &bytes.Buffer{}, w.deps()))
		m := w.manifest(t)
		assert.Equal(t, other, m.Account)
		assert.Equal(t, []string{"sns", "delete-topic", "--topic-arn", topic}, m.Lines[0].Argv, "role の ARN と session の ARN の account で解き、testAccount にしない")
	})

	t.Run("名前の中の ${account_id} も置き換え、制御ファイルは置き換えの後の値で照らす", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		topic := testTopic + "-" + testAccount
		w.sns.topics[topic] = true
		w.write(t, "control.json", strings.Replace(testControl, `"match":["sns","delete-topic","--topic-arn","*"]`, `"match":["sns","delete-topic","--topic-arn","`+topic+`"]`, 1))
		w.write(t, "ops/migration.json", `{"version":1,"basis":{"removed_by":1},"lines":[["sns","delete-topic","--topic-arn","arn:aws:sns:`+testRegion+`:${account_id}:t-${account_id}"]]}`)
		require.NoError(t, runPlan(context.Background(), w.planFlags(), w.dir, &bytes.Buffer{}, w.deps()), "置き換えの前の字面は del-topic の literal に当たらない")
		m := w.manifest(t)
		assert.Equal(t, []string{"sns", "delete-topic", "--topic-arn", topic}, m.Lines[0].Argv)
		assert.Equal(t, "del-topic", m.Lines[0].Rule)
	})

	t.Run("置き換えの後の値も組み込みの拒否に当てる", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.write(t, "ops/migration.json", `{"version":1,"basis":{"removed_by":1},"lines":[["sns","delete-topic","--topic-arn","x${account_id}://t"]]}`)
		require.ErrorIs(t, runPlan(context.Background(), w.planFlags(), w.dir, &bytes.Buffer{}, w.deps()), errBuiltin)
		assert.Empty(t, w.ledger.keys())
	})

	for name, line := range map[string]string{
		"option の名前の $": `["sns","delete-topic","--${account_id}","t"]`,
		"値の印の外の $":      `["sns","delete-topic","--topic-arn","$HOME"]`,
	} {
		t.Run(name+"を持つ行は、manifest を置かずに errMigration", func(t *testing.T) {
			t.Parallel()

			w := newWorld(t)
			w.write(t, "ops/migration.json", `{"version":1,"basis":{"removed_by":1},"lines":[`+line+`]}`)
			require.ErrorIs(t, runPlan(context.Background(), w.planFlags(), w.dir, &bytes.Buffer{}, w.deps()), errMigration)
			assert.Empty(t, w.ledger.keys())
		})
	}

	t.Run("同じ実行 ID の manifest が既に在れば errRecordExists で、上書きしない", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.plan(t)
		before := w.ledger.body(t, testManifestKey)
		w.advance(1)
		err := runPlan(context.Background(), w.planFlags(), w.dir, &bytes.Buffer{}, w.deps())
		require.ErrorIs(t, err, errRecordExists)
		assert.Equal(t, before, w.ledger.body(t, testManifestKey))
	})

	t.Run("根拠の欠けた移行のファイルは、role を引き受けずに errMigration", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.write(t, "ops/migration.json", `{"version":1,"basis":{},"lines":[["sns","delete-topic","--topic-arn","t"]]}`)
		require.ErrorIs(t, runPlan(context.Background(), w.planFlags(), w.dir, &bytes.Buffer{}, w.deps()), errMigration)
		assert.Empty(t, w.sts.calls)
	})

	for name, mutate := range map[string]func(*planFlags){
		"-migration が無い":        func(f *planFlags) { f.Migration = "" },
		"-migration が ops/ の外":  func(f *planFlags) { f.Migration = "migration.json" },
		"-migration が制御ファイル":    func(f *planFlags) { f.Control, f.Migration = "ops/control.json", "ops/control.json" },
		"-apply-role-arn の形が違う": func(f *planFlags) { f.ApplyRoleARN = "r" },
		"-repository の形が違う":     func(f *planFlags) { f.Repository = "o" },
		"-commit が40桁の16進でない":   func(f *planFlags) { f.Commit = "HEAD" },
	} {
		t.Run(name+"なら errUsage", func(t *testing.T) {
			t.Parallel()

			w := newWorld(t)
			f := w.planFlags()
			mutate(&f)
			require.ErrorIs(t, runPlan(context.Background(), f, w.dir, &bytes.Buffer{}, w.deps()), errUsage)
			assert.Empty(t, w.ledger.keys())
		})
	}

	t.Run("-regions に集合の外のリージョンがあれば、role を引き受けずに errUsage", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.regions = testRegion + ",af-south-1"
		require.ErrorIs(t, runPlan(context.Background(), w.planFlags(), w.dir, &bytes.Buffer{}, w.deps()), errUsage)
		assert.Empty(t, w.sts.calls)
		assert.Empty(t, w.ledger.keys())
	})

	t.Run("集合の中の複数のリージョンは manifest に置く", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.regions = "us-east-1," + testRegion
		require.NoError(t, runPlan(context.Background(), w.planFlags(), w.dir, &bytes.Buffer{}, w.deps()))
		assert.Equal(t, []string{"us-east-1", testRegion}, w.manifest(t).Regions)
	})

	t.Run("-allowed-regions-file が無ければ errUsage", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		f := w.planFlags()
		f.AllowedRegionsFile = ""
		require.ErrorIs(t, runPlan(context.Background(), f, w.dir, &bytes.Buffer{}, w.deps()), errUsage)
		assert.Empty(t, w.sts.calls)
	})

	t.Run("読めない集合の宣言は errRead", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		f := w.planFlags()
		f.AllowedRegionsFile = "none.tf"
		require.ErrorIs(t, runPlan(context.Background(), f, w.dir, &bytes.Buffer{}, w.deps()), errRead)
		assert.Empty(t, w.sts.calls)
	})

	t.Run("読めない移行のファイルは errRead", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		f := w.planFlags()
		f.Migration = "ops/none.json"
		require.ErrorIs(t, runPlan(context.Background(), f, w.dir, &bytes.Buffer{}, w.deps()), errRead)
	})

	for name, link := range map[string]string{"ops/ の下の中間の directory": "ops/sub", "ops そのもの": "ops"} {
		t.Run(name+"が外を指す symlink なら、外のファイルを読まずに errRead", func(t *testing.T) {
			t.Parallel()

			w := newWorld(t)
			outside := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(outside, "migration.json"), []byte(testMigration), 0o600))
			if link == "ops" {
				require.NoError(t, os.Rename(filepath.Join(w.dir, "ops"), filepath.Join(w.dir, "ops-moved")))
			}
			require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(w.dir, link)), 0o700))
			require.NoError(t, os.Symlink(outside, filepath.Join(w.dir, link)))
			f := w.planFlags()
			f.Migration = link + "/migration.json"
			require.ErrorIs(t, runPlan(context.Background(), f, w.dir, &bytes.Buffer{}, w.deps()), errRead)
			assert.Empty(t, w.ledger.keys())
		})
	}

	t.Run("role を引き受けられなければ errAssume で、何も置かない", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.sts.err = apiErr{code: "AccessDenied", status: 403}
		require.ErrorIs(t, runPlan(context.Background(), w.planFlags(), w.dir, &bytes.Buffer{}, w.deps()), errAssume)
		assert.Empty(t, w.ledger.keys())
	})

	t.Run("置いた manifest を読み直さない（plan の role は証跡の鍵で復号できない）", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.ledger.failGet = func(string) error { return apiErr{code: "AccessDenied", status: 403} }
		require.NoError(t, runPlan(context.Background(), w.planFlags(), w.dir, &bytes.Buffer{}, w.deps()))
	})

	t.Run("Put の応答の版 ID が null なら、出さずに errRecord", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		d := w.deps()
		d.services = func(string, session) services {
			return services{kms: w.kms, sns: w.sns, ledger: &scriptedLedger{put: &s3.PutObjectOutput{VersionId: aws.String("null")}}}
		}
		var out bytes.Buffer
		require.ErrorIs(t, runPlan(context.Background(), w.planFlags(), w.dir, &out, d), errRecord)
		assert.NotContains(t, out.String(), "manifest_version_id")
	})

	t.Run("要約を書いた後に digest と版 ID だけを出せなければ errOutput", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		out := &failOn{word: "manifest_digest"}
		require.ErrorIs(t, runPlan(context.Background(), w.planFlags(), w.dir, out, w.deps()), errOutput)
		assert.Contains(t, out.String(), "診断: service=sns; operation=DeleteTopic", "要約は書けている")
	})

	t.Run("出力に資格情報と AWS のエラーの文を含めない", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		d := w.deps()
		d.services = func(string, session) services {
			return services{kms: errKMS{secretErr{apiErr{code: "AccessDeniedException", status: 400}}}, sns: w.sns, ledger: w.ledger}
		}
		var out, errOut bytes.Buffer
		code := run(context.Background(), []string{"plan", "-env", "stg", "-execution-id", "e-1", "-control", "control.json",
			"-ledger-bucket", testBucket, "-region", testRegion, "-role-arn", planRole, "-regions", testRegion, "-allowed-regions-file", "regions.tf", "-migration", "ops/migration.json",
			"-apply-role-arn", applyRole, "-repository", testRepo, "-commit", testCommit}, &out, &errOut, w.dir, d)
		assert.Equal(t, 2, code)
		assert.NotContains(t, out.String()+errOut.String(), "SECRET-IDENT")
		assert.NotContains(t, out.String()+errOut.String(), "secret message")
		assert.Contains(t, errOut.String(), errAWS.Error())
		assert.Contains(t, errOut.String(), "code=AccessDeniedException")
	})

	t.Run("デプロイブランチの merge を承認とする env で、行が approve のルールに当たれば、manifest を置かずに errMergeApprove", func(t *testing.T) {
		t.Parallel()

		w := newWorldIn(t, "dev")
		w.write(t, "control.json", testControl)
		var out bytes.Buffer
		err := runPlan(context.Background(), w.planFlags(), w.dir, &out, w.deps())
		require.ErrorIs(t, err, errMergeApprove)
		assert.Empty(t, w.ledger.keys())
		assert.Empty(t, out.String())
	})

	t.Run("デプロイブランチの merge を承認とする env では、その env の allow と承認者を持つ env の approve を分けた制御ファイルで、approve の行の無い manifest を置く", func(t *testing.T) {
		t.Parallel()

		w := newWorldIn(t, "dev")
		var out bytes.Buffer
		require.NoError(t, runPlan(context.Background(), w.planFlags(), w.dir, &out, w.deps()))
		assert.Contains(t, out.String(), "approve_line_digests=\n")
		m := w.manifest(t)
		require.Len(t, m.Lines, 2)
		assert.Equal(t, []string{actionAllow, actionAllow}, []string{m.Lines[0].Action, m.Lines[1].Action})
		assert.Equal(t, "del-topic-dev", m.Lines[1].Rule)
	})
}

func Test_checkRegions(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	f := w.planFlags()

	t.Run("集合の中だけなら通る", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, checkRegions(w.dir, f, []string{testRegion, "us-east-1"}))
	})

	t.Run("集合の外が1つでもあれば errUsage", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, checkRegions(w.dir, f, []string{testRegion, "eu-west-1"}), errUsage)
	})

	t.Run("集合を持たない partition では -region だけを許す", func(t *testing.T) {
		t.Parallel()

		g := f
		g.RoleARN = "arn:aws-cn:iam::" + testAccount + ":role/proj-stg-ci-ops-plan"
		require.NoError(t, checkRegions(w.dir, g, []string{testRegion}))
		require.ErrorIs(t, checkRegions(w.dir, g, []string{testRegion, "us-east-1"}), errUsage)
	})
}

func Test_allowedRegions(t *testing.T) {
	t.Parallel()

	t.Run("partition の key の集合を読む", func(t *testing.T) {
		t.Parallel()

		got, err := allowedRegions([]byte(testRegionSet), "aws", "eu-west-1")
		require.NoError(t, err)
		assert.Equal(t, []string{testRegion, "us-east-1"}, got)
	})

	t.Run("文字列の key だけを持ち、対象の key が無ければ region だけ", func(t *testing.T) {
		t.Parallel()

		got, err := allowedRegions([]byte(`output "by_partition" { value = { "aws-cn" = toset(["cn-north-1"]), "aws-iso" = toset(["us-iso-east-1"]) } }`), "aws-us-gov", "us-gov-west-1")
		require.NoError(t, err)
		assert.Equal(t, []string{"us-gov-west-1"}, got)
	})

	t.Run("key の無い partition は region だけ", func(t *testing.T) {
		t.Parallel()

		got, err := allowedRegions([]byte(testRegionSet), "aws-us-gov", "us-gov-west-1")
		require.NoError(t, err)
		assert.Equal(t, []string{"us-gov-west-1"}, got)
	})

	for name, src := range map[string]string{
		"HCL でない":                   "output {",
		"output by_partition が無い":   `output "used_by_partition" { value = {} }`,
		"value が無い":                 `output "by_partition" { description = "x" }`,
		"object でない":                `output "by_partition" { value = local.x }`,
		"toset でない":                 `output "by_partition" { value = { aws = ["ap-northeast-1"] } }`,
		"空の集合":                      `output "by_partition" { value = { aws = toset([]) } }`,
		"リージョンの名前でない要素":             `output "by_partition" { value = { aws = toset(["Tokyo"]) } }`,
		"文字列でない要素":                  `output "by_partition" { value = { aws = toset([var.home_region]) } }`,
		"評価できない partition の key":    `output "by_partition" { value = { (var.partition) = toset(["us-east-1"]) } }`,
		"文字列でない partition の key":    `output "by_partition" { value = { 1 = toset(["us-east-1"]) } }`,
		"評価できない key が対象の key の後に在る": `output "by_partition" { value = { "aws-cn" = toset(["cn-north-1"]), (local.p) = toset(["us-east-1"]) } }`,
	} {
		t.Run(name+"なら errRegionSet", func(t *testing.T) {
			t.Parallel()

			_, err := allowedRegions([]byte(src), "aws", testRegion)
			require.ErrorIs(t, err, errRegionSet)
		})
	}
}

func Test_regionLiterals(t *testing.T) {
	t.Parallel()

	expr := func(t *testing.T, s string) hclsyntax.Expression {
		t.Helper()
		e, diags := hclsyntax.ParseExpression([]byte(s), "x", hcl.InitialPos)
		require.False(t, diags.HasErrors())

		return e
	}

	t.Run("toset の文字列の literal を並びの順に返す", func(t *testing.T) {
		t.Parallel()

		got, err := regionLiterals(expr(t, `toset(["us-east-1", "ap-northeast-1"])`))
		require.NoError(t, err)
		assert.Equal(t, []string{"us-east-1", "ap-northeast-1"}, got)
	})

	for name, s := range map[string]string{
		"toset でない": `tolist(["us-east-1"])`,
		"引数が2つ":     `toset(["us-east-1"], ["us-west-2"])`,
		"一覧でない":     `toset(local.x)`,
		"空":         `toset([])`,
		"形の誤った名前":   `toset(["Tokyo"])`,
	} {
		t.Run(name+"なら errRegionSet", func(t *testing.T) {
			t.Parallel()

			_, err := regionLiterals(expr(t, s))
			require.ErrorIs(t, err, errRegionSet)
		})
	}
}

func Test_printSummaries(t *testing.T) {
	t.Parallel()

	t.Run("書けなければ errOutput", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, printSummaries(failWriter{}, []manifestLine{{PublicSummary: "診断: service=sns; operation=DeleteTopic"}}), errOutput)
		require.ErrorIs(t, printSummaries(failWriter{}, []manifestLine{{PublicSummary: "x"}}), errOutput, "伏せた数も書けなければ")
	})

	t.Run("文法に合う要約だけを出し、合わない要約は数だけを出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer
		require.NoError(t, printSummaries(&out, []manifestLine{
			{PublicSummary: "診断: service=kms; operation=DeleteAlias"},
			{PublicSummary: "診断: service=kms; operation=Delete " + testAccount},
			{PublicSummary: ""},
		}))
		assert.Equal(t, "診断: service=kms; operation=DeleteAlias\n伏せた要約: 2\n", out.String())
	})

	t.Run("すべて合えば伏せた数を出さない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer
		require.NoError(t, printSummaries(&out, []manifestLine{{PublicSummary: "診断: service=sns; operation=DeleteTopic"}}))
		assert.Equal(t, "診断: service=sns; operation=DeleteTopic\n", out.String())
	})
}

func Test_auditControl(t *testing.T) {
	t.Parallel()

	t.Run("期限を過ぎたルールを持つ当時の制御ファイルも、検査せずに照合の形にする", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		body := strings.Replace(testControl, `"reason":"鍵を読む"}`, `"reason":"鍵を読む","expires":"2000-01-01T00:00:00Z"}`, 1)
		w.write(t, "control.json", body)
		got, err := auditControl(w.dir, "control.json")
		require.NoError(t, err)
		assert.Len(t, got.rules, 7)
		assert.Equal(t, digestOf([]byte(body)), got.digest)
		assert.False(t, got.rules[0].expires.IsZero())
	})

	for name, c := range map[string]struct {
		body string
		want error
	}{
		"解釈できない制御ファイル":   {`{"version":1`, errShape},
		"正規表現を解釈できないルール": {`{"version":1,"rules":[{"id":"a","match":["kms","describe-key","re:("],"action":"deny","reason":"r"}]}`, errShape},
		"期限の形の誤ったルール":    {`{"version":1,"rules":[{"id":"a","match":["kms","describe-key"],"action":"deny","reason":"r","expires":"x"}]}`, errShape},
	} {
		t.Run(name+"は "+c.want.Error(), func(t *testing.T) {
			t.Parallel()

			w := newWorld(t)
			w.write(t, "control.json", c.body)
			_, err := auditControl(w.dir, "control.json")
			require.ErrorIs(t, err, c.want)
		})
	}

	t.Run("読めなければ errRead", func(t *testing.T) {
		t.Parallel()

		_, err := auditControl(t.TempDir(), "none.json")
		require.ErrorIs(t, err, errRead)
	})
}

type failOn struct {
	bytes.Buffer
	word string
}

func (f *failOn) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte(f.word)) {
		return 0, errNoResponse
	}

	return f.Buffer.Write(p)
}

// secretErr は、文に公開してはならない識別の文字列を持つ AWS のエラーの偽物です。
type secretErr struct{ apiErr }

func (secretErr) Error() string { return "api error SECRET-IDENT" }

func Test_planLine(t *testing.T) {
	t.Parallel()

	t.Run("前提を観測で埋めた行を組む", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		ctl, err := loadControl(w.dir, "control.json", testNow)
		require.NoError(t, err)
		got, err := planLine(context.Background(), services{kms: w.kms}, ctl.rules, []string{"kms", "delete-alias", "--alias-name", "alias/a"}, 3, "stg", testAccount, fixedClock)
		require.NoError(t, err)
		assert.Equal(t, 3, got.N)
		assert.Equal(t, "key-id=k2;key-state=Enabled", got.Preconditions[0].Expect)
		assert.Equal(t, "del-alias", got.Rule)
	})

	t.Run("無い alias は errPrecondition", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		ctl, err := loadControl(w.dir, "control.json", testNow)
		require.NoError(t, err)
		_, err = planLine(context.Background(), services{kms: w.kms}, ctl.rules, []string{"kms", "delete-alias", "--alias-name", "alias/x"}, 1, "stg", testAccount, fixedClock)
		require.ErrorIs(t, err, errPrecondition)
	})

	t.Run("デプロイブランチの merge を承認とする env で approve のルールに当たれば、前提を読まず送らずに errMergeApprove", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		ctl, err := loadControl(w.dir, "control.json", testNow)
		require.NoError(t, err)
		sns := &fakeSNS{topics: map[string]bool{testTopic: true}}
		_, err = planLine(context.Background(), services{sns: sns}, ctl.rules, []string{"sns", "delete-topic", "--topic-arn", testTopic}, 1, "dev", testAccount, fixedClock)
		require.ErrorIs(t, err, errMergeApprove)
		assert.Zero(t, sns.reads, "前提の topic を読まない")
		assert.Empty(t, sns.sends)
	})
}

func Test_validMigrationPath(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		path string
		want bool
	}{
		"ops/ の下のファイル":            {"ops/m.json", true},
		"ops/ の下の入れ子のファイル":        {"ops/2026/m.json", true},
		"ops/ の外":                 {"m.json", false},
		"ops を接頭辞に持つ別の directory": {"opsx/m.json", false},
		"絶対 path":                 {"/ops/m.json", false},
		"親を辿る":                    {"ops/../m.json", false},
		"親を辿って戻る":                 {"ops/../ops/m.json", false},
		"ops/ そのもの":               {"ops/", false},
		"ops そのもの":                {"ops", false},
		"正規化されていない":               {"ops//m.json", false},
		"./ で始まる":                 {"./ops/m.json", false},
		"制御ファイル":                  {"ops/control.json", false},
		"空":                       {"", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, validMigrationPath(c.path, "ops/control.json"))
		})
	}
}

func Test_readMigration(t *testing.T) {
	t.Parallel()

	write := func(t *testing.T, dir, name string) {
		t.Helper()
		require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte("m"), 0o600))
	}

	t.Run("ops の下のファイルと、ops の中を指す symlink を読む", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		write(t, dir, "ops/a/m.json")
		require.NoError(t, os.Symlink("a", filepath.Join(dir, "ops", "b")))
		for _, p := range []string{"ops/a/m.json", "ops/b/m.json"} {
			got, err := readMigration(dir, p)
			require.NoError(t, err, p)
			assert.Equal(t, "m", string(got))
		}
	})

	t.Run("ops の外を指す中間の symlink は errRead", func(t *testing.T) {
		t.Parallel()

		dir, outside := t.TempDir(), t.TempDir()
		write(t, outside, "m.json")
		write(t, dir, "ops/x")
		require.NoError(t, os.Symlink(outside, filepath.Join(dir, "ops", "sub")))
		_, err := readMigration(dir, "ops/sub/m.json")
		require.ErrorIs(t, err, errRead)
	})

	t.Run("ops の中で workdir の別の場所を指す symlink は errRead", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		write(t, dir, "scripts/m.json")
		write(t, dir, "ops/x")
		require.NoError(t, os.Symlink("../scripts", filepath.Join(dir, "ops", "sub")))
		_, err := readMigration(dir, "ops/sub/m.json")
		require.ErrorIs(t, err, errRead)
	})

	t.Run("ops そのものが symlink なら errRead", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		write(t, dir, "real/m.json")
		require.NoError(t, os.Symlink("real", filepath.Join(dir, "ops")))
		_, err := readMigration(dir, "ops/m.json")
		require.ErrorIs(t, err, errRead)
	})

	t.Run("ops が無ければ errRead", func(t *testing.T) {
		t.Parallel()

		_, err := readMigration(t.TempDir(), "ops/m.json")
		require.ErrorIs(t, err, errRead)
	})
}

// 受け入れの組の検査の入力です。testAcceptBaseControl は受け入れのルールを持たない制御ファイル、testAcceptActiveControl は
// dev に限った削除の approve と apply の段の読み直しを足したもの、testAcceptDeleteOnlyControl は削除の approve だけを
// 足したものです。
const (
	testAcceptMigrationPath = "ops/0001-ops-accept-delete-topic.json"
	testAcceptTopicPattern  = `re:arn:aws:sns:ap-northeast-1:[0-9]{12}:tabp-dev-ops-accept`
	testAcceptMigration     = `{"version":1,"basis":{"unmanaged_reason":"r"},"lines":[["sns","delete-topic","--topic-arn","arn:aws:sns:ap-northeast-1:${account_id}:tabp-dev-ops-accept"]]}`
	testAcceptBaseRules     = `{"id":"sns-get-topic-attributes","match":["sns","get-topic-attributes","--topic-arn","*"],"action":"allow","reason":"r"}`
	testAcceptDeleteRule    = `{"id":"accept-delete","match":["sns","delete-topic","--topic-arn","` + testAcceptTopicPattern + `"],"action":"approve","phase":"apply","env":["dev"],"reason":"r"}`
	testAcceptReadRule      = `{"id":"accept-read","match":["sns","get-topic-attributes","--topic-arn","` + testAcceptTopicPattern + `"],"action":"allow","phase":"apply","env":["dev"],"reason":"r"}`

	testAcceptBaseControl       = `{"version":1,"rules":[` + testAcceptBaseRules + `]}`
	testAcceptActiveControl     = `{"version":1,"rules":[` + testAcceptBaseRules + `,` + testAcceptDeleteRule + `,` + testAcceptReadRule + `]}`
	testAcceptDeleteOnlyControl = `{"version":1,"rules":[` + testAcceptBaseRules + `,` + testAcceptDeleteRule + `]}`
)

// acceptanceDrift は、repo の制御ファイル（ops/control.json）と受け入れの移行（testAcceptMigrationPath）の組のずれを
// 返します。ずれは次のとおり。
//   - check の所見が、merge を承認とする env だけに限った approve のルールのものにちょうど当たらない。
//   - 受け入れの Topic を名指すルール（削除と読み直し）の片方だけが在るか、移行が無いのにどちらかが在る。
//   - 移行が在るとき、dev の plan が approve の行を作るか、errMergeApprove と errDenied のほかで落ちるか、受け入れの
//     Topic を消すルールが無いのに拒まない。stg の plan が、stg で許すルールが無いのに拒まない。
func acceptanceDrift(t *testing.T, repo string) []string {
	t.Helper()

	at := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { return at }
	c, err := readControl(filepath.Join(repo, "ops", "control.json"))
	require.NoError(t, err)
	findings, _, err := checkControl(c, at)
	require.NoError(t, err)
	var drift []string
	mergeOnly, got := map[string]bool{}, map[string]bool{}
	var rules []compiledRule
	for _, r := range c.Rules {
		if r.Action == actionApprove && len(r.Env) > 0 && !slices.ContainsFunc(r.Env, func(e string) bool { return !cientry.OpsMergeApproved(e) }) {
			mergeOnly[r.ID] = true
		}
		cr, err := compileRule(r)
		require.NoError(t, err)
		rules = append(rules, cr)
	}
	for _, f := range findings {
		if !xerrors.Is(f.err, errMergeApprove) {
			drift = append(drift, f.rule+": check の所見 "+f.err.Error())
		}
		got[f.rule] = true
	}
	if !maps.Equal(mergeOnly, got) {
		drift = append(drift, "check の所見が、merge を承認とする env だけの approve に当たりません")
	}

	topic := "arn:aws:sns:ap-northeast-1:" + testAccount + ":tabp-dev-ops-accept"
	names := func(e elem) bool {
		return (e.kind == elemLiteral && e.text == topic) || (e.kind == elemRegexp && e.re.MatchString(topic))
	}
	var deletes, reads int
	for _, r := range rules {
		if len(r.elems) < 2 || !slices.ContainsFunc(r.elems[2:], names) {
			continue
		}
		switch r.elems[1].text {
		case "delete-topic":
			deletes++
		case "get-topic-attributes":
			reads++
		}
	}
	if (deletes > 0) != (reads > 0) {
		drift = append(drift, "受け入れの Topic の削除と読み直しのルールの片方だけがあります")
	}
	src, err := readMigration(repo, testAcceptMigrationPath)
	if err != nil {
		if deletes+reads > 0 {
			drift = append(drift, "受け入れの移行が無いのに、受け入れの Topic を名指すルールが残っています")
		}

		return drift
	}
	m, err := decodeMigration(src)
	require.NoError(t, err)
	fake := &fakeSNS{topics: map[string]bool{topic: true}}
	lines, err := planLines(context.Background(), services{sns: fake}, rules, m, "dev", testAccount, clock)
	switch {
	case err == nil && slices.ContainsFunc(lines, func(l manifestLine) bool { return l.Action != actionAllow }):
		drift = append(drift, "dev の plan が allow でない行を作りました")
	case err != nil && !xerrors.Is(err, errMergeApprove) && !xerrors.Is(err, errDenied):
		drift = append(drift, "dev の plan が想定の外で落ちました: "+err.Error())
	case deletes == 0 && !xerrors.Is(err, errDenied):
		drift = append(drift, "受け入れの Topic を消すルールが無いのに、dev の plan が拒みません")
	}
	stgAllowed := true
	for _, raw := range m.Lines {
		argv, err := substituteAccount(raw, testAccount)
		require.NoError(t, err)
		if d := decide(rules, argv, phaseApply, "stg", at); d.Action != actionAllow && d.Action != actionApprove {
			stgAllowed = false
		}
	}
	if _, err := planLines(context.Background(), services{sns: fake}, rules, m, "stg", testAccount, clock); !stgAllowed && !xerrors.Is(err, errDenied) {
		drift = append(drift, "stg で許すルールが無いのに、stg の plan が拒みません")
	}
	if len(fake.sends) > 0 {
		drift = append(drift, "plan が書き込みを送りました")
	}

	return drift
}
