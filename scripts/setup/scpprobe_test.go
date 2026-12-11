package main

import (
	"bytes"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

func realOrgBaseline(t *testing.T) string {
	t.Helper()

	_, self, _, ok := runtime.Caller(0)
	require.True(t, ok)

	return filepath.Join(filepath.Dir(self), "..", "..", "usecases", "organization-baseline")
}

// ADR-0702 決定17 の但し書き: 一覧は organization-baseline と account-baseline の宣言の写しなので、実物と照らす。
func Test_scpProbePlan_real(t *testing.T) {
	t.Parallel()

	dir := realOrgBaseline(t)

	d, err := readStagingDecl(os.ReadFile, dir, testProject)
	require.NoError(t, err)

	values, err := readBaselineValues(os.ReadFile, dir)
	require.NoError(t, err)

	t.Run("staging-probe の受け持ちで、一覧が実物の宣言と合う", func(t *testing.T) {
		t.Parallel()

		// PolicyStaging で試している SCP が無い宣言（広げた後）では、試す要求が無いことで合う。
		n := stagingNames{partition: "aws", account: stagingAccount, region: testRegion, project: testProject, decl: d}
		scope := stagingScope(d)

		if len(scope.cover) == 0 {
			require.ErrorIs(t, checkSCPCoverage(d, scpProbePlan, scope, n), errNothingStaged)

			return
		}

		require.NoError(t, checkSCPCoverage(d, scpProbePlan, scope, n))
	})

	t.Run("organization-baseline-deny-probe の受け持ちで、一覧が実物の宣言と合う", func(t *testing.T) {
		t.Parallel()

		scope, err := denyScope(d)
		require.NoError(t, err)

		n := stagingNames{partition: "aws", account: stagingAccount, region: testRegion, project: testProject, decl: d, suffix: denyProbeSuffix, baseline: values}
		require.NoError(t, checkSCPCoverage(d, scpProbePlan, scope, n))
		assert.NotEmpty(t, activeProbes(scpProbePlan, scope))
	})
}

func realDecl(t *testing.T) stagingDecl {
	t.Helper()

	d, err := readStagingDecl(os.ReadFile, realOrgBaseline(t), testProject)
	require.NoError(t, err)

	return d
}

func Test_scpProbePlan_followsAttachments(t *testing.T) {
	t.Parallel()

	widened := func(t *testing.T) stagingDecl {
		t.Helper()

		d := realDecl(t)
		d.staged = nil
		d.mirrored = sortedUnique(append(slices.Clone(d.mirrored), detectionPolicy))

		return d
	}

	t.Run("deny-detection-stop を Sandbox へ広げると、DeleteDetector は両方の文で重なりの理由を持ち、照合は一覧を書き換えずに通る", func(t *testing.T) {
		t.Parallel()

		d := widened(t)
		scope, err := denyScope(d)
		require.NoError(t, err)

		n := stagingNames{partition: "aws", account: stagingAccount, region: testRegion, project: testProject, decl: d, suffix: denyProbeSuffix}
		require.NoError(t, checkSCPCoverage(d, scpProbePlan, scope, n))

		o, ok := activeOverlap(scpProbePlan, scope, scpItem{detectionPolicy, "DenyGuardDutyChange", "guardduty:DeleteDetector"})
		require.True(t, ok)
		assert.Equal(t, scpItem{"deny-guardduty-stop", "DenyGuardDutyStop", "guardduty:DeleteDetector"}, o.with)

		_, ok = activeOverlap(scpProbePlan, scope, scpItem{"deny-guardduty-stop", "DenyGuardDutyStop", "guardduty:DeleteDetector"})
		assert.True(t, ok)
		assert.False(t, slices.ContainsFunc(activeProbes(scpProbePlan, scope), func(p stagingProbe) bool { return p.action == "guardduty:DeleteDetector" }))

		require.ErrorIs(t, checkSCPCoverage(d, scpProbePlan, stagingScope(d), n), errNothingStaged)
	})

}

func Test_scpItem_String(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "p / S / a:B", scpItem{"p", "S", "a:B"}.String())
}

func Test_stagingScope(t *testing.T) {
	t.Parallel()

	t.Run("PolicyStaging の SCP を受け持ち、写し・Root・メンバーごとの付けも効くとし、SCP でない policy を分ける", func(t *testing.T) {
		t.Parallel()

		d := stagingDecl{
			staged: []string{"s1", "ec2"}, mirrored: []string{"m1", "rcp"}, root: []string{"r"}, member: "mem",
			sids: map[string][]string{"s1": {"A"}, "m1": {"B"}, "r": {"C"}, "mem": {"D"}},
		}
		s := stagingScope(d)
		assert.Equal(t, []string{"s1"}, s.cover)
		assert.Equal(t, []string{"ec2"}, s.nonSCP)
		assert.Equal(t, []string{"m1", "mem", "r", "s1"}, s.effective)
		assert.ErrorIs(t, s.nothing, errNothingStaged)
		assert.True(t, s.requireUntestedPS)
	})
}

func Test_denyScope(t *testing.T) {
	t.Parallel()

	base := stagingDecl{
		mirrored: []string{"m1", "rcp"}, root: []string{"r"}, member: "mem",
		sids: map[string][]string{"m1": {"B"}, "r": {"C"}, "mem": {"D"}},
	}

	t.Run("Sandbox に付く SCP と Root とメンバーごとの付けを受け持つ", func(t *testing.T) {
		t.Parallel()

		s, err := denyScope(base)
		require.NoError(t, err)
		assert.Equal(t, []string{"m1", "mem", "r"}, s.cover)
		assert.Equal(t, s.cover, s.effective)
		assert.ErrorIs(t, s.nothing, errNothingToProbe)
	})

	t.Run("Sandbox に付く SCP が無ければ、Root の SCP が残っても errDeclShape", func(t *testing.T) {
		t.Parallel()

		d := base
		d.mirrored = []string{"rcp"}
		_, err := denyScope(d)
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("sandbox が立ち上げ中なら errPrecondition", func(t *testing.T) {
		t.Parallel()

		d := base
		d.bootstrapping = []string{"dev", stagingEnv}
		_, err := denyScope(d)
		require.ErrorIs(t, err, errPrecondition)
	})
}

func Test_alwaysOn(t *testing.T) {
	t.Parallel()

	assert.Equal(t, []string{"r", "mem"}, alwaysOn(stagingDecl{root: []string{"r"}, member: "mem", bootstrapping: []string{"dev"}}))
	assert.Equal(t, []string{"r"}, alwaysOn(stagingDecl{root: []string{"r"}, member: "mem", bootstrapping: []string{stagingEnv}}))
	assert.Equal(t, []string{"r"}, alwaysOn(stagingDecl{root: []string{"r"}}))
}

func Test_scpsOf(t *testing.T) {
	t.Parallel()

	d := stagingDecl{sids: map[string][]string{"a": {"A"}}}
	assert.Equal(t, []string{"a"}, scpsOf(d, []string{"a", "b"}))
	assert.Empty(t, scpsOf(d, []string{"b"}))
}

func Test_sortedUnique(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{"a", "b"}, sortedUnique([]string{"b", "a", "b"}))
}

func Test_stagingProbe_declaredItem(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "iam:DeleteRolePolicy", stagingProbe{action: "iam:DeleteRolePolicy"}.declaredItem())
	assert.Equal(t, "iam:Delete*", stagingProbe{action: "iam:DeleteRolePolicy", item: "iam:Delete*"}.declaredItem())
}

func Test_statementItems(t *testing.T) {
	t.Parallel()

	assert.Equal(t, []string{"a:B"}, statementItems(stagingStatement{actions: []string{"a:B"}}))
	assert.Equal(t, []string{"iam:*"}, statementItems(stagingStatement{notActions: []string{"iam:*"}}))
}

func Test_isWildcard(t *testing.T) {
	t.Parallel()

	assert.True(t, isWildcard("iam:Delete*"))
	assert.True(t, isWildcard("iam:Get?"))
	assert.False(t, isWildcard("iam:DeleteRole"))
}

func Test_activeOverlap(t *testing.T) {
	t.Parallel()

	plan := scpPlan{overlaps: []overlapReason{{"p", "S", "a:B", scpItem{"q", "T", "a:B"}, "r"}}}

	_, ok := activeOverlap(plan, probeScope{effective: []string{"p", "q"}}, scpItem{"p", "S", "a:B"})
	assert.True(t, ok, "相手の policy が効けば、理由は効く")

	_, ok = activeOverlap(plan, probeScope{effective: []string{"p"}}, scpItem{"p", "S", "a:B"})
	assert.False(t, ok, "相手の policy が効かなければ、理由は効かない")

	_, ok = activeOverlap(plan, probeScope{effective: []string{"p", "q"}}, scpItem{"p", "S", "a:C"})
	assert.False(t, ok, "別の項目には効かない")
}

func Test_activeProbes(t *testing.T) {
	t.Parallel()

	a := stagingProbe{policy: "p", sid: "S", action: "a:B"}
	b := stagingProbe{policy: "x", sid: "X", action: "a:B"}
	plan := scpPlan{probes: []stagingProbe{a, b}, overlaps: []overlapReason{{"p", "S", "a:B", scpItem{"q", "T", "a:B"}, "r"}}}

	assert.Len(t, activeProbes(plan, probeScope{cover: []string{"p"}, effective: []string{"p"}}), 1, "受け持ちの policy の要求だけ")
	assert.Empty(t, activeProbes(plan, probeScope{cover: []string{"p"}, effective: []string{"p", "q"}}), "重なりの理由が効く要求は打たない")
}

func Test_hasItem(t *testing.T) {
	t.Parallel()

	d := stagingDecl{statements: map[string]stagingStatement{"S": {policy: "p", actions: []string{"a:B"}}}}
	assert.True(t, hasItem(d, "p", "S", ""))
	assert.True(t, hasItem(d, "p", "S", "a:B"))
	assert.False(t, hasItem(d, "p", "S", "a:C"))
	assert.False(t, hasItem(d, "q", "S", ""))
	assert.False(t, hasItem(d, "p", "T", ""))
}

func Test_countItem(t *testing.T) {
	t.Parallel()

	list := []itemReason{{"p", "S", []string{"a:B", "a:C"}, "r"}, {"p", "S", []string{"a:B"}, "r"}, {"q", "S", []string{"a:B"}, "r"}}
	assert.Equal(t, 2, countItem(list, scpItem{"p", "S", "a:B"}))
	assert.Equal(t, 1, countItem(list, scpItem{"p", "S", "a:C"}))
	assert.Equal(t, 0, countItem(list, scpItem{"p", "T", "a:B"}))
}

func Test_otherProbedSids(t *testing.T) {
	t.Parallel()

	plan := scpPlan{probes: []stagingProbe{{sid: "A"}, {sid: "B"}, {sid: "B"}}}
	assert.Equal(t, []string{"B"}, otherProbedSids(plan, []string{"A"}))
}

func Test_planStaleProblems(t *testing.T) {
	t.Parallel()

	d := stagingDecl{statements: map[string]stagingStatement{
		"S": {policy: "p", actions: []string{"a:B", "iam:Delete*"}},
		"T": {policy: "q", actions: []string{"a:B"}},
		"N": {policy: "n", notActions: []string{"iam:*"}},
	}}

	t.Run("宣言に在る文と項目だけを名指せば、食い違いは無い", func(t *testing.T) {
		t.Parallel()

		plan := scpPlan{
			probes:     []stagingProbe{{policy: "p", sid: "S", action: "iam:DeleteRole", item: "iam:Delete*"}},
			items:      []itemReason{{"p", "S", []string{"a:B"}, "r"}},
			wildcards:  []itemReason{{"p", "S", []string{"iam:Delete*"}, "r"}},
			statements: []statementReason{{"q", "T", "r"}},
			overlaps:   []overlapReason{{"p", "S", "a:B", scpItem{"q", "T", "a:B"}, "r"}},
			exclusions: []stagingUntested{{"T", "r"}},
		}
		assert.Empty(t, planStaleProblems(d, plan))
	})

	for name, c := range map[string]struct {
		plan scpPlan
		want string
	}{
		"要求の文が無い":              {scpPlan{probes: []stagingProbe{{policy: "p", sid: "X", action: "a:B"}}}, "試す文 p / X が service_control_policies に無い"},
		"要求の文が別の policy に在る":   {scpPlan{probes: []stagingProbe{{policy: "q", sid: "S", action: "a:B"}}}, "試す文 q / S が service_control_policies に無い"},
		"要求の項目が無い":             {scpPlan{probes: []stagingProbe{{policy: "p", sid: "S", action: "a:C"}}}, "試す項目 p / S / a:C が宣言に無い"},
		"要求の Action が項目に当たらない": {scpPlan{probes: []stagingProbe{{policy: "p", sid: "S", action: "s3:X", item: "iam:Delete*"}}}, "試す要求の Action s3:X が、項目 p / S / iam:Delete* に当たらない"},
		"試さない項目が無い":            {scpPlan{items: []itemReason{{"p", "S", []string{"a:Z"}, "r"}}}, "試さない項目 p / S / a:Z が宣言に無い"},
		"試さない項目の理由が空":          {scpPlan{items: []itemReason{{"p", "S", []string{"a:B"}, " "}}}, "試さない項目の理由 p / S が項目か理由を持たない"},
		"試さない理由が項目を持たない":       {scpPlan{items: []itemReason{{"p", "S", nil, "r"}}}, "試さない項目の理由 p / S が項目か理由を持たない"},
		"ワイルドカードでない残りの理由":      {scpPlan{wildcards: []itemReason{{"p", "S", []string{"a:B"}, "r"}}}, "ワイルドカードの項目 p / S / a:B がワイルドカードではない"},
		"文の理由の文が無い":            {scpPlan{statements: []statementReason{{"p", "X", "r"}}}, "文の理由 p / X が宣言に無いか、理由が空"},
		"重なりの理由の項目が無い":         {scpPlan{overlaps: []overlapReason{{"p", "S", "a:Z", scpItem{"q", "T", "a:B"}, "r"}}}, "重なりの理由の項目 p / S / a:Z が宣言に無い"},
		"重なりの相手が無い":            {scpPlan{overlaps: []overlapReason{{"p", "S", "a:B", scpItem{"q", "T", "a:Z"}, "r"}}}, "の相手 q / T / a:Z が宣言に無い"},
		"重なりの理由が空":             {scpPlan{overlaps: []overlapReason{{"p", "S", "a:B", scpItem{"q", "T", "a:B"}, ""}}}, "重なりの理由 p / S / a:B が空"},
		"当たらないと決まる文が無い":        {scpPlan{exclusions: []stagingUntested{{"X", "r"}}}, "当たらないと決まる文 X が宣言に無いか、理由が空"},
		"重なりの相手の項目を名指さない":      {scpPlan{overlaps: []overlapReason{{"p", "S", "a:B", scpItem{"q", "T", ""}, "r"}}}, "が、自分か相手の項目を名指さない"},
		"NotAction の除外の項目で試す":  {scpPlan{probes: []stagingProbe{{policy: "n", sid: "N", action: "iam:DeleteRole", item: "iam:*"}}}, "試す文 n / N が、要求の Action iam:DeleteRole を拒まない"},
	} {
		t.Run(name+"なら名指す", func(t *testing.T) {
			t.Parallel()

			got := planStaleProblems(d, c.plan)
			require.Len(t, got, 1)
			assert.Contains(t, got[0], c.want)
		})
	}
}

func coverageOf(t *testing.T, policies string, plan scpPlan, staging bool) error {
	t.Helper()

	if staging {
		n := stagingNamesOf(t)
		n.decl = stagingDeclOf(t, policies)

		return checkSCPCoverage(n.decl, plan, stagingScope(n.decl), n)
	}

	files := denyFiles(t, policies)
	d, err := readStagingDecl(readFiles(files), denyOrgDir, testProject)
	require.NoError(t, err)

	scope, err := denyScope(d)
	require.NoError(t, err)

	n := denyNamesOf(t)
	n.decl = d

	return checkSCPCoverage(d, plan, scope, n)
}

func Test_checkSCPCoverage(t *testing.T) {
	t.Parallel()

	t.Run("staging と deny の fixture の一覧が宣言と合えば通す", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, coverageOf(t, detectionStagedTF(t), testStagingPlan(), true))
		require.NoError(t, coverageOf(t, denyPoliciesTF(t), testDenyPlan(), false))
	})

	for name, c := range map[string]struct {
		staging          bool
		old, replacement string
		want, notWant    []string
	}{
		"staging の試す文に Action だけを足す": {
			true, `{ Sid = "DenyGuardDutyChange", Action = ["guardduty:UpdateFilter"],`, `{ Sid = "DenyGuardDutyChange", Action = ["guardduty:UpdateFilter", "guardduty:CreateFilter"],`,
			[]string{"項目 deny-detection-stop / DenyGuardDutyChange / guardduty:CreateFilter は試す要求も理由も持たない"}, []string{"値 ", "例外", "、"},
		},
		"staging の試す文に Resource の値だけを足す": {
			true, `Resource = "arn:aws:logs:*:*:log-group:${local.detection_prefix}*",`, `Resource = ["arn:aws:logs:*:*:log-group:${local.detection_prefix}*", "arn:aws:logs:*:*:log-group:other"],`,
			[]string{"値 DenyTrailLogChange の Resource arn:aws:logs:*:*:log-group:other を、試す要求も理由も覆わない"}, []string{"項目 ", "例外"},
		},
		"staging の試す文の例外だけを変える": {
			true, `role/${var.project}-security-ci-apply" } }`, `role/${var.project}-security-ci-apply-2" } }`,
			[]string{"例外 DenyGuardDutyChange の Condition ArnNotLike aws:PrincipalArn arn:aws:iam::${account:security}:role/tabp-security-ci-apply-2 の主体が拒まれないことを、試さない理由が無い"},
			[]string{"項目 ", "を、試す要求も理由も覆わない"},
		},
		"deny の文に Action だけを足す": {
			false, `"ssm:UpdateServiceSetting",`, `"ssm:UpdateServiceSetting",
					"ec2:ModifyEbsDefaultKmsKeyId",`,
			[]string{"項目 deny-baseline-stop / DenyBaselineStop / ec2:ModifyEbsDefaultKmsKeyId は試す要求も理由も持たない"}, []string{"値 ", "例外", "、"},
		},
		"deny の文に Resource の値だけを足す": {
			false, `Resource  = "*"
				Condition = { ArnNotLike = { "aws:PrincipalArn" = local.baseline_apply_role_patterns } }`, `Resource  = ["*", "arn:aws:s3:::other"]
				Condition = { ArnNotLike = { "aws:PrincipalArn" = local.baseline_apply_role_patterns } }`,
			[]string{"値 DenyBaselineStop の Resource arn:aws:s3:::other を、試す要求も理由も覆わない"}, []string{"項目 ", "例外"},
		},
		"deny の文の例外の主体だけを足す": {
			false, `"stg", "prd"] : "arn:aws:iam::*:role/${var.project}-${env}-ci-apply"]`, `"stg", "prd", "qa"] : "arn:aws:iam::*:role/${var.project}-${env}-ci-apply"]`,
			[]string{"例外 DenyBaselineStop の Condition ArnNotLike aws:PrincipalArn arn:aws:iam::*:role/tabp-qa-ci-apply の主体が拒まれないことを、試さない理由が無い"},
			[]string{"項目 ", "を、試す要求も理由も覆わない"},
		},
	} {
		t.Run(name+"と、その種類の食い違いだけで errDeclShape", func(t *testing.T) {
			t.Parallel()

			base := detectionStagedTF(t)
			plan := testStagingPlan()

			if !c.staging {
				base, plan = denyPoliciesTF(t), testDenyPlan()
			}

			err := coverageOf(t, replaceOnce(t, base, c.old, c.replacement), plan, c.staging)
			require.ErrorIs(t, err, errDeclShape)

			for _, w := range c.want {
				assert.Contains(t, err.Error(), w)
			}

			for _, w := range c.notWant {
				assert.NotContains(t, err.Error(), w)
			}
		})
	}

	for name, c := range map[string]struct {
		staging bool
		plan    func(p scpPlan) scpPlan
		want    string
	}{
		"試す要求と試さない理由の両方を持つ項目": {true, func(p scpPlan) scpPlan {
			p.items = append(slices.Clone(p.items), itemReason{detectionPolicy, "DenyGuardDutyChange", []string{"guardduty:UpdateFilter"}, "r"})
			return p
		}, "項目 deny-detection-stop / DenyGuardDutyChange / guardduty:UpdateFilter は試す要求と理由の両方を持つ"},
		"理由が2つ在る項目": {true, func(p scpPlan) scpPlan {
			p.items = append(slices.Clone(p.items), p.items[0])
			return p
		}, "項目 deny-detection-stop / DenyTrailKeyChange / kms:DisableKey の理由が2つ在る"},
		"試すワイルドカードの項目に残りの理由が無い": {false, func(p scpPlan) scpPlan {
			p.wildcards = p.wildcards[1:]
			return p
		}, "試すワイルドカードの項目 protect-governance-roles / DenyBreakGlassRoleChange / iam:Delete* に、ほかの一致する Action を打たない理由が1つ無い"},
		"打たない項目に残りの理由を置く": {false, func(p scpPlan) scpPlan {
			p.probes = slices.DeleteFunc(slices.Clone(p.probes), func(q stagingProbe) bool { return q.sid == "DenyBreakGlassRoleChange" })
			p.items = append(slices.Clone(p.items), itemReason{governancePolicy, "DenyBreakGlassRoleChange", []string{"iam:Delete*"}, "r"})
			p.statements = append(slices.Clone(p.statements), statementReason{governancePolicy, "DenyBreakGlassRoleChange", "r"})
			return p
		}, "打たない項目 protect-governance-roles / DenyBreakGlassRoleChange / iam:Delete* に、ワイルドカードの残りの理由を置けない"},
		"要求を持たない文に文全体の理由が無い": {true, func(p scpPlan) scpPlan {
			p.statements = p.statements[1:]
			return p
		}, "文 deny-detection-stop / DenyTrailKeyChange は試す要求を持たないので、文全体を試さない理由が要る"},
		"要求を持つ文に文全体の理由を置く": {true, func(p scpPlan) scpPlan {
			p.statements = append(slices.Clone(p.statements), statementReason{detectionPolicy, "DenyGuardDutyChange", "r"})
			return p
		}, "文 deny-detection-stop / DenyGuardDutyChange は試す要求を持つので、文全体の理由を置けない"},
		"効いているほかの文に当たり、当たらないと決まる理由が無い": {true, func(p scpPlan) scpPlan {
			p.exclusions = p.exclusions[1:]
			return p
		}, "deny-root-user の文 DenyRootUser も guardduty:UpdateFilter に当たり、拒否の出どころを見分けられない"},
		"同じ要求が2つ在る": {true, func(p scpPlan) scpPlan {
			p.probes = append(slices.Clone(p.probes), p.probes[0])
			return p
		}, "同じ要求 aws guardduty update-filter"},
		"試さない policy の理由が空": {true, func(p scpPlan) scpPlan {
			p.untestedPolicies = []stagingUntested{{"x", " "}}
			return p
		}, "試さない policy x の理由が空"},
		"PolicyStaging に付かない policy を試さない policy に置く": {true, func(p scpPlan) scpPlan {
			p.untestedPolicies = []stagingUntested{{"x", "r"}}
			return p
		}, "試さない policy x が、PolicyStaging に付く SCP でない policy ではない"},
	} {
		t.Run(name+"なら errDeclShape で名指す", func(t *testing.T) {
			t.Parallel()

			base, plan := detectionStagedTF(t), testStagingPlan()
			if !c.staging {
				base, plan = denyPoliciesTF(t), testDenyPlan()
			}

			err := coverageOf(t, base, c.plan(plan), c.staging)
			require.ErrorIs(t, err, errDeclShape)
			assert.Contains(t, err.Error(), c.want)
		})
	}

	t.Run("PolicyStaging に付く SCP でない policy が試さない理由を持たなければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		err := coverageOf(t, nothingStagedTF(t), scpPlan{}, true)
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "ec2-defaults は SCP でも、試さない理由を持つ policy でもない")
	})

	t.Run("合っていて試す要求が0件なら、入口ごとの nothing を返す", func(t *testing.T) {
		t.Parallel()

		err := coverageOf(t, nothingStagedTF(t), scpPlan{untestedPolicies: []stagingUntested{{"ec2-defaults", "r"}}}, true)
		require.ErrorIs(t, err, errNothingStaged)
		assert.NotErrorIs(t, err, errDeclShape)
	})

	t.Run("試す要求の名前が文の Resource に当たらなければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		err := coverageOf(t, replaceOnce(t, detectionStagedTF(t), `Resource = "arn:aws:logs:*:*:log-group:${local.detection_prefix}*",`, `Resource = "arn:aws:logs:*:*:log-group:other",`), testStagingPlan(), true)
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "試す文 DenyTrailLogChange の Resource に、試しの要求の名前が当たらない（logs:DeleteRetentionPolicy）")
	})

	t.Run("ほかの入口が試す文の値の理由は、この入口で古いと読まない", func(t *testing.T) {
		t.Parallel()

		plan := testStagingPlan()
		plan.probes = append(slices.Clone(plan.probes), stagingProbe{policy: baselineStopPolicy, sid: "DenyBaselineStop", action: "config:StopConfigurationRecorder"})
		plan.exceptions = append(slices.Clone(plan.exceptions), exceptionReason{sids: []string{"DenyBaselineStop"}, operator: "ArnNotLike", value: "arn:other", reason: "r"})
		require.NoError(t, coverageOf(t, detectionStagedTF(t), plan, true))
	})
}

func Test_scopeOverlapProblems(t *testing.T) {
	t.Parallel()

	n := stagingNamesOf(t)
	d := n.decl
	p := testStagingPlan().probes[0]
	scope := stagingScope(d)

	t.Run("効いているほかの文が当たり、理由が無ければ名指す", func(t *testing.T) {
		t.Parallel()

		got := scopeOverlapProblems(d, scpPlan{}, scope, p, n)
		assert.Contains(t, got, "deny-root-user の文 DenyRootUser も guardduty:UpdateFilter に当たり、拒否の出どころを見分けられない")
	})

	t.Run("当たらないと決まる理由を持つ文は名指さない", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, scopeOverlapProblems(d, testStagingPlan(), scope, p, n))
	})

	t.Run("効いていない policy の文は見ない", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, scopeOverlapProblems(d, scpPlan{}, probeScope{effective: []string{detectionPolicy}}, p, n))
	})
}

func Test_printSCPUntested(t *testing.T) {
	t.Parallel()

	plan := scpPlan{
		probes:           []stagingProbe{{policy: "p", sid: "T", action: "a:D"}},
		statements:       []statementReason{{"p", "S", "文の理由"}, {"x", "X", "受け持ちの外"}},
		items:            []itemReason{{"p", "S", []string{"a:B", "a:C"}, "項目の理由"}},
		overlaps:         []overlapReason{{"p", "T", "a:D", scpItem{"q", "U", "a:D"}, "重なる"}, {"p", "T", "a:E", scpItem{"z", "U", "a:E"}, "効かない"}},
		wildcards:        []itemReason{{"p", "W", []string{"a:*"}, "残り"}},
		untestedPolicies: []stagingUntested{{"ec2", "SCP でない"}},
	}

	t.Run("受け持ちの文・項目・効いている重なり・ワイルドカードの残り・SCP でない policy を出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		printSCPUntested(&out, plan, probeScope{cover: []string{"p"}, effective: []string{"p", "q"}, requireUntestedPS: true})
		assert.Equal(t, "# 試さないもの\n  p / T: 打つ要求がすべて、同じ配置で効くほかの文と重なるので打たない（下の重なりの行）\n  p / S: 文の理由\n  p / S / a:B・a:C: 項目の理由\n  p / T / a:D: 重なる（q / U / a:D と重なる）\n"+
			"  p / W / a:* の打たない Action: 残り\n  ec2: SCP でない\n", out.String())
	})

	t.Run("deny の受け持ちでは、SCP でない policy を出さない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		printSCPUntested(&out, plan, probeScope{cover: []string{"p"}, effective: []string{"p"}})
		assert.NotContains(t, out.String(), "ec2")
		assert.NotContains(t, out.String(), "重なる")
	})
}

func Test_runSCPProbe(t *testing.T) {
	t.Parallel()

	n := stagingNamesOf(t)
	base := stagingProbe{
		policy: "p", sid: "S", action: "iam:DeleteRolePolicy", operation: "DeleteRolePolicy",
		resource: func(stagingNames) string { return "arn:aws:iam::" + stagingAccount + ":role/x" },
		args: func(stagingNames) []string {
			return []string{"iam", "delete-role-policy", "--role-name", "x", "--policy-name", "y"}
		},
		pre: func(*client, stagingNames) (string, error) { return "", nil },
	}
	call := "iam delete-role-policy --role-name x --policy-name y"

	run := func(t *testing.T, p stagingProbe, resp awsResult) (string, *fakeAWS, error) {
		t.Helper()

		f := newFakeAWS(t, map[string]awsResult{call: resp})

		var out bytes.Buffer

		r := newReport(&out, "t")
		err := runSCPProbe(testClient(f, "iam delete-role-policy"), r, p, n)

		return out.String(), f, err
	}

	t.Run("SCP に拒まれれば ✅", func(t *testing.T) {
		t.Parallel()

		out, _, err := run(t, base, fail(t, deniedBy(base, "service control")))
		require.NoError(t, err)
		assert.Contains(t, out, "✅ p / S: aws iam delete-role-policy x: SCP の明示の拒否で拒まれた")
	})

	for name, c := range map[string]struct {
		pre  func(*client, stagingNames) (string, error)
		want string
	}{
		"前提が崩れていれば":    {func(*client, stagingNames) (string, error) { return "role x が在る", nil }, "を試していない（role x が在る）"},
		"前提を読めなければ":    {func(*client, stagingNames) (string, error) { return "", xerrors.Wrap(errAWSFailed, "x") }, "を試していない（前提を読めない: "},
		"前提の応答を読めなければ": {func(*client, stagingNames) (string, error) { return "", errAWSResponse }, "を試していない（前提の応答を読めない）"},
	} {
		t.Run(name+"、要求を打たずに ❌", func(t *testing.T) {
			t.Parallel()

			p := base
			p.pre = c.pre
			out, f, err := run(t, p, ok(`{}`))
			require.NoError(t, err)
			assert.Contains(t, out, "❌ p / S: aws iam delete-role-policy x "+c.want)
			assert.NotContains(t, f.joined(), call)
		})
	}

	t.Run("前提のほかの失敗は、そのまま返す", func(t *testing.T) {
		t.Parallel()

		p := base
		p.pre = func(*client, stagingNames) (string, error) { return "", errDeclShape }
		_, _, err := run(t, p, ok(`{}`))
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("拒まれずに通れば ❌", func(t *testing.T) {
		t.Parallel()

		out, _, err := run(t, base, ok(`{}`))
		require.NoError(t, err)
		assert.Contains(t, out, "❌ p / S: aws iam delete-role-policy x: 拒まれなかった")
	})
}

func Test_requireUsedRegion(t *testing.T) {
	t.Parallel()

	o := denyOptions(denyFiles(t, denyPoliciesTF(t)))
	require.NoError(t, requireUsedRegion(o, testRegion))
	require.NoError(t, requireUsedRegion(o, "us-east-1"))
	require.ErrorIs(t, requireUsedRegion(o, "eu-west-1"), errPrecondition)

	delete(denyFiles(t, denyPoliciesTF(t)), "x")

	broken := denyFiles(t, denyPoliciesTF(t))
	delete(broken, path.Join("env", orgRootEnv, "providers.tf"))
	require.ErrorIs(t, requireUsedRegion(denyOptions(broken), testRegion), errDeclShape)
}

func stagingRun(t *testing.T, f *fakeAWS, policies, input string) (string, error) {
	t.Helper()

	return runEntryOut(t, planDeps(f, input, stagingFiles(policies), testStagingPlan()), "staging-probe", "-usecase", testUsecase)
}

func denyRun(t *testing.T, f *fakeAWS, files map[string]string, input string) (string, error) {
	t.Helper()

	return runEntryOut(t, planDeps(f, input, files, testDenyPlan()), "organization-baseline-deny-probe", "-usecase", denyOrgDir)
}

func Test_probeStagingPolicies(t *testing.T) {
	t.Parallel()

	t.Run("すべて SCP に拒まれれば通し、試さないものを理由つきで出す", func(t *testing.T) {
		t.Parallel()

		f := stagingRunWorld(t, scpDenied(t))
		out, err := stagingRun(t, f, detectionStagedTF(t), "tabp\n")
		require.NoError(t, err)
		assert.Contains(t, out, "PolicyStaging の SCP が拒むべき要求を 14 件打ちます")
		assert.Contains(t, out, "✅ deny-detection-stop / DenyGuardDutyNotificationChange: aws events delete-rule tabp-security-sec-guardduty: SCP の明示の拒否で拒まれた")
		assert.Contains(t, out, "# 試さないもの\n  deny-detection-stop / DenyTrailKeyChange: 鍵が要る")
		assert.NotContains(t, out, stagingAccount)
	})

	t.Run("1件でも拒まれなければ errNG", func(t *testing.T) {
		t.Parallel()

		f := stagingRunWorld(t, func(p stagingProbe) awsResult {
			if p.action == "events:DeleteRule" {
				return ok(`{}`)
			}

			return fail(t, deniedBy(p, "service control"))
		})
		out, err := stagingRun(t, f, detectionStagedTF(t), "tabp\n")
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ deny-detection-stop / DenyGuardDutyNotificationChange: aws events delete-rule tabp-security-sec-guardduty: 拒まれなかった")
	})

	t.Run("sandbox の配置が PolicyStaging でなければ、試しの要求を打たずに errNG", func(t *testing.T) {
		t.Parallel()

		f := stagingRunWorld(t, scpDenied(t))
		f.responses["organizations list-parents --child-id "+stagingAccount+" --profile org"] = ok(`{"Parents":[{"Id":"ou-sandbox"}]}`)
		_, err := stagingRun(t, f, detectionStagedTF(t), "tabp\n")
		require.ErrorIs(t, err, errNG)
		assert.NotContains(t, f.joined(), "guardduty update-filter --detector-id "+stagingDetectorID+" --filter-name tabp-staging-probe")
	})

	t.Run("試す要求が無ければ、前提の行と試さないものを出して errNothingStaged", func(t *testing.T) {
		t.Parallel()

		f := stagingRunWorld(t, scpDenied(t))
		d := planDeps(f, "", stagingFiles(nothingStagedTF(t)), scpPlan{untestedPolicies: []stagingUntested{{"ec2-defaults", "付ける前に影響を見る"}}})
		out, err := runEntryOut(t, d, "staging-probe", "-usecase", testUsecase)
		require.ErrorIs(t, err, errNothingStaged)
		assert.Contains(t, out, "# 試さないもの\n  ec2-defaults: 付ける前に影響を見る")
		assert.Contains(t, out, "✅ profile "+testProfile+" の資格情報が break-glass の role tabp-break-glass のセッションである")
	})

	t.Run("確認の入力が一致しなければ、試しの要求を打たない", func(t *testing.T) {
		t.Parallel()

		f := stagingRunWorld(t, scpDenied(t))
		_, err := stagingRun(t, f, detectionStagedTF(t), "nope\n")
		require.ErrorIs(t, err, errNotConfirmed)
		assert.NotContains(t, f.joined(), "guardduty update-filter --detector-id "+stagingDetectorID+" --filter-name tabp-staging-probe")
	})

	t.Run("組織の使うリージョンの外なら、試しの要求を打たずに errPrecondition", func(t *testing.T) {
		t.Parallel()

		f := stagingRunWorld(t, scpDenied(t))
		_, err := runEntryOut(t, planDeps(f, "tabp\n", stagingFiles(detectionStagedTF(t)), testStagingPlan()), "staging-probe", "-usecase", testUsecase, "-region", "eu-west-1")
		require.ErrorIs(t, err, errPrecondition)
		assert.NotContains(t, f.joined(), "guardduty update-filter --detector-id "+stagingDetectorID+" --filter-name tabp-staging-probe")
	})
}

func Test_probeSCP(t *testing.T) {
	t.Parallel()

	t.Run("一覧が宣言と合わなければ、確認を求めずに errDeclShape", func(t *testing.T) {
		t.Parallel()

		n := stagingNamesOf(t)
		n.decl = stagingDeclOf(t, detectionStagedTF(t))
		term, out := tty("tabp\n")
		err := probeSCP(stagingOptions(detectionStagedTF(t)), n.decl, scpPlan{}, stagingScope(n.decl), testClient(newFakeAWS(t, map[string]awsResult{})), term, n, "t")
		require.ErrorIs(t, err, errDeclShape)
		assert.NotContains(t, out.String(), "入力してください")
	})
}

func Test_requireSandboxBreakGlass(t *testing.T) {
	t.Parallel()

	t.Run("前提が成り立てば、試す先を出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := stagingRunWorld(t, scpDenied(t))
		o := stagingOptions(detectionStagedTF(t))
		o.orgAWS = &client{aws: f.fn(), region: testRegion, profile: "org"}
		require.NoError(t, requireSandboxBreakGlass(o, testStagingPlan(), testClient(f), testProfile, &out))
		assert.Contains(t, out.String(), "# 試す先: profile "+testProfile+"、region "+testRegion+"、role tabp-break-glass、アカウント tabp-sandbox")
	})

	t.Run("一覧が宣言と合わず試す要求も無ければ、資格情報を読まずに errDeclShape", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{})
		err := requireSandboxBreakGlass(stagingOptions(nothingStagedTF(t)), scpPlan{}, testClient(f), testProfile, &bytes.Buffer{})
		require.ErrorIs(t, err, errDeclShape)
		assert.Empty(t, f.joined())
	})
}

func Test_reportNothingStaged(t *testing.T) {
	t.Parallel()

	d := stagingDeclOf(t, nothingStagedTF(t))
	plan := scpPlan{untestedPolicies: []stagingUntested{{"ec2-defaults", "r"}}}

	t.Run("前提がすべて成り立てば errNothingStaged だけを返す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		err := reportNothingStaged(&out, "p", d, plan, stagingScope(d), sandboxSession{role: true, account: true, id: true, want: "tabp-sandbox"})
		require.ErrorIs(t, err, errNothingStaged)
		assert.Contains(t, out.String(), "  ec2-defaults: r")
	})

	t.Run("前提が崩れていれば、その旨を添えた errNothingStaged", func(t *testing.T) {
		t.Parallel()

		err := reportNothingStaged(&bytes.Buffer{}, "p", d, plan, stagingScope(d), sandboxSession{role: false, account: true, id: true})
		require.ErrorIs(t, err, errNothingStaged)
		assert.Contains(t, err.Error(), "前提が成り立ちません")
	})

	t.Run("アカウントか parameter を読めなければ、その失敗を返す", func(t *testing.T) {
		t.Parallel()

		err := reportNothingStaged(&bytes.Buffer{}, "p", d, plan, stagingScope(d), sandboxSession{accountErr: errAWSFailed})
		require.ErrorIs(t, err, errAWSFailed)

		err = reportNothingStaged(&bytes.Buffer{}, "p", d, plan, stagingScope(d), sandboxSession{account: true, idErr: errAWSResponse})
		require.ErrorIs(t, err, errAWSResponse)
	})
}

func Test_requireOrgDenyCaller(t *testing.T) {
	t.Parallel()

	files := func(t *testing.T) map[string]string { return denyFiles(t, denyPoliciesTF(t)) }

	t.Run("前提が成り立てば、配置の行と試す先を出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := denyRunWorld(t, scpDenied(t))
		o := denyOptions(files(t))
		o.orgAWS = &client{aws: f.fn(), region: testRegion, profile: "org"}
		require.NoError(t, requireOrgDenyCaller(o, testClient(f), testProfile, &out))
		assert.Contains(t, out.String(), "✅ Root に直接付く policy（AWS の管理の policy を除く）が、宣言の Root の付けと一致する")
		assert.Contains(t, out.String(), "# 試す先: profile "+testProfile)
	})

	t.Run("sandbox が立ち上げ中なら、資格情報を読まずに errPrecondition", func(t *testing.T) {
		t.Parallel()

		fs := files(t)
		fs[path.Join("env", orgRootEnv, "main.tf")] = strings.Replace(orgEnvMainTF, "bootstrapping = []", `bootstrapping = ["sandbox"]`, 1)
		fs[path.Join(denyOrgDir, policiesFile)] = withMemberAttachment(t, denyPoliciesTF(t))
		f := newFakeAWS(t, map[string]awsResult{})
		err := requireOrgDenyCaller(denyOptions(fs), testClient(f), testProfile, &bytes.Buffer{})
		require.ErrorIs(t, err, errPrecondition)
		assert.Empty(t, f.joined())
	})

	t.Run("break-glass の role のセッションでなければ、配置を読まずに errPrecondition", func(t *testing.T) {
		t.Parallel()

		f := denyRunWorld(t, scpDenied(t))
		f.responses["sts get-caller-identity"] = ok(`{"Account":"` + stagingAccount + `","Arn":"arn:aws:sts::` + stagingAccount + `:assumed-role/other/alice"}`)
		o := denyOptions(files(t))
		o.orgAWS = &client{aws: f.fn(), region: testRegion, profile: "org"}
		require.ErrorIs(t, requireOrgDenyCaller(o, testClient(f), testProfile, &bytes.Buffer{}), errPrecondition)
		assert.NotContains(t, f.joined(), listAccountsCall+" --profile org")
	})
}

func withMemberAttachment(t *testing.T, policies string) string {
	t.Helper()

	return replaceOnce(t, policies, `{ "deny-leave-and-close/root" = { policy = "deny-leave-and-close", target_id = local.root_id } },`,
		`{ "deny-leave-and-close/root" = { policy = "deny-leave-and-close", target_id = local.root_id } },
		`+memberArgF)
}

func Test_probeOrganizationDeny(t *testing.T) {
	t.Parallel()

	t.Run("すべて SCP に拒まれれば通し、宣言の値を put し、試さないものを出す", func(t *testing.T) {
		t.Parallel()

		f := denyRunWorld(t, scpDenied(t))
		out, err := denyRun(t, f, denyFiles(t, denyPoliciesTF(t)), "tabp\n")
		require.NoError(t, err)
		assert.Contains(t, out, "sandbox に効く SCP が拒むべき要求を 14 件打ちます")

		for _, w := range denyWrites {
			requireWrote(t, f, w)
		}

		requireWrote(t, f, "iam delete-role-policy --role-name stacksets-exec-deny-probe --policy-name tabp-deny-probe")
		requireWrote(t, f, "account enable-region --region-name "+testRegion)
		assert.Contains(t, out, "  deny-root-user / DenyRootUser: root だけ")
	})

	t.Run("role が permissions boundary を持てば、試しの要求を打たずに errPrecondition", func(t *testing.T) {
		t.Parallel()

		f := denyRunWorld(t, scpDenied(t))
		f.responses["iam get-role --role-name tabp-break-glass"] = ok(`{"Role":{"RoleName":"tabp-break-glass","PermissionsBoundary":{}}}`)
		_, err := denyRun(t, f, denyFiles(t, denyPoliciesTF(t)), "tabp\n")
		require.ErrorIs(t, err, errPrecondition)
		assert.NotContains(t, f.joined(), denyWrites[0])
	})

	t.Run("sandbox の Root への直接の付けが宣言と違えば、試しの要求を打たずに errNG", func(t *testing.T) {
		t.Parallel()

		f := denyRunWorld(t, scpDenied(t))
		f.responses[placementCall("r-1", "SERVICE_CONTROL_POLICY")+" --profile org"] = ok(`{"Policies":[` + policyJSON("tabp-deny-leave-and-close", "tabp-extra") + `]}`)
		out, err := denyRun(t, f, denyFiles(t, denyPoliciesTF(t)), "tabp\n")
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "  宣言に無い: SERVICE_CONTROL_POLICY/tabp-extra")
		assert.NotContains(t, f.joined(), denyWrites[0])
	})

	t.Run("account-baseline の宣言を読めなければ、試しの要求を打たない", func(t *testing.T) {
		t.Parallel()

		fs := denyFiles(t, denyPoliciesTF(t))
		delete(fs, path.Join(denyUsecase, registryScanningFile))
		f := denyRunWorld(t, scpDenied(t))
		_, err := denyRun(t, f, fs, "tabp\n")
		require.ErrorIs(t, err, os.ErrNotExist)
		assert.NotContains(t, f.joined(), denyWrites[0])
	})
}

func Test_overlapStillProblems(t *testing.T) {
	t.Parallel()

	n := stagingNamesOf(t)
	d := stagingDecl{statements: map[string]stagingStatement{
		"T": {policy: "q", actions: []string{"a:B"}, resources: []string{"*"}},
		"U": {policy: "q", actions: []string{"a:C"}, resources: []string{"*"}},
		"V": {policy: "q", actions: []string{"a:B"}, resources: []string{"*"}, values: []valueUnit{
			{element: elemCondition, operator: "ArnNotLike", key: principalArnKey, value: "arn:aws:iam::*:role/break-glass/*"},
		}},
		"W": {policy: "q", actions: []string{"a:B"}, resources: []string{"arn:other"}},
	}}
	probe := stagingProbe{policy: "p", sid: "S", action: "a:B", resource: func(stagingNames) string { return "arn:x" }}
	both := probeScope{cover: []string{"p"}, effective: []string{"p", "q"}}
	plan := func(with string) scpPlan {
		return scpPlan{probes: []stagingProbe{probe}, overlaps: []overlapReason{{"p", "S", "a:B", scpItem{"q", with, "a:B"}, "r"}}}
	}

	t.Run("相手が同じ要求を拒みうるなら、食い違いは無い", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, overlapStillProblems(d, plan("T"), both, n))
	})

	for name, with := range map[string]string{
		"相手が要求の Action を拒まなければ":           "U",
		"相手が試しの主体を例外で外せば":                 "V",
		"相手の Action が同じでも Resource が外れれば": "W",
		"相手の文が無ければ":                       "X",
	} {
		t.Run(name+"、重なりの理由を古いとして名指す", func(t *testing.T) {
			t.Parallel()

			got := overlapStillProblems(d, plan(with), both, n)
			require.Len(t, got, 1)
			assert.Contains(t, got[0], "の相手 q / "+with+" / a:B が、要求 a:B（arn:x）を拒まない")
		})
	}

	t.Run("効いていない重なりは見ない", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, overlapStillProblems(d, plan("U"), probeScope{cover: []string{"p"}, effective: []string{"p"}}, n))
	})
}

func Test_finalAttachment(t *testing.T) {
	t.Parallel()

	forExpr := func(t *testing.T, src string) *hclsyntax.ForExpr {
		t.Helper()

		e, ok := parseExpr(t, src).(*hclsyntax.ForExpr)
		require.True(t, ok)

		return e
	}

	for name, c := range map[string]struct {
		src  string
		want bool
	}{
		"要素の policy を要素の OU の ID へ付ける": {strings.TrimSuffix(finalArg, ","), true},
		"policy が要素のものでない":             {`{ for a in local.final_targets : "x" => { policy = "fixed", target_id = local.ou_ids[a.ou] } }`, false},
		"OU の ID でない付け先":               {`{ for a in local.final_targets : "x" => { policy = a.policy, target_id = local.root_id } }`, false},
		"要素の OU でなく固定の OU":             {`{ for a in local.final_targets : "x" => { policy = a.policy, target_id = local.ou_ids["Prod"] } }`, false},
		"if で付け先を絞る":                   {`{ for a in local.final_targets : "x" => { policy = a.policy, target_id = local.ou_ids[a.ou] } if a.ou != "Sandbox" }`, false},
		"policy が無い":                   {`{ for a in local.final_targets : "x" => { target_id = local.ou_ids[a.ou] } }`, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, finalAttachment(forExpr(t, c.src)))
		})
	}
}

func Test_checkSCPCoverage_nothing(t *testing.T) {
	t.Parallel()

	// 受け持ちの全項目と文に理由を置き、要求を持たない一覧。
	reasonsOnly := func(t *testing.T, d stagingDecl, cover []string) scpPlan {
		t.Helper()

		var plan scpPlan

		for _, policy := range cover {
			for _, sid := range d.sids[policy] {
				plan.items = append(plan.items, itemReason{policy, sid, statementItems(d.statements[sid]), "r"})
				plan.statements = append(plan.statements, statementReason{policy, sid, "r"})
			}
		}

		return plan
	}

	t.Run("staging の受け持ちの全項目が理由だけなら errNothingStaged、理由が1件欠ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		n := stagingNamesOf(t)
		n.decl = stagingDeclOf(t, detectionStagedTF(t))
		scope := stagingScope(n.decl)
		plan := reasonsOnly(t, n.decl, scope.cover)

		require.ErrorIs(t, checkSCPCoverage(n.decl, plan, scope, n), errNothingStaged)

		plan.items = plan.items[1:]
		require.ErrorIs(t, checkSCPCoverage(n.decl, plan, scope, n), errDeclShape)
	})

	t.Run("deny の受け持ちの全項目が理由だけなら errNothingToProbe、理由が1件欠ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		n := denyNamesOf(t)
		scope, err := denyScope(n.decl)
		require.NoError(t, err)

		plan := reasonsOnly(t, n.decl, scope.cover)
		require.ErrorIs(t, checkSCPCoverage(n.decl, plan, scope, n), errNothingToProbe)

		plan.statements = plan.statements[1:]
		require.ErrorIs(t, checkSCPCoverage(n.decl, plan, scope, n), errDeclShape)
	})

	t.Run("一覧の全要求が重なりで消えれば、成功を返さず errNothingToProbe", func(t *testing.T) {
		t.Parallel()

		n := denyNamesOf(t)
		scope, err := denyScope(n.decl)
		require.NoError(t, err)

		plan := reasonsOnly(t, n.decl, scope.cover)
		plan.items = slices.DeleteFunc(plan.items, func(r itemReason) bool { return r.sid == "DenyGuardDutyStop" })
		plan.statements = slices.DeleteFunc(plan.statements, func(r statementReason) bool { return r.sid == "DenyGuardDutyStop" })
		plan.probes = probesWhere(func(p stagingProbe) bool { return p.sid == "DenyGuardDutyStop" })
		plan.overlaps = []overlapReason{{"deny-guardduty-stop", "DenyGuardDutyStop", "guardduty:DeleteDetector", scpItem{"deny-root-user", "DenyRootUser", "*"}, "r"}}
		plan.exclusions = fixtureExclusions

		err = checkSCPCoverage(n.decl, plan, scope, n)
		require.ErrorIs(t, err, errNothingToProbe)
		assert.Empty(t, activeProbes(plan, scope))
	})
}

func Test_entries_placementReads(t *testing.T) {
	t.Parallel()

	// -org-profile の client の、直接の付けの読み取りだけを失敗させる。
	for name, c := range map[string]struct {
		staging bool
		call    string
		resp    func(t *testing.T) awsResult
		want    error
	}{
		"staging-probe で Root の Policies の欄が欠ければ": {true, placementCall("r-1", "SERVICE_CONTROL_POLICY"), func(*testing.T) awsResult { return ok(`{}`) }, errAWSResponse},
		"staging-probe で sandbox の直接の付けを読めなければ": {true, placementCall(stagingAccount, "SERVICE_CONTROL_POLICY"), func(t *testing.T) awsResult {
			return fail(t, "An error occurred (AccessDeniedException) when calling the ListPoliciesForTarget operation: x")
		}, errAWSFailed},
		"deny-probe で Root の Policies の欄が欠ければ": {false, placementCall("r-1", "SERVICE_CONTROL_POLICY"), func(*testing.T) awsResult { return ok(`{}`) }, errAWSResponse},
		"deny-probe で sandbox の直接の付けを読めなければ": {false, placementCall(stagingAccount, "SERVICE_CONTROL_POLICY"), func(t *testing.T) awsResult {
			return fail(t, "An error occurred (AccessDeniedException) when calling the ListPoliciesForTarget operation: x")
		}, errAWSFailed},
	} {
		t.Run(name+"、1件も打たない", func(t *testing.T) {
			t.Parallel()

			var (
				f   *fakeAWS
				err error
			)

			if c.staging {
				f = stagingRunWorld(t, scpDenied(t))
				f.responses[c.call+" --profile org"] = c.resp(t)
				_, err = stagingRun(t, f, detectionStagedTF(t), "tabp\n")
			} else {
				f = denyRunWorld(t, scpDenied(t))
				f.responses[c.call+" --profile org"] = c.resp(t)
				_, err = denyRun(t, f, denyFiles(t, denyPoliciesTF(t)), "tabp\n")
			}

			require.ErrorIs(t, err, c.want)
			assert.Empty(t, f.writes())
		})
	}

	// 共有の parameter と資格情報のアカウントは同じで、管理アカウントの組織の同じ名前のアカウントだけが別の ID。
	for name, staging := range map[string]bool{"staging-probe": true, "deny-probe": false} {
		t.Run(name+"は、管理アカウントの組織の sandbox が別の ID なら、配置を読まずに1件も打たない", func(t *testing.T) {
			t.Parallel()

			var (
				f   *fakeAWS
				out string
				err error
			)

			other := ok(`{"Accounts":[{"Id":"999999999999","Name":"tabp-sandbox","State":"ACTIVE"}]}`)

			if staging {
				f = stagingRunWorld(t, scpDenied(t))
				f.responses[listAccountsCall+" --profile org"] = other
				out, err = stagingRun(t, f, detectionStagedTF(t), "tabp\n")
			} else {
				f = denyRunWorld(t, scpDenied(t))
				f.responses[listAccountsCall+" --profile org"] = other
				out, err = denyRun(t, f, denyFiles(t, denyPoliciesTF(t)), "tabp\n")
			}

			require.ErrorIs(t, err, errNG)
			assert.Contains(t, out, "❌ 管理アカウントの組織の tabp-sandbox が、試しの資格情報のアカウントである")
			assert.Empty(t, f.writes())
		})
	}
}

func Test_probeOrganizationDeny_baselineValues(t *testing.T) {
	t.Parallel()

	// 同じ値の put のそれぞれは、直前に同じ設定を1回だけ読み、その後に1回だけ打つ。
	t.Run("同じ値の put のそれぞれの直前に、同じ設定の読み取りが1回ある", func(t *testing.T) {
		t.Parallel()

		f := denyRunWorld(t, scpDenied(t))
		_, err := denyRun(t, f, denyFiles(t, denyPoliciesTF(t)), "tabp\n")
		require.NoError(t, err)

		calls := f.joined()

		for read, put := range map[string]string{
			"s3control get-public-access-block --account-id " + stagingAccount: denyWrites[4],
			"emr get-block-public-access-configuration":                        denyWrites[5],
			"ecr get-registry-scanning-configuration":                          denyWrites[6],
			"ssm get-service-setting --setting-id " + sharingSettingID:         denyWrites[7],
		} {
			assert.Equal(t, 1, slices.Index(calls, put)-slices.Index(calls, read), put)
			assert.Len(t, slices.DeleteFunc(slices.Clone(calls), func(c string) bool { return c != put }), 1, put)
		}
	})

	t.Run("宣言と今の値をともに変えれば、その値を put し、put の直前に同じ対象を1回だけ読む", func(t *testing.T) {
		t.Parallel()

		fs := denyFiles(t, denyPoliciesTF(t))
		fs[path.Join(denyUsecase, accountControlsFile)] = strings.Replace(denyAccountTF, "ignore_public_acls      = true", "ignore_public_acls      = false", 1)

		read := "s3control get-public-access-block --account-id " + stagingAccount
		put := "s3control put-public-access-block --account-id " + stagingAccount +
			" --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=false,BlockPublicPolicy=true,RestrictPublicBuckets=true"

		f := denyRunWorld(t, scpDenied(t))
		f.responses[read] = ok(`{"PublicAccessBlockConfiguration":{"BlockPublicAcls":true,"IgnorePublicAcls":false,"BlockPublicPolicy":true,"RestrictPublicBuckets":true}}`)
		f.responses[put] = fail(t, deniedBy(stagingProbe{action: "s3:PutAccountPublicAccessBlock", operation: "PutPublicAccessBlock"}, "service control"))

		_, err := denyRun(t, f, fs, "tabp\n")
		require.NoError(t, err)

		calls := f.joined()
		assert.Equal(t, 1, slices.Index(calls, put)-slices.Index(calls, read), "put の直前の呼び出しが、同じ対象の読み取りである")
		assert.Len(t, slices.DeleteFunc(slices.Clone(calls), func(c string) bool { return c != read }), 1, "同じ対象の読み取りは1回だけ")
	})
}

func Test_emptyScopeNames(t *testing.T) {
	t.Parallel()

	d := stagingDeclOf(t, detectionStagedTF(t))
	scope := stagingScope(d)
	o := stagingOptions(detectionStagedTF(t))

	t.Run("受け持ちの要求が一覧に無ければ、資格情報を読まずに名前を組む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{})
		n, err := emptyScopeNames(o, scpPlan{}, scope, d, testClient(f))
		require.NoError(t, err)
		assert.Empty(t, n.account)
		assert.Empty(t, f.joined())
	})

	t.Run("受け持ちの要求が一覧に在れば、資格情報のアカウントで名前を組む", func(t *testing.T) {
		t.Parallel()

		n, err := emptyScopeNames(o, testStagingPlan(), scope, d, testClient(newFakeAWS(t, map[string]awsResult{"sts get-caller-identity": ok(stagingCaller)})))
		require.NoError(t, err)
		assert.Equal(t, stagingAccount, n.account)
		assert.Equal(t, "aws", n.partition)
		assert.Equal(t, testRegion, n.region)
	})

	t.Run("資格情報を読めなければ、その失敗を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"sts get-caller-identity": fail(t, "An error occurred (ExpiredToken) when calling the GetCallerIdentity operation: x")})
		_, err := emptyScopeNames(o, testStagingPlan(), scope, d, testClient(f))
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_checkSCPCoverage_overlapped(t *testing.T) {
	t.Parallel()

	// 写しの deny-guardduty-stop も guardduty:UpdateFilter を拒む fixture で、DenyGuardDutyChange の唯一の要求を重なりで打たない。
	policies := func(t *testing.T) string {
		t.Helper()

		return replaceOnce(t, detectionStagedTF(t), `Action = ["guardduty:DeleteDetector"]`, `Action = ["guardduty:DeleteDetector", "guardduty:UpdateFilter"]`)
	}
	plan := func() scpPlan {
		p := testStagingPlan()
		p.probes = probesWhere(func(q stagingProbe) bool { return q.sid == "DenyGuardDutyChange" })
		p.overlaps = []overlapReason{{detectionPolicy, "DenyGuardDutyChange", "guardduty:UpdateFilter", scpItem{"deny-guardduty-stop", "DenyGuardDutyStop", "guardduty:UpdateFilter"}, "r"}}

		for _, q := range testStagingPlan().probes {
			if q.sid != "DenyGuardDutyChange" && !slices.ContainsFunc(p.statements, func(r statementReason) bool { return r.sid == q.sid }) {
				p.items = append(p.items, itemReason{detectionPolicy, q.sid, []string{q.action}, "r"})
				p.statements = append(p.statements, statementReason{detectionPolicy, q.sid, "r"})
			}
		}

		p.items = append(p.items, itemReason{detectionPolicy, "DenyGuardDutyNotificationChange", []string{"events:DeleteRule"}, "r"})
		// 試す文が無いので、値と例外の理由も無い。
		p.exceptions = nil

		return p
	}

	t.Run("相手の文が実際に同じ要求を拒むなら、全要求が重なりで消えて errNothingStaged", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, coverageOf(t, policies(t), plan(), true), errNothingStaged)
	})

	t.Run("そのうえで項目の理由が1件欠ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		p := plan()
		p.items = p.items[1:]
		require.ErrorIs(t, coverageOf(t, policies(t), p, true), errDeclShape)
	})

	t.Run("相手の文が試しの文脈で評価できない Condition を持てば、重なりの理由は古いとして errDeclShape", func(t *testing.T) {
		t.Parallel()

		withCond := replaceOnce(t, policies(t), `Action = ["guardduty:DeleteDetector", "guardduty:UpdateFilter"], Resource = "*" }`,
			`Action = ["guardduty:DeleteDetector", "guardduty:UpdateFilter"], Resource = "*", Condition = { ArnLike = { "aws:PrincipalArn" = "arn:aws:iam::*:root" } } }`)
		err := coverageOf(t, withCond, plan(), true)
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "の相手 deny-guardduty-stop / DenyGuardDutyStop / guardduty:UpdateFilter が、要求 guardduty:UpdateFilter")
	})
}
