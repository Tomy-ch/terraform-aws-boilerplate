package main

import (
	"bytes"
	"os"
	"path"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	listExportDetectors = "guardduty list-detectors"
	listDestinations    = "guardduty list-publishing-destinations --detector-id d1"
	describeDestination = "guardduty describe-publishing-destination --detector-id d1 --destination-id p1"
	exportDestARN       = "arn:aws:s3:::tabp-log-archive-audit-gd-" + auditLA + "-" + testRegion + "-an"
)

const (
	exportTF = `module "finding_export" {
	source = "./internal/finding-export"

	regions = module.default_regions.used_by_partition[data.aws_partition.current.partition]
}
`
	exportMainTF = `resource "aws_guardduty_publishing_destination" "this" {
	for_each = var.regions

	region = each.key
}
`
)

func exportFiles() map[string]string {
	files := sectoolFiles()
	files[path.Join(testUsecase, exportFile)] = exportTF
	files[path.Join(testUsecase, sectoolRegionsFile)] = sectoolRegionsTF
	files[path.Join(testUsecase, "internal/finding-export", exportModuleMain)] = exportMainTF
	files[abRegionsPath] = abRegionsTF

	return files
}

func exportOptions() options {
	o := sectoolOptions()
	o.readFile = readFiles(exportFiles())

	return o
}

func destinationJSON(status, arn string) string {
	return `{"DestinationId":"p1","DestinationType":"S3","Status":"` + status + `","PublishingFailureStartTimestamp":0,"DestinationProperties":{"DestinationArn":"` + arn + `","KmsKeyArn":"arn:aws:kms:ap-northeast-1:111111111111:key/k"}}`
}

// exportWorld は、security のアカウントの資格情報で、どのリージョンにも detector d1 と、GuardDuty の受けの Bucket へ書き出せている書き出し先 p1 が在る世界。
func exportWorld(t *testing.T) *fakeAWS {
	t.Helper()

	return newFakeAWS(t, map[string]awsResult{
		getAccountInfo:      ok(okSecurityInfo),
		describeOrg:         orgOf(auditOrgID),
		accountIDsParam:     accountIDsOf(t, `{"log-archive":"`+auditLA+`","security":"333333333333"}`),
		listExportDetectors: ok(`{"DetectorIds":["d1"]}`),
		listDestinations:    ok(`{"Destinations":[{"DestinationId":"p1","DestinationType":"S3","Status":"PUBLISHING"}]}`),
		describeDestination: ok(destinationJSON("PUBLISHING", exportDestARN)),
	})
}

func Test_readExportRegions(t *testing.T) {
	t.Parallel()

	t.Run("module の regions が引く使うリージョンを整列して読む", func(t *testing.T) {
		t.Parallel()

		got, err := readExportRegions(exportOptions())
		require.NoError(t, err)
		assert.Equal(t, []string{"ap-northeast-1", "us-east-1"}, got)
	})

	for name, tc := range map[string]struct{ file, src string }{
		"module finding_export が無い":            {exportFile, "module \"other\" {\n\tsource = \"./x\"\n}\n"},
		"for_each が var.regions でない":           {"internal/finding-export/" + exportModuleMain, "resource \"aws_guardduty_publishing_destination\" \"this\" {\n\tfor_each = toset([\"us-east-1\"])\n\tregion = each.key\n}\n"},
		"region が each.key でない":                {"internal/finding-export/" + exportModuleMain, "resource \"aws_guardduty_publishing_destination\" \"this\" {\n\tfor_each = var.regions\n}\n"},
		"書き出し先の resource が無い":                  {"internal/finding-export/" + exportModuleMain, "locals {}\n"},
		"module finding_export が count を持つ":    {exportFile, strings.Replace(exportTF, "source = \"./internal/finding-export\"", "source = \"./internal/finding-export\"\n\tcount = 0", 1)},
		"module finding_export が for_each を持つ": {exportFile, strings.Replace(exportTF, "source = \"./internal/finding-export\"", "source = \"./internal/finding-export\"\n\tfor_each = toset([])", 1)},
		"regions が module の output を引かない":      {exportFile, "module \"finding_export\" {\n\tsource = \"./internal/finding-export\"\n\tregions = toset([\"us-east-1\"])\n}\n"},
	} {
		t.Run(name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			files := exportFiles()
			files[path.Join(testUsecase, tc.file)] = tc.src
			o := exportOptions()
			o.readFile = readFiles(files)

			_, err := readExportRegions(o)
			require.ErrorIs(t, err, errDeclShape)
		})
	}

	t.Run("-region が既定のリージョンに無ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		o := exportOptions()
		o.region = "af-south-1"

		_, err := readExportRegions(o)
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("引いた集合に aws が無ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		files := exportFiles()
		files[path.Join(testUsecase, exportFile)] = strings.Replace(exportTF, "used_by_partition", "by_partition", 1)
		files[abRegionsPath] = "output \"by_partition\" {\n\tvalue = {\n\t\taws-cn = toset([\"cn-north-1\"])\n\t}\n}\n"
		o := exportOptions()
		o.readFile = readFiles(files)

		_, err := readExportRegions(o)
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("root のファイルと regions.tf を合わせて module default_regions が無ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		files := exportFiles()
		files[path.Join(testUsecase, sectoolRegionsFile)] = ""
		o := sectoolOptions()
		o.readFile = readFiles(files)

		_, err := readExportRegions(o)
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("export.tf にも module default_regions が在れば errDeclShape", func(t *testing.T) {
		t.Parallel()

		files := exportFiles()
		files[path.Join(testUsecase, exportFile)] = sectoolRegionsTF + "\n" + exportTF
		o := sectoolOptions()
		o.readFile = readFiles(files)

		_, err := readExportRegions(o)
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("module finding_export が export.tf に無く regions.tf に在れば errDeclShape", func(t *testing.T) {
		t.Parallel()

		files := exportFiles()
		files[path.Join(testUsecase, exportFile)] = "locals {}\n"
		files[path.Join(testUsecase, sectoolRegionsFile)] = sectoolRegionsTF + "\n" + exportTF
		o := sectoolOptions()
		o.readFile = readFiles(files)

		_, err := readExportRegions(o)
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("regions.tf が無ければ errHCL", func(t *testing.T) {
		t.Parallel()

		files := exportFiles()
		delete(files, path.Join(testUsecase, sectoolRegionsFile))
		o := sectoolOptions()
		o.readFile = readFiles(files)

		_, err := readExportRegions(o)
		require.ErrorIs(t, err, errHCL)
	})

	t.Run("実の宣言（usecases/security-tooling）から使うリージョンを読む", func(t *testing.T) {
		t.Parallel()

		o := sectoolOptions()
		o.usecase, o.readFile = realSectoolDir, os.ReadFile

		got, err := readExportRegions(o)
		require.NoError(t, err)
		assert.Equal(t, []string{"ap-northeast-1", "us-east-1"}, got)
	})
}

func Test_destinationBucketARN(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "arn:aws:s3:::tabp-log-archive-audit-gd-222222222222-ap-northeast-1-an", destinationBucketARN("tabp", "222222222222", "ap-northeast-1"))
}

func Test_exportRegion_healthy(t *testing.T) {
	t.Parallel()

	one := func(status, arn string) exportRegion {
		return exportRegion{detectors: []string{"d1"}, destinations: []publishingDestination{{id: "p1", status: status, destinationARN: arn}}}
	}
	good := publishingDestination{id: "p1", status: "PUBLISHING", destinationARN: exportDestARN}

	for name, tc := range map[string]struct {
		r    exportRegion
		want bool
	}{
		"detector と受けの Bucket への書き出し先が1つずつで PUBLISHING なら真": {one("PUBLISHING", exportDestARN), true},
		"detector が無ければ偽":                                    {exportRegion{}, false},
		"detector が2つなら偽":                                    {exportRegion{detectors: []string{"d1", "d2"}, destinations: []publishingDestination{good}}, false},
		"書き出し先が無ければ偽":                                        {exportRegion{detectors: []string{"d1"}}, false},
		"書き出し先が2つなら偽":                                        {exportRegion{detectors: []string{"d1"}, destinations: []publishingDestination{good, good}}, false},
		"状態が UNABLE_TO_PUBLISH_FIX_DESTINATION_PROPERTY なら偽": {one("UNABLE_TO_PUBLISH_FIX_DESTINATION_PROPERTY", exportDestARN), false},
		"宛先が Config の受けの Bucket なら偽":                         {one("PUBLISHING", "arn:aws:s3:::tabp-log-archive-audit-cfg-"+auditLA+"-ap-northeast-1-an"), false},
		"宛先が保管庫なら偽":                                          {one("PUBLISHING", "arn:aws:s3:::"+auditBucket), false},
		"宛先が別のアカウントの名前の Bucket なら偽":                          {one("PUBLISHING", "arn:aws:s3:::tabp-log-archive-audit-gd-999999999999-ap-northeast-1-an"), false},
		"宛先が受けの Bucket の prefix なら偽":                         {one("PUBLISHING", exportDestARN+"/x"), false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, tc.r.healthy(exportDestARN))
		})
	}
}

func Test_readDestination(t *testing.T) {
	t.Parallel()

	t.Run("状態と宛先と失敗の時刻を読む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{describeDestination: ok(`{"Status":"UNABLE_TO_PUBLISH_FIX_DESTINATION_PROPERTY","PublishingFailureStartTimestamp":1765000000000,"DestinationProperties":{"DestinationArn":"` + exportDestARN + `"}}`)})

		d, err := readDestination(testClient(f), "us-east-1", "d1", "p1")
		require.NoError(t, err)
		assert.Equal(t, publishingDestination{id: "p1", status: "UNABLE_TO_PUBLISH_FIX_DESTINATION_PROPERTY", destinationARN: exportDestARN, failureStart: 1765000000000}, d)
		assert.Equal(t, []string{"us-east-1"}, calledRegionsOf(f, describeDestination))
	})

	t.Run("Status の無い応答は errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{describeDestination: ok(`{"DestinationProperties":{"DestinationArn":"` + exportDestARN + `"}}`)})

		_, err := readDestination(testClient(f), "us-east-1", "d1", "p1")
		require.ErrorIs(t, err, errAWSResponse)
	})
}

func Test_readExportRegion(t *testing.T) {
	t.Parallel()

	t.Run("detector と書き出し先を読む", func(t *testing.T) {
		t.Parallel()

		r, err := readExportRegion(testClient(exportWorld(t)), "ap-northeast-1")
		require.NoError(t, err)
		assert.Equal(t, exportRegion{region: "ap-northeast-1", detectors: []string{"d1"}, destinations: []publishingDestination{{id: "p1", status: "PUBLISHING", destinationARN: exportDestARN}}}, r)
	})

	t.Run("detector が無ければ書き出し先を読まない", func(t *testing.T) {
		t.Parallel()

		f := exportWorld(t)
		f.responses[listExportDetectors] = ok(`{"DetectorIds":[]}`)

		r, err := readExportRegion(testClient(f), "ap-northeast-1")
		require.NoError(t, err)
		assert.Empty(t, r.detectors)
		assert.Empty(t, calledRegionsOf(f, listDestinations))
	})

	t.Run("DetectorIds の無い応答は errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := exportWorld(t)
		f.responses[listExportDetectors] = ok(`{}`)

		_, err := readExportRegion(testClient(f), "ap-northeast-1")
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("Destinations の無い応答は errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := exportWorld(t)
		f.responses[listDestinations] = ok(`{}`)

		_, err := readExportRegion(testClient(f), "ap-northeast-1")
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("一覧の読み取りが拒まれれば、その失敗を返す", func(t *testing.T) {
		t.Parallel()

		f := exportWorld(t)
		f.responses[listDestinations] = fail(t, "An error occurred (AccessDeniedException) when calling the ListPublishingDestinations operation: x")

		_, err := readExportRegion(testClient(f), "ap-northeast-1")
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_describeExport(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "ap-northeast-1: GuardDuty の detector が 0 個（1つのはず）", describeExport(exportRegion{region: "ap-northeast-1"}, exportDestARN))
	assert.Equal(t, "ap-northeast-1: 書き出し先が無い", describeExport(exportRegion{region: "ap-northeast-1", detectors: []string{"d1"}}, exportDestARN))
	assert.Equal(t, "ap-northeast-1: 書き出し先が 2 個（1つのはず）", describeExport(exportRegion{region: "ap-northeast-1", detectors: []string{"d1"}, destinations: []publishingDestination{{}, {}}}, exportDestARN))
	assert.Equal(t, "ap-northeast-1: 書き出し先 "+exportDestARN+" が PUBLISHING", describeExport(exportRegion{region: "ap-northeast-1", detectors: []string{"d1"}, destinations: []publishingDestination{{status: "PUBLISHING", destinationARN: exportDestARN}}}, exportDestARN))
	assert.Equal(t, "ap-northeast-1: 書き出し先 arn:aws:s3:::other が PUBLISHING（期待する GuardDuty の受けの Bucket の ARN と一致しない）", describeExport(exportRegion{region: "ap-northeast-1", detectors: []string{"d1"}, destinations: []publishingDestination{{status: "PUBLISHING", destinationARN: "arn:aws:s3:::other"}}}, exportDestARN))
	assert.Equal(t, "ap-northeast-1: 書き出し先 "+exportDestARN+" が STOPPED（書き出せなくなった時刻 2025-12-06T05:46:40Z）", describeExport(exportRegion{region: "ap-northeast-1", detectors: []string{"d1"}, destinations: []publishingDestination{{status: "STOPPED", destinationARN: exportDestARN, failureStart: 1765000000000}}}, exportDestARN))
}

func Test_checkFindingExport(t *testing.T) {
	t.Parallel()

	t.Run("使うリージョンのすべてで書き出せていれば通し、書き込まない", func(t *testing.T) {
		t.Parallel()

		f := exportWorld(t)

		var out bytes.Buffer

		require.NoError(t, checkFindingExport(exportOptions(), testClient(f), &out))
		assert.Contains(t, out.String(), "✅ ap-northeast-1: 書き出し先 "+exportDestARN+" が PUBLISHING")
		assert.Contains(t, out.String(), "✅ us-east-1: 書き出し先 "+exportDestARN+" が PUBLISHING")
		for _, op := range []string{listExportDetectors, listDestinations, describeDestination} {
			assert.Equal(t, []string{"ap-northeast-1", "us-east-1"}, calledRegionsOf(f, op), op)
		}

		assert.Empty(t, f.writes())
	})

	t.Run("provider の region が us-east-1 なら、宣言から読んだ us-east-1 だけを読む", func(t *testing.T) {
		t.Parallel()

		f := exportWorld(t)
		f.responses[strings.Replace(accountIDsParam, ":"+testRegion+":", ":us-east-1:", 1)] = accountIDsOf(t, `{"log-archive":"`+auditLA+`","security":"333333333333"}`)
		f.responses[describeDestination] = ok(destinationJSON("PUBLISHING", "arn:aws:s3:::tabp-log-archive-audit-gd-"+auditLA+"-us-east-1-an"))
		o := exportOptions()
		o.region = "us-east-1"
		c := testClient(f)
		c.region = "us-east-1"

		var out bytes.Buffer

		require.NoError(t, checkFindingExport(o, c, &out))
		assert.Equal(t, []string{"us-east-1"}, calledRegionsOf(f, listExportDetectors))
	})

	for name, mutate := range map[string]func(map[string]string){
		"export.tf が無い":       func(files map[string]string) { delete(files, path.Join(testUsecase, exportFile)) },
		"export.tf が HCL でない": func(files map[string]string) { files[path.Join(testUsecase, exportFile)] = "module {" },
	} {
		t.Run(name+"なら、GuardDuty を読まずに errHCL", func(t *testing.T) {
			t.Parallel()

			f := exportWorld(t)
			files := exportFiles()
			mutate(files)
			o := exportOptions()
			o.readFile = readFiles(files)

			var out bytes.Buffer

			require.ErrorIs(t, checkFindingExport(o, testClient(f), &out), errHCL)
			assert.Empty(t, calledRegionsOf(f, listExportDetectors))
		})
	}

	t.Run("宣言が読めなければ、GuardDuty を読まずに errDeclShape", func(t *testing.T) {
		t.Parallel()

		f := exportWorld(t)
		files := exportFiles()
		files[path.Join(testUsecase, "internal/finding-export", exportModuleMain)] = "locals {}\n"
		o := exportOptions()
		o.readFile = readFiles(files)

		var out bytes.Buffer

		require.ErrorIs(t, checkFindingExport(o, testClient(f), &out), errDeclShape)
		assert.Empty(t, calledRegionsOf(f, listExportDetectors))
	})

	for name, tc := range map[string]struct {
		responses map[string]awsResult
		line      string
	}{
		"detector が無い": {map[string]awsResult{listExportDetectors: ok(`{"DetectorIds":[]}`)}, "❌ ap-northeast-1: GuardDuty の detector が 0 個（1つのはず）"},
		"detector が2つ": {map[string]awsResult{
			listExportDetectors: ok(`{"DetectorIds":["d1","d2"]}`),
			"guardduty list-publishing-destinations --detector-id d2": ok(`{"Destinations":[]}`),
		}, "❌ ap-northeast-1: GuardDuty の detector が 2 個（1つのはず）"},
		"書き出し先が無い": {map[string]awsResult{listDestinations: ok(`{"Destinations":[]}`)}, "❌ ap-northeast-1: 書き出し先が無い"},
		"書き出し先が2つ": {map[string]awsResult{
			listDestinations: ok(`{"Destinations":[{"DestinationId":"p1"},{"DestinationId":"p2"}]}`),
			"guardduty describe-publishing-destination --detector-id d1 --destination-id p2": ok(destinationJSON("PUBLISHING", exportDestARN)),
		}, "❌ ap-northeast-1: 書き出し先が 2 個（1つのはず）"},
	} {
		t.Run(name+"なら errNG", func(t *testing.T) {
			t.Parallel()

			f := exportWorld(t)
			for k, v := range tc.responses {
				f.responses[k] = v
			}

			var out bytes.Buffer

			require.ErrorIs(t, checkFindingExport(exportOptions(), testClient(f), &out), errNG)
			assert.Contains(t, out.String(), tc.line)
		})
	}

	t.Run("us-east-1 だけが書き出せていなくても errNG で、東京は ✅", func(t *testing.T) {
		t.Parallel()

		f := exportWorld(t)
		f.seq = map[string][]awsResult{describeDestination: {
			ok(destinationJSON("PUBLISHING", exportDestARN)),
			ok(destinationJSON("STOPPED", exportDestARN)),
		}}

		var out bytes.Buffer

		require.ErrorIs(t, checkFindingExport(exportOptions(), testClient(f), &out), errNG)
		assert.Contains(t, out.String(), "✅ ap-northeast-1: 書き出し先 "+exportDestARN+" が PUBLISHING")
		assert.Contains(t, out.String(), "❌ us-east-1: 書き出し先 "+exportDestARN+" が STOPPED")
	})

	t.Run("書き出せていないリージョンが在れば errNG", func(t *testing.T) {
		t.Parallel()

		f := exportWorld(t)
		f.responses[describeDestination] = ok(destinationJSON("UNABLE_TO_PUBLISH_FIX_DESTINATION_PROPERTY", exportDestARN))

		var out bytes.Buffer

		require.ErrorIs(t, checkFindingExport(exportOptions(), testClient(f), &out), errNG)
		assert.Contains(t, out.String(), "❌ ap-northeast-1: 書き出し先 "+exportDestARN+" が UNABLE_TO_PUBLISH_FIX_DESTINATION_PROPERTY")
	})

	t.Run("読めないリージョンは errNG で、ほかのリージョンへ進む", func(t *testing.T) {
		t.Parallel()

		f := exportWorld(t)
		f.responses[listExportDetectors] = fail(t, "An error occurred (AccessDeniedException) when calling the ListDetectors operation: x")

		var out bytes.Buffer

		require.ErrorIs(t, checkFindingExport(exportOptions(), testClient(f), &out), errNG)
		assert.Contains(t, out.String(), "❌ ap-northeast-1: 読めない")
		assert.Contains(t, out.String(), "❌ us-east-1: 読めない")
	})

	t.Run("アカウントの ID の一覧に log-archive が無ければ、書き出し先を読まずに errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := exportWorld(t)
		f.responses[accountIDsParam] = accountIDsOf(t, `{"security":"333333333333"}`)

		var out bytes.Buffer

		require.ErrorIs(t, checkFindingExport(exportOptions(), testClient(f), &out), errAWSResponse)
		assert.Empty(t, calledRegionsOf(f, listExportDetectors))
	})

	t.Run("宛先が GuardDuty の受けの Bucket でなければ errNG", func(t *testing.T) {
		t.Parallel()

		f := exportWorld(t)
		f.responses[describeDestination] = ok(destinationJSON("PUBLISHING", "arn:aws:s3:::tabp-log-archive-audit-gd-999999999999-ap-northeast-1-an"))

		var out bytes.Buffer

		require.ErrorIs(t, checkFindingExport(exportOptions(), testClient(f), &out), errNG)
		assert.Contains(t, out.String(), "❌ ap-northeast-1: 書き出し先 arn:aws:s3:::tabp-log-archive-audit-gd-999999999999-ap-northeast-1-an が PUBLISHING（期待する GuardDuty の受けの Bucket の ARN と一致しない）")
	})

	t.Run("security のアカウントでなければ読まない", func(t *testing.T) {
		t.Parallel()

		f := exportWorld(t)
		f.responses[getAccountInfo] = ok(`{"AccountName":"tabp-dev","AccountState":"ACTIVE"}`)

		var out bytes.Buffer

		require.ErrorIs(t, checkFindingExport(exportOptions(), testClient(f), &out), errPrecondition)
		assert.Empty(t, calledRegionsOf(f, listExportDetectors))
	})
}
