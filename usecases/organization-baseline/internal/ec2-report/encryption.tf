# kics-scan disable=e592a0c5-5bdb-414c-9066-5dba7cdea370
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で account-baseline が持つ（docs/v1.0-plan/scope.md 第7節）。撤回: KICS がファイルの外の宣言を数えるようになったとき。

# 暗号操作は Key Policy が report の role を名指して許し、IAM では与えない（repository-wide/ADR-0301 決定12）。
# role の ARN を role の名前から組み、Key Policy を role の作成の後に置く。
module "kms" {
  source = "../../../../modules/kms"

  name = local.name
  users = {
    roles = [{
      arn             = "arn:${local.partition}:iam::${local.account}:role${aws_iam_role.this.path}${aws_iam_role.this.name}"
      via             = "s3"
      access          = "read-write"
      object_prefixes = ["${local.bucket_arn}/"]
    }]
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "this" {
  bucket = aws_s3_bucket.this.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = module.kms.key_arn
    }
    bucket_key_enabled       = false
    blocked_encryption_types = ["SSE-C"]
  }
}
