# kics-scan disable=e592a0c5-5bdb-414c-9066-5dba7cdea370,4bc4dd4c-7d8d-405e-a0fb-57fa4c31b4d9
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で account-baseline が持つ（docs/v1.0-plan/scope.md 第7節）。撤回: KICS がファイルの外の宣言を数えるようになったとき。
# 4bc4dd4c（HTTP の要求を受ける）: Statement を concat で組むので KICS が TLS の Deny を読めない。TLS の Deny は Unit Test（tests/policy.tftest.hcl）が文書の完全一致で固定する。撤回: KICS が concat で組んだ Statement を読めるようになったとき、または Statement の組み方を変えたとき。

locals {
  writer_roles = sort(distinct([for w in var.writers : w.role_arn]))
  # 空の接頭辞を持つ role は Bucket のすべての key に書けるので、接頭辞の外への書き込みを拒む文を持たない。その文の
  # NotResource は Bucket のすべての object に一致し、文は何も拒まない。
  prefixed_roles = [for arn in local.writer_roles : arn if !contains([for w in var.writers : w.key_prefix if w.role_arn == arn], "")]

  # 決定は usecases/state-backend/docs/adr/0201-plan-output-bucket.md 決定8。
  writer_statements = [
    for i, arn in local.prefixed_roles : {
      Sid         = "DenyObjectWriteOutsidePrefixes${i}"
      Effect      = "Deny"
      Principal   = "*"
      Action      = ["s3:PutObject", "s3:ReplicateObject"]
      NotResource = sort([for w in var.writers : "${aws_s3_bucket.this.arn}/${w.key_prefix}*" if w.role_arn == arn])
      Condition   = { ArnEquals = { "aws:PrincipalArn" = arn } }
    }
  ]

  # 書き手が暗号化の header で既定の鍵を外せば、出力の鍵の Key Policy が読み手を限らなくなる（決定10）。否定の演算子は
  # 条件キーが無い要求で真になるので、Null で header が在ることを確かめてから値を比べる（modules/s3 の state Bucket と同じ形）。
  encryption_statements = [
    {
      Sid       = "DenyObjectEncryptionOtherThanKms"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:PutObject"
      Resource  = "${aws_s3_bucket.this.arn}/*"
      Condition = {
        Null            = { "s3:x-amz-server-side-encryption" = "false" }
        StringNotEquals = { "s3:x-amz-server-side-encryption" = "aws:kms" }
      }
    },
    {
      Sid       = "DenyObjectEncryptionWithOtherKey"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:PutObject"
      Resource  = "${aws_s3_bucket.this.arn}/*"
      Condition = {
        Null            = { "s3:x-amz-server-side-encryption-aws-kms-key-id" = "false" }
        StringNotEquals = { "s3:x-amz-server-side-encryption-aws-kms-key-id" = var.kms_key_arn }
      }
    },
    {
      Sid       = "DenyObjectEncryptionWithManagedKey"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:PutObject"
      Resource  = "${aws_s3_bucket.this.arn}/*"
      Condition = {
        StringEquals = { "s3:x-amz-server-side-encryption" = "aws:kms" }
        Null         = { "s3:x-amz-server-side-encryption-aws-kms-key-id" = "true" }
      }
    },
  ]
}

resource "aws_s3_bucket_policy" "this" {
  bucket = aws_s3_bucket.this.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [
        {
          Sid       = "DenyInsecureTransport"
          Effect    = "Deny"
          Principal = "*"
          Action    = "s3:*"
          Resource  = [aws_s3_bucket.this.arn, "${aws_s3_bucket.this.arn}/*"]
          Condition = { Bool = { "aws:SecureTransport" = "false" } }
        },
        {
          Sid       = "DenyObjectWriteByOthers"
          Effect    = "Deny"
          Principal = "*"
          Action    = ["s3:PutObject", "s3:ReplicateObject"]
          Resource  = "${aws_s3_bucket.this.arn}/*"
          Condition = { ArnNotEquals = { "aws:PrincipalArn" = local.writer_roles } }
        },
        {
          Sid       = "DenyObjectDeletion"
          Effect    = "Deny"
          Principal = "*"
          Action    = ["s3:DeleteObject", "s3:DeleteObjectVersion", "s3:ReplicateDelete"]
          Resource  = "${aws_s3_bucket.this.arn}/*"
        },
      ],
      local.encryption_statements,
      local.writer_statements,
    )
  })

  # 同じ Bucket への PutBucketPolicy と PutPublicAccessBlock の並行は OperationAborted で落ちうる。
  depends_on = [aws_s3_bucket_public_access_block.this, aws_s3_bucket_ownership_controls.this]
}
