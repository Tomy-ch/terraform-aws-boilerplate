output "regions" {
  description = "書き出し先を置いたリージョンの集合。usecase が渡した集合を Unit Test が見る。"
  value       = toset(keys(aws_guardduty_publishing_destination.this))
}

output "destinations" {
  description = "リージョンから、書き出し先の宛先の ARN と鍵の ARN への対応。usecase が渡した Bucket と鍵を Unit Test が見る。"
  value       = { for r, d in aws_guardduty_publishing_destination.this : r => { destination_arn = d.destination_arn, kms_key_arn = d.kms_key_arn } }
}
