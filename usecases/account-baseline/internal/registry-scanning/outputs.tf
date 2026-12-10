output "configurations" {
  description = "リージョンごとの registry のスキャンの設定（種類と、規則ごとの頻度と filter）。usecase の Contract Test が、置くリージョンと値を確かめるのに使う。"
  value = { for k, c in aws_ecr_registry_scanning_configuration.this : k => {
    scan_type = c.scan_type
    rules = [for r in c.rule : {
      scan_frequency = r.scan_frequency
      filters        = [for f in r.repository_filter : { filter = f.filter, filter_type = f.filter_type }]
    }]
  } }
}
