output "analyzers" {
  description = "リージョンから、そのリージョンの analyzer の名前と type への対応。usecase の Unit Test が置いたリージョンと名前を見る。"
  value       = { for r, a in aws_accessanalyzer_analyzer.this : r => { name = a.analyzer_name, type = a.type } }
}
