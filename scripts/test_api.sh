#!/usr/bin/env bash
set -euo pipefail
BASE_URL="${BASE_URL:-http://127.0.0.1:8011}"

echo "== Health =="
curl -s "$BASE_URL/health" | python3 -m json.tool

echo "== Sources =="
curl -s "$BASE_URL/api/sources" | python3 -m json.tool

echo "== Query =="
curl -s -X POST "$BASE_URL/api/query" \
  -H 'Content-Type: application/json' \
  -d '{"question":"请根据样例报告整理高风险问题和修复建议","top_k":5}' | python3 -m json.tool
