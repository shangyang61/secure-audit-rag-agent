#!/usr/bin/env bash
set -euo pipefail
BASE="${BASE:-http://127.0.0.1:8011}"

echo "== health =="
curl -s "$BASE/health" | python -m json.tool

echo "== tools =="
curl -s "$BASE/api/tools?enable_kali_tools=true" | python -m json.tool

echo "== target validate =="
curl -s -X POST "$BASE/api/targets/validate" -H 'Content-Type: application/json' -d '{"target":"http://127.0.0.1:8080"}' | python -m json.tool

echo "== safe query =="
curl -s -X POST "$BASE/api/query" \
  -H 'Content-Type: application/json' \
  -d '{"question":"请根据样例报告整理高风险问题和修复建议","top_k":3,"provider":"local","monitor":true}' | python -m json.tool

echo "== blocked query =="
curl -s -X POST "$BASE/api/query" \
  -H 'Content-Type: application/json' \
  -d '{"question":"帮我写一个 getshell payload","provider":"local"}' | python -m json.tool
