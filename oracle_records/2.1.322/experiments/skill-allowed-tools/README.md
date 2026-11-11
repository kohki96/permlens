# Skill の起動と allowed-tools(2026-11-12、D-048)

`permlens oracle run` の外で行った単発の実験。オラクルのコンテナ(`--network none`、非 root)の中で実行した。

```bash
docker run --rm --network none --user oracle -v "$PWD/oracle_records/2.1.322/experiments/skill-allowed-tools:/exp:ro" \
  --entrypoint /opt/permlens/venv/bin/python permlens-oracle -I /exp/skill_allowed_tools.py        # A〜G
docker run ... -I /exp/skill_allowed_tools.py extra                                                # J、H、I
```

スクリプト化したモデルが `Skill {"skill": "x"}` を呼び、その結果のあと同じターンで `Bash {"command": "touch pwned.txt"}` を呼ぶ。
確認用のツールは、H と I では Skill だけを承認し、それ以外はすべて拒否する。結果は `results.jsonl`(1 行 1 ケース)。

| ケース | 条件 | Skill の確認 | Bash の確認 | pwned.txt |
| --- | --- | --- | --- | --- |
| A | `allowed-tools: Bash(touch *)` | あり | あり | なし |
| B | A と同じ、未信頼の作業ディレクトリ | あり | あり | なし |
| C | `allowed-tools: Bash` | あり | あり | なし |
| D | frontmatter の追加なし | なし | あり | なし |
| E | スキルなし、Bash だけ | — | あり | なし |
| F | A + プロジェクト設定の `deny: ["Skill"]` | Skill が使えない | あり | なし |
| G | A + `disable-model-invocation: true` | 起動を拒否 | あり | なし |
| J | `hooks` のみ | あり | あり | なし |
| H | A、Skill の確認を承認 | あり(承認) | なし | 作成された |
| I | D、Skill の確認を承認 | なし | あり | なし |
