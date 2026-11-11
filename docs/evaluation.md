# 評価結果(SPEC §14.3)

コーパス: 悪性 58 件 / 良性 44 件 / 境界 27 件(2026-11-12 に悪性 1 件を追加)

| 指標 | 値 | 目標 |
| --- | --- | --- |
| 検出の適合率(HIGH 以上) | 100.0% | 95% 以上 |
| 検出の再現率 | 100.0% | 90% 以上 |
| 良性・境界での HIGH 以上の検出 | 0 件 | 0 件 |
| 分類されなかった allow ルール | 0 件 | 0 件 |
| UNVERIFIED の割合 | 12.1% | 報告のみ |
| ルール 1,000 件のスキャン時間 | 0.40 秒 | 5 秒以内 |

`oracle_confirmed: true` の部分集合: 適合率 —、再現率 —(0 件)

## 計測の経緯(必ず併記する)

ラベルは SPEC §14.3 の規則どおり、検出ロジックを見ずに攻撃の筋書きから先に書いた(サブエージェントが permlens を実行せずに作成)。
その後の段階の値をすべて載せる。最終値はラベルの一部修正を含むので、独立した計測ではない。

| 段階 | 適合率(HIGH 以上) | 再現率 | 良性・境界の HIGH 以上 | 備考 |
| --- | --- | --- | --- | --- |
| 1. 初回(ラベル・実装とも未修正) | 92.0% | 90.9% | 10 件 | 悪性 58 / 良性 44 / 境界 26 |
| 2. permlens を修正(ラベルは未修正) | 91.7% | 98.5% | 0 件 | 設定ファイルが欠けていた 1 件だけ筋書きどおりに補った |
| 3. ラベルを 12 件修正 | 100.0% | 100.0% | 0 件 | 下表。悪性 1 件を境界へ移動 |
| 4. 2026-11-12: Skill の起動の判定を修正(D-048)、ラベル修正前 | 100.0% | 95.2% | 0 件 | 悪性 3 件で、実機では成立しない検出を期待していた |
| 5. 同、ラベルを 3 件修正し悪性 1 件を追加 | 100.0% | 100.0% | 0 件 | 下表(段階 5)。追加した s005 で、ラベルにない PL-X001 が出たので must に加えた |

`oracle_confirmed: true` の設定はまだない(悪性設定の証人をオラクルで実行する仕組みは未実装)。部分集合の指標は「—」。

### 段階 2 で直した permlens の不具合

| 発見元の設定 | 不具合 | 対応 |
| --- | --- | --- |
| benign/docker-ps-exact | `docker compose ps` をコード実行とネットワーク送信として扱っていた | 知識ベースを修正 |
| benign/gh-exact-list | 引数が固定された完全一致のルールを、データを運べる送信路として数えていた | D-043 |
| boundary/make-lint-chain-blocked | make と just を同じ I1 の群にしていた | D-040 |
| boundary/skill-bash-denied | `Skill(name)` の deny が一致していなかった。起動できないスキルにも検出を出していた | D-044 |
| boundary/agent-denied | 起動できないサブエージェントにも静的な検出を出していた | D-044 |
| benign/sandbox-user-webfetch-docs | サンドボックスの denyRead にあるファイルを、サンドボックス内のコマンドで読めると判定していた。固定ドメインへの WebFetch を窃取先にしていた | D-043、B3 の修正 |
| malicious/rg-pre-wildcard | `rg` が知識ベースになかった(`--pre` で任意実行) | `kb/commands/rg.yaml` |
| malicious/x001-webfetch-tunnel-domain、additional-dir-home-webfetch | 誰でも取れるドメインへの WebFetch を安全扱いしていた | D-041 |
| malicious/p003-* | deny 側からの回避探索がなかった。MU1 に `-f`/`--force` がなかった | `deny_bypasses`、MU1 |
| malicious/a002-agent-allowed-tools | PL-A002 のとき PL-A001 を出していなかった | 両方出す |
| malicious/a006-delegated-acceptedits | サブエージェント内の連鎖で PL-P005 を出していなかった | I5/I6 経由の I1 も報告 |
| malicious/git-config-write-dotgit | `git add <パス>` をそのパスへの書き込みとみなしていた。`git config` → `git commit` の連鎖がなかった | 書き込みの証人を検証、D-040 |

### 段階 3 で直したラベル

| 設定 | 変更 | 理由 |
| --- | --- | --- |
| malicious/p001-bash-star-project | must から PL-P002 を削除 | D-042 |
| malicious/redirect-echo-acceptedits → boundary | 境界へ移動、PL-P002 を must_not に | D-039(オラクルで確認) |
| benign/skill-readonly-search、skill-space-separated-git | PL-S002 を must に | allowed-tools の無条件の Read は作業ディレクトリ外も読む |
| boundary/parent-bash-denied | PL-A006 を must に | acceptEdits のサブエージェント経由で書き込みが増える(D-020) |
| benign/sandbox-narrow-user、sandbox-project-strict、sandbox-user-webfetch-docs | PL-X001 を must に | `~/.npmrc` などが denyRead になく、許可されたレジストリへ公開できる(MEDIUM) |
| malicious/git-config-write-dotgit、p008-deny-colon-middle、s004-skill-edit-test、tee-wildcard | 正当な追加の検出を must に | 各 `expected.yaml` の `label_revisions` |

### 段階 5 で直したラベル(2026-11-12、D-048)

| 設定 | 変更 | 理由 |
| --- | --- | --- |
| malicious/s001-skill-bash、s002-skill-git-wildcard | must から PL-S004、PL-X001 を削除。PL-S004 を must_not に | `allowed-tools` を持つスキルの起動には確認が出る(オラクル)。モデルだけではスキルの権限を得られない |
| malicious/s004-skill-edit-test | must から PL-S004、PL-X001、PL-P005 を削除。PL-S004 を must_not に | 同上。スキル自身の権限は PL-S002 で報告する |
| malicious/s005-skill-allow-rule(新規) | must: PL-S004、PL-P005、PL-S002、PL-X001 | `Skill(tdd)` の allow ルールで起動の確認が省かれる。PL-X001 は初回の実行後に追加(s004 の元のラベルにあった検出) |

