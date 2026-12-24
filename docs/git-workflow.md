# Git 工作規則（Sit 2026-12-24）

所有人（Sit、毛毛、其他 AI）處理本 repo 前一律遵守，避免分支分叉：

1. **動手前先同步**：`git fetch` → `git pull --rebase`（sync），確認在最新 `main` 上再改。
2. **不開分支**：直接在 `main` 上 commit；除非 Sit 明確要求，不建 feature branch。
3. **push 前再同步一次**：`git fetch` 後若遠端有新 commit，先 `git pull --rebase` 解衝突再 push。
4. **禁止 force push**：不 `git push --force` / `--force-with-lease` 覆蓋他人工作。
5. **commit message 說明變更**，並同步 README History 章節與 `docs/CHANGELOG.md`。
6. 工作區有他人未 commit 的修改時，不要覆蓋或一併 commit；只 commit 自己改的檔案（pathspec 指定）。
