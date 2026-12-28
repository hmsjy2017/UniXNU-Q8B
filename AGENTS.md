# Q8B 移植工作入口

新会话可从仓库根目录运行 `python scripts/dev.py context --json`。先看 `goal`、`todo.P0` 和 `git`。用 `documented.hardware`、`documented.qemu` 对照 [STATUS.md](STATUS.md) 的实机和模拟记录。`last_local_runs` 按用例列出各自最近一次测试，可能来自不同提交或有未提交改动的工作区。

- 使用已有测试包时，先用 `python scripts/dev.py doctor` 检查路径。日常验证使用 `boot`，只改主机工具时可以先用 `test`。
- 改动影响多个启动阶段时用 `python scripts/dev.py regress`。首轮保存本地基线，后续按同名用例自动比较。先读 `summary.json`，再按需查看原始日志。
- `PASS` 表示符合该用例的预期，可能包含 panic。仅凭模拟结果不能勾选实机待办。不同版本的对照可用 `python scripts/dev.py diff 旧日志 新日志` 分析。

更多用法和各用例的预期终点见 [README](README.md#一键开发与回归)。
