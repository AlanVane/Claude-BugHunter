> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[RELEASING.md](RELEASING.md)

# 将 `cbh` CLI 发布到 PyPI

`cbh` 命令以 PyPI 包 **`claude-bughunter`** 的形式分发。发布由 `.github/workflows/publish.yml` 使用 **PyPI Trusted Publishing**（OIDC）自动完成，仓库中从不存储任何 API 令牌。

## 一次性设置（维护者执行一次）

1. **通过待定发布器（pending publisher）认领名称**（在首次发布之前完成，这样就无需任何令牌）：在 <https://pypi.org/manage/account/publishing/> 添加一个*待定发布器*，严格填写以下内容：
   - PyPI 项目名称：`claude-bughunter`
   - 所有者（Owner）：`elementalsouls`
   - 仓库（Repository）：`Claude-BugHunter`
   - 工作流名称（Workflow name）：`publish.yml`
   - 环境名称（Environment name）：`pypi`
2. **创建 `pypi` GitHub 环境**：repo → Settings → Environments → _New environment_ → `pypi`。可选地，将自己添加为必需审查者，这样标签不经过一次点击批准就无法发布。

就这样，无需管理任何密钥。首次成功上传后，待定发布器会自动转为普通的 Trusted Publisher。

## 发布新版本

1. 在 `pyproject.toml`（`project.version`）和 `cbh/__init__.py`（`__version__`）**两处**将版本号提升为相同的值，例如 `2.1.1`。
2. 在 `main` 上提交。
3. 打标签并推送：
   ```bash
   git tag v2.1.1
   git push origin v2.1.1
   ```
4. 该工作流会在 **Git 标签、`pyproject.toml` 版本或 `cbh.__version__` 不一致时默认失败（fails closed）**，它还会校验打包的技能索引、构建 sdist + wheel、运行 `twine check`，并在通过 OIDC 发布之前，在检出目录之外的隔离环境中对安装后的 wheel 进行冒烟测试。可在仓库的 Actions 选项卡下观察运行情况。

影响包输入文件的 Pull Request 会运行相同的构建和冒烟检查，但不进行标签比较，也不会发布到 PyPI。

## 首次成功发布之后

将安装文档从 git URL 改为已发布的包（共三处）：`README.md`、`docs/cbh-cli.md`（×2）。git 安装和零安装的 `python3 scripts/cbh.py` 方式仍然作为替代方案有效：

```bash
pipx install claude-bughunter      # released, version-pinnable
# or, for the unreleased tip of main:
pipx install git+https://github.com/elementalsouls/Claude-BugHunter
```

## 在本地验证构建（可选，不发布）

```bash
python3 -m venv /tmp/cbhv && /tmp/cbhv/bin/pip install build twine
/tmp/cbhv/bin/python -m build          # writes dist/*.whl and dist/*.tar.gz
/tmp/cbhv/bin/twine check dist/*
/tmp/cbhv/bin/pip install dist/*.whl && /tmp/cbhv/bin/cbh --help
```

注意：`cbh diff` 需要完整的仓库克隆（它使用 `engine/diff.py`，该文件未打包进分发包）；从 pip 安装的环境中运行时，它会打印一条清晰的提示并以非零状态退出。其他所有子命令都是自包含的。
