> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/superpowers/plans/2026-08-09-autopilot-ledger.md](../../../superpowers/plans/2026-08-09-autopilot-ledger.md)

# Autopilot 账本实现计划

> **面向具备自主执行能力的 worker：** 必须使用子技能：推荐使用 superpowers:subagent-driven-development（子代理驱动开发）或 superpowers:executing-plans（执行计划）来逐任务实施本计划。使用复选框（`- [ ]`）语法跟踪进度。

**目标：** 为引擎的自主漏洞挖掘循环提供跨评估项目的记忆，记录已确认的发现项和失效类别，然后在节省 token 的模式下跳过可证明是浪费的 agent 调用。

**架构：** 新增一个仅依赖标准库的模块 `engine/memory.py`（捕获 + 跳过决策 + gc），与同级模块之间保持导入隔离。`engine.py` 在现有的 `confirm()`/`report` 状态转换处调用捕获逻辑，并且仅在设置了 `--use-memory` 时在 hunt 循环中查询 `skip_decision`（默认关闭 = 完整覆盖）。`engine/state.py` 保持不变。

**技术栈：** 仅使用 Python 3 标准库（`fcntl`、`json`、`os`、`urllib.parse`、`datetime`）。不引入新依赖。仓库测试惯例：在 `__main__` 下使用文件内的 `_selftest()`，通过 `python engine/<file>.py` 运行（与 `state.py`/`recon.py` 一致）。

## 全局约束

- **仅标准库** — `engine/memory.py` 中不得导入第三方库。
- **导入隔离** — `engine/memory.py` 不从同级引擎模块导入任何内容；由 `engine.py` 传入状态数据。
- **存储根目录** — `~/.claude/bughunter/memory/`，可通过 `BUGHUNTER_MEMORY_DIR` 覆盖。
- **覆盖安全性** — 跳过默认处于关闭状态（`--use-memory` 需显式开启）；从未挖掘过的类别永远不会被跳过；每次跳过都会记录日志。
- **文件名** — `findings.jsonl`、`negatives.jsonl`、`targets/<host>.json`。发现项去重键：`(host, url, param, vuln_class)`。
- **常量（调优参数，放在模块顶部）** — `SCHEMA_VERSION=1`、`MAX_BYTES=10*1024*1024`、`KEEP=3`、`DEAD_CLASS_THRESHOLD=5`。
- **仓库测试风格** — 不使用 pytest fixture；基于 assert 的 `_selftest()`，以脚本方式运行。
- **调用方式** — 使用脚本方式 `python3 engine/memory.py`，绝不使用 `python -m`（仓库的 `engine/` 中没有 `__init__.py`）。

---

### 任务 1：`engine/memory.py` — 存储、轮转、捕获

**文件：**

- 创建：`engine/memory.py`

**接口：**

- 产出：`record_finding(engagement:str, host:str, tech_stack:list[str], finding:dict, verdict:dict) -> bool`（新保存时返回 True，重复或无效时返回 False）；`record_run(engagement:str, tech_stack:list[str], tested:list[str], confirmed:list[dict]) -> None`；辅助函数 `_host(url)->str`、`_stack_sig(list)->str`、`_root()->str`、`_append`、`_read`、`_rotate_if_needed`。

- [ ] **步骤 1：编写包含捕获逻辑的模块和一个会失败的自检**

创建 `engine/memory.py`：

```python
#!/usr/bin/env python3
"""
memory.py — autopilot ledger: cross-engagement capture + skip decisions.

Lets the autonomous hunt loop skip provably-wasteful agent calls: re-confirming a
known finding, or re-testing a vuln_class that never pays off on this tech stack.
Capture is harvested from the engine's own state; skip is gated (off unless the
engine passes use_memory, i.e. token-saving modes only).

Storage (~/.claude/bughunter/memory/, override BUGHUNTER_MEMORY_DIR):
  findings.jsonl       one row per confirmed finding (cross-target)
  negatives.jsonl      (host, stack_sig, vuln_class) hunted -> not confirmed
  targets/<host>.json  per-target rollup for /pickup

stdlib-only; imports nothing from sibling engine modules.
"""
import fcntl
import json
import os
import sys
from datetime import datetime, timezone
from urllib.parse import urlparse

SCHEMA_VERSION = 1
MAX_BYTES = 10 * 1024 * 1024        # rotate a JSONL past 10 MB
KEEP = 3                            # backups kept: .1 (newest) .. .3
DEAD_CLASS_THRESHOLD = 5           # negatives before a (stack,class) is "dead"


def _root():
    return os.path.expanduser(os.environ.get("BUGHUNTER_MEMORY_DIR", "~/.claude/bughunter/memory"))


def _paths():
    root = _root()
    os.makedirs(os.path.join(root, "targets"), exist_ok=True)
    return root


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _host(url):
    u = url or ""
    if "://" not in u:
        u = "//" + u
    return (urlparse(u).hostname or "").lower().rstrip(".")


def _stack_sig(tech_stack):
    return "|".join(sorted({t.lower() for t in (tech_stack or []) if t}))


def _rotate_if_needed(path):
    try:
        if os.path.getsize(path) < MAX_BYTES:
            return
    except FileNotFoundError:
        return
    oldest = f"{path}.{KEEP}"
    if os.path.exists(oldest):
        os.remove(oldest)
    for i in range(KEEP - 1, 0, -1):
        s, d = f"{path}.{i}", f"{path}.{i + 1}"
        if os.path.exists(s):
            os.replace(s, d)
    os.replace(path, f"{path}.1")


def _append(path, obj):
    line = json.dumps(obj, separators=(",", ":")) + "\n"
    _rotate_if_needed(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        os.write(fd, line.encode("utf-8"))
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _read(path):
    out = []
    if not os.path.exists(path):
        return out
    with open(path, encoding="utf-8") as f:
        for ln in f:
            ln = ln.strip()
            if not ln:
                continue
            try:
                out.append(json.loads(ln))
            except json.JSONDecodeError:
                continue
    return out


def _valid_finding(e):
    if not (e.get("host") and e.get("url") and e.get("vuln_class")):
        return False
    try:
        datetime.fromisoformat(e["ts"].replace("Z", "+00:00"))
    except Exception:
        return False
    return isinstance(e.get("tech_stack", []), list)


def record_finding(engagement, host, tech_stack, finding, verdict):
    """Capture one confirmed finding. Dedup on (host,url,param,vuln_class)."""
    root = _paths()
    fp = os.path.join(root, "findings.jsonl")
    entry = {
        "schema_version": SCHEMA_VERSION, "ts": _now(), "engagement": engagement,
        "host": host or _host(finding.get("url", "")), "url": finding.get("url", ""),
        "param": finding.get("param", ""), "vuln_class": finding.get("vuln_class", ""),
        "technique": finding.get("technique", ""),
        "severity": (verdict or {}).get("severity") or finding.get("severity", ""),
        "verdict_reason": (verdict or {}).get("reason", ""),
        "tech_stack": list(tech_stack or []),
        "evidence_ref": finding.get("evidence_ref", ""),
    }
    if not _valid_finding(entry):
        print(f"memory: skipping invalid finding {entry.get('url')!r}", file=sys.stderr)
        return False
    key = (entry["host"], entry["url"], entry["param"], entry["vuln_class"])
    for e in _read(fp):
        if (e.get("host"), e.get("url"), e.get("param"), e.get("vuln_class")) == key:
            return False
    _append(fp, entry)
    return True


def _parse_key(k):
    """state 'url|param|class' -> (host, vuln_class)."""
    url, _, rest = k.partition("|")
    _param, _, cls = rest.partition("|")
    return _host(url), cls


def _write_rollup(host, tech_stack, tested, confirmed):
    root = _paths()
    p = os.path.join(root, "targets", f"{host}.json")
    prev = {}
    if os.path.exists(p):
        try:
            prev = json.load(open(p))
        except Exception:
            prev = {}
    hc_conf = [f for f in confirmed if _host(f.get("url", "")) == host]
    doc = {
        "schema_version": SCHEMA_VERSION, "host": host,
        "first_seen": prev.get("first_seen", _now()), "last_seen": _now(),
        "sessions": prev.get("sessions", 0) + 1, "tech_stack": list(tech_stack or []),
        "tested": [k for k in tested if _parse_key(k)[0] == host],
        "confirmed": [{"url": f.get("url"), "param": f.get("param", ""),
                       "vuln_class": f.get("vuln_class"), "severity": f.get("severity", "")}
                      for f in hc_conf],
    }
    tmp = p + ".tmp"
    json.dump(doc, open(tmp, "w"), indent=2)
    os.replace(tmp, p)


def record_run(engagement, tech_stack, tested, confirmed):
    """End-of-run capture: negatives for tested-but-unconfirmed classes + per-host rollup."""
    root = _paths()
    sig = _stack_sig(tech_stack)
    tested_hc = {_parse_key(k) for k in tested}
    confirmed_hc = {(_host(f.get("url", "")), f.get("vuln_class", "")) for f in confirmed}
    neg = os.path.join(root, "negatives.jsonl")
    for host, cls in tested_hc:
        if cls and (host, cls) not in confirmed_hc:
            _append(neg, {"schema_version": SCHEMA_VERSION, "ts": _now(),
                          "host": host, "stack_sig": sig, "vuln_class": cls})
    for host in {h for h, _ in tested_hc} | {h for h, _ in confirmed_hc}:
        if host:
            _write_rollup(host, tech_stack, tested, confirmed)


def _selftest():
    import tempfile, shutil
    d = tempfile.mkdtemp()
    os.environ["BUGHUNTER_MEMORY_DIR"] = d
    try:
        f = {"url": "http://a.com/x", "param": "id", "vuln_class": "idor", "severity": "high"}
        assert record_finding("e1", "a.com", ["nextjs"], f, {"reason": "pii", "severity": "high"}) is True
        assert record_finding("e1", "a.com", ["nextjs"], f, {"reason": "pii"}) is False   # dedup
        record_run("e1", ["nextjs"], ["http://a.com/y|q|xss", "http://a.com/x|id|idor"],
                   [{"url": "http://a.com/x", "vuln_class": "idor"}])
        negs = _read(os.path.join(d, "negatives.jsonl"))
        assert any(n["vuln_class"] == "xss" for n in negs)          # xss tested, not confirmed -> negative
        assert not any(n["vuln_class"] == "idor" for n in negs)     # idor confirmed -> no negative
        assert json.load(open(os.path.join(d, "targets", "a.com.json")))["sessions"] == 1
        print("memory.py self-test: PASS")
    finally:
        shutil.rmtree(d)
        os.environ.pop("BUGHUNTER_MEMORY_DIR", None)


if __name__ == "__main__":
    _selftest()
```

- [ ] **步骤 2：运行自检，预期 PASS**

运行：`python3 engine/memory.py`
预期：`memory.py self-test: PASS`。（如果报错，说明模块有问题 — 提交前先修复。）

- [ ] **步骤 3：提交**

```bash
git add engine/memory.py
git commit -m "feat(engine): add autopilot ledger store + capture (record_finding/record_run)"
```

---

### 任务 2：`skip_decision`、`rollup` 与 `--gc` CLI

**文件：**

- 修改：`engine/memory.py`

**接口：**

- 使用：任务 1 的全部内容。
- 产出：`skip_decision(host:str, tech_stack:list[str], item:dict) -> {"skip":bool,"reason":str,"carry":dict|None}`；`rollup(host:str) -> dict|None`；`gc(action:str, max_mb:int, keep:int, root:str|None) -> list[dict]`；一个 `__main__`，在存在参数时运行 `--gc`，否则运行自检。

- [ ] **步骤 1：添加 skip_decision + rollup + gc 并扩展自检**

在 `engine/memory.py` 中将这些函数插入 **`_selftest()` 之前**：

```python
def skip_decision(host, tech_stack, item):
    """Should the hunt loop skip this worklist item? Off-path returns skip=False."""
    root = _paths()
    url, param, cls = item.get("url", ""), item.get("param", ""), item.get("vuln_class", "")
    # 1) known-confirmed -> carry the finding forward, no agent
    for e in _read(os.path.join(root, "findings.jsonl")):
        if (e.get("host"), e.get("url"), e.get("param"), e.get("vuln_class")) == (host, url, param, cls):
            carry = {"url": url, "param": param, "vuln_class": cls,
                     "severity": e.get("severity", ""), "evidence": e.get("verdict_reason", ""),
                     "verdict_reason": e.get("verdict_reason", ""),
                     "verdict": {"real": True, "severity": e.get("severity", ""),
                                 "reason": e.get("verdict_reason", ""), "from_memory": True}}
            return {"skip": True, "reason": "known-confirmed", "carry": carry}
    # 2) dead-class: >= threshold negatives for (stack_sig, cls) AND zero confirmations for it
    sig = _stack_sig(tech_stack)
    negs = sum(1 for e in _read(os.path.join(root, "negatives.jsonl"))
               if e.get("stack_sig") == sig and e.get("vuln_class") == cls)
    if negs >= DEAD_CLASS_THRESHOLD:
        confirmed_here = any(_stack_sig(e.get("tech_stack", [])) == sig and e.get("vuln_class") == cls
                             for e in _read(os.path.join(root, "findings.jsonl")))
        if not confirmed_here:
            return {"skip": True, "reason": f"dead-class ({negs} negatives, 0 confirmed)", "carry": None}
    return {"skip": False, "reason": "", "carry": None}


def rollup(host):
    p = os.path.join(_root(), "targets", f"{host}.json")
    return json.load(open(p)) if os.path.exists(p) else None


def gc(action="report", max_mb=10, keep=KEEP, root=None):
    """report | rotate | purge-backups over every *.jsonl in the ledger dir."""
    base = root or _root()
    rows = []
    for dirpath, _dirs, names in os.walk(base):
        for n in sorted(names):
            if not n.endswith(".jsonl"):
                continue
            live = os.path.join(dirpath, n)
            backups = [f"{live}.{i}" for i in range(1, keep + 1) if os.path.exists(f"{live}.{i}")]
            live_sz = os.path.getsize(live) if os.path.exists(live) else 0
            total = live_sz + sum(os.path.getsize(b) for b in backups)
            if action == "rotate" and live_sz >= max_mb * 1024 * 1024:
                _rotate_if_needed(live)
            if action == "purge-backups":
                for b in backups:
                    os.remove(b)
            rows.append({"file": live, "live_bytes": live_sz, "total_bytes": total,
                         "backups": len(backups)})
    return rows
```

然后将底部的 `__main__` 代码块 **替换** 为：

```python
if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="autopilot ledger")
    ap.add_argument("--gc", action="store_true", help="run garbage-collection instead of the self-test")
    ap.add_argument("--rotate", action="store_true", help="with --gc: rotate files over the cap")
    ap.add_argument("--purge-backups", action="store_true", help="with --gc: delete all .1/.2/.3 backups")
    ap.add_argument("--dir", default=None, help="ledger dir (default ~/.claude/bughunter/memory)")
    ap.add_argument("--max-mb", type=int, default=10)
    a = ap.parse_args()
    if a.gc:
        act = "purge-backups" if a.purge_backups else ("rotate" if a.rotate else "report")
        for r in gc(act, a.max_mb, KEEP, a.dir):
            print(f"  {r['file']}: live={r['live_bytes']}B total={r['total_bytes']}B backups={r['backups']}")
    else:
        _selftest()
```

并 **扩展** `_selftest()` — 在其最后的 `print(...)` 之前添加：

```python
        # skip_decision: known-confirmed carries the finding
        d = skip_decision("a.com", ["nextjs"], {"url": "http://a.com/x", "param": "id", "vuln_class": "idor"})
        assert d["skip"] and d["reason"] == "known-confirmed" and d["carry"]["verdict"]["real"] is True
        # unseen class is never skipped
        assert skip_decision("a.com", ["nextjs"], {"url": "http://a.com/x", "param": "id", "vuln_class": "rce"})["skip"] is False
        # dead-class only after >= threshold negatives with zero confirmations
        for _ in range(DEAD_CLASS_THRESHOLD):
            record_run("e", ["django"], ["http://b.com/z|q|csrf"], [])
        assert skip_decision("b.com", ["django"], {"url": "http://b.com/z", "param": "q", "vuln_class": "csrf"})["skip"] is True
        # a confirmation on that (stack,class) revives it (not dead)
        record_finding("e", "b.com", ["django"], {"url": "http://b.com/z", "param": "q", "vuln_class": "csrf", "severity": "low"}, {"reason": "x"})
        assert skip_decision("b.com", ["django"], {"url": "http://b.com/z", "param": "q", "vuln_class": "csrf"})["reason"] == "known-confirmed"
```

- [ ] **步骤 2：运行自检，预期 PASS**

运行：`python3 engine/memory.py`
预期：`memory.py self-test: PASS`

- [ ] **步骤 3：对 gc CLI 做冒烟测试**

运行：`python3 engine/memory.py --gc`
预期：对账本目录下每个 `*.jsonl` 打印一行（如果为空则不输出）。退出码为 0。

- [ ] **步骤 4：提交**

```bash
git add engine/memory.py
git commit -m "feat(engine): ledger skip_decision (known-confirmed/dead-class) + rollup + gc CLI"
```

---

### 任务 3：将捕获逻辑接入 `engine.py`

**文件：**

- 修改：`engine/engine.py`（导入；`_tech()` 辅助函数；在 `confirm()` 后捕获；在 `report()` 中捕获）

**接口：**

- 使用：任务 1-2 中的 `memory.record_finding`、`memory.record_run`、`memory._host`。
- 产出：`Engine._tech() -> list[str]`（来自 state targets 的去重排序技术栈并集）。

- [ ] **步骤 1：导入 memory 并添加技术栈辅助函数**

在 `engine/engine.py` 中第 27 行（`import agent as A  # noqa: E402`）之后添加：

```python
import memory                     # noqa: E402  (autopilot ledger; import-isolated)
```

将该方法加入 `Engine` 类（放在 `def hunt(self):` 正上方）：

```python
    def _tech(self):
        """Sorted union of tech fingerprints across recon targets (the stack signature source)."""
        return sorted({t for tg in self.eng.state.get("targets", []) for t in tg.get("tech", [])})
```

- [ ] **步骤 2：捕获每个已确认的发现项（验证阶段）**

在 `validate()` 中，确认调用为：

```python
                self.eng.confirm(c, v)
```

紧接该行 **之后** 添加：

```python
                memory.record_finding(self.scope.name, memory._host(c["url"]), self._tech(), c, v)
```

- [ ] **步骤 3：在报告时捕获本次运行**

在 `report()` 中，以下行之后：

```python
        self.eng.log(f"report: wrote {len(c)} confirmed finding(s) -> {path}")
```

并且在 `return path` 之前，添加：

```python
        memory.record_run(self.scope.name, self._tech(), self.eng.state["tested"], self.eng.state["confirmed"])
```

- [ ] **步骤 4：通过 mock 引擎检查回归与捕获**

运行：

```bash
python3 engine/state.py
BUGHUNTER_MEMORY_DIR=/tmp/led1 python3 engine/engine.py --scope engine/engagement.example.json --base /tmp/eng1 --mock --hunt
```

预期：`state.py self-test: PASS`；mock 运行完成；`/tmp/led1/findings.jsonl` 存在且至少包含 1 行，`/tmp/led1/targets/` 下有一个 `<host>.json`。

验证：`cat /tmp/led1/findings.jsonl` 显示一条已确认发现项；`ls /tmp/led1/targets`。

- [ ] **步骤 5：提交**

```bash
git add engine/engine.py
git commit -m "feat(engine): capture confirmed findings + run rollup into the ledger"
```

---

### 任务 4：hunt 循环中的跳过过滤器与 `--use-memory` 标志

**文件：**

- 修改：`engine/engine.py`（`Engine.__init__` 签名；hunt 循环；argparse；`Engine(...)` 构造）

**接口：**

- 使用：任务 3 中的 `memory.skip_decision`、`Engine._tech`。
- 产出：`Engine(..., use_memory=False)` 构造参数；`--use-memory` CLI 标志。

- [ ] **步骤 1：在构造函数中添加 `use_memory`**

将 `Engine.__init__` 签名从：

```python
    def __init__(self, scope_path, base, model, max_hunts, max_turns, timeout, mock=False,
                 allow_intrusive=False, parallel=3, expand=False):
```

改为（在末尾添加 `use_memory=False`）：

```python
    def __init__(self, scope_path, base, model, max_hunts, max_turns, timeout, mock=False,
                 allow_intrusive=False, parallel=3, expand=False, use_memory=False):
```

并在行 `self.parallel = max(1, parallel)` 之后添加：

```python
        self.use_memory = use_memory
```

- [ ] **步骤 2：在 hunt 工作列表循环中插入带开关的跳过过滤器**

`hunt()` 中当前的循环为：

```python
        for it in wl:
            if not self.scope.in_scope_host(it["url"]):     # belt-and-suspenders scope gate
                self.eng.log(f"hunt: REFUSING out-of-scope {it['url']} ({self.scope.reject_reason(it['url'])})")
                self.eng.mark_tested(it)
            else:
                todo.append(it)
```

将其替换为（新增一个 `elif` 分支；范围闸门不变，默认路径不变）：

```python
        tech = self._tech()
        for it in wl:
            if not self.scope.in_scope_host(it["url"]):     # belt-and-suspenders scope gate
                self.eng.log(f"hunt: REFUSING out-of-scope {it['url']} ({self.scope.reject_reason(it['url'])})")
                self.eng.mark_tested(it)
                continue
            if self.use_memory:
                d = memory.skip_decision(memory._host(it["url"]), tech, it)
                if d["skip"]:
                    self.eng.log(f"hunt: skipped via ledger ({d['reason']}): "
                                 f"{it.get('vuln_class')}@{it['url']}")
                    if d["carry"]:
                        self.eng.confirm(d["carry"], d["carry"]["verdict"])
                    self.eng.mark_tested(it)
                    continue
            todo.append(it)
```

- [ ] **步骤 3：添加 `--use-memory` CLI 标志**

在 `main()` 中，`--expand` 参数块之后添加：

```python
    ap.add_argument("--use-memory", action="store_true",
                    help="OPT-IN: skip provably-wasteful agent calls (known-confirmed / dead-class) "
                         "using the autopilot ledger. Default OFF = full coverage.")
```

- [ ] **步骤 4：将其传入 Engine 构造函数**

将：

```python
    eng = Engine(a.scope, a.base, a.model, a.max_hunts, a.max_turns, a.timeout, a.mock,
                 a.allow_intrusive, a.parallel, a.expand)
```

改为：

```python
    eng = Engine(a.scope, a.base, a.model, a.max_hunts, a.max_turns, a.timeout, a.mock,
                 a.allow_intrusive, a.parallel, a.expand, a.use_memory)
```

- [ ] **步骤 5：在第二次 mock 运行中验证跳过行为**

运行：

```bash
# Run 1: populate the ledger (no memory used)
BUGHUNTER_MEMORY_DIR=/tmp/led2 python3 engine/engine.py --scope engine/engagement.example.json --base /tmp/eng2 --mock --hunt
# Run 2: same target WITH memory -> known-confirmed items are skipped + logged
BUGHUNTER_MEMORY_DIR=/tmp/led2 python3 engine/engine.py --scope engine/engagement.example.json --base /tmp/eng2b --mock --hunt --use-memory 2>&1 | grep "skipped via ledger"
```

预期：第 2 次运行至少打印一行 `hunt: skipped via ledger (known-confirmed): ...`。

运行覆盖安全性检查（默认 = 不跳过）：

```bash
BUGHUNTER_MEMORY_DIR=/tmp/led2 python3 engine/engine.py --scope engine/engagement.example.json --base /tmp/eng2c --mock --hunt 2>&1 | grep -c "skipped via ledger" || true
```

预期：`0`（不带 `--use-memory` = 完整覆盖，无跳过）。

- [ ] **步骤 6：提交**

```bash
git add engine/engine.py
git commit -m "feat(engine): gated ledger skip filter in hunt loop + --use-memory flag"
```

---

### 任务 5：重写 memory 命令文档

**文件：**

- 修改：`commands/memory-gc.md`、`commands/pickup.md`、`commands/remember.md`、`commands/autopilot.md`

**接口：** 无（文档）。目标：不再残留对 `tools.memory_gc`、`PatternDB`、`AuditLog`、`.claude/settings.json`、`patterns.jsonl`、`journal.jsonl` 的悬空引用。

- [ ] **步骤 1：重写 `commands/memory-gc.md`**

用以下内容替换整个文件：

```markdown
---
name: memory-gc
description: Inspect or rotate the autopilot ledger JSONL files (findings.jsonl, negatives.jsonl). Caps file size and keeps N rotated backups so memory does not grow unbounded.
---

# /memory-gc

Garbage-collect the autopilot ledger (`~/.claude/bughunter/memory/`). Reports current sizes, rotates oversized files past a configurable cap, or purges old backups.

## Usage

```
/memory-gc                       # report only
/memory-gc --rotate              # rotate files above 10 MB (default cap)
/memory-gc --rotate --max-mb 5   # custom cap
/memory-gc --purge-backups       # delete all .1/.2/.3 backups
/memory-gc --dir <path>          # scan a non-default ledger dir
```

## Implementation

The agent shells out to, from the repo root:

```bash
python3 engine/memory.py --gc [--rotate] [--purge-backups] [--dir PATH] [--max-mb N]
```

## Defaults

- **Rotation cap:** 10 MB per file · **Backups kept:** 3 (`<file>.1` newest → `<file>.3` oldest)
- **Scope:** every `*.jsonl` under the ledger dir (`findings.jsonl`, `negatives.jsonl`)

Rotation also fires automatically on append inside the ledger writer, so files stay bounded without any session-end hook.
```

- [ ] **步骤 2：重写 `commands/pickup.md`**

用以下内容替换整个文件：

```markdown
---
name: pickup
description: Pick up a previous hunt on a target — shows hunt history and untested surface from the autopilot ledger. Usage: /pickup target.com
---

# /pickup

Pick up where you left off on a target.

> **Renamed from `/resume`** — `/resume` is a reserved Claude Code command.

## What This Does

1. Reads the target rollup from `~/.claude/bughunter/memory/targets/<host>.json`.
2. Shows hunt history (sessions, last seen, tech stack).
3. Lists confirmed findings and the endpoints already tested.

## Usage

```
/pickup target.com
```

## Implementation

The agent reads the rollup directly:

```bash
python3 -c "import sys; sys.path.insert(0,'engine'); import memory, json; print(json.dumps(memory.rollup('target.com'), indent=2))"
```

## If No Previous Hunt

```
No ledger data for target.com. Run /recon then /autopilot target.com first.
```
```

- [ ] **步骤 3：重写 `commands/remember.md`**

用以下内容替换整个文件：

```markdown
---
name: remember
description: Optional manual note on a target or the last confirmed finding. Capture is automatic during autopilot; this is for extra context. Usage: /remember
---

# /remember

> **Capture is automatic.** During an engine/autopilot run, every confirmed finding is
> written to the ledger (`~/.claude/bughunter/memory/findings.jsonl`) with no action from you.
> `/remember` is only for adding an **optional manual note** — a technique detail or
> follow-up idea — that the automatic capture would not include.

## Usage

```
/remember   # then describe the note; it is appended to the target's rollup
```

## What It Is Not

This is no longer the primary way findings enter memory — the engine captures those
deterministically. Use it sparingly for human context.
```

- [ ] **步骤 4：更新 `commands/autopilot.md` — memory 部分**

在 `commands/autopilot.md` 中，替换 `## Safety Guarantees` 下 `- **Every request** is logged to \`hunt-memory/audit.jsonl\``那一行 — 删除这条过时的单行。然后在`## After Autopilot` 之前立即添加一个新章节：

```markdown
## Ledger memory (token saving)

The autonomous loop can consult the **autopilot ledger** to skip provably-wasteful agent
calls — an item already **confirmed** on a prior run (carried forward, not re-tested) or a
vuln_class with strong **negative** history on this tech stack (`dead-class`).

- **`--paranoid` (default) / `--normal`:** memory is **off** — full coverage, no skips.
- **`--quick` / `--yolo`:** the command passes `--use-memory` to the engine — skips on.
- A vuln_class never hunted on this stack is **never** skipped, and every skip is logged
  (`hunt: skipped via ledger (...)`). Coverage is never silently reduced.
- Capture is automatic; the ledger fills itself as you run. Manage size with `/memory-gc`.
```

- [ ] **步骤 5：验证不存在悬空引用**

运行：

```bash
grep -rniE "tools\.memory_gc|PatternDB|AuditLog|patterns\.jsonl|journal\.jsonl|\.claude/settings\.json" commands/ || echo "CLEAN"
```

预期：`CLEAN`。

- [ ] **步骤 6：提交**

```bash
git add commands/memory-gc.md commands/pickup.md commands/remember.md commands/autopilot.md
git commit -m "docs(commands): rewrite memory commands to the autopilot ledger"
```

---

### 任务 6：更新致谢与文档指引，最终验证

**文件：**

- 修改：`docs/credits.md`

**接口：** 无。

- [ ] **步骤 1：精简 `docs/credits.md` 中关于 vendored 命令的表述**

`docs/credits.md` 目前将 `/remember`、`/memory-gc`、`/pickup` 列在 "Vendored slash commands | shuvonsec/claude-bug-bounty (MIT)" 之下。这三者现在描述的是**原创**账本后端，而非 vendored 接口。编辑致谢内容，使它们不再被列为 vendored：将 `/remember`、`/memory-gc`、`/pickup` 移出 vendored 列表，并在作者原创工作下添加一行，例如：

```markdown
- Autopilot ledger (`engine/memory.py`) + the `/remember`, `/memory-gc`, `/pickup` commands —
  original design and implementation (cross-engagement capture + skip-decision for the engine
  hunt loop). Not derived from any external memory implementation.
```

保留其余确实为 vendored 的条目不变。

- [ ] **步骤 2：完整验证**

逐项运行并确认：

```bash
python3 engine/memory.py                       # -> memory.py self-test: PASS
python3 engine/state.py                         # -> state.py self-test: PASS (regression)
python3 engine/memory.py --gc                   # -> exits 0
grep -rniE "tools\.memory_gc|PatternDB|AuditLog|patterns\.jsonl|journal\.jsonl" commands/ || echo CLEAN   # -> CLEAN
```

然后执行任务 4 步骤 5 的两次运行跳过验证（带 `--use-memory` 时出现 known-confirmed 跳过，不带时则不出现）。

- [ ] **步骤 3：提交**

```bash
git add docs/credits.md
git commit -m "docs(credits): ledger is original work, not vendored"
```

---

## 自审说明

- **规格覆盖：** 捕获（任务 3）✔；负例 + 汇总（任务 1,3）✔；known-confirmed + dead-class 跳过过滤器（任务 2,4）✔；覆盖闸门 `--use-memory` 默认关闭（任务 4）✔；跳过记录日志（任务 4）✔；命令重写（任务 5）✔；gc CLI（任务 2）✔；`state.py` 未改动 / 无 pyproject 变更 ✔；致谢（任务 6）✔。
- **类型一致性：** `record_finding`/`record_run`/`skip_decision`/`rollup`/`gc` 的签名在各任务间保持一致；`skip_decision` 返回字典结构（`skip`/`reason`/`carry`）一致；`carry["verdict"]` 结构与 `Engagement.confirm(finding, verdict)` 匹配。
- **覆盖安全性：** `--use-memory` 默认关闭（裸运行 = 完整覆盖）；未见过的类别永不跳过（自检中有断言）；每次跳过都会记录日志。
