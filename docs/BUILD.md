# EVAL 当前施工交接

**正式建设基线 `EVAL-IC-1.0-rc.1`（已签收）。** 公开基线提交 `f61bd22ba8d3dc0817979c0a37ce5c99e0eef56c`。第一批 EV-01—03 已由用户签收，签收对象为 `d54ad86cc5da01aeff046ac6a25c0a299163773c`。当前施工为第二批 EV-04—05（专业评测基础），分支 `ev-04-05`，本批由 Codex 执行、Claude Code 独立审查，批次签收由用户办理。完整契约、授权、原件定位、资产证据和审查回执保存在受控存储，由本交接按候选身份定位，不进入公开 Git。

| 任务 | 当前状态 |
| --- | --- |
| EV-01 入口与责任 | EVAL 侧入口（README、AGENTS、PLAN、BUILD）已按签收基线更新。原仓正式分支与现用检出已同步，E-1 复核依据见同一受控检查点 |
| EV-02 最小资产 | 首套真实资产为一条已绑定的历史失败链，原件按字节回读，限定用途为源端/交付差异的核验与回归；案例识别、结论与原件定位只在受控存储。完整作品链和首期三组比较的任务材料仍为 SOURCE_ONLY 或待绑定 |
| EV-03 只读检查 | `tools/eval_check.py` 两 phase 及 `tests/` 风险反例已实现并完成独立复验。机器 PASS 只覆盖下文列明的可解析范围 |
| EV-04—05 专业评测基础 | 已授权启动。交付匿名呈现、最小校准、三组协议草案和真实证据闭环，按 E-1—7 独立复核 |
| EV-06—08 | 尚未启动。正式比较仍需满足各自依赖和资源授权 |

## 原仓消费者与跨仓义务

原仓获准责任方已按已签收契约同步实际消费者。共仓中的旧版 EVAL 实施方案及未合并修订按其固定历史身份保留。实际切换覆盖：

- AGENTS／CLAUDE、BUILD、PRD 与合集入口：以 EVAL 独立入口承接正式评测，区分 A/B 施工、EVAL 研究与实际采用。
- A、B 实施方案与交付审查规范：保留工程与专业义务、证据接口和历史，迁出正式研究的执行入口。
- 项目验收、构建与审查入口、CLI、扫描与组包：复用原职责，以实际加载和组包反例验证业务专家不获得评测材料。
- 共仓旧契约修订：消费者切换并经迁移验证后，由有权限责任方记录替代关系并收尾，不作为第二份生效契约。

首批 E-1 的核验范围包括新入口实达、上游实际消费者引用、固定历史对象恢复和正常业务组包隔离。独立回执和证据随本批同一受控检查点保存。

## 检查器操作

从 EVAL 仓根运行，研究目录与跨仓来源由有权调用者显式提供，只读、无网络、不构造生产 Store：

```bash
python3 tools/eval_check.py --study-dir <研究目录> --phase protocol --source <ID>=<授权根> ...
python3 tools/eval_check.py --study-dir <研究目录> --phase evidence --source <ID>=<授权根> ...
python3 -m unittest discover -s tests -v
```

研究目录固定含 `protocol.json` 与 `runs.json`。退出码 `0` 机器 PASS，`1` FAIL，`2` NOT_VERIFIED；人工事项始终在 `human_required` 列出，不随 PASS 消失。首版格式在契约 §16.1 基础上固定以下最小字段：

- 协议可声明 `timing`（默认 `prospective`，或 `retrospective`）。回溯协议不能事后拼成比较。冻结须有含当前协议字节的 Git 提交；提交时间为自报，事前性列人工核验。
- `source_scope` 冻结来源工作区，可用 `roles` 冻结合法工作范围。范围内全部实际 attempt 须由执行或合法复用登记。
- 执行以 `store_ref`（e73 `records.json`）与 `runs` 绑定实际运行；launch、outcome、目标端装载与 usage 从该来源推出，`source_refs` 标签不能单独证明这些种类。
- 交付原件须是所登记 run/attempt 的实际产出（`in_run_images` 或其输出 artifact）；同 Store 的其他对象不能代签。
- 同一执行或复用不能覆盖环境、候选、模型或材料字节相互冲突的臂。
- 复用须指向授权来源中原研究的 `runs.json`；检查器回读其协议、冻结提交、原始运行与臂绑定，逐臂核对原/新的环境、候选、模型、材料与工作终点，并要求本研究冻结早于原执行启动（运行前已纳入）。复用不计独立重复或本研究增量费用，原运行用量另列一次，不可得时保持未知。
- Git 提交时间精度为秒，冻结与首个启动同秒时先后不能判定，记缺证。

**机器可解析范围：** 研究 JSON；完整提交加字面路径的 Git 对象；e73 Store `records.json` schema 1（runs、jobs、native_launches、threads、inputs、objects、in_run_images、artifacts）及 L2 原生启动记录与运行摘要（system_commit、requested_model、input_sha256、usage、usage_requests、image_generation_calls）。

**本版不解析，按缺证或人工处理：** 原生会话原件（如 Codex rollout JSONL 的逐请求 token 记录）、构建与介入日志、计费金额、呈现页的完整性与观看效果、其他 source_scope 类型。旧版运行摘要无逐请求记录时，用量照录并列人工核对口径；缺失用量保持未知，不计零。

## 下一入口

执行方按 [AGENTS](../AGENTS.md) 加载协议，从受控交接取得本批授权、原件及评价入口。审查方复核 E-1—7 的候选身份、真实证据与适用反例，按同一检查点汇总阶段验收后交用户签收。
