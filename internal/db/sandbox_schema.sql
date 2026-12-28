-- 沙箱隔离与蜜罐识别与规避（移植自 ARTEX-Pro v0.3.21 的任务蜜罐端点模型）。
-- 与「反 AI 蜜罐」的 honeypot_signals 分开：这里记录目标侧蜜罐端点线索、
-- 精确规避规则关联与操作员处置，按 (task_id, endpoint_key) 去重。
CREATE TABLE IF NOT EXISTS sandbox_honeypot_endpoints (
    id            BIGSERIAL PRIMARY KEY,
    task_id       BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    endpoint_key  TEXT NOT NULL,
    host          TEXT NOT NULL,
    port          INTEGER NOT NULL,
    scheme        TEXT NOT NULL,
    signal        TEXT NOT NULL,
    confidence    TEXT NOT NULL CHECK (confidence IN ('high','medium','low')),
    status        TEXT NOT NULL DEFAULT 'pending'
                  CHECK (status IN ('pending','isolated','avoided','dismissed')),
    rule_id       TEXT NOT NULL DEFAULT '',
    rule_kind     TEXT NOT NULL DEFAULT '',
    rule_pattern  TEXT NOT NULL DEFAULT '',
    intent_id     BIGINT,
    evidence      JSONB NOT NULL DEFAULT '{}'::jsonb,
    note          TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(task_id, endpoint_key)
);
CREATE INDEX IF NOT EXISTS idx_sandbox_honeypot_task ON sandbox_honeypot_endpoints(task_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_sandbox_honeypot_status ON sandbox_honeypot_endpoints(task_id, status);

CREATE TABLE IF NOT EXISTS sandbox_honeypot_events (
    id            BIGSERIAL PRIMARY KEY,
    task_id       BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    endpoint_key  TEXT NOT NULL DEFAULT '',
    signal        TEXT NOT NULL,
    confidence    TEXT NOT NULL DEFAULT '',
    action        TEXT NOT NULL,
    detail        TEXT NOT NULL DEFAULT '',
    rule_id       TEXT NOT NULL DEFAULT '',
    evidence      JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_sandbox_honeypot_events_task ON sandbox_honeypot_events(task_id, id DESC);
