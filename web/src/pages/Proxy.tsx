import { useCallback, useEffect, useRef, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Col,
  Descriptions,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Row,
  Select,
  Space,
  Switch,
  Tabs,
  Tag,
  Tooltip,
  Typography,
  message,
} from 'antd'
import {
  CaretRightOutlined,
  CopyOutlined,
  DeleteOutlined,
  PlusOutlined,
  ReloadOutlined,
  SaveOutlined,
  StopOutlined,
} from '@ant-design/icons'
import { api, fmtBytes, fmtInt, fmtTs } from '../api'
import type { User } from '../types'

const { Title, Text, Paragraph } = Typography

function uptime(sec?: number | null) {
  if (sec === undefined || sec === null || sec < 0) return '-'
  const h = Math.floor(sec / 3600)
  const m = Math.floor((sec % 3600) / 60)
  const s = Math.floor(sec % 60)
  return h ? `${h}h ${m}m` : m ? `${m}m ${s}s` : `${s}s`
}

const GUIDE_REVERSE = `# 拓扑：客户端 -> 采集器（多端口） -> 多个真实后端
# 一个采集器进程可以监听多个端口，每个端口映射一个上游。
# 客户端 URL 不变的前提：WAF 占用原业务端口，真实后端挪到其他端口。

# 1) 启动采集器（控制台「启动」或命令行；下面的路径相对项目根目录）
cd <项目根>\proxy
call build.bat run --release -- ^
  --route name=site-a,listen=0.0.0.0:80,upstream=127.0.0.1:8080,tls=0 ^
  --route name=site-b,listen=0.0.0.0:8081,upstream=127.0.0.1:8082,tls=0 ^
  --block-mode dry_run ^
  --out ..\\traindata\\proxy ^
  --stats-out ..\\traindata\\proxy\\collector-metrics.json

# 2) 验证：请求应返回后端的响应，同时 raw-*.jsonl 多一条记录
curl -i "http://127.0.0.1:80/?x=1"

# 3) 看指标：written 增长、dropped 为 0
curl -s "http://127.0.0.1:8091/api/proxy/status"

# 4) 真实拦截：把 --block-mode 改成 enforce（控制台需 admin 二次确认）。
#    命中 block 的请求返回 403；上游可能已收到请求头，但收不到 body。

# 5) nginx 前置（可选）：客户端 -> nginx:80 -> 采集器:6188 -> 后端:8080
#    nginx 只做转发，不终止 TLS 时只能采 HTTP；HTTPS 需要 nginx 终止 TLS 后转 HTTP。
server {
    listen 80;
    location / {
        proxy_pass http://127.0.0.1:6188;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}`

const GUIDE_STEPS = `1. 在「采集代理」页维护路由表（名称 / 监听 / 上游 / TLS）；保存配置。
2. 点「启动」。状态变为运行中，指标 written 开始增长。
3. 用 curl 或浏览器访问任一监听端口，确认返回对应后端内容。
4. 到「事件」页看新事件；到「降级状态」页看 off/dry-run/enforce 模式。
5. 改配置后页面会提示「需重启生效」；点「重启」。
6. 判定模式：off 纯采集；dry_run 只记录；enforce 命中返回 403（admin 二次确认）。
7. 停止：点「停止」。外部/未托管进程需要「强停」并二次确认。`

const GUIDE_TROUBLE = `端口被占用：改监听端口，或停掉占用端口的进程；启动接口会返回 409。
监听 80/443 需要管理员权限：控制台/采集器要以管理员身份运行。
502/连接失败：上游写错或后端没起；启动前会做 TCP 预检，不可达直接拒绝启动
  （确实要强起可以选「强制启动」，但所有请求都会 502）。
监听/上游填反：监听 = 客户端访问 WAF 的入口端口；上游 = 真实站点地址（如 127.0.0.1:8080）。
有请求但事件页没有：确认 out_dir 固定为 traindata/proxy，且控制台 ingest 在跑；
  再看 /api/proxy/status 的 metrics.written 是否增长。
命中条件但不拦：确认 block_mode=enforce，且采集器已重启（状态页会提示）。
HTTPS 拿不到 body：监听侧不做 TLS 终止/CONNECT；在 nginx/Caddy 终止 TLS 后转 HTTP 给采集器。
指标 stale：进程可能卡住或已退出；看日志尾部，必要时重启。
找不到采集器：先 cd <项目根>\proxy && build.bat build --release。`

export default function Proxy({ user }: { user: User }) {
  const isAdmin = user.role === 'admin'
  const [st, setSt] = useState<any>(null)
  const [cfgView, setCfgView] = useState<any>(null)
  const [err, setErr] = useState('')
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState('')
  const [log, setLog] = useState('')
  const [logPath, setLogPath] = useState('')
  const [form] = Form.useForm()
  const formLoaded = useRef(false)

  const loadStatus = useCallback(async () => {
    try {
      setSt(await api<any>('/api/proxy/status'))
      setErr('')
    } catch (e: any) {
      setErr(e?.message || '加载失败')
    }
  }, [])

  const loadConfig = useCallback(async () => {
    try {
      const r = await api<any>('/api/proxy/config')
      setCfgView(r)
      if (!formLoaded.current) {
        form.setFieldsValue(r.config)
        formLoaded.current = true
      }
      setErr('')
    } catch (e: any) {
      setErr(e?.message || '加载配置失败')
    }
  }, [form])

  const loadAll = useCallback(async () => {
    setLoading(true)
    await Promise.all([loadStatus(), loadConfig()])
    setLoading(false)
  }, [loadStatus, loadConfig])

  useEffect(() => {
    loadAll()
  }, [loadAll])

  useEffect(() => {
    const t = setInterval(loadStatus, 5000)
    return () => clearInterval(t)
  }, [loadStatus])

  const loadLog = useCallback(async () => {
    try {
      const r = await api<any>('/api/proxy/log?tail=200')
      setLog(r.log || '')
      setLogPath(r.path || '')
    } catch (e: any) {
      setLog(`读取日志失败：${e?.message || e}`)
    }
  }, [])

  useEffect(() => {
    loadLog()
    if (!st?.running) return
    const t = setInterval(loadLog, 2000)
    return () => clearInterval(t)
  }, [st?.running, loadLog])

  const save = async () => {
    setBusy('save')
    try {
      const values = await form.validateFields()
      // 只提交表单里真正编辑的字段；旧单路由字段由后端从 routes[0] 派生，
      // 同时提交会和 routes 冲突（后端会拒绝）。
      for (const k of ['listen', 'upstream', 'upstream_tls', 'score']) delete values[k]
      if (values.block_mode === 'enforce') {
        const ok = await new Promise<boolean>((resolve) => {
          Modal.confirm({
            title: '确认开启真实拦截（enforce）？',
            content:
              '命中阻断条件的请求会立即返回 403，可能误拦正常业务。' +
              '建议先用 dry_run 观察一段时间，确认误报可接受后再切换。',
            okText: '开启 enforce',
            okType: 'danger',
            cancelText: '取消',
            onOk: () => resolve(true),
            onCancel: () => resolve(false),
          })
        })
        if (!ok) return
      }
      const r = await api<any>('/api/proxy/config', { method: 'PUT', body: values })
      setCfgView(r)
      message.success(r.restart_required
        ? `已保存；${r.restart_keys.join('、')} 需重启生效`
        : '已保存')
      await loadStatus()
    } catch (e: any) {
      if (e?.errorFields) return
      message.error(e?.message || '保存失败')
    } finally {
      setBusy('')
    }
  }

  const act = async (name: 'start' | 'stop' | 'restart', force = false) => {
    setBusy(name)
    try {
      await api<any>(`/api/proxy/${name}`, {
        method: 'POST',
        body: { force },
      })
      message.success(name === 'start' ? '已启动' : name === 'stop' ? '已停止' : '已重启')
      await Promise.all([loadStatus(), loadConfig()])
    } catch (e: any) {
      const msg = e?.message || '操作失败'
      // 上游填错/没起时后端会拒绝启动（409）。这里给出原因，并保留强制启动出口。
      if ((name === 'start' || name === 'restart') && msg.includes('上游不可达')) {
        Modal.error({
          title: '上游不可达，已拒绝启动',
          width: 620,
          content: (
            <div>
              <p style={{ whiteSpace: 'pre-wrap' }}>{msg}</p>
              <p className="muted" style={{ marginBottom: 0 }}>
                强制启动后采集器会照常转发，但所有请求都会返回 502 —— 通常应先把上游
                服务拉起来，或改正「上游」端口（监听 = 入口，上游 = 真实站点）。
              </p>
            </div>
          ),
          okText: '强制启动（会全量 502）',
          okType: 'danger',
          cancelText: '取消',
          onOk: () => act(name, true),
        })
      } else {
        message.error(msg)
      }
    } finally {
      setBusy('')
    }
  }

  const copy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text)
      message.success('已复制')
    } catch {
      message.warning('浏览器拒绝访问剪贴板，请手动复制')
    }
  }

  const m = st?.metrics || null
  const running = !!st?.running
  const restartKeys: string[] = st?.restart_keys || []

  return (
    <div>
      <div className="toolbar">
        <Title level={4} className="page-title">
          采集代理
        </Title>
        <Space>
          <Button icon={<ReloadOutlined />} onClick={loadAll} loading={loading}>
            刷新
          </Button>
        </Space>
      </div>

      {err ? <Alert type="error" message={err} showIcon style={{ marginBottom: 12 }} /> : null}
      {(st?.warnings || []).map((w: string, i: number) => (
        <Alert key={i} type="warning" message={w} showIcon style={{ marginBottom: 8 }} />
      ))}
      {restartKeys.length ? (
        <Alert
          type="info"
          showIcon
          style={{ marginBottom: 12 }}
          message={`配置已保存，但以下项需重启采集器才生效：${restartKeys.join('、')}`}
        />
      ) : null}

      <Row gutter={12}>
        <Col xs={24} lg={14}>
          <Card
            size="small"
            title="运行状态"
            extra={
              <Space>
                {isAdmin ? (
                  <Button
                    type="primary"
                    icon={<CaretRightOutlined />}
                    disabled={running}
                    loading={busy === 'start'}
                    onClick={() => act('start')}
                  >
                    启动
                  </Button>
                ) : null}
                {isAdmin ? (
                  <Popconfirm
                    title="停止采集器？"
                    description="停止后业务流量将不再经过采集代理。"
                    onConfirm={() => act('stop')}
                    disabled={!running}
                  >
                    <Button
                      danger
                      icon={<StopOutlined />}
                      disabled={!running}
                      loading={busy === 'stop'}
                    >
                      停止
                    </Button>
                  </Popconfirm>
                ) : null}
                {isAdmin ? (
                  <Button
                    disabled={!running}
                    loading={busy === 'restart'}
                    onClick={() => act('restart')}
                  >
                    重启
                  </Button>
                ) : null}
                {isAdmin && running && !st?.managed ? (
                  <Popconfirm
                    title="强制停止未托管进程？"
                    description="PID 可能已被其他进程复用，确认后再强停。"
                    onConfirm={() => act('stop', true)}
                  >
                    <Button danger loading={busy === 'stop'}>
                      强停
                    </Button>
                  </Popconfirm>
                ) : null}
              </Space>
            }
          >
            <Descriptions size="small" bordered column={2}>
              <Descriptions.Item label="进程">
                <Tag color={running ? 'green' : 'default'}>{running ? '运行中' : '未运行'}</Tag>
                {running ? (
                  <Tag color={st?.managed ? 'blue' : 'orange'}>
                    {st?.managed ? '控制台托管' : '未托管'}
                  </Tag>
                ) : null}
              </Descriptions.Item>
              <Descriptions.Item label="PID / 运行时长">
                <Text code>{st?.pid ?? '-'}</Text> / {uptime(st?.uptime_sec)}
              </Descriptions.Item>
              <Descriptions.Item label="路由" span={2}>
                {(st?.routes || []).length ? (
                  <Space direction="vertical" size={2}>
                    {(st.routes as any[]).map((r) => (
                      <span key={r.listen}>
                        <Text code>{r.name}</Text>：<Text code>{r.listen}</Text> →{' '}
                        <Text code>{r.upstream}</Text>
                        {r.upstream_tls ? <Tag style={{ marginLeft: 6 }}>TLS</Tag> : null}
                        <Tag style={{ marginLeft: 6 }} color={r.listening ? 'green' : 'default'}>
                          {r.listening ? '监听中' : '未监听'}
                        </Tag>
                        <Tooltip
                          title={
                            r.upstream_reachable
                              ? '上游 TCP 可连'
                              : `${r.upstream_error || '连接失败'}：经过这条路由的请求都会 502`
                          }
                        >
                          <Tag
                            style={{ marginLeft: 6 }}
                            color={r.upstream_reachable ? 'green' : 'red'}
                          >
                            {r.upstream_reachable ? '上游可达' : '上游不可达'}
                          </Tag>
                        </Tooltip>
                      </span>
                    ))}
                  </Space>
                ) : (
                  <span className="muted">未配置路由</span>
                )}
              </Descriptions.Item>
              <Descriptions.Item label="判定模式">
                <Tag
                  color={
                    st?.block_mode === 'enforce'
                      ? 'red'
                      : st?.block_mode === 'dry_run'
                        ? 'orange'
                        : 'blue'
                  }
                >
                  {st?.block_mode === 'enforce'
                    ? 'enforce（命中返回 403）'
                    : st?.block_mode === 'dry_run'
                      ? 'dry_run（只记录）'
                      : 'off（纯采集）'}
                </Tag>
              </Descriptions.Item>
              <Descriptions.Item label="实际拦截 / 判定 block">
                {fmtInt(st?.blocked_requests)} / {fmtInt(m?.actions_block)}
              </Descriptions.Item>
              <Descriptions.Item label="指标" span={2}>
                {m ? (
                  <span>
                    {!running ? <Text type="secondary">上次运行指标：</Text> : null}
                    written <b>{fmtInt(m.written)}</b>，dropped(queue) <b>{fmtInt(m.dropped_queue_full)}</b>，
                    dropped(io) <b>{fmtInt(m.dropped_io)}</b>；allow {fmtInt(m.actions_allow)} /
                    alert {fmtInt(m.actions_alert)} / block {fmtInt(m.actions_block)}；更新{' '}
                    {fmtTs(m.ts)}{' '}
                    <Tag color={!running ? 'default' : m.stale ? 'red' : 'green'}>
                      {!running ? '上次运行' : m.stale ? '已过期' : '新鲜'}
                    </Tag>
                  </span>
                ) : (
                  <span className="muted">未读到指标文件（--stats-out）</span>
                )}
              </Descriptions.Item>
              <Descriptions.Item label="输出目录" span={2}>
                <Text code>{st?.out_dir?.path || '-'}</Text>；{fmtInt(st?.out_dir?.files)} 个文件，
                {fmtBytes(st?.out_dir?.bytes)}
                {st?.out_dir?.latest ? (
                  <span className="muted">（最新 {st.out_dir.latest.name}）</span>
                ) : null}
              </Descriptions.Item>
              <Descriptions.Item label="采集器二进制" span={2}>
                <Text code>{st?.binary?.path || '-'}</Text>{' '}
                <Tag color={st?.binary?.exists ? 'green' : 'red'}>
                  {st?.binary?.exists ? '已找到' : '缺失'}
                </Tag>
              </Descriptions.Item>
            </Descriptions>
            <Paragraph className="muted" style={{ marginTop: 12, marginBottom: 0 }}>
              判定模式默认 <Text code>off</Text>（纯采集）；<Text code>dry_run</Text> 只记录；只有
              <Text code>enforce</Text> 会真正返回 403。启动/停止/改配置都会写审计。
            </Paragraph>
          </Card>

          <Card
            size="small"
            title="日志"
            style={{ marginTop: 12 }}
            extra={
              <Space>
                <Text className="muted">{logPath || '暂无日志'}</Text>
                <Button size="small" icon={<ReloadOutlined />} onClick={loadLog}>
                  刷新
                </Button>
              </Space>
            }
          >
            <pre className="log-pre">{log || '（暂无日志；通过控制台启动后这里会出现采集器 stderr）'}</pre>
          </Card>
        </Col>

        <Col xs={24} lg={10}>
          <Card size="small" title="配置">
            <Form form={form} layout="vertical" disabled={!isAdmin} size="small">
              <Form.Item
                name="block_mode"
                label="判定模式"
                extra="off=纯采集；dry_run=只记录；enforce=命中阻断条件返回 403（需二次确认）。"
              >
                <Select
                  options={[
                    { value: 'off', label: 'off（纯采集，不加载模型）' },
                    { value: 'dry_run', label: 'dry_run（只记录，不阻断）' },
                    { value: 'enforce', label: 'enforce（真实拦截，返回 403）' },
                  ]}
                />
              </Form.Item>

              <div style={{ marginBottom: 4 }}>路由（监听 → 上游）</div>
              <Form.List name="routes">
                {(fields, { add, remove }) => (
                  <>
                    {fields.map(({ key, name, ...restField }) => (
                      <Card
                        key={key}
                        size="small"
                        style={{ marginBottom: 8 }}
                        title={`路由 ${name + 1}`}
                        extra={
                          <Button
                            danger
                            size="small"
                            icon={<DeleteOutlined />}
                            disabled={fields.length <= 1}
                            onClick={() => remove(name)}
                          >
                            删除
                          </Button>
                        }
                      >
                        <Row gutter={8}>
                          <Col span={8}>
                            <Form.Item
                              {...restField}
                              name={[name, 'name']}
                              label="名称"
                              rules={[{ required: true }]}
                            >
                              <Input placeholder="site-a" />
                            </Form.Item>
                          </Col>
                          <Col span={8}>
                            <Form.Item
                              {...restField}
                              name={[name, 'listen']}
                              label="监听"
                              rules={[{ required: true }]}
                              extra="客户端访问 WAF 的入口端口"
                            >
                              <Input placeholder="0.0.0.0:80" />
                            </Form.Item>
                          </Col>
                          <Col span={8}>
                            <Form.Item
                              {...restField}
                              name={[name, 'upstream']}
                              label="上游"
                              rules={[{ required: true }]}
                              extra="真实站点（Web 应用）地址，不是 WAF 自己的端口"
                            >
                              <Input placeholder="127.0.0.1:8080" />
                            </Form.Item>
                          </Col>
                          <Col span={8}>
                            <Form.Item
                              {...restField}
                              name={[name, 'upstream_tls']}
                              label="上游 TLS"
                              valuePropName="checked"
                            >
                              <Switch />
                            </Form.Item>
                          </Col>
                        </Row>
                      </Card>
                    ))}
                    <Button
                      type="dashed"
                      block
                      icon={<PlusOutlined />}
                      onClick={() =>
                        add({
                          name: `route${fields.length + 1}`,
                          listen: '127.0.0.1:6188',
                          upstream: '127.0.0.1:80',
                          upstream_tls: false,
                        })
                      }
                      style={{ marginBottom: 12 }}
                    >
                      添加路由
                    </Button>
                  </>
                )}
              </Form.List>

              <Space size="large" wrap>
                <Form.Item name="no_body" label="隐私模式（不采 body）" valuePropName="checked">
                  <Switch />
                </Form.Item>
                <Form.Item
                  name="supervised_block"
                  label="模型命中可单独阻断"
                  valuePropName="checked"
                  extra="关掉后模型只告警，只有规则通道能返回 403（模型跨分布误报偏高时用）。"
                >
                  <Switch />
                </Form.Item>
                <Form.Item
                  name="cookie_harden"
                  label="响应 Cookie 硬化"
                  valuePropName="checked"
                  extra="给响应 Set-Cookie 幂等追加 HttpOnly; SameSite=Lax，阻止 DOM XSS 窃取会话（report10）。"
                >
                  <Switch />
                </Form.Item>
              </Space>
              <Form.Item
                name="csp_policy"
                label="响应 CSP 注入"
                extra="off=不注入；exfil=允许内联执行但封死出网 beacon（DOM XSS 无法外联，默认）；strict=连内联脚本一起禁（会打断依赖内联脚本的应用）。"
              >
                <Select
                  options={[
                    { value: 'off', label: 'off（不注入）' },
                    { value: 'exfil', label: 'exfil（默认：封出网，允许内联执行）' },
                    { value: 'strict', label: 'strict（禁内联脚本）' },
                  ]}
                />
              </Form.Item>
              <Row gutter={8}>
                <Col span={12}>
                  <Form.Item name="resp_body" label="响应体采样">
                    <Select
                      options={[
                        { value: 'alert', label: 'alert（只存告警/阻断）' },
                        { value: 'all', label: 'all（全存）' },
                        { value: 'off', label: 'off（不存）' },
                      ]}
                    />
                  </Form.Item>
                </Col>
                <Col span={12}>
                  <Form.Item name="file_size_mb" label="单文件轮转 (MB)">
                    <InputNumber min={1} max={4096} style={{ width: '100%' }} />
                  </Form.Item>
                </Col>
                <Col span={12}>
                  <Form.Item name="body_keep" label="body 落盘上限 (bytes)">
                    <InputNumber min={0} max={16 * 1024 * 1024} style={{ width: '100%' }} />
                  </Form.Item>
                </Col>
                <Col span={12}>
                  <Form.Item name="body_limit" label="body 缓冲上限 (bytes)">
                    <InputNumber min={1} max={64 * 1024 * 1024} style={{ width: '100%' }} />
                  </Form.Item>
                </Col>
                <Col span={12}>
                  <Form.Item name="headers_keep" label="头落盘上限 (bytes)">
                    <InputNumber min={1} max={8192} style={{ width: '100%' }} />
                  </Form.Item>
                </Col>
                <Col span={12}>
                  <Form.Item name="resp_body_keep" label="响应体上限 (bytes)">
                    <InputNumber min={1} max={65536} style={{ width: '100%' }} />
                  </Form.Item>
                </Col>
                <Col span={12}>
                  <Form.Item name="channel" label="写队列容量">
                    <InputNumber min={1} max={1000000} style={{ width: '100%' }} />
                  </Form.Item>
                </Col>
                <Col span={12}>
                  <Form.Item name="stats_interval" label="指标刷新 (秒)">
                    <InputNumber min={1} max={3600} style={{ width: '100%' }} />
                  </Form.Item>
                </Col>
                <Col span={12}>
                  <Form.Item name="reload_interval" label="热重载轮询 (秒，0=关)">
                    <InputNumber min={0} max={3600} style={{ width: '100%' }} />
                  </Form.Item>
                </Col>
              </Row>
              <Form.Item name="artifacts" label="模型产物目录（相对项目根）">
                <Input placeholder="python/artifacts" />
              </Form.Item>
              <Form.Item
                name="rules"
                label="规则集路径（留空 = 关闭规则通道）"
                extra="保存后需重启；策略/规则热重载仍按上面的轮询周期工作。"
              >
                <Input placeholder="python/artifacts/rules_authoritative.json" />
              </Form.Item>
              {isAdmin ? (
                <Button
                  type="primary"
                  icon={<SaveOutlined />}
                  onClick={save}
                  loading={busy === 'save'}
                  block
                >
                  保存配置
                </Button>
              ) : (
                <Alert type="info" showIcon message="只读：修改配置需要 admin。" />
              )}
              {cfgView?.effective ? (
                <Paragraph className="muted" style={{ marginTop: 12, marginBottom: 0 }}>
                  实际生效：{(cfgView.effective.routes || []).length} 条路由（
                  {cfgView.effective.listen} → {cfgView.effective.upstream} 等）；block_mode=
                  {String(cfgView.effective.block_mode || 'off')}；resp-body={cfgView.effective.resp_body}
                </Paragraph>
              ) : null}
            </Form>
          </Card>
        </Col>
      </Row>

      <Card size="small" title="接入指引" style={{ marginTop: 12 }}>
        <Tabs
          items={[
            {
              key: 'reverse',
              label: '反向代理前置',
              children: (
                <div>
                  <Paragraph>
                    推荐形态：客户端直接访问采集器端口，采集器转发到真实后端。HTTP 明文可以完整采集
                    body；HTTPS 需要在前面用 nginx/Caddy 终止 TLS 再转 HTTP。
                  </Paragraph>
                  <Button
                    size="small"
                    icon={<CopyOutlined />}
                    onClick={() => copy(GUIDE_REVERSE)}
                    style={{ marginBottom: 8 }}
                  >
                    复制命令
                  </Button>
                  <pre className="log-pre">{GUIDE_REVERSE}</pre>
                </div>
              ),
            },
            {
              key: 'steps',
              label: '控制台操作',
              children: <pre className="log-pre">{GUIDE_STEPS}</pre>,
            },
            {
              key: 'trouble',
              label: '故障排查',
              children: <pre className="log-pre">{GUIDE_TROUBLE}</pre>,
            },
          ]}
        />
      </Card>
    </div>
  )
}
