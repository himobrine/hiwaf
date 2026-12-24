import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Descriptions,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Space,
  Table,
  Tabs,
  Tag,
  Typography,
  Upload,
  message,
} from 'antd'
import { DownloadOutlined, PlusOutlined, ReloadOutlined, UploadOutlined } from '@ant-design/icons'
import { api, apiUpload, download, fmtTs } from '../api'
import type { User } from '../types'

const { Title, Text } = Typography

export default function Scanner({ user }: { user: User }) {
  const canWrite = user.role !== 'viewer'
  const isAdmin = user.role === 'admin'
  const [info, setInfo] = useState<any>(null)
  const [versions, setVersions] = useState<any[]>([])
  const [allow, setAllow] = useState<any[]>([])
  const [allowCounts, setAllowCounts] = useState<any>({})
  const [report, setReport] = useState<any>(null)
  const [candidates, setCandidates] = useState<any[]>([])
  const [loading, setLoading] = useState(false)
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState('')
  const [addOpen, setAddOpen] = useState(false)
  const [addForm] = Form.useForm()
  const [candOpen, setCandOpen] = useState(false)
  const [candForm] = Form.useForm()

  const load = useCallback(async () => {
    setLoading(true)
    setErr('')
    try {
      const r = await api<any>('/api/scanner/rules')
      setInfo(r.info || null)
      setVersions(r.versions || [])
      const a = await api<any>('/api/scanner/allowlist?limit=500')
      setAllow(a.items || [])
      setAllowCounts(a.counts || {})
      const rep = await api<any>('/api/scanner/reports/summary?days=7')
      setReport(rep)
      const cand = await api<any>('/api/scanner/candidates?limit=200')
      setCandidates(cand.items || [])
    } catch (e: any) {
      setErr(e?.message || '加载失败')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    load()
  }, [load])

  const importPackage = async (file: File) => {
    setBusy('import')
    try {
      const fd = new FormData()
      fd.append('file', file)
      await apiUpload('/api/scanner/rules/import', fd)
      message.success('规则包已导入并热重载（≤5s）')
      load()
    } catch (e: any) {
      message.error(e?.message || '导入失败')
    } finally {
      setBusy('')
    }
    return false
  }

  const rollback = async (name: string) => {
    setBusy('rb-' + name)
    try {
      await api(`/api/scanner/rules/rollback/${encodeURIComponent(name)}`, { method: 'POST' })
      message.success('已回滚，采集器 ≤5s 内生效')
      load()
    } catch (e: any) {
      message.error(e?.message || '回滚失败')
    } finally {
      setBusy('')
    }
  }

  const addAllow = async () => {
    let v: any
    try {
      v = await addForm.validateFields()
    } catch {
      return
    }
    setBusy('allow-add')
    try {
      await api('/api/scanner/allowlist', {
        method: 'POST',
        body: {
          ip: v.ip || null,
          cidr: v.cidr || null,
          ua_contains: v.ua_contains || null,
          path_regex: v.path_regex || null,
          expires_at: v.expires_at ? Math.floor(Number(v.expires_at) * 1000) : null,
          approver: v.approver || user.username,
          reason: v.reason || '',
          note: v.note || '',
        },
      })
      message.success('已加入授权扫描白名单')
      setAddOpen(false)
      addForm.resetFields()
      load()
    } catch (e: any) {
      message.error(e?.message || '添加失败')
    } finally {
      setBusy('')
    }
  }

  const delAllow = async (id: number) => {
    setBusy('allow-del-' + id)
    try {
      await api(`/api/scanner/allowlist/${id}`, { method: 'DELETE' })
      message.success('已删除')
      load()
    } catch (e: any) {
      message.error(e?.message || '删除失败')
    } finally {
      setBusy('')
    }
  }

  const review = async (id: number, op: 'approve' | 'reject') => {
    setBusy(`${op}-${id}`)
    try {
      await api('/api/scanner/candidates/review', { method: 'POST', body: { ids: [id], op } })
      message.success(op === 'approve' ? '已通过审核' : '已拒绝')
      load()
    } catch (e: any) {
      message.error(e?.message || '操作失败')
    } finally {
      setBusy('')
    }
  }

  const importCandidates = async () => {
    let v: any
    try {
      v = await candForm.validateFields()
    } catch {
      return
    }
    setBusy('cand-import')
    try {
      const r = await api<any>('/api/scanner/candidates/import', {
        method: 'POST',
        body: {
          source: v.source || 'manual',
          source_url: v.source_url || '',
          license: v.license || '',
          content: v.content,
        },
      })
      message.success(`候选入池：新增 ${r.added || 0}，跳过 ${r.skipped || 0}，许可证${r.license_ok ? '通过' : '未通过（标记拒绝）'}`)
      setCandOpen(false)
      candForm.resetFields()
      load()
    } catch (e: any) {
      message.error(e?.message || '导入失败')
    } finally {
      setBusy('')
    }
  }

  const applyApproved = async () => {
    setBusy('apply')
    try {
      const r = await api<any>('/api/scanner/candidates/apply', { method: 'POST' })
      message.success(`已合并 ${r.added?.length || 0} 条候选（默认 disabled，需人工启用）`)
      load()
    } catch (e: any) {
      message.error(e?.message || '合并失败')
    } finally {
      setBusy('')
    }
  }

  return (
    <div>
      <Title level={3}>扫描器规则</Title>
      {err ? <Alert type="error" message={err} style={{ marginBottom: 12 }} /> : null}
      <Card loading={loading && !info} style={{ marginBottom: 16 }}>
        <Descriptions size="small" column={3}>
          <Descriptions.Item label="现役规则包">
            {info?.present ? `${info.package_id} v${info.version}` : '未加载'}
          </Descriptions.Item>
          <Descriptions.Item label="规则数">{info?.counts?.total ?? 0}</Descriptions.Item>
          <Descriptions.Item label="统一阻断线">{info?.block_line ?? 100}</Descriptions.Item>
          <Descriptions.Item label="统一权重等级">100 / 60 / 40 / 30 / 20 / 10</Descriptions.Item>
          <Descriptions.Item label="SHA1_16">{info?.sha1_16 || '-'}</Descriptions.Item>
          <Descriptions.Item label="许可证">{info?.license || '-'}</Descriptions.Item>
        </Descriptions>
        <Space style={{ marginTop: 12 }} wrap>
          <Button icon={<DownloadOutlined />} onClick={() => download('/api/scanner/rules/export', 'scanner_fingerprint_v1.json')}>
            导出规则包
          </Button>
          {isAdmin ? (
            <Upload accept=".json,application/json" showUploadList={false} beforeUpload={importPackage}>
              <Button icon={<UploadOutlined />} loading={busy === 'import'}>导入规则包</Button>
            </Upload>
          ) : (
            <Tag>导入/回滚需要 admin</Tag>
          )}
          <Button icon={<ReloadOutlined />} onClick={load}>刷新</Button>
        </Space>
      </Card>

      <Tabs
        items={[
          {
            key: 'versions',
            label: '版本与回滚',
            children: (
              <Table
                rowKey="name"
                size="small"
                dataSource={versions}
                pagination={{ pageSize: 10 }}
                columns={[
                  { title: '版本', dataIndex: 'version', width: 130 },
                  { title: '保存时间', dataIndex: 'saved_at', render: (v: number) => fmtTs(v) },
                  { title: '操作人', dataIndex: 'actor', width: 100 },
                  { title: '规则数', dataIndex: 'n_rules', width: 80 },
                  { title: 'SHA1_16', dataIndex: 'sha1_16', width: 160 },
                  { title: '备注', dataIndex: 'note', ellipsis: true },
                  {
                    title: '操作',
                    width: 120,
                    render: (_: any, r: any) => (
                      <Popconfirm title="回滚到此版本？" onConfirm={() => rollback(r.name)}>
                        <Button size="small" disabled={!isAdmin} loading={busy === 'rb-' + r.name}>
                          回滚
                        </Button>
                      </Popconfirm>
                    ),
                  },
                ]}
              />
            ),
          },
          {
            key: 'allow',
            label: `授权扫描白名单 (${allowCounts.active ?? 0})`,
            children: (
              <>
                <Space style={{ marginBottom: 12 }}>
                  <Button
                    type="primary"
                    icon={<PlusOutlined />}
                    disabled={!canWrite}
                    onClick={() => setAddOpen(true)}
                  >
                    新增授权
                  </Button>
                  <Text type="secondary">
                    只豁免扫描器规则阻断并保留日志/审计；与 IP 全局白名单独立。
                  </Text>
                </Space>
                <Table
                  rowKey="id"
                  size="small"
                  dataSource={allow}
                  pagination={{ pageSize: 20 }}
                  columns={[
                    { title: 'IP', dataIndex: 'ip', width: 130 },
                    { title: 'CIDR', dataIndex: 'cidr', width: 140 },
                    { title: 'UA 包含', dataIndex: 'ua_contains', width: 140 },
                    { title: '路径正则', dataIndex: 'path_regex', ellipsis: true },
                    { title: '审批人', dataIndex: 'approver', width: 100 },
                    { title: '原因', dataIndex: 'reason', ellipsis: true },
                    { title: '有效期', dataIndex: 'expires_at', width: 170, render: (v: number) => (v ? fmtTs(v) : '-') },
                    {
                      title: '状态',
                      width: 90,
                      render: (_: any, r: any) =>
                        r.active ? <Tag color="green">生效中</Tag> : <Tag color={r.expired ? 'orange' : 'default'}>{r.expired ? '已过期' : '停用'}</Tag>,
                    },
                    {
                      title: '操作',
                      width: 90,
                      render: (_: any, r: any) => (
                        <Popconfirm title="删除该授权？" onConfirm={() => delAllow(r.id)}>
                          <Button size="small" danger disabled={!isAdmin} loading={busy === 'allow-del-' + r.id}>
                            删除
                          </Button>
                        </Popconfirm>
                      ),
                    },
                  ]}
                />
              </>
            ),
          },
          {
            key: 'report',
            label: '指标报表',
            children: report ? (
              <>
                <Space style={{ marginBottom: 12 }} wrap>
                  <Button size="small" icon={<DownloadOutlined />}
                    onClick={() => download('/api/scanner/reports/export?period=daily&format=csv', 'scanner_report_daily.csv')}>
                    导出日报 CSV
                  </Button>
                  <Button size="small" icon={<DownloadOutlined />}
                    onClick={() => download('/api/scanner/reports/export?period=daily&format=json', 'scanner_report_daily.json')}>
                    导出日报 JSON
                  </Button>
                  <Button size="small" icon={<DownloadOutlined />}
                    onClick={() => download('/api/scanner/reports/export?period=weekly&format=csv', 'scanner_report_weekly.csv')}>
                    导出周报 CSV
                  </Button>
                  <Button size="small" icon={<DownloadOutlined />}
                    onClick={() => download('/api/scanner/reports/export?period=weekly&format=json', 'scanner_report_weekly.json')}>
                    导出周报 JSON
                  </Button>
                </Space>
                <Descriptions size="small" column={4} style={{ marginBottom: 12 }}>
                  <Descriptions.Item label="近 7 天命中">{report.total_hits ?? 0}</Descriptions.Item>
                  <Descriptions.Item label="命中事件">{report.hit_events ?? 0}</Descriptions.Item>
                  <Descriptions.Item label="阻断事件">{report.blocked_events ?? 0}</Descriptions.Item>
                  <Descriptions.Item label="观察命中">{report.observed_hits ?? 0}</Descriptions.Item>
                  <Descriptions.Item label="误报反馈">{report.false_positive_feedback ?? 0}</Descriptions.Item>
                </Descriptions>
                <Table
                  rowKey={(r: any) => `${r.rule_id}-${r.effective_action}`}
                  size="small"
                  dataSource={report.by_rule || []}
                  pagination={{ pageSize: 20 }}
                  columns={[
                    { title: '规则 ID', dataIndex: 'rule_id' },
                    { title: '名称', dataIndex: 'rule_name', ellipsis: true },
                    { title: '类别', dataIndex: 'category', width: 90 },
                    { title: '配置动作', dataIndex: 'action', width: 90 },
                    { title: '生效动作', dataIndex: 'effective_action', width: 100,
                      render: (v: string) => <Tag color={v === 'block' ? 'red' : v === 'score' ? 'orange' : 'default'}>{v}</Tag> },
                    { title: '命中', dataIndex: 'hits', width: 80 },
                    { title: '事件', dataIndex: 'events', width: 80 },
                    { title: '观察命中', dataIndex: 'observed_hits', width: 90 },
                  ]}
                />
              </>
            ) : null,
          },
          {
            key: 'candidates',
            label: `公开源候选 (${candidates.length})`,
            children: (
              <>
                <Space style={{ marginBottom: 12 }} wrap>
                  <Button
                    icon={<UploadOutlined />}
                    disabled={!canWrite}
                    onClick={() => setCandOpen(true)}
                  >
                    导入候选 JSON
                  </Button>
                  <Button
                    type="primary"
                    disabled={!isAdmin}
                    loading={busy === 'apply'}
                    onClick={applyApproved}
                  >
                    合并已审核候选（默认 disabled）
                  </Button>
                  <Text type="secondary">导入只进候选池；必须审核 → 灰度观察 → 手工启用。</Text>
                </Space>
                <Table
                  rowKey="id"
                  size="small"
                  dataSource={candidates}
                  pagination={{ pageSize: 20 }}
                  columns={[
                    { title: 'ID', dataIndex: 'id', width: 70 },
                    { title: '来源', dataIndex: 'source', width: 180, ellipsis: true },
                    { title: '许可证', dataIndex: 'license', width: 100 },
                    { title: '许可证通过', dataIndex: 'license_ok', width: 100,
                      render: (v: boolean) => (v ? <Tag color="green">是</Tag> : <Tag color="red">否</Tag>) },
                    { title: '状态', dataIndex: 'status', width: 100 },
                    { title: '规则', dataIndex: 'rule', ellipsis: true,
                      render: (r: any) => `${r?.id || '-'} / ${r?.match_type || ''} / ${r?.pattern || ''}` },
                    {
                      title: '操作',
                      width: 150,
                      render: (_: any, r: any) =>
                        r.status === 'pending' && isAdmin ? (
                          <Space>
                            <Button size="small" onClick={() => review(r.id, 'approve')} loading={busy === `approve-${r.id}`}>通过</Button>
                            <Button size="small" danger onClick={() => review(r.id, 'reject')} loading={busy === `reject-${r.id}`}>拒绝</Button>
                          </Space>
                        ) : null,
                    },
                  ]}
                />
              </>
            ),
          },
        ]}
      />

      <Modal
        title="导入公开源候选规则"
        open={candOpen}
        onOk={importCandidates}
        onCancel={() => setCandOpen(false)}
        confirmLoading={busy === 'cand-import'}
        width={640}
        destroyOnClose
      >
        <Form form={candForm} layout="vertical">
          <Form.Item name="source" label="来源" rules={[{ required: true }]}>
            <Input placeholder="projectdiscovery/useragent / bad-user-agents / suricata" />
          </Form.Item>
          <Form.Item name="source_url" label="来源 URL（可追溯）"><Input /></Form.Item>
          <Form.Item name="license" label="许可证（MIT / Apache-2.0 / GPL-3.0 ...）" rules={[{ required: true }]}>
            <Input placeholder="许可证不在白名单会标记 rejected，不会进入可启用状态" />
          </Form.Item>
          <Form.Item name="content" label="候选内容（JSON 数组 / 对象 rules / 每行一条 UA）" rules={[{ required: true }]}>
            <Input.TextArea rows={8} placeholder='{"rules":[{"pattern":"SomeScanner/1.0"}]}' />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title="新增授权扫描白名单"
        open={addOpen}
        onOk={addAllow}
        onCancel={() => setAddOpen(false)}
        confirmLoading={busy === 'allow-add'}
        destroyOnClose
      >
        <Form form={addForm} layout="vertical">
          <Form.Item name="ip" label="IP（可选）"><Input placeholder="10.0.0.5" /></Form.Item>
          <Form.Item name="cidr" label="CIDR（可选）"><Input placeholder="10.0.0.0/24" /></Form.Item>
          <Form.Item name="ua_contains" label="UA 包含（可选）"><Input placeholder="Nuclei" /></Form.Item>
          <Form.Item name="path_regex" label="路径正则（可选）"><Input placeholder="^/scan" /></Form.Item>
          <Form.Item name="expires_at" label="有效期（Unix 秒，必填）" rules={[{ required: true }]}>
            <InputNumber style={{ width: '100%' }} placeholder={String(Math.floor(Date.now() / 1000) + 3600)} />
          </Form.Item>
          <Form.Item name="approver" label="审批人" rules={[{ required: true }]}>
            <Input placeholder={user.username} />
          </Form.Item>
          <Form.Item name="reason" label="原因" rules={[{ required: true }]}>
            <Input placeholder="授权渗透测试 / 漏洞复测" />
          </Form.Item>
          <Form.Item name="note" label="备注"><Input /></Form.Item>
        </Form>
      </Modal>
    </div>
  )
}
