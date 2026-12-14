import { useEffect, useRef, useState } from 'react'
import { Check, Copy, Download } from 'lucide-react'
import type { ClashPreviewResponse } from '../../../types'
import { Alert, Button, Modal, Spin, message } from '../../../ui'
import { copyToClipboard } from '../../../util'
import '../../../styles/clash.css'

export interface ClashPreviewModalProps {
  open: boolean
  onCancel: () => void
  loading?: boolean
  error?: string | null
  result?: ClashPreviewResponse | null
  title?: string
  filename?: string
  onRetry?: () => void
}

export function ClashPreviewModal({
  open,
  onCancel,
  loading = false,
  error = null,
  result = null,
  title = 'Clash 配置预览',
  filename = 'clash-config.yaml',
  onRetry,
}: ClashPreviewModalProps) {
  const [copied, setCopied] = useState(false)
  const copyTimer = useRef<ReturnType<typeof setTimeout>>()

  useEffect(() => () => clearTimeout(copyTimer.current), [])
  useEffect(() => {
    if (!open) setCopied(false)
  }, [open])

  const handleCopy = async () => {
    if (!result?.yaml) return
    try {
      await copyToClipboard(result.yaml)
      setCopied(true)
      clearTimeout(copyTimer.current)
      copyTimer.current = setTimeout(() => setCopied(false), 1500)
      message.success('已复制 YAML 配置')
    } catch {
      message.error('复制失败，请手动选择文本复制')
    }
  }

  const handleDownload = () => {
    if (!result?.yaml) return
    const blob = new Blob([result.yaml], { type: 'text/yaml;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = filename
    document.body.appendChild(link)
    link.click()
    document.body.removeChild(link)
    window.setTimeout(() => URL.revokeObjectURL(url), 1000)
  }

  return (
    <Modal
      open={open}
      title={title}
      width={860}
      onCancel={onCancel}
      footer={
        <>
          <Button
            icon={copied ? <Check /> : <Copy />}
            disabled={loading || !result?.yaml}
            onClick={() => void handleCopy()}
          >
            {copied ? '已复制' : '复制 YAML'}
          </Button>
          <Button
            icon={<Download />}
            disabled={loading || !result?.yaml}
            onClick={handleDownload}
          >
            下载 .yaml
          </Button>
          <Button type="primary" onClick={onCancel}>
            关闭
          </Button>
        </>
      }
    >
      {loading ? (
        <div className="fm-loading">
          <Spin />
        </div>
      ) : error ? (
        <Alert
          type="error"
          showIcon
          message="生成预览失败"
          description={error}
          action={
            onRetry ? (
              <Button size="small" onClick={onRetry}>
                重试
              </Button>
            ) : undefined
          }
        />
      ) : result ? (
        <div className="clash-preview-stack">
          <div className="clash-preview-stats">
            <div>
              <span>代理节点</span>
              <b>{result.proxy_count}</b>
            </div>
            <div>
              <span>国家分组</span>
              <b>{result.country_group_count}</b>
            </div>
          </div>

          {result.warnings && result.warnings.length > 0 && (
            <Alert
              type="warning"
              showIcon
              message="渲染提示"
              description={
                <ul className="clash-preview-warnings">
                  {result.warnings.map((warning, index) => (
                    <li key={index}>{warning}</li>
                  ))}
                </ul>
              }
            />
          )}

          <pre className="clash-preview-pre">
            <code>{result.yaml}</code>
          </pre>
        </div>
      ) : (
        <div className="ui-empty">暂无预览内容</div>
      )}
    </Modal>
  )
}
