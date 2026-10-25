import { useCallback, useEffect, useRef, useState } from 'react'
import './App.css'

const API_BASE = import.meta.env.VITE_API_BASE_URL || 'http://127.0.0.1:8765'
const MAX_UPLOAD_BYTES = 100 * 1024 * 1024
const STORAGE_KEY = 'sentinel_last_analysis_id'

function formatProcessingDuration(milliseconds) {
  return `${(milliseconds / 1000).toFixed(1)} s`
}

function safeGetStoredId() {
  try {
    return localStorage.getItem(STORAGE_KEY) || ''
  } catch {
    return ''
  }
}

function saveStoredId(id) {
  try {
    if (id) {
      localStorage.setItem(STORAGE_KEY, String(id))
    } else {
      localStorage.removeItem(STORAGE_KEY)
    }
  } catch {
    // The application can still operate when browser storage is unavailable.
  }
}

function formatDate(value) {
  if (!value) return 'Date unavailable'

  const date = new Date(value)

  return Number.isNaN(date.getTime())
    ? 'Date unavailable'
    : date.toLocaleString()
}

function normalizeResult(data) {
  let result =
    data?.result ??
    data?.result_json ??
    data?.analysis_result ??
    data?.analysis?.result ??
    data

  if (typeof result === 'string') {
    try {
      result = JSON.parse(result)
    } catch {
      throw new Error('The saved analysis result is not valid JSON.')
    }
  }

  if (result?.result && !result?.metadata) {
    let nested = result.result

    if (typeof nested === 'string') {
      try {
        nested = JSON.parse(nested)
      } catch {
        throw new Error('Unable to read the analysis result.')
      }
    }

    if (nested && typeof nested === 'object') {
      result = nested
    }
  }

  if (!result || typeof result !== 'object') {
    throw new Error('The backend did not return a valid analysis result.')
  }

  // Adapt the current Android Security Engine API response to this dashboard's
  // display model while preserving the complete backend response and evidence.
  if (result.apk && result.assessment) {
    const apk = result.apk
    const assessment = result.assessment
    const risk = result.risk_assessment ?? {}
    const correlated = Array.isArray(result.correlated_findings)
      ? result.correlated_findings
      : []
    const permissions = result.permissions ?? []
    const getValues = (types) => correlated
      .filter((item) => types.includes(String(item.finding_type ?? '').toUpperCase()))
      .map((item) => item.normalized_value ?? item.title)
      .filter(Boolean)

    return {
      ...result,
      filename: apk.file_name,
      metadata: {
        ...apk,
        file_name: apk.file_name,
        app_name: apk.app_name ?? apk.package_name,
        sha256: apk.hashes?.sha256,
        permissions,
      },
      security_findings: correlated.map((item) => ({
        ...item,
        description: item.interpretation,
        evidence: item.normalized_value ?? item.provenance?.[0]?.evidence,
        source: (item.source_analyzers ?? []).join(', '),
      })),
      risk_score: risk.score ?? assessment.static_risk_score ?? null,
      risk_level: risk.category ?? assessment.static_risk_category ?? 'Not calculated',
      malware_verdict: assessment.final_verdict ?? 'NOT_DETERMINED',
      assessment_reasons: assessment.verdict_reasons ?? [],
      assessment_basis: assessment.verdict_basis ?? 'Not provided',
      assessment_confidence: assessment.verdict_confidence ?? 'UNKNOWN',
      iocs: {
        urls: getValues(['URL']),
        domains: getValues(['DOMAIN']),
        ips: getValues(['IPV4', 'IPV4_ADDRESS']),
        file_hashes: [],
      },
      analysis_limitations: [
        'Static evidence and automated model output are indicators for human review, not proof of malicious behavior.',
        ...(assessment.verdict_reasons ?? []),
        ...Object.entries(result.analyzer_issues ?? {}).map(
          ([name, issue]) => `${name}: ${issue.status ?? 'incomplete'} analysis${issue.warnings?.length ? ` — ${issue.warnings.join('; ')}` : ''}`
        ),
      ],
    }
  }

  return result
}

function getMetadata(result) {
  return result?.metadata ?? result?.apk_metadata ?? {}
}

function getFindings(result) {
  const findings =
    result?.security_findings ??
    result?.findings ??
    result?.analysis?.findings ??
    []

  return Array.isArray(findings) ? findings : []
}

function getPermissions(result) {
  const permissions =
    getMetadata(result)?.permissions ??
    result?.permissions ??
    []

  return Array.isArray(permissions) ? permissions : []
}

function getRiskScore(result) {
  return (
    result?.risk_score ??
    result?.risk_assessment?.score ??
    result?.risk?.score ??
    null
  )
}

function getRiskLevel(result) {
  return (
    result?.risk_level ??
    result?.risk_assessment?.level ??
    result?.risk?.level ??
    'Not calculated'
  )
}

function getSha256(result) {
  return result?.sha256 ?? getMetadata(result)?.sha256 ?? null
}

function getSeverityCounts(result) {
  const findings = getFindings(result)
  const provided = result?.severity_counts ?? {}

  const count = (severity) =>
    findings.filter(
      (item) =>
        String(
          typeof item === 'string' ? '' : item?.severity ?? ''
        ).toLowerCase() === severity
    ).length

  return {
    high: provided.high ?? count('high'),
    medium: provided.medium ?? count('medium'),
    low: provided.low ?? count('low'),
    total: findings.length,
  }
}

function getFindingTitle(item) {
  if (typeof item === 'string') return item

  return (
    item?.title ??
    item?.permission ??
    item?.name ??
    item?.rule_id ??
    'Security finding'
  )
}

function getFindingDescription(item) {
  if (typeof item === 'string') return ''

  return (
    item?.description ??
    item?.explanation ??
    item?.reason ??
    item?.details ??
    ''
  )
}

function getIocGroups(result) {
  const source =
    result?.iocs ??
    result?.indicators_of_compromise ??
    result?.network_analysis?.iocs ??
    {}

  const definitions = [
    { key: 'urls', label: 'URLs', aliases: [] },
    { key: 'domains', label: 'Domains', aliases: [] },
    { key: 'ips', label: 'IP Addresses', aliases: ['ip_addresses'] },
    {
      key: 'file_hashes',
      label: 'File Hashes',
      aliases: ['fileHashes'],
    },
  ]

  return definitions
    .map((definition) => {
      let value = source[definition.key]

      if (value == null) {
        for (const alias of definition.aliases) {
          if (source[alias] != null) {
            value = source[alias]
            break
          }
        }
      }

      const values = Array.isArray(value)
        ? value
        : value
          ? [value]
          : []

      return {
        key: definition.key,
        label: definition.label,
        items: values.map((item) =>
          typeof item === 'string'
            ? item
            : item?.value ??
              item?.indicator ??
              item?.url ??
              item?.domain ??
              JSON.stringify(item)
        ),
      }
    })
    .filter((group) => group.items.length > 0)
}

function App() {
  const [file, setFile] = useState(null)
  const [loading, setLoading] = useState(false)
  const [openingId, setOpeningId] = useState('')
  const [result, setResult] = useState(null)
  const [selectedAnalysisId, setSelectedAnalysisId] = useState('')
  const [activeFilename, setActiveFilename] = useState('')
  const [error, setError] = useState('')
  const [reportMessage, setReportMessage] = useState('')
  const [history, setHistory] = useState([])
  const [historyLoading, setHistoryLoading] = useState(false)
  const [historyError, setHistoryError] = useState('')
  const [compareIds, setCompareIds] = useState([])
  const [comparison, setComparison] = useState(null)
  const [comparisonLoading, setComparisonLoading] = useState(false)
  const [elapsedMs, setElapsedMs] = useState(0)

  const fileInputRef = useRef(null)
  const resultsRef = useRef(null)
  const uploadStartedAtRef = useRef(null)

  useEffect(() => {
    if (!loading || uploadStartedAtRef.current === null) return undefined

    const updateElapsed = () => {
      const startedAt = uploadStartedAtRef.current
      if (startedAt !== null) setElapsedMs(performance.now() - startedAt)
    }

    updateElapsed()
    const intervalId = window.setInterval(updateElapsed, 100)
    return () => window.clearInterval(intervalId)
  }, [loading])

  const metadata = getMetadata(result)
  const findings = getFindings(result)
  const permissions = getPermissions(result)
  const iocGroups = getIocGroups(result)
  const severityCounts = getSeverityCounts(result)
  const riskScore = getRiskScore(result)
  const riskLevel = getRiskLevel(result)

  const hasFindingsArray =
    result &&
    (
      Array.isArray(result.security_findings) ||
      Array.isArray(result.findings) ||
      Array.isArray(result.analysis?.findings)
    )

  const loadHistory = useCallback(async () => {
    setHistoryLoading(true)
    setHistoryError('')

    try {
      const response = await fetch(`${API_BASE}/api/analyses`)
      const data = await response.json()

      if (!response.ok) {
        throw new Error(
          data.detail || data.error || 'Unable to load saved investigations.'
        )
      }

      const records = Array.isArray(data)
        ? data
        : data.analyses ?? data.history ?? []

      setHistory(Array.isArray(records) ? records : [])
    } catch (err) {
      setHistoryError(
        err.message.includes('Failed to fetch')
          ? 'Backend unavailable. Start api_server.py and check port 8765.'
          : err.message
      )
    } finally {
      setHistoryLoading(false)
    }
  }, [])

  const openSavedAnalysis = useCallback(async (analysisId, options = {}) => {
    if (!analysisId) return

    setOpeningId(String(analysisId))

    if (!options.silent) {
      setError('')
      setReportMessage('')
    }

    try {
      const response = await fetch(
        `${API_BASE}/api/analyses/${encodeURIComponent(analysisId)}`
      )

      const data = await response.json()

      if (!response.ok) {
        throw new Error(
          data.detail || data.error || 'Unable to retrieve this saved report.'
        )
      }

      const savedResult = normalizeResult(data)
      const actualId =
        data.analysis_id ??
        savedResult.analysis_id ??
        analysisId

      setResult(savedResult)
      setSelectedAnalysisId(String(actualId))
      setActiveFilename(
        data.filename ??
        savedResult.filename ??
        getMetadata(savedResult).file_name ??
        'Saved APK investigation'
      )
      setFile(null)
      setComparison(null)
      saveStoredId(actualId)

      if (fileInputRef.current) {
        fileInputRef.current.value = ''
      }

      setReportMessage(
        options.silent
          ? 'Previous investigation restored.'
          : 'Saved investigation loaded successfully.'
      )

      if (options.scroll !== false) {
        window.setTimeout(() => {
          resultsRef.current?.scrollIntoView({
            behavior: 'smooth',
            block: 'start',
          })
        }, 150)
      }
    } catch (err) {
      if (!options.silent) {
        setError(
          err.message.includes('Failed to fetch')
            ? 'Backend unavailable. Start api_server.py and check port 8765.'
            : err.message
        )
      } else {
        saveStoredId('')
      }
    } finally {
      setOpeningId('')
    }
  }, [])

  useEffect(() => {
    loadHistory()

    const rememberedId = safeGetStoredId()

    if (rememberedId) {
      openSavedAnalysis(rememberedId, {
        scroll: false,
        silent: true,
      })
    }
  }, [loadHistory, openSavedAnalysis])

  function handleFileChange(event) {
    const selectedFile = event.target.files?.[0] ?? null

    setError('')
    setReportMessage('')

    if (!selectedFile) {
      setFile(null)
      return
    }

    if (!selectedFile.name.toLowerCase().endsWith('.apk')) {
      setFile(null)
      setError('Please select a valid APK file.')
      event.target.value = ''
      return
    }

    if (selectedFile.size > MAX_UPLOAD_BYTES) {
      setFile(null)
      setError('The selected APK exceeds the 100 MB backend upload limit.')
      event.target.value = ''
      return
    }

    setFile(selectedFile)
    setResult(null)
    setSelectedAnalysisId('')
    setActiveFilename('')
    setComparison(null)
    saveStoredId('')
  }

  async function uploadApk(event) {
    event.preventDefault()

    if (!file) {
      setError('Please choose an APK file first.')
      return
    }

    uploadStartedAtRef.current = performance.now()
    setElapsedMs(0)
    setLoading(true)
    setError('')
    setReportMessage('')
    setResult(null)
    setComparison(null)

    const formData = new FormData()
    formData.append('file', file)

    try {
      const response = await fetch(`${API_BASE}/api/analyze`, {
        method: 'POST',
        body: formData,
      })

      const data = await response.json()
      setElapsedMs(performance.now() - uploadStartedAtRef.current)
      uploadStartedAtRef.current = null
      setLoading(false)

      if (!response.ok) {
        throw new Error(
          typeof data.detail === 'string'
            ? data.detail
            : typeof data.error === 'string'
              ? data.error
            : 'APK analysis failed.'
        )
      }

      const newResult = normalizeResult(data)
      const analysisId =
        data.analysis_id ??
        newResult.analysis_id ??
        ''

      setResult(newResult)
      setSelectedAnalysisId(String(analysisId))
      setActiveFilename(
        data.filename ??
        newResult.filename ??
        getMetadata(newResult).file_name ??
        file.name
      )

      if (analysisId) {
        saveStoredId(analysisId)
      }

      setReportMessage('APK analysis response received successfully.')

      await loadHistory()

      window.setTimeout(() => {
        resultsRef.current?.scrollIntoView({
          behavior: 'smooth',
          block: 'start',
        })
      }, 150)
    } catch (err) {
      setError(
        err.message.includes('Failed to fetch')
          ? 'Backend unavailable. Start api_server.py and check port 8765.'
          : err.message
      )
    } finally {
      if (uploadStartedAtRef.current !== null) {
        setElapsedMs(performance.now() - uploadStartedAtRef.current)
        uploadStartedAtRef.current = null
      }
      setLoading(false)
    }
  }

  function resetInvestigation() {
    setFile(null)
    setResult(null)
    setSelectedAnalysisId('')
    setActiveFilename('')
    setError('')
    setReportMessage('')
    setComparison(null)
    saveStoredId('')

    if (fileInputRef.current) {
      fileInputRef.current.value = ''
    }

    window.scrollTo({
      top: 0,
      behavior: 'smooth',
    })
  }

  function downloadReport() {
    if (!result) {
      setError('Open or analyse an APK before downloading a report.')
      return
    }

    const report = {
      project: 'Sentinel APK Security Platform',
      report_type: 'APK Security Investigation',
      generated_at: new Date().toISOString(),
      analysis_id: selectedAnalysisId || null,
      filename:
        activeFilename ||
        metadata.file_name ||
        file?.name ||
        'Unknown APK',
      package_name: metadata.package_name ?? null,
      version_name: metadata.version_name ?? null,
      file_size_bytes:
        metadata.file_size_bytes ??
        result.file_size_bytes ??
        null,
      sha256: getSha256(result),
      analysis_status:
        result.analysis_status ??
        result.status ??
        'Result retrieved',
      security_analysis_status:
        result.security_analysis_status ?? 'See returned findings',
      risk_score: riskScore,
      risk_level: riskLevel,
      risk_score_note:
        result.risk_score_note ??
        'A permission-based score is not a malware probability or a confirmed malware verdict.',
      severity_counts: {
        high: severityCounts.high,
        medium: severityCounts.medium,
        low: severityCounts.low,
        total: findings.length,
      },
      security_findings: findings,
      permissions,
      iocs: Object.fromEntries(
        iocGroups.map((group) => [group.key, group.items])
      ),
      malware_verdict: result.malware_verdict ?? 'Not determined',
      analysis_limitations:
        result.analysis_limitations ?? [
          'Only the analysis capabilities actually integrated in this build are represented.',
          'A suspicious permission or API call alone does not prove malicious behaviour.',
          'The risk score must not be interpreted as a malware probability.',
        ],
    }

    const blob = new Blob(
      [JSON.stringify(report, null, 2)],
      { type: 'application/json' }
    )

    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')

    link.href = url
    link.download = `sentinel-report-${selectedAnalysisId || 'analysis'}.json`

    document.body.appendChild(link)
    link.click()
    link.remove()

    window.setTimeout(() => URL.revokeObjectURL(url), 1000)

    setReportMessage('JSON investigation report generated.')
  }

  function toggleComparison(analysisId) {
    const id = String(analysisId)

    setError('')
    setComparison(null)

    if (compareIds.includes(id)) {
      setCompareIds((current) => current.filter((item) => item !== id))
      return
    }

    if (compareIds.length >= 2) {
      setError('Select a maximum of two investigations to compare.')
      return
    }

    setCompareIds((current) => [...current, id])
  }

  async function compareInvestigations() {
    if (compareIds.length !== 2) {
      setError('Choose exactly two saved investigations to compare.')
      return
    }

    setComparisonLoading(true)
    setComparison(null)
    setError('')

    try {
      const records = await Promise.all(
        compareIds.map(async (id) => {
          const response = await fetch(
            `${API_BASE}/api/analyses/${encodeURIComponent(id)}`
          )

          const data = await response.json()

          if (!response.ok) {
            throw new Error(
              data.detail || data.error || `Unable to load investigation ${id}.`
            )
          }

          const analysis = normalizeResult(data)
          const meta = getMetadata(analysis)

          return {
            id: String(data.analysis_id ?? analysis.analysis_id ?? id),
            filename:
              data.filename ??
              analysis.filename ??
              meta.file_name ??
              'APK investigation',
            packageName: meta.package_name ?? 'Unavailable',
            version: meta.version_name ?? 'Unavailable',
            sha256: getSha256(analysis) ?? 'Unavailable',
            riskScore: getRiskScore(analysis) ?? 'Not provided',
            riskLevel: getRiskLevel(analysis),
            findingCount: getFindings(analysis).length,
            permissionsCount: getPermissions(analysis).length,
            iocCount: getIocGroups(analysis).reduce(
              (total, group) => total + group.items.length,
              0
            ),
          }
        })
      )

      setComparison(records)
      setReportMessage('Comparison data loaded.')
    } catch (err) {
      setError(
        err.message.includes('Failed to fetch')
          ? 'Backend unavailable while loading comparison results.'
          : err.message
      )
    } finally {
      setComparisonLoading(false)
    }
  }

  const stages = [
    {
      name: 'APK Upload',
      detail: 'File submitted to the analysis API',
      complete: Boolean(result),
    },
    {
      name: 'Metadata Extraction',
      detail: 'Application details and SHA-256 fingerprint',
      complete: Boolean(metadata.package_name || getSha256(result ?? {})),
    },
    {
      name: 'Permission Review',
      detail: 'Declared Android permissions',
      complete: Boolean(result),
    },
    {
      name: 'Security Findings',
      detail: 'Findings returned by the connected analysis engine',
      complete: Boolean(result && hasFindingsArray),
    },
    {
      name: 'Forensic Report',
      detail: 'Structured JSON report can be exported',
      complete: Boolean(result),
    },
  ]

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">S</div>
          <div>
            <h2>Sentinel APK</h2>
            <p>SECURITY PLATFORM</p>
          </div>
        </div>

        <p className="nav-heading">WORKSPACE</p>
        <a className="nav-item active" href="#overview">
          ▦ &nbsp; Dashboard
        </a>
        <a className="nav-item" href="#upload">
          ↑ &nbsp; APK Analysis
        </a>
        <a className="nav-item" href="#history">
          ◈ &nbsp; Investigations
        </a>
        <a className="nav-item" href="#report">
          ▤ &nbsp; Forensic Reports
        </a>

        <div className="sidebar-bottom">
          <span className="status-dot" />
          Backend connection
          <strong>API · Port 8000</strong>
        </div>
      </aside>

      <main className="main" id="overview">
        <header className="topbar">
          <div>
            <p className="eyebrow">SECURITY OPERATIONS / OVERVIEW</p>
            <h1>Investigation Dashboard</h1>
          </div>
          <div className="system-status">
            <span className="status-dot" />
            Local workspace
          </div>
        </header>

        <section className="welcome">
          <div>
            <p className="eyebrow light">ANDROID APPLICATION FORENSICS</p>
            <h2>Investigate. Analyze. Understand.</h2>
            <p>
              Inspect APK metadata, review permission-based security
              indicators, and prepare a structured investigation report.
            </p>
          </div>
          <div className="shield">⬡</div>
        </section>

        {error && (
          <div className="error-message" role="alert">
            <strong>Request could not be completed</strong>
            <p>{error}</p>
            <button
              className="choose-button"
              type="button"
              onClick={() => setError('')}
            >
              Dismiss
            </button>
          </div>
        )}

        {reportMessage && (
          <p className="demo-note" role="status">
            ✓ &nbsp; {reportMessage}
          </p>
        )}

        <section className="results-card">
          <div className="section-title">
            <div>
              <p className="eyebrow">SECURITY OVERVIEW</p>
              <h2>Investigation Summary</h2>
            </div>
            <span className="file-badge">
              {loading
                ? 'PROCESSING'
                : result
                  ? 'ANALYZED'
                  : historyLoading
                    ? 'LOADING'
                    : 'READY'}
            </span>
          </div>

          <div className="metadata-grid">
            <div>
              <span>Saved Investigations</span>
              <strong>{history.length}</strong>
            </div>
            <div>
              <span>Risk Score</span>
              <strong>
                {riskScore !== null && riskScore !== undefined
                  ? `${riskScore}/100`
                  : '—'}
              </strong>
            </div>
            <div>
              <span>High Indicators</span>
              <strong>{result ? severityCounts.high : '—'}</strong>
            </div>
            <div>
              <span>Medium Indicators</span>
              <strong>{result ? severityCounts.medium : '—'}</strong>
            </div>
            <div>
              <span>Analysis Status</span>
              <strong>
                {loading ? 'Processing' : result ? 'Loaded' : 'Waiting'}
              </strong>
            </div>
            <div>
              <span>Risk Level</span>
              <strong>{result ? riskLevel : '—'}</strong>
            </div>
          </div>

          <p className="demo-note">
            {result
              ? `${findings.length} returned finding(s), ${permissions.length} declared permission(s). A risk score is not a confirmed malware verdict.`
              : 'Upload an APK or open a saved investigation to see its results here.'}
          </p>
        </section>

        <section className="upload-card" id="upload">
          <div className="section-title">
            <div>
              <p className="eyebrow">NEW INVESTIGATION</p>
              <h2>Upload APK File</h2>
            </div>
            <span className="file-badge">.APK</span>
          </div>

          <form onSubmit={uploadApk}>
            <label className="dropzone">
              <input
                ref={fileInputRef}
                type="file"
                accept=".apk,application/vnd.android.package-archive"
                onChange={handleFileChange}
              />

              <span className="upload-icon">↑</span>
              <strong>
                {file ? file.name : 'Choose an APK to investigate'}
              </strong>
              <span>
                {file
                  ? `${(file.size / 1024 / 1024).toFixed(2)} MB`
                  : 'Select an APK file · Maximum 100 MB'}
              </span>
              <span className="choose-button">Browse Files</span>
            </label>

            <button
              className="analyze-button"
              type="submit"
              disabled={loading || !file}
            >
              {loading ? 'Processing APK...' : 'Upload & Analyze APK →'}
            </button>
            {(loading || elapsedMs > 0) && (
              <p className="processing-time" role="status" aria-live="polite">
                {loading ? 'Processing time' : 'Completed in'}{' '}
                <strong>{formatProcessingDuration(elapsedMs)}</strong>
              </p>
            )}
          </form>

          <p className="privacy-note">
            Only upload APKs you are authorized to examine. Untrusted
            applications should not be run directly on your everyday computer.
          </p>
        </section>

        <section className="results-card" id="history">
          <div className="section-title">
            <div>
              <p className="eyebrow">ANALYSIS HISTORY</p>
              <h2>Saved Investigations</h2>
              <p className="muted">
                Reopen previous results or choose two APKs to compare.
              </p>
            </div>

            <button
              className="choose-button"
              type="button"
              onClick={loadHistory}
              disabled={historyLoading}
            >
              {historyLoading ? 'Refreshing...' : '↻ Refresh'}
            </button>
          </div>

          {historyError && (
            <p className="error-message">{historyError}</p>
          )}

          {historyLoading && history.length === 0 ? (
            <p className="muted">Loading saved investigations...</p>
          ) : history.length > 0 ? (
            <div className="history-list">
              {history.map((item, index) => {
                const id = String(item.analysis_id ?? item.id ?? '')
                const filename =
                  item.filename ?? item.file_name ?? 'APK investigation'
                const status = item.status ?? 'Unknown'
                const createdAt =
                  item.created_at ?? item.uploaded_at ?? item.timestamp

                return (
                  <article
                    className="history-item"
                    key={id || `${filename}-${index}`}
                  >
                    <div className="history-file-icon">APK</div>

                    <div className="history-file-details">
                      <h3>{filename}</h3>
                      <p className="history-id">ID: {id || 'Unavailable'}</p>
                      <p className="history-date">{formatDate(createdAt)}</p>
                    </div>

                    <div className="history-actions">
                      <span
                        className={`history-status ${
                          String(status).toLowerCase() === 'completed'
                            ? 'complete'
                            : ''
                        }`}
                      >
                        <span className="status-dot" />
                        {status}
                      </span>

                      <button
                        className="open-investigation-button"
                        type="button"
                        disabled={!id || Boolean(openingId) || loading}
                        onClick={() => openSavedAnalysis(id)}
                      >
                        {openingId === id
                          ? 'Loading Report...'
                          : 'View Report ↗'}
                      </button>

                      <label className="history-compare">
                        <input
                          type="checkbox"
                          checked={compareIds.includes(id)}
                          disabled={
                            !id ||
                            (!compareIds.includes(id) && compareIds.length >= 2)
                          }
                          onChange={() => toggleComparison(id)}
                        />
                        Compare
                      </label>
                    </div>
                  </article>
                )
              })}
            </div>
          ) : (
            !historyError && (
              <p className="muted">
                No saved investigations yet. Upload an APK to get started.
              </p>
            )
          )}

          <p className="history-note">
            Saved analysis reports are stored on the backend and remain available after refresh.
          </p>

          <button
            className="analyze-button"
            type="button"
            disabled={compareIds.length !== 2 || comparisonLoading}
            onClick={compareInvestigations}
          >
            {comparisonLoading
              ? 'Loading Comparison...'
              : `Compare Selected APKs (${compareIds.length}/2)`}
          </button>

          {comparison && (
            <div className="comparison-results">
              <h3 className="subheading">APK Comparison</h3>
              <div style={{ overflowX: 'auto' }}>
                <table>
                  <thead>
                    <tr>
                      <th>Metric</th>
                      {comparison.map((item) => (
                        <th key={item.id}>{item.filename}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {[
                      ['Package', 'packageName'],
                      ['Version', 'version'],
                      ['SHA-256', 'sha256'],
                      ['Risk Score', 'riskScore'],
                      ['Risk Level', 'riskLevel'],
                      ['Security Findings', 'findingCount'],
                      ['Permissions', 'permissionsCount'],
                      ['IoCs Returned', 'iocCount'],
                    ].map(([label, key]) => (
                      <tr key={key}>
                        <td>{label}</td>
                        {comparison.map((item) => (
                          <td key={item.id} style={{ overflowWrap: 'anywhere' }}>
                            {item[key] ?? 'Not available'}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <button
                className="choose-button"
                type="button"
                onClick={() => {
                  setComparison(null)
                  setCompareIds([])
                }}
              >
                Clear Comparison
              </button>
            </div>
          )}
        </section>

        <section className="results-card">
          <div className="section-title">
            <div>
              <p className="eyebrow">ANALYSIS WORKFLOW</p>
              <h2>Investigation Pipeline</h2>
            </div>
            <span className="file-badge">
              {result ? 'RESULT LOADED' : 'READY'}
            </span>
          </div>

          <div className="pipeline-list">
            {stages.map((stage, index) => (
              <div className="pipeline-stage" key={stage.name}>
                <div className="pipeline-number">
                  {stage.complete
                    ? '✓'
                    : String(index + 1).padStart(2, '0')}
                </div>

                <div className="pipeline-copy">
                  <strong>{stage.name}</strong>
                  <span>{stage.detail}</span>
                </div>

                <span className="pipeline-status">
                  {stage.complete ? 'Completed' : 'Pending'}
                </span>
              </div>
            ))}
          </div>

          <p className="demo-note">
            The pipeline reflects information available in the selected result.
            It does not imply that full malware or runtime analysis is integrated.
          </p>
        </section>

        {result && (
          <div ref={resultsRef} id="analysis-results" tabIndex={-1}>
            <section className="results-card">
              <div className="section-title">
                <div>
                  <p className="eyebrow">AUTOMATED ASSESSMENT</p>
                  <h2>{result.malware_verdict || 'NOT_DETERMINED'}</h2>
                </div>
                <span className="file-badge">
                  {result.assessment_confidence || 'UNKNOWN'} CONFIDENCE
                </span>
              </div>
              <div className="metadata-grid">
                <div>
                  <span>Assessment Basis</span>
                  <strong>{result.assessment_basis || 'Not provided'}</strong>
                </div>
                <div>
                  <span>Static Review Priority</span>
                  <strong>
                    {riskScore !== null && riskScore !== undefined
                      ? `${riskScore} (${riskLevel})`
                      : riskLevel}
                  </strong>
                </div>
                <div>
                  <span>ML Prediction</span>
                  <strong>{result.assessment?.ml_prediction ?? 'Unavailable'}</strong>
                </div>
                <div>
                  <span>Model Scores (not probabilities)</span>
                  <strong>
                    {Object.entries(
                      result.assessment?.ml_model_scores ?? result.ml_classification?.model_scores ?? {}
                    ).map(([label, score]) =>
                      `${label}: ${Number(score).toFixed(3)}`
                    ).join(' · ') || 'Unavailable'}
                  </strong>
                </div>
                <div>
                  <span>Feature Coverage</span>
                  <strong>
                    {result.feature_coverage?.total
                      ? `${result.feature_coverage.known}/${result.feature_coverage.total} (${(Number(result.feature_coverage.fraction) * 100).toFixed(1)}%)`
                      : 'Unavailable'}
                  </strong>
                </div>
              </div>
              {Array.isArray(result.assessment_reasons) && result.assessment_reasons.length > 0 ? (
                <>
                  <h3 className="subheading">Reasons and evidence</h3>
                  <ul className="permission-list">
                    {result.assessment_reasons.map((reason, index) => (
                      <li key={index}>{typeof reason === 'string' ? reason : JSON.stringify(reason)}</li>
                    ))}
                  </ul>
                </>
              ) : (
                <p className="muted">The backend returned no specific verdict reasons.</p>
              )}
              <h3 className="subheading">Analyzer coverage</h3>
              <div className="metadata-grid">
                {[
                  ['Analyzers', result.analyzer_coverage?.analyzers_total],
                  ['Completed', result.analyzer_coverage?.completed],
                  ['Completed with warnings', result.analyzer_coverage?.completed_with_warnings],
                  ['Failed or skipped', result.analyzer_coverage?.failed_or_skipped],
                  ['Not performed', result.analyzer_coverage?.not_performed],
                ].map(([label, value]) => (
                  <div key={label}>
                    <span>{label}</span>
                    <strong>{value ?? 'Unavailable'}</strong>
                  </div>
                ))}
              </div>
              {Object.keys(result.analyzer_issues ?? {}).length > 0 && (
                <ul className="permission-list">
                  {Object.entries(result.analyzer_issues).map(([name, issue]) => (
                    <li key={name}>
                      <strong>{name}: {issue.status ?? 'incomplete'}</strong>
                      {[...(issue.errors ?? []), ...(issue.warnings ?? [])].map((message, index) => (
                        <p key={index}>
                          {typeof message === 'string'
                            ? message
                            : [message.source_file, message.error ?? message.message]
                                .filter(Boolean)
                                .join(': ') || JSON.stringify(message)}
                        </p>
                      ))}
                    </li>
                  ))}
                </ul>
              )}
              <p className="demo-note">
                ML scores are uncalibrated model outputs. This automated assessment supports review; it is not proof of malicious behavior or a human analyst verdict.
              </p>
            </section>

            <section className="results-card">
              <div className="section-title">
                <div>
                  <p className="eyebrow">INVESTIGATION DETAILS</p>
                  <h2>APK Metadata</h2>
                  <p className="muted">
                    {activeFilename || 'Selected APK investigation'}
                  </p>
                </div>
                <span className="file-badge">ANALYSIS LOADED</span>
              </div>

              <div className="metadata-grid">
                <div>
                  <span>Application Name</span>
                  <strong>{metadata.app_name || 'Unavailable'}</strong>
                </div>
                <div>
                  <span>Package Name</span>
                  <strong>{metadata.package_name || 'Unavailable'}</strong>
                </div>
                <div>
                  <span>Version</span>
                  <strong>{metadata.version_name || 'Unavailable'}</strong>
                </div>
                <div>
                  <span>File Size</span>
                  <strong>
                    {metadata.file_size_bytes != null
                      ? `${(Number(metadata.file_size_bytes) / 1024).toFixed(2)} KB`
                      : metadata.file_size_kb != null
                        ? `${Number(metadata.file_size_kb).toFixed(2)} KB`
                        : result.file_size_bytes != null
                          ? `${(Number(result.file_size_bytes) / 1024).toFixed(2)} KB`
                          : 'Unavailable'}
                  </strong>
                </div>
                <div className="hash-field">
                  <span>SHA-256 Fingerprint</span>
                  <code>{getSha256(result) || 'Unavailable'}</code>
                </div>
                <div>
                  <span>Declared Permissions</span>
                  <strong>{permissions.length}</strong>
                </div>
                <div>
                  <span>Version Code</span>
                  <strong>{metadata.version_code ?? 'Unavailable'}</strong>
                </div>
              </div>
            </section>

            <section className="results-card">
              <div className="section-title">
                <div>
                  <p className="eyebrow">STATIC ANALYSIS</p>
                  <h2>Security Findings</h2>
                </div>
                <span className="file-badge">
                  {findings.length} FINDINGS
                </span>
              </div>

              <div className="metadata-grid">
                <div>
                  <span>Risk Score</span>
                  <strong>
                    {riskScore !== null && riskScore !== undefined
                      ? `${riskScore}/100`
                      : 'Not provided'}
                  </strong>
                </div>
                <div>
                  <span>Risk Level</span>
                  <strong>{riskLevel}</strong>
                </div>
                <div>
                  <span>High</span>
                  <strong>{severityCounts.high}</strong>
                </div>
                <div>
                  <span>Medium</span>
                  <strong>{severityCounts.medium}</strong>
                </div>
                <div>
                  <span>Low</span>
                  <strong>{severityCounts.low}</strong>
                </div>
                <div>
                  <span>Total Findings</span>
                  <strong>{findings.length}</strong>
                </div>
              </div>

              {findings.length > 0 ? (
                <ul className="permission-list">
                  {findings.map((item, index) => (
                    <li key={`${getFindingTitle(item)}-${index}`}>
                      <strong>
                        {typeof item === 'string'
                          ? 'Finding'
                          : `[${item.severity ?? 'Unclassified'}]`}
                      </strong>{' '}
                      {getFindingTitle(item)}

                      {getFindingDescription(item) && (
                        <p>{getFindingDescription(item)}</p>
                      )}

                      {typeof item !== 'string' && item.evidence && (
                        <p>Evidence: {String(item.evidence)}</p>
                      )}

                      {typeof item !== 'string' && item.source && (
                        <p>Source: {String(item.source)}</p>
                      )}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="muted">
                  No security findings were returned in this response.
                  This does not guarantee that the APK is safe.
                </p>
              )}

              <p className="demo-note">
                Permission indicators and risk scores are preliminary screening
                signals, not proof of malware. Malware verdict:{' '}
                {result.malware_verdict || 'Not determined'}.
              </p>

              {Array.isArray(result.analysis_limitations) &&
                result.analysis_limitations.length > 0 && (
                  <>
                    <h3 className="subheading">Analysis Limitations</h3>
                    <ul className="permission-list">
                      {result.analysis_limitations.map((item, index) => (
                        <li key={index}>
                          {typeof item === 'string'
                            ? item
                            : JSON.stringify(item)}
                        </li>
                      ))}
                    </ul>
                  </>
                )}
            </section>

            <section className="results-card">
              <div className="section-title">
                <div>
                  <p className="eyebrow">PERMISSION REVIEW</p>
                  <h2>Declared Android Permissions</h2>
                </div>
                <span className="file-badge">
                  {permissions.length} PERMISSIONS
                </span>
              </div>

              {permissions.length > 0 ? (
                <ul className="permission-list">
                  {permissions.map((item, index) => (
                    <li key={index}>
                      {typeof item === 'string'
                        ? item
                        : item.permission ??
                          item.name ??
                          JSON.stringify(item)}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="muted">
                  No permission list was returned by the connected parser.
                </p>
              )}
            </section>

            <section className="results-card">
              <div className="section-title">
                <div>
                  <p className="eyebrow">INDICATORS OF COMPROMISE</p>
                  <h2>IoC Review</h2>
                </div>
                <span className="file-badge">
                  {iocGroups.reduce(
                    (total, group) => total + group.items.length,
                    0
                  )}{' '}
                  INDICATORS
                </span>
              </div>

              {iocGroups.length > 0 ? (
                iocGroups.map((group) => (
                  <div key={group.key}>
                    <h3 className="subheading">{group.label}</h3>
                    <ul className="permission-list">
                      {group.items.map((item, index) => (
                        <li key={`${group.key}-${index}`}>
                          <code>{item}</code>
                        </li>
                      ))}
                    </ul>
                  </div>
                ))
              ) : (
                <p className="muted">
                  No IoCs were returned in this analysis response. IoC extraction
                  must be provided by the connected analysis engine before
                  actual URLs, domains, IP addresses, or hashes can appear here.
                </p>
              )}
            </section>

            <div className="result-actions">
              <button
                className="analyze-button"
                type="button"
                onClick={downloadReport}
              >
                Download JSON Report ↓
              </button>

              <button
                className="choose-button"
                type="button"
                onClick={() => window.print()}
              >
                Print / Save as PDF
              </button>

              <button
                className="choose-button"
                type="button"
                onClick={resetInvestigation}
              >
                + New Investigation
              </button>
            </div>
          </div>
        )}

        <section className="results-card" id="report">
          <div className="section-title">
            <div>
              <p className="eyebrow">FORENSIC REPORTS</p>
              <h2>Investigation Report</h2>
            </div>
            <span className="file-badge">JSON</span>
          </div>

          <p className="muted">
            {result
              ? 'Export the selected investigation with its available metadata, findings, permissions, and IoCs.'
              : 'Open a saved investigation or upload an APK to enable report export.'}
          </p>

          <button
            className="analyze-button"
            type="button"
            disabled={!result}
            onClick={downloadReport}
          >
            Download Investigation Report ↓
          </button>
        </section>

        <footer>
          <span>Sentinel APK · Android Security &amp; Forensics</span>
          <span>Local development environment</span>
        </footer>
      </main>
    </div>
  )
}

export default App
