
import { useState } from 'react'
import './App.css'

function App() {
  const [file, setFile] = useState(null)
  const [loading, setLoading] = useState(false)
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')
  const [reportMessage, setReportMessage] = useState('')

  const findings = result?.security_findings ?? []
  const permissions = result?.metadata?.permissions ?? []
  const severityCounts = result?.severity_counts ?? {}

  const highCount = severityCounts.high ?? findings.filter(
    (item) => item.severity?.toLowerCase() === 'high'
  ).length

  const mediumCount = severityCounts.medium ?? findings.filter(
    (item) => item.severity?.toLowerCase() === 'medium'
  ).length

  const lowCount = severityCounts.low ?? findings.filter(
    (item) => item.severity?.toLowerCase() === 'low'
  ).length

  async function uploadApk(event) {
    event.preventDefault()

    if (!file) {
      setError('Please select an APK file first.')
      return
    }

    if (!file.name.toLowerCase().endsWith('.apk')) {
      setError('Please select a valid .apk file.')
      return
    }

    if (file.size > 200 * 1024 * 1024) {
      setError('APK exceeds the 200 MB limit.')
      return
    }

    setLoading(true)
    setError('')
    setResult(null)
    setReportMessage('')

    const formData = new FormData()
    formData.append('file', file)

    try {
      const response = await fetch(
        'http://127.0.0.1:8000/upload-apk',
        {
          method: 'POST',
          body: formData,
        }
      )

      const data = await response.json()

      if (!response.ok) {
        throw new Error(
          typeof data.detail === 'string'
            ? data.detail
            : 'APK upload failed.'
        )
      }

      setResult(data)
    } catch (err) {
      setError(
        err.message.includes('Failed to fetch')
          ? 'Backend is not reachable. Make sure FastAPI is running on port 8000.'
          : err.message
      )
    } finally {
      setLoading(false)
    }
  }

  function downloadReport() {
    const report = {
      project: 'Sentinel APK Security Platform',
      report_type: result
        ? 'APK Metadata and Permission Findings'
        : 'Demo report template',
      generated_at: new Date().toISOString(),
      filename: result?.metadata?.file_name ?? file?.name ?? null,
      file_size_bytes: result?.metadata?.file_size_bytes ?? null,
      file_size_kb: result?.metadata?.file_size_kb ?? null,
      sha256: result?.metadata?.sha256 ?? null,
      analysis_status: result?.analysis_status ?? 'No APK analyzed',
      security_analysis_status:
        result?.security_analysis_status ?? 'Not started',
      metadata: result?.metadata ?? null,
      finding_count: result?.finding_count ?? findings.length,
      severity_counts: result?.severity_counts ?? {
        high: highCount,
        medium: mediumCount,
        low: lowCount,
        total: findings.length,
      },
      security_findings: findings,
      risk_score: result?.risk_score ?? null,
      risk_level: result?.risk_level ?? null,
      risk_score_method: result?.risk_score_method ?? null,
      risk_score_note: result?.risk_score_note ?? null,
      malware_verdict: result?.malware_verdict ?? 'Not determined',
      analysis_limitations: result?.analysis_limitations ?? [
        'Permission indicators do not confirm malware.',
        'Code-level malware scanning is not integrated.',
        'Runtime behavioral analysis is not integrated.',
        'The risk score is a screening score, not a probability.',
      ],
      note: result
        ? 'The score is based on configured permission indicators. It is not a malware probability or confirmed malware verdict.'
        : 'Demo template only. No APK has been analyzed.',
    }

    const blob = new Blob(
      [JSON.stringify(report, null, 2)],
      { type: 'application/json' }
    )

    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')

    link.href = url
    link.download = result
      ? 'sentinel-investigation-report.json'
      : 'sentinel-demo-report.json'

    document.body.appendChild(link)
    link.click()
    link.remove()
    URL.revokeObjectURL(url)

    setReportMessage('Report download requested.')
  }

  function resetInvestigation() {
    setFile(null)
    setResult(null)
    setError('')
    setReportMessage('')
  }

  const stages = [
    {
      name: 'APK Upload',
      detail: 'File received and validated',
      complete: Boolean(result),
    },
    {
      name: 'Metadata Extraction',
      detail: 'Application details and SHA-256',
      complete: Boolean(result?.metadata),
    },
    {
      name: 'Permission Analysis',
      detail: 'Review of declared permissions',
      complete: Boolean(result?.security_analysis_status),
    },
    {
      name: 'Security Findings',
      detail: 'Permission-based risk indicators',
      complete: Boolean(
        result && Array.isArray(result.security_findings)
      ),
    },
    {
      name: 'Forensic Report',
      detail: 'JSON report available to download',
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
        <div className="nav-item active">▦ &nbsp; Dashboard</div>
        <div className="nav-item">⬆ &nbsp; APK Analysis</div>
        <div className="nav-item">◈ &nbsp; Threat Intelligence</div>
        <div className="nav-item">▤ &nbsp; Forensic Reports</div>

        <div className="sidebar-bottom">
          <span className="status-dot" />
          Backend connection
          <strong>API · Port 8000</strong>
        </div>
      </aside>

      <main className="main">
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
            <p className="eyebrow light">
              ANDROID APPLICATION FORENSICS
            </p>
            <h2>Understand what your APK is doing.</h2>
            <p>
              Inspect APK metadata, review sensitive permissions,
              and prepare a forensic investigation report.
            </p>
          </div>
          <div className="shield">⬡</div>
        </section>

        <section className="results-card">
          <div className="section-title">
            <div>
              <p className="eyebrow">SECURITY OVERVIEW</p>
              <h2>Investigation Summary</h2>
            </div>
            <span className="file-badge">
              {result ? 'ANALYZED' : 'READY'}
            </span>
          </div>

          <div className="metadata-grid">
            <div>
              <span>Files Analyzed</span>
              <strong>{result ? 1 : 0}</strong>
            </div>
            <div>
              <span>High Indicators</span>
              <strong>{result ? highCount : '—'}</strong>
            </div>
            <div>
              <span>Medium Indicators</span>
              <strong>{result ? mediumCount : '—'}</strong>
            </div>
            <div>
              <span>Analysis Status</span>
              <strong>
                {loading
                  ? 'Processing'
                  : result
                    ? 'Completed'
                    : 'Waiting'}
              </strong>
            </div>
          </div>

          <p className="demo-note">
            {result
              ? `${findings.length} permission-based indicator(s) returned by the backend.`
              : 'Upload a valid APK to begin your investigation.'}
          </p>
        </section>

        <section className="upload-card">
          <div className="section-title">
            <div>
              <p className="eyebrow">NEW INVESTIGATION</p>
              <h2>Upload APK file</h2>
            </div>
            <span className="file-badge">.APK</span>
          </div>

          <form onSubmit={uploadApk}>
            <label className="dropzone">
              <input
                type="file"
                accept=".apk,application/vnd.android.package-archive"
                onChange={(event) => {
                  setFile(event.target.files?.[0] || null)
                  setError('')
                  setResult(null)
                  setReportMessage('')
                }}
              />

              <span className="upload-icon">↑</span>
              <strong>
                {file ? file.name : 'Choose an APK to investigate'}
              </strong>
              <span>
                {file
                  ? `${(file.size / 1024 / 1024).toFixed(2)} MB`
                  : 'Select a file · Maximum 200 MB'}
              </span>
              <span className="choose-button">Browse files</span>
            </label>

            {error && <p className="error-message">{error}</p>}

            <button
              className="analyze-button"
              type="submit"
              disabled={loading}
            >
              {loading ? 'Processing APK...' : 'Upload & Analyze APK →'}
            </button>
          </form>

          <p className="privacy-note">
            Files are processed by your local backend. Only upload
            APKs you are authorized to examine.
          </p>
        </section>

        <section className="results-card">
          <div className="section-title">
            <div>
              <p className="eyebrow">ANALYSIS WORKFLOW</p>
              <h2>Investigation Pipeline</h2>
            </div>
            <span className="file-badge">
              {result ? 'RESULT RECEIVED' : loading ? 'PROCESSING' : 'READY'}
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
            This pipeline represents the currently implemented workflow.
            Full malware detection and runtime behavioural analysis
            are not integrated yet.
          </p>
        </section>

        {result && (
          <>
            <section className="results-card">
              <div className="section-title">
                <div>
                  <p className="eyebrow">UPLOAD SUCCESSFUL</p>
                  <h2>APK Metadata</h2>
                </div>
                <span className="result-badge">Metadata extracted</span>
              </div>

              <div className="metadata-grid">
                <div>
                  <span>Application Name</span>
                  <strong>
                    {result.metadata?.app_name || 'Unavailable'}
                  </strong>
                </div>
                <div>
                  <span>Package Name</span>
                  <strong>
                    {result.metadata?.package_name || 'Unavailable'}
                  </strong>
                </div>
                <div>
                  <span>Version</span>
                  <strong>
                    {result.metadata?.version_name || 'Unavailable'}
                  </strong>
                </div>
                <div>
                  <span>File Size</span>
                  <strong>
                    {result.metadata?.file_size_bytes != null
                      ? `${(result.metadata.file_size_bytes / 1024).toFixed(2)} KB`
                      : result.metadata?.file_size_kb != null
                        ? `${Number(result.metadata.file_size_kb).toFixed(2)} KB`
                        : 'Unavailable'}
                  </strong>
                </div>
                <div className="hash-field">
                  <span>SHA-256 Fingerprint</span>
                  <code>
                    {result.metadata?.sha256 || 'Unavailable'}
                  </code>
                </div>
                <div>
                  <span>Requested Permissions</span>
                  <strong>{permissions.length}</strong>
                </div>
              </div>

              <h3 className="subheading">Android Permissions</h3>

              {permissions.length > 0 ? (
                <ul className="permission-list">
                  {permissions.map((permission) => (
                    <li key={permission}>{permission}</li>
                  ))}
                </ul>
              ) : (
                <p className="muted">
                  No permissions returned by the parser.
                </p>
              )}
            </section>

            <section className="results-card">
              <div className="section-title">
                <div>
                  <p className="eyebrow">STATIC ANALYSIS</p>
                  <h2>Security Findings</h2>
                </div>
                <span className="file-badge">
                  {findings.length} INDICATORS
                </span>
              </div>

              <div className="metadata-grid">
                <div>
                  <span>Risk Score</span>
                  <strong>
                    {Number.isFinite(result.risk_score)
                      ? `${result.risk_score}/100`
                      : 'Unavailable'}
                  </strong>
                </div>
                <div>
                  <span>Risk Level</span>
                  <strong>{result.risk_level || 'Unavailable'}</strong>
                </div>
                <div>
                  <span>High</span>
                  <strong>{highCount}</strong>
                </div>
                <div>
                  <span>Medium</span>
                  <strong>{mediumCount}</strong>
                </div>
                <div>
                  <span>Low</span>
                  <strong>{lowCount}</strong>
                </div>
                <div>
                  <span>Total Indicators</span>
                  <strong>{result.finding_count ?? findings.length}</strong>
                </div>
              </div>

              <p className="demo-note">
                {result.risk_score_note ||
                  'This score summarizes configured permission indicators. It is not a malware probability or a confirmed malware verdict.'}
              </p>

              {findings.length > 0 ? (
                <ul className="permission-list">
                  {findings.map((finding, index) => (
                    <li key={`${finding.permission}-${index}`}>
                      <strong>
                        [{finding.severity || 'Unclassified'}]
                      </strong>{' '}
                      {finding.permission}
                      <p>
                        {finding.description || 'No description provided.'}
                      </p>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="muted">
                  No permission-based indicators were returned.
                  This does not guarantee that the APK is safe.
                </p>
              )}

              <p className="demo-note">
                {result.security_analysis_status ||
                  'Permission review status unavailable.'}{' '}
                These are risk indicators, not a confirmed malware verdict.
              </p>

              {result.analysis_limitations?.length > 0 && (
                <>
                  <h3 className="subheading">Analysis Limitations</h3>
                  <ul className="permission-list">
                    {result.analysis_limitations.map((limitation) => (
                      <li key={limitation}>{limitation}</li>
                    ))}
                  </ul>
                </>
              )}
            </section>
          </>
        )}

        <section className="results-card">
          <div className="section-title">
            <div>
              <p className="eyebrow">FORENSIC REPORTS</p>
              <h2>Investigation Report</h2>
            </div>
            <span className="file-badge">JSON</span>
          </div>

          <p className="muted">
            {result
              ? 'Download the metadata, SHA-256, risk score, permission findings and analysis limitations as JSON.'
              : 'Download a demo report template, or upload an APK first.'}
          </p>

          <button
            className="analyze-button"
            type="button"
            onClick={downloadReport}
          >
            {result
              ? 'Download Investigation Report ↓'
              : 'Download Demo Report ↓'}
          </button>

          {reportMessage && (
            <p className="muted">{reportMessage}</p>
          )}
        </section>

        {result && (
          <button
            className="analyze-button"
            type="button"
            onClick={resetInvestigation}
          >
            Start New Investigation
          </button>
        )}

        <footer>
          <span>Sentinel APK · Android Security & Forensics</span>
          <span>Development build · Local environment</span>
        </footer>
      </main>
    </div>
  )
}

export default App

