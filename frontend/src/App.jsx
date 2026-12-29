import { useState } from "react";
import "./App.css";

import CertificatePage from "./pages/Certificate";
import AssessmentPage from "./pages/Assessment";

const API_BASE =
  import.meta.env.VITE_API_URL || "http://127.0.0.1:8000";

// ==========================================
// COMMON FUNCTIONS
// ==========================================

function formatDate(value) {
  if (!value) return "—";

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) return value;

  return date.toLocaleString("vi-VN", {
    dateStyle: "medium",
    timeStyle: "short",
  });
}

function getErrorMessage(data, fallback) {
  if (typeof data?.detail === "string") {
    return data.detail;
  }

  if (Array.isArray(data?.detail)) {
    return data.detail
      .map((item) => item.msg)
      .join(", ");
  }

  return fallback;
}

// ==========================================
// MAIN APPLICATION
// ==========================================

function App() {

  // ========================================
  // PAGE NAVIGATION
  // ========================================

  const [activePage, setActivePage] = useState("scanner");

  const pageInformation = {
    scanner: {
      title: "TLS Scanner",
      breadcrumb: "TLS Scanner",
    },

    certificate: {
      title: "Certificate Analyzer",
      breadcrumb: "Certificate Analyzer",
    },

    assessment: {
      title: "Security Assessment",
      breadcrumb: "Security Assessment",
    },
  };

  const currentPage =
    pageInformation[activePage] || pageInformation.scanner;

  // ========================================
  // TLS SCANNER STATES
  // ========================================

  const [domain, setDomain] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");

  // ========================================
  // TLS SCANNER API
  // ========================================

  async function handleScan(event) {
    event.preventDefault();

    const cleanDomain = domain.trim();

    if (!cleanDomain) {
      setError("Vui lòng nhập tên miền cần kiểm tra.");
      return;
    }

    setLoading(true);
    setError("");
    setResult(null);

    try {
      const response = await fetch(
        `${API_BASE}/api/tls/scan`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Accept: "application/json",
          },
          body: JSON.stringify({
            domain: cleanDomain,
          }),
        }
      );

      const data = await response.json();

      if (!response.ok) {
        throw new Error(
          getErrorMessage(
            data,
            "Không thể kiểm tra website."
          )
        );
      }

      if (!data.success || !data.data) {
        throw new Error(
          "Dữ liệu trả về từ Backend không hợp lệ."
        );
      }

      setResult(data.data);

    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Không thể kết nối đến máy chủ."
      );

    } finally {
      setLoading(false);
    }
  }

  // ========================================
  // TLS RESULT DATA
  // ========================================

  const certificate = result?.certificate;
  const tls = result?.tls;
  const security = result?.security;

  // ========================================
  // MAIN RETURN
  // ========================================

  return (
    <main className="app-shell">

      {/* ====================================
          SIDEBAR
      ==================================== */}

      <aside className="sidebar">

        {/* BRAND */}

        <a
          href="#home"
          className="brand"
          onClick={() => setActivePage("scanner")}
        >
          <span className="brand-icon">T</span>
          <span>TLS Guardian</span>
        </a>

        {/* MAIN MENU */}

        <div className="side-label">
          MAIN MENU
        </div>

        <button
          type="button"
          className={`nav-item ${
            activePage === "scanner" ? "active" : ""
          }`}
          onClick={() => setActivePage("scanner")}
        >
          <span>⌕</span>
          TLS Scanner
        </button>

        {/* SECURITY TOOLS */}

        <div className="side-label side-label-lower">
          SECURITY TOOLS
        </div>

        <button
          type="button"
          className={`nav-item ${
            activePage === "certificate" ? "active" : ""
          }`}
          onClick={() => setActivePage("certificate")}
        >
          <span>◇</span>
          Certificate Analyzer
        </button>

        <button
          type="button"
          className={`nav-item ${
            activePage === "assessment" ? "active" : ""
          }`}
          onClick={() => setActivePage("assessment")}
        >
          <span>◈</span>
          Security Assessment
        </button>

        {/* SIDEBAR FOOTER */}

        <div className="sidebar-bottom">

          <span className="mini-shield">
            ◆
          </span>

          <div>
            <strong>TLS Guardian</strong>
            <small>SSL/TLS Security Platform</small>
          </div>

        </div>

      </aside>

      {/* ====================================
          MAIN PANEL
      ==================================== */}

      <section className="main-panel">

        {/* TOPBAR */}

        <header className="topbar">

          <div>
            <span className="breadcrumb">
              Workspace
            </span>

            <span className="breadcrumb-separator">
              /
            </span>

            <strong>
              {currentPage.breadcrumb}
            </strong>
          </div>

        </header>

        {/* ==================================
            PAGE CONTENT
        ================================== */}

        <div className="content" id="home">

          {/* ==================================
              PAGE 1: TLS SCANNER
          ================================== */}

          {activePage === "scanner" && (

            <section className="scanner-page">

              {/* PAGE HEADING */}

              <div className="page-heading">

                <div>

                  <div className="eyebrow">
                    TRANSPORT LAYER SECURITY ANALYZER
                  </div>

                  <h1>TLS Scanner</h1>

                  <p>
                    Kiểm tra kết nối HTTPS, phân tích chứng chỉ số
                    và đánh giá cấu hình bảo mật TLS.
                  </p>

                </div>

              </div>

              {/* SCANNER FORM */}

              <section className="scanner-form">

                <form onSubmit={handleScan}>

                  <label htmlFor="domain-input">
                    WEBSITE DOMAIN
                  </label>

                  <div className="scanner-input-row">

                    <div className="domain-input-wrapper">

                      <span>⌕</span>

                      <input
                        id="domain-input"
                        value={domain}
                        onChange={(event) =>
                          setDomain(event.target.value)
                        }
                        placeholder="Nhập tên miền, ví dụ: google.com"
                        autoComplete="off"
                        spellCheck={false}
                        maxLength={2048}
                      />

                    </div>

                    <button
                      className="button-primary scan-button"
                      type="submit"
                      disabled={loading}
                    >
                      {loading
                        ? "Đang quét..."
                        : "⌕ Scan Website"}
                    </button>

                  </div>

                  <div className="scanner-hint">
                    ⓘ Nhập tên miền để kiểm tra kết nối TLS
                    trên cổng 443.
                  </div>

                </form>

              </section>

              {/* ERROR MESSAGE */}

              {error && (

                <div className="alert alert-error">
                  <strong>Scan thất bại:</strong>
                  {" "}
                  {error}
                </div>

              )}

              {/* LOADING */}

              {loading && (

                <div className="scan-loading-panel">

                  <span className="loading-spinner large" />

                  <strong>
                    Đang phân tích kết nối TLS...
                  </strong>

                  <p>
                    Đang thiết lập kết nối, xác thực chứng chỉ
                    và thu thập thông tin bảo mật.
                  </p>

                </div>

              )}

              {/* EMPTY STATE */}

              {!result && !loading && !error && (

                <div className="scanner-empty">

                  <div className="scanner-empty-icon">
                    ⌕
                  </div>

                  <h2>
                    Sẵn sàng kiểm tra website
                  </h2>

                  <p>
                    Nhập tên miền để bắt đầu phân tích phiên bản TLS,
                    Cipher Suite và chứng chỉ X.509.
                  </p>

                  <button
                    type="button"
                    className="example-domain"
                    onClick={() => setDomain("google.com")}
                  >
                    Thử với google.com →
                  </button>

                </div>

              )}

              {/* ==================================
                  TLS SCAN RESULTS
              ================================== */}

              {result && certificate && tls && (

                <section className="tls-results">

                  {/* RESULT HEADER */}

                  <div className="result-heading">

                    <div>

                      <div className="eyebrow">
                        SCAN RESULTS
                      </div>

                      <h2>
                        {result.domain}
                      </h2>

                      <p>
                        IP: {result.server_ip}
                        {" · "}
                        Port: {result.port}
                      </p>

                      <p>
                        Thời gian: {formatDate(result.scan_time)}
                      </p>

                    </div>

                    <div
                      className={`result-badge ${
                        certificate.verified
                          ? "badge-good"
                          : "badge-danger"
                      }`}
                    >
                      ●{" "}

                      {certificate.verified
                        ? "Certificate Verified"
                        : "Certificate Not Verified"}

                    </div>

                  </div>

                  {/* SUMMARY CARDS */}

                  <div className="stats-grid">

                    <StatCard
                      label="TLS Version"
                      value={tls.version}
                      icon="⇄"
                      tone="blue"
                    />

                    <StatCard
                      label="Certificate"
                      value={
                        certificate.verified
                          ? "Valid"
                          : "Invalid"
                      }
                      icon="◇"
                      tone={
                        certificate.verified
                          ? "green"
                          : "red"
                      }
                    />

                    <StatCard
                      label="Public Key"
                      value={certificate.public_key_algorithm}
                      icon="⌑"
                      tone="blue"
                    />

                    <StatCard
                      label="Key Size"
                      value={
                        certificate.public_key_size
                          ? `${certificate.public_key_size} bit`
                          : "—"
                      }
                      icon="▣"
                      tone="amber"
                    />

                  </div>

                  {/* TLS CONNECTION DETAILS */}

                  <section className="result-panel">

                    <PanelHeading
                      icon="⇄"
                      title="TLS Connection Details"
                      description="Thông tin kết nối bảo mật được thương lượng."
                    />

                    <div className="detail-grid">

                      <DetailItem
                        label="TLS Version"
                        value={tls.version}
                      />

                      <DetailItem
                        label="Cipher Suite"
                        value={tls.cipher_suite}
                      />

                      <DetailItem
                        label="Cipher Protocol"
                        value={tls.cipher_protocol}
                      />

                      <DetailItem
                        label="Secret Bits"
                        value={
                          tls.secret_bits != null
                            ? `${tls.secret_bits} bit`
                            : "—"
                        }
                      />

                      <DetailItem
                        label="ALPN"
                        value={tls.alpn || "Không xác định"}
                      />

                      <DetailItem
                        label="Server IP"
                        value={result.server_ip}
                      />

                    </div>

                  </section>

                  {/* X.509 CERTIFICATE INFORMATION */}

                  <section className="result-panel">

                    <PanelHeading
                      icon="◇"
                      title="X.509 Certificate Information"
                      description="Thông tin chứng chỉ số của máy chủ."
                    />

                    <div className="detail-grid">

                      <DetailItem
                        label="Common Name"
                        value={certificate.common_name}
                      />

                      <DetailItem
                        label="Issuer"
                        value={certificate.issuer}
                      />

                      <DetailItem
                        label="Public Key Algorithm"
                        value={certificate.public_key_algorithm}
                      />

                      <DetailItem
                        label="Signature Algorithm"
                        value={certificate.signature_algorithm}
                      />

                      <DetailItem
                        label="Valid From"
                        value={formatDate(certificate.valid_from)}
                      />

                      <DetailItem
                        label="Valid Until"
                        value={formatDate(certificate.valid_until)}
                      />

                      <DetailItem
                        label="Serial Number"
                        value={certificate.serial_number}
                      />

                    </div>

                    {/* FINGERPRINT */}

                    <div className="fingerprint-block">

                      <label>
                        SHA-256 CERTIFICATE FINGERPRINT
                      </label>

                      <code>
                        {certificate.sha256_fingerprint}
                      </code>

                    </div>

                    {/* SAN */}

                    <div className="san-block">

                      <label>
                        SUBJECT ALTERNATIVE NAMES (SAN)
                      </label>

                      <div className="san-list">

                        {(certificate.dns_names || [])
                          .slice(0, 15)
                          .map((name, index) => (

                            <span
                              className="san-tag"
                              key={`${name}-${index}`}
                            >
                              {name}
                            </span>

                          ))}

                        {(certificate.dns_names || []).length > 15 && (

                          <span className="san-more">

                            +{certificate.dns_names.length - 15}
                            {" "}
                            tên miền khác

                          </span>

                        )}

                      </div>

                    </div>

                  </section>

                  {/* QUICK SECURITY CHECKS */}

                  {security && (

                    <section className="result-panel">

                      <PanelHeading
                        icon="◈"
                        title="Quick Security Checks"
                        description="Các kiểm tra bảo mật nhanh trong quá trình quét TLS."
                      />

                      <div className="security-check-list">

                        <SecurityCheck
                          label="Certificate Verification"
                          success={security.certificate_verified}
                          description={
                            security.certificate_verified
                              ? "Chứng chỉ được xác thực thành công."
                              : certificate.verification_error ||
                                "Không xác thực được chứng chỉ."
                          }
                        />

                        <SecurityCheck
                          label="Certificate Validity"
                          success={security.certificate_time_valid}
                          description={
                            security.certificate_time_valid
                              ? "Chứng chỉ đang trong thời hạn hiệu lực."
                              : "Chứng chỉ chưa có hiệu lực hoặc đã hết hạn."
                          }
                        />

                        <SecurityCheck
                          label="HSTS"
                          success={security.hsts_enabled}
                          neutral={!security.hsts_enabled}
                          description={
                            security.hsts_enabled
                              ? security.hsts_header
                              : "Chưa phát hiện HSTS trong phản hồi HTTP HEAD."
                          }
                        />

                      </div>

                      <div className="assessment-note">
                        ⓘ Kết quả này phản ánh các thuộc tính
                        đã kiểm tra, không phải chứng nhận an toàn
                        toàn diện của website.
                      </div>

                    </section>

                  )}

                </section>

              )}

              {/* SCANNER FOOTER */}

              <footer className="footer">
                TLS Guardian · SSL/TLS Security Analysis Platform
              </footer>

            </section>

          )}

          {/* ==================================
              PAGE 2: CERTIFICATE ANALYZER
          ================================== */}

          {activePage === "certificate" && (
            <CertificatePage />
          )}

          {/* ==================================
              PAGE 3: SECURITY ASSESSMENT
          ================================== */}

          {activePage === "assessment" && (
            <AssessmentPage
              result={result}
              onGoToScanner={() => setActivePage("scanner")}
            />
          )}

        </div>

      </section>

    </main>
  );
}

// ==========================================
// REUSABLE COMPONENTS
// ==========================================

function StatCard({ label, value, icon, tone }) {
  return (

    <article className="stat-card">

      <div className={`stat-icon ${tone}`}>
        {icon}
      </div>

      <div>
        <span>{label}</span>
        <strong>{value || "—"}</strong>
      </div>

    </article>

  );
}

function PanelHeading({ icon, title, description }) {
  return (

    <div className="result-panel-heading">

      <div className="result-panel-icon">
        {icon}
      </div>

      <div>
        <h3>{title}</h3>
        <p>{description}</p>
      </div>

    </div>

  );

}

function DetailItem({ label, value }) {
  return (

    <div className="detail-item">

      <label>{label}</label>

      <strong>
        {value || "—"}
      </strong>

    </div>

  );

}

function SecurityCheck({
  label,
  success,
  description,
  neutral = false,
}) {

  const className = neutral
    ? "security-check neutral-check"
    : success
      ? "security-check success-check"
      : "security-check failed-check";

  return (

    <div className={className}>

      <div className="check-icon">
        {neutral ? "!" : success ? "✓" : "✕"}
      </div>

      <div className="check-content">
        <strong>{label}</strong>
        <p>{description}</p>
      </div>

      <span className="check-status">
        {neutral
          ? "Chưa phát hiện"
          : success
            ? "Đạt"
            : "Không đạt"}
      </span>

    </div>

  );

}

export default App;