
import { useState } from "react";

const API_BASE =
  import.meta.env.VITE_API_URL || "http://127.0.0.1:8000";

const extensionNames = {
  "2.5.29.15": "Key Usage",
  "2.5.29.37": "Extended Key Usage",
  "2.5.29.19": "Basic Constraints",
  "2.5.29.14": "Subject Key Identifier",
  "2.5.29.35": "Authority Key Identifier",
  "1.3.6.1.5.5.7.1.1": "Authority Information Access",
  "2.5.29.17": "Subject Alternative Name",
  "2.5.29.32": "Certificate Policies",
  "2.5.29.31": "CRL Distribution Points",
  "1.3.6.1.4.1.11129.2.4.2": "Signed Certificate Timestamp",
};

const usageLabels = {
  digital_signature: "Digital Signature",
  content_commitment: "Content Commitment",
  key_encipherment: "Key Encipherment",
  data_encipherment: "Data Encipherment",
  key_agreement: "Key Agreement",
  key_cert_sign: "Certificate Signing",
  crl_sign: "CRL Signing",
  encipher_only: "Encipher Only",
  decipher_only: "Decipher Only",
};

function formatDate(value) {
  if (!value) return "—";

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) return value;

  return date.toLocaleString("vi-VN", {
    dateStyle: "medium",
    timeStyle: "short",
  });
}

function CertificatePage() {
  const [domain, setDomain] = useState("");
  const [loading, setLoading] = useState(false);
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [showAllSAN, setShowAllSAN] = useState(false);

  async function analyzeCertificate(event) {
    event.preventDefault();

    if (!domain.trim()) {
      setError("Vui lòng nhập tên miền cần phân tích.");
      return;
    }

    setLoading(true);
    setError("");
    setData(null);
    setShowAllSAN(false);

    try {
      const response = await fetch(
        `${API_BASE}/api/certificate/analyze`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Accept: "application/json",
          },
          body: JSON.stringify({
            domain: domain.trim(),
          }),
        }
      );

      const result = await response.json();

      if (!response.ok) {
        throw new Error(
          typeof result.detail === "string"
            ? result.detail
            : "Không thể phân tích chứng chỉ."
        );
      }

      if (!result.success || !result.data) {
        throw new Error("Dữ liệu chứng chỉ không hợp lệ.");
      }

      setData(result.data);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Không thể kết nối Backend."
      );
    } finally {
      setLoading(false);
    }
  }

  const certificate = data?.certificate;
  const validity = certificate?.validity;
  const publicKey = certificate?.public_key;
  const signature = certificate?.signature;
  const san = certificate?.san;
  const chain = data?.certificate_chain;

  const keyUsages = certificate?.key_usage
    ? Object.entries(certificate.key_usage).filter(
        ([, value]) => value === true
      )
    : [];

  const sanNames = san?.dns_names || [];

  return (
    <div className="certificate-page">

      {/* HEADER */}
      <div className="page-heading">
        <div>
          <div className="eyebrow">
            X.509 PUBLIC KEY INFRASTRUCTURE ANALYZER
          </div>

          <h1>Certificate Analyzer</h1>

          <p>
            Phân tích chứng chỉ số, thông tin khóa công khai,
            các extension và chuỗi tin cậy CA.
          </p>
        </div>
      </div>

      {/* SEARCH */}
      <section className="scanner-form cert-search-form">
        <form onSubmit={analyzeCertificate}>
          <label htmlFor="certificate-domain">
            WEBSITE DOMAIN
          </label>

          <div className="scanner-input-row">
            <div className="domain-input-wrapper">
              <span>◇</span>

              <input
                id="certificate-domain"
                value={domain}
                onChange={(event) =>
                  setDomain(event.target.value)
                }
                placeholder="Nhập tên miền, ví dụ: google.com"
                autoComplete="off"
                spellCheck={false}
              />
            </div>

            <button
              type="submit"
              className="button-primary scan-button"
              disabled={loading}
            >
              {loading
                ? "Đang phân tích..."
                : "◇ Analyze Certificate"}
            </button>
          </div>

          <div className="scanner-hint">
            Phân tích chứng chỉ X.509 được máy chủ cung cấp
            qua kết nối TLS trên cổng 443.
          </div>
        </form>
      </section>

      {error && (
        <div className="alert alert-error">
          <strong>Phân tích thất bại:</strong> {error}
        </div>
      )}

      {loading && (
        <div className="scan-loading-panel">
          <span className="loading-spinner large" />
          <strong>Đang phân tích chứng chỉ X.509...</strong>
          <p>
            Đang lấy chứng chỉ máy chủ, phân tích extension
            và kiểm tra chuỗi CA.
          </p>
        </div>
      )}

      {!data && !loading && !error && (
        <div className="scanner-empty">
          <div className="scanner-empty-icon">◇</div>

          <h2>Certificate Analyzer</h2>

          <p>
            Nhập tên miền để xem thông tin chứng chỉ,
            cấu trúc X.509 và chuỗi chứng chỉ tin cậy.
          </p>

          <button
            className="example-domain"
            onClick={() => setDomain("google.com")}
          >
            Thử với google.com →
          </button>
        </div>
      )}

      {data && certificate && (
        <section className="cert-results">

          {/* OVERVIEW */}
          <div className="cert-overview">
            <div>
              <div className="eyebrow">
                CERTIFICATE OVERVIEW
              </div>

              <h2>{data.domain}</h2>

              <p>
                Server IP: {data.server_ip}
                {" · "}
                Port: {data.port}
              </p>

              <p>
                Analyzed at: {formatDate(data.scan_time)}
              </p>
            </div>

            <div
              className={`result-badge ${
                data.verification?.verified
                  ? "badge-good"
                  : "badge-danger"
              }`}
            >
              {data.verification?.verified
                ? "● Certificate Verified"
                : "● Verification Failed"}
            </div>
          </div>

          {/* SUMMARY */}
          <div className="cert-summary-grid">
            <CertMetric
              label="X.509 Version"
              value={certificate.version?.toUpperCase()}
              icon="◇"
            />

            <CertMetric
              label="Validity"
              value={
                validity?.status === "valid"
                  ? "Valid"
                  : validity?.status === "expired"
                    ? "Expired"
                    : "Not Yet Valid"
              }
              icon="✓"
            />

            <CertMetric
              label="Public Key"
              value={publicKey?.algorithm}
              icon="⌑"
            />

            <CertMetric
              label="Remaining Days"
              value={
                validity?.remaining_days >= 0
                  ? `${validity.remaining_days} days`
                  : `${Math.abs(validity?.remaining_days || 0)} days overdue`
              }
              icon="◷"
            />
          </div>

          {/* IDENTITY */}
          <section className="result-panel">
            <CertSectionHeading
              icon="◇"
              title="Certificate Identity"
              subtitle="Danh tính của chủ thể và tổ chức cấp chứng chỉ."
            />

            <div className="cert-detail-grid">
              <CertDetail
                label="Subject"
                value={certificate.subject}
              />

              <CertDetail
                label="Issuer"
                value={certificate.issuer}
              />

              <CertDetail
                label="Common Name"
                value={certificate.common_name}
              />

              <CertDetail
                label="Serial Number"
                value={certificate.serial_number}
              />

              <CertDetail
                label="X.509 Version"
                value={certificate.version}
              />

              <CertDetail
                label="Certificate Verification"
                value={
                  data.verification?.verified
                    ? "Verified"
                    : "Not Verified"
                }
              />
            </div>

            <div className="cert-attribute-columns">
              <div>
                <h4>Subject Attributes</h4>

                {(certificate.subject_attributes || []).map(
                  (item, index) => (
                    <CertAttribute
                      key={index}
                      oid={item.oid}
                      value={item.value}
                    />
                  )
                )}
              </div>

              <div>
                <h4>Issuer Attributes</h4>

                {(certificate.issuer_attributes || []).map(
                  (item, index) => (
                    <CertAttribute
                      key={index}
                      oid={item.oid}
                      value={item.value}
                    />
                  )
                )}
              </div>
            </div>
          </section>

          {/* VALIDITY */}
          <section className="result-panel">
            <CertSectionHeading
              icon="◷"
              title="Certificate Validity"
              subtitle="Thời gian có hiệu lực của chứng chỉ."
            />

            <div className="cert-validity-grid">
              <div className="validity-item">
                <span>VALID FROM</span>
                <strong>{formatDate(validity?.valid_from)}</strong>
              </div>

              <div className="validity-item">
                <span>VALID UNTIL</span>
                <strong>{formatDate(validity?.valid_until)}</strong>
              </div>

              <div className="validity-item">
                <span>REMAINING DAYS</span>
                <strong>
                  {validity?.remaining_days} days
                </strong>
              </div>
            </div>

            <div
              className={`validity-status ${
                validity?.status === "valid"
                  ? "validity-good"
                  : "validity-bad"
              }`}
            >
              {validity?.status === "valid"
                ? "✓ Chứng chỉ đang trong thời hạn hiệu lực."
                : "⚠ Chứng chỉ chưa có hiệu lực hoặc đã hết hạn."}
            </div>
          </section>

          {/* PUBLIC KEY AND SIGNATURE */}
          <section className="result-panel">
            <CertSectionHeading
              icon="⌑"
              title="Public Key & Digital Signature"
              subtitle="Thông tin khóa công khai và thuật toán ký chứng chỉ."
            />

            <div className="cert-detail-grid">
              <CertDetail
                label="Public Key Algorithm"
                value={publicKey?.algorithm}
              />

              <CertDetail
                label="Key Size"
                value={
                  publicKey?.key_size
                    ? `${publicKey.key_size} bit`
                    : "—"
                }
              />

              <CertDetail
                label="Elliptic Curve"
                value={publicKey?.details?.curve || "—"}
              />

              <CertDetail
                label="Signature Hash"
                value={signature?.hash_algorithm}
              />

              <CertDetail
                label="Signature Algorithm OID"
                value={signature?.algorithm_oid}
              />
            </div>

            <div className="cert-info-note">
              Lưu ý: Thuật toán khóa công khai là loại khóa của
              chủ thể chứng chỉ. Thuật toán chữ ký là thuật toán
              CA sử dụng để ký lên chứng chỉ. Hai thông tin này
              có vai trò khác nhau.
            </div>
          </section>

          {/* SAN */}
          <section className="result-panel">
            <CertSectionHeading
              icon="◎"
              title="Subject Alternative Name"
              subtitle={`Danh sách danh tính được chứng chỉ xác nhận. Tổng cộng ${san?.total || 0} mục.`}
            />

            <div className="san-category">
              <h4>DNS Names ({sanNames.length})</h4>

              <div className="san-list cert-san-list">
                {(
                  showAllSAN
                    ? sanNames
                    : sanNames.slice(0, 15)
                ).map((name, index) => (
                  <span className="san-tag" key={`${name}-${index}`}>
                    {name}
                  </span>
                ))}

                {sanNames.length === 0 && (
                  <span className="text-muted">
                    Không có DNS SAN.
                  </span>
                )}
              </div>

              {sanNames.length > 15 && (
                <button
                  className="show-more-button"
                  onClick={() => setShowAllSAN(!showAllSAN)}
                >
                  {showAllSAN
                    ? "Thu gọn ↑"
                    : `Xem thêm ${sanNames.length - 15} tên miền ↓`}
                </button>
              )}
            </div>

            <div className="cert-san-categories">
              <CertDetail
                label="IP Addresses"
                value={san?.ip_addresses?.join(", ") || "Không có"}
              />

              <CertDetail
                label="Email Addresses"
                value={san?.email_addresses?.join(", ") || "Không có"}
              />

              <CertDetail
                label="URIs"
                value={san?.uris?.join(", ") || "Không có"}
              />
            </div>
          </section>

          {/* EXTENSIONS */}
          <section className="result-panel">
            <CertSectionHeading
              icon="▤"
              title="X.509 Certificate Extensions"
              subtitle={`${certificate.extensions?.length || 0} extension được phát hiện.`}
            />

            <div className="extension-list">
              {(certificate.extensions || []).map(
                (extension, index) => (
                  <article className="extension-card" key={index}>
                    <div className="extension-info">
                      <strong>
                        {extensionNames[extension.oid] || "Other Extension"}
                      </strong>

                      <code>{extension.oid}</code>
                    </div>

                    <div className="extension-badges">
                      <span
                        className={
                          extension.critical
                            ? "extension-critical"
                            : "extension-normal"
                        }
                      >
                        {extension.critical
                          ? "Critical"
                          : "Non-critical"}
                      </span>

                      <span
                        className={
                          extension.recognized
                            ? "extension-recognized"
                            : "extension-unknown"
                        }
                      >
                        {extension.recognized
                          ? "Recognized"
                          : "Unknown"}
                      </span>
                    </div>
                  </article>
                )
              )}
            </div>

            {certificate.unknown_critical_extensions?.length > 0 && (
              <div className="alert alert-error">
                Có extension Critical chưa được nhận diện:
                {" "}
                {certificate.unknown_critical_extensions.join(", ")}
              </div>
            )}

            {/* Basic constraints */}
            <div className="extension-subsection">
              <h4>Basic Constraints</h4>

              <div className="cert-detail-grid">
                <CertDetail
                  label="CA Certificate"
                  value={
                    certificate.basic_constraints?.is_ca
                      ? "Yes"
                      : certificate.basic_constraints
                        ? "No"
                        : "Not Present"
                  }
                />

                <CertDetail
                  label="Path Length"
                  value={
                    certificate.basic_constraints?.path_length ?? "—"
                  }
                />
              </div>
            </div>

            {/* Key usage */}
            <div className="extension-subsection">
              <h4>Key Usage</h4>

              <div className="usage-list">
                {keyUsages.length > 0 ? (
                  keyUsages.map(([key]) => (
                    <span className="usage-tag" key={key}>
                      ✓ {usageLabels[key] || key}
                    </span>
                  ))
                ) : (
                  <span className="text-muted">
                    Không có Key Usage được ghi nhận.
                  </span>
                )}
              </div>
            </div>

            {/* EKU */}
            <div className="extension-subsection">
              <h4>Extended Key Usage</h4>

              <div className="usage-list">
                {(certificate.extended_key_usage || []).length > 0 ? (
                  certificate.extended_key_usage.map((item) => (
                    <span className="usage-tag" key={item.oid}>
                      {item.purpose}
                    </span>
                  ))
                ) : (
                  <span className="text-muted">
                    Không có Extended Key Usage được ghi nhận.
                  </span>
                )}
              </div>
            </div>
          </section>

          {/* PKI AND REVOCATION INFORMATION */}
          <section className="result-panel">
            <CertSectionHeading
              icon="⌑"
              title="PKI & Revocation Information"
              subtitle="Thông tin nhận diện CA và địa chỉ phục vụ kiểm tra thu hồi."
            />

            <div className="cert-detail-grid">
              <CertDetail
                label="Subject Key Identifier"
                value={certificate.subject_key_identifier}
              />

              <CertDetail
                label="Authority Key Identifier"
                value={
                  certificate.authority_key_identifier?.key_identifier
                }
              />
            </div>

            <div className="extension-subsection">
              <h4>Authority Information Access</h4>

              <CertLinkList
                title="OCSP URLs"
                items={
                  certificate.authority_information_access?.ocsp_urls
                }
              />

              <CertLinkList
                title="CA Issuer URLs"
                items={
                  certificate.authority_information_access?.ca_issuer_urls
                }
              />
            </div>

            <div className="extension-subsection">
              <h4>CRL Distribution Points</h4>

              <CertLinkList
                title="CRL URLs"
                items={certificate.crl_distribution_points}
              />
            </div>

            <div className="extension-subsection">
              <h4>Certificate Policies</h4>

              {(certificate.certificate_policies || []).map(
                (policy, index) => (
                  <div className="policy-card" key={index}>
                    <strong>{policy.policy_oid}</strong>

                    <span>
                      {policy.qualifiers?.join(", ") ||
                        "No additional qualifiers"}
                    </span>
                  </div>
                )
              )}

              {(!certificate.certificate_policies ||
                certificate.certificate_policies.length === 0) && (
                <span className="text-muted">
                  Không có Certificate Policies.
                </span>
              )}
            </div>

            <div className="cert-info-note">
              Các URL OCSP và CRL chỉ được đọc từ chứng chỉ.
              Module hiện tại chưa truy vấn CA để xác nhận trạng thái
              thu hồi thực tế.
            </div>
          </section>

          {/* CERTIFICATE CHAIN */}
          <section className="result-panel">
            <CertSectionHeading
              icon="♧"
              title="Certificate Chain"
              subtitle="Chuỗi chứng chỉ được SSL runtime trả về."
            />

            <div className="chain-summary">
              <strong>
                {chain?.count || 0} certificates
              </strong>

              <span
                className={
                  chain?.source === "verified"
                    ? "chain-verified"
                    : "chain-warning"
                }
              >
                {chain?.source === "verified"
                  ? "Verified chain"
                  : chain?.source === "unverified"
                    ? "Unverified chain"
                    : "Leaf certificate only"}
              </span>
            </div>

            <div className="certificate-chain">
              {(chain?.certificates || []).map((item) => (
                <article className="chain-card" key={item.position}>
                  <div className="chain-position">
                    {item.position}
                  </div>

                  <div className="chain-content">
                    <div className="chain-title-row">
                      <strong>{item.common_name || item.subject}</strong>

                      <span
                        className={
                          item.is_ca
                            ? "ca-badge"
                            : "leaf-badge"
                        }
                      >
                        {item.is_ca ? "CA Certificate" : "End Entity"}
                      </span>
                    </div>

                    <CertDetail
                      label="Subject"
                      value={item.subject}
                    />

                    <CertDetail
                      label="Issuer"
                      value={item.issuer}
                    />

                    <CertDetail
                      label="Valid Until"
                      value={formatDate(item.valid_until)}
                    />

                    <CertDetail
                      label="SHA-256 Fingerprint"
                      value={item.sha256_fingerprint}
                    />
                  </div>
                </article>
              ))}
            </div>

            <div className="cert-info-note">
              Root CA xuất hiện trong chuỗi do hệ thống SSL runtime
              trả về có thể đến từ kho tin cậy của máy khách.
              Đây không nhất thiết là danh sách chứng chỉ mà máy chủ
              gửi trực tiếp.
            </div>
          </section>

          {/* FINAL FINGERPRINT */}
          <section className="result-panel">
            <CertSectionHeading
              icon="◈"
              title="Certificate Fingerprint"
              subtitle="Dấu vân tay SHA-256 của chứng chỉ máy chủ."
            />

            <div className="fingerprint-block">
              <label>SHA-256 FINGERPRINT</label>

              <code>
                {certificate.sha256_fingerprint}
              </code>
            </div>
          </section>
        </section>
      )}

      <footer className="footer">
        TLS Guardian · Certificate Analyzer
        <span>X.509 / PKI Analysis</span>
      </footer>
    </div>
  );
}


// Reusable UI components

function CertMetric({ label, value, icon }) {
  return (
    <article className="stat-card">
      <div className="stat-icon blue">{icon}</div>

      <div>
        <span>{label}</span>
        <strong>{value || "—"}</strong>
      </div>
    </article>
  );
}

function CertSectionHeading({ icon, title, subtitle }) {
  return (
    <div className="result-panel-heading">
      <div className="result-panel-icon">{icon}</div>

      <div>
        <h3>{title}</h3>
        <p>{subtitle}</p>
      </div>
    </div>
  );
}

function CertDetail({ label, value }) {
  return (
    <div className="detail-item">
      <label>{label}</label>
      <strong>{value || "—"}</strong>
    </div>
  );
}

function CertAttribute({ oid, value }) {
  return (
    <div className="cert-attribute">
      <code>{oid}</code>
      <strong>{value}</strong>
    </div>
  );
}

function CertLinkList({ title, items = [] }) {
  return (
    <div className="cert-link-group">
      <span>{title}</span>

      {items.length > 0 ? (
        items.map((item, index) => {
          const isHttp = /^https?:\/\//i.test(item);

          return (
            <div className="cert-link" key={`${item}-${index}`}>
              {isHttp ? (
                <a
                  href={item}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  {item}
                </a>
              ) : (
                <span>{item}</span>
              )}
            </div>
          );
        })
      ) : (
        <span className="text-muted">Không có địa chỉ được ghi nhận.</span>
      )}
    </div>
  );
}

export default CertificatePage;
