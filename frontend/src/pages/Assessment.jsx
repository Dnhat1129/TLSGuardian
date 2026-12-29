


// ==========================================
// HELPERS
// ==========================================

function getExpiryInfo(validUntil) {
  if (!validUntil) return null;

  const expiryDate = new Date(validUntil);

  if (Number.isNaN(expiryDate.getTime())) return null;

  const now = new Date();
  const difference = expiryDate.getTime() - now.getTime();

  return {
    date: expiryDate,
    days:
      difference >= 0
        ? Math.ceil(difference / (1000 * 60 * 60 * 24))
        : Math.floor(difference / (1000 * 60 * 60 * 24)),
  };
}

function formatDate(value) {
  if (!value) return "Không có dữ liệu";

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return String(value);
  }

  return date.toLocaleDateString("vi-VN", {
    day: "2-digit",
    month: "2-digit",
    year: "numeric",
  });
}

function getStatusLabel(status) {
  switch (status) {
    case "pass":
      return "Đạt";

    case "warning":
      return "Cảnh báo";

    case "fail":
      return "Không đạt";

    default:
      return "Chưa đánh giá";
  }
}

// ==========================================
// SECURITY ASSESSMENT ENGINE
// ==========================================

function evaluateSecurity(result) {
  const tls = result?.tls || {};
  const certificate = result?.certificate || {};
  const security = result?.security || {};

  const checks = [];

  function addCheck({
    id,
    category,
    title,
    status,
    deduction = 0,
    detail,
    recommendation,
  }) {
    checks.push({
      id,
      category,
      title,
      status,
      deduction,
      detail,
      recommendation,
    });
  }

  // ----------------------------------------
  // 1. TLS VERSION
  // ----------------------------------------

  const tlsVersion = String(tls.version || "").toUpperCase();

  if (
    tlsVersion.includes("TLSV1.3") ||
    tlsVersion.includes("TLS 1.3")
  ) {
    addCheck({
      id: "tls-version",
      category: "TLS Configuration",
      title: "TLS Protocol Version",
      status: "pass",
      detail: `Website đang sử dụng ${tls.version}. Đây là phiên bản TLS hiện đại.`,
      recommendation: "Tiếp tục duy trì TLS 1.3.",
    });
  } else if (
    tlsVersion.includes("TLSV1.2") ||
    tlsVersion.includes("TLS 1.2")
  ) {
    addCheck({
      id: "tls-version",
      category: "TLS Configuration",
      title: "TLS Protocol Version",
      status: "pass",
      detail:
        "Website đang sử dụng TLS 1.2. Phiên bản này vẫn được chấp nhận khi cấu hình an toàn.",
      recommendation:
        "Có thể cân nhắc hỗ trợ TLS 1.3 để tăng cường bảo mật và hiệu năng.",
    });
  } else if (tlsVersion) {
    addCheck({
      id: "tls-version",
      category: "TLS Configuration",
      title: "TLS Protocol Version",
      status: "fail",
      deduction: 25,
      detail: `Phiên bản TLS được ghi nhận là ${tls.version}. Không thể xác nhận đây là cấu hình an toàn.`,
      recommendation:
        "Ưu tiên sử dụng TLS 1.3 hoặc TLS 1.2 với cấu hình cipher suite an toàn.",
    });
  } else {
    addCheck({
      id: "tls-version",
      category: "TLS Configuration",
      title: "TLS Protocol Version",
      status: "info",
      detail: "Không có dữ liệu phiên bản TLS.",
    });
  }

  // ----------------------------------------
  // 2. CIPHER SUITE
  // ----------------------------------------

  const cipherSuite = String(tls.cipher_suite || "");

  if (cipherSuite) {
    const weakCipherPattern =
      /(RC4|3DES|DES-CBC|NULL|EXPORT|_MD5)/i;

    if (weakCipherPattern.test(cipherSuite)) {
      addCheck({
        id: "cipher-suite",
        category: "TLS Configuration",
        title: "Cipher Suite",
        status: "fail",
        deduction: 20,
        detail: `Cipher Suite ${cipherSuite} có dấu hiệu sử dụng thuật toán hoặc cấu hình mật mã yếu.`,
        recommendation:
          "Vô hiệu hóa cipher suite yếu và ưu tiên AES-GCM hoặc CHACHA20-POLY1305.",
      });
    } else {
      addCheck({
        id: "cipher-suite",
        category: "TLS Configuration",
        title: "Cipher Suite",
        status: "pass",
        detail: `Cipher Suite được thương lượng: ${cipherSuite}. Không phát hiện các mẫu thuật toán yếu trong danh sách kiểm tra.`,
        recommendation:
          "Tiếp tục duy trì các cipher suite hiện đại.",
      });
    }
  } else {
    addCheck({
      id: "cipher-suite",
      category: "TLS Configuration",
      title: "Cipher Suite",
      status: "info",
      detail: "Không có dữ liệu Cipher Suite.",
    });
  }

  // ----------------------------------------
  // 3. CERTIFICATE VERIFICATION
  // ----------------------------------------

  const certificateVerified =
    typeof security.certificate_verified === "boolean"
      ? security.certificate_verified
      : certificate.verified;

  if (typeof certificateVerified === "boolean") {
    addCheck({
      id: "certificate-verification",
      category: "Digital Certificate",
      title: "Certificate Verification",
      status: certificateVerified ? "pass" : "fail",
      deduction: certificateVerified ? 0 : 35,
      detail: certificateVerified
        ? "Chứng chỉ được xác thực thành công theo quá trình kiểm tra của hệ thống."
        : certificate.verification_error ||
          "Không xác thực được chứng chỉ của máy chủ.",
      recommendation: certificateVerified
        ? "Tiếp tục duy trì chuỗi chứng chỉ hợp lệ."
        : "Kiểm tra chuỗi chứng chỉ, chữ ký CA, tên miền và nguồn tin cậy của chứng chỉ.",
    });
  } else {
    addCheck({
      id: "certificate-verification",
      category: "Digital Certificate",
      title: "Certificate Verification",
      status: "info",
      detail:
        "Không có đủ dữ liệu để xác định trạng thái xác thực chứng chỉ.",
    });
  }

  // ----------------------------------------
  // 4. CERTIFICATE VALIDITY
  // ----------------------------------------

  const expiry = getExpiryInfo(certificate.valid_until);

  let certificateTimeValid = security.certificate_time_valid;

  if (
    typeof certificateTimeValid !== "boolean" &&
    expiry
  ) {
    const validFrom = certificate.valid_from
      ? new Date(certificate.valid_from)
      : null;

    const isBeforeStart =
      validFrom &&
      !Number.isNaN(validFrom.getTime()) &&
      new Date() < validFrom;

    certificateTimeValid =
      expiry.days >= 0 && !isBeforeStart;
  }

  if (typeof certificateTimeValid === "boolean") {
    addCheck({
      id: "certificate-validity",
      category: "Digital Certificate",
      title: "Certificate Validity",
      status: certificateTimeValid ? "pass" : "fail",
      deduction: certificateTimeValid ? 0 : 25,
      detail: certificateTimeValid
        ? "Chứng chỉ đang nằm trong thời hạn hiệu lực."
        : "Chứng chỉ chưa có hiệu lực hoặc đã hết hạn.",
      recommendation: certificateTimeValid
        ? "Theo dõi thời hạn chứng chỉ để gia hạn đúng lúc."
        : "Cấp mới hoặc gia hạn chứng chỉ số.",
    });
  } else {
    addCheck({
      id: "certificate-validity",
      category: "Digital Certificate",
      title: "Certificate Validity",
      status: "info",
      detail: "Không có đủ dữ liệu về thời hạn chứng chỉ.",
    });
  }

  // ----------------------------------------
  // 5. CERTIFICATE EXPIRATION
  // ----------------------------------------

  if (expiry && expiry.days >= 0) {
    if (expiry.days <= 14) {
      addCheck({
        id: "certificate-expiration",
        category: "Digital Certificate",
        title: "Certificate Expiration",
        status: "warning",
        deduction: 12,
        detail: `Chứng chỉ sẽ hết hạn sau ${expiry.days} ngày (${formatDate(certificate.valid_until)}).`,
        recommendation:
          "Gia hạn chứng chỉ sớm để tránh gián đoạn dịch vụ HTTPS.",
      });
    } else if (expiry.days <= 30) {
      addCheck({
        id: "certificate-expiration",
        category: "Digital Certificate",
        title: "Certificate Expiration",
        status: "warning",
        deduction: 7,
        detail: `Chứng chỉ còn ${expiry.days} ngày hiệu lực.`,
        recommendation:
          "Lên kế hoạch gia hạn chứng chỉ trước ngày hết hạn.",
      });
    } else {
      addCheck({
        id: "certificate-expiration",
        category: "Digital Certificate",
        title: "Certificate Expiration",
        status: "pass",
        detail: `Chứng chỉ còn ${expiry.days} ngày hiệu lực.`,
        recommendation:
          "Tiếp tục theo dõi chu kỳ gia hạn chứng chỉ.",
      });
    }
  } else if (expiry && expiry.days < 0) {
    addCheck({
      id: "certificate-expiration",
      category: "Digital Certificate",
      title: "Certificate Expiration",
      status: "fail",
      detail: `Chứng chỉ đã hết hạn ${Math.abs(expiry.days)} ngày.`,
      recommendation: "Gia hạn hoặc cấp mới chứng chỉ ngay.",
    });
  } else {
    addCheck({
      id: "certificate-expiration",
      category: "Digital Certificate",
      title: "Certificate Expiration",
      status: "info",
      detail: "Không có dữ liệu ngày hết hạn chứng chỉ.",
    });
  }

  // ----------------------------------------
  // 6. PUBLIC KEY STRENGTH
  // ----------------------------------------

  const keyAlgorithm = String(
    certificate.public_key_algorithm || ""
  ).toUpperCase();

  const keySize = Number(certificate.public_key_size);

  if (
    keyAlgorithm.includes("RSA") &&
    Number.isFinite(keySize) &&
    keySize > 0
  ) {
    const isStrong = keySize >= 2048;

    addCheck({
      id: "public-key",
      category: "Cryptographic Strength",
      title: "Public Key Strength",
      status: isStrong ? "pass" : "fail",
      deduction: isStrong ? 0 : 20,
      detail: `Khóa công khai sử dụng RSA ${keySize} bit.`,
      recommendation: isStrong
        ? "Duy trì kích thước khóa RSA từ 2048 bit trở lên."
        : "Thay thế bằng khóa RSA tối thiểu 2048 bit hoặc thuật toán khóa hiện đại phù hợp.",
    });
  } else if (
    keyAlgorithm.includes("ECDSA") ||
    keyAlgorithm.includes("EC")
  ) {
    if (Number.isFinite(keySize) && keySize > 0) {
      const isStrong = keySize >= 256;

      addCheck({
        id: "public-key",
        category: "Cryptographic Strength",
        title: "Public Key Strength",
        status: isStrong ? "pass" : "warning",
        deduction: isStrong ? 0 : 12,
        detail: `Khóa công khai sử dụng ${keyAlgorithm} ${keySize} bit.`,
        recommendation:
          "Ưu tiên đường cong elliptic hiện đại như secp256r1 hoặc secp384r1.",
      });
    } else {
      addCheck({
        id: "public-key",
        category: "Cryptographic Strength",
        title: "Public Key Strength",
        status: "info",
        detail:
          "Không xác định được kích thước khóa ECDSA.",
      });
    }
  } else if (
    keyAlgorithm.includes("ED25519") ||
    keyAlgorithm.includes("ED448")
  ) {
    addCheck({
      id: "public-key",
      category: "Cryptographic Strength",
      title: "Public Key Strength",
      status: "pass",
      detail: `Sử dụng thuật toán khóa công khai ${keyAlgorithm}.`,
      recommendation:
        "Duy trì thuật toán và thư viện mật mã được cập nhật.",
    });
  } else {
    addCheck({
      id: "public-key",
      category: "Cryptographic Strength",
      title: "Public Key Strength",
      status: "info",
      detail:
        "Chưa đủ dữ liệu hoặc chưa hỗ trợ đánh giá thuật toán khóa công khai này.",
    });
  }

  // ----------------------------------------
  // 7. SIGNATURE ALGORITHM
  // ----------------------------------------

  const signatureAlgorithm = String(
    certificate.signature_algorithm || ""
  ).toUpperCase();

  if (signatureAlgorithm) {
    const weakSignature =
      signatureAlgorithm.includes("SHA1") ||
      signatureAlgorithm.includes("MD5");

    addCheck({
      id: "signature",
      category: "Cryptographic Strength",
      title: "Certificate Signature Algorithm",
      status: weakSignature ? "fail" : "pass",
      deduction: weakSignature ? 15 : 0,
      detail: `Thuật toán chữ ký chứng chỉ: ${certificate.signature_algorithm}.`,
      recommendation: weakSignature
        ? "Thay thế chữ ký SHA-1 hoặc MD5 bằng thuật toán băm hiện đại như SHA-256 trở lên."
        : "Duy trì thuật toán chữ ký hiện đại và được hỗ trợ.",
    });
  } else {
    addCheck({
      id: "signature",
      category: "Cryptographic Strength",
      title: "Certificate Signature Algorithm",
      status: "info",
      detail: "Không có dữ liệu thuật toán chữ ký.",
    });
  }

  // ----------------------------------------
  // 8. HSTS
  // ----------------------------------------

  if (typeof security.hsts_enabled === "boolean") {
    addCheck({
      id: "hsts",
      category: "HTTPS Security",
      title: "HTTP Strict Transport Security",
      status: security.hsts_enabled ? "pass" : "warning",
      deduction: security.hsts_enabled ? 0 : 8,
      detail: security.hsts_enabled
        ? `Phát hiện HSTS: ${security.hsts_header || "Header Strict-Transport-Security đã được ghi nhận."}`
        : "Chưa phát hiện header HSTS trong các phản hồi HTTPS được kiểm tra bằng HEAD và GET.",
      recommendation: security.hsts_enabled
        ? "Duy trì cấu hình HSTS với max-age phù hợp."
        : "Kiểm tra và cân nhắc triển khai Strict-Transport-Security sau khi xác nhận toàn bộ website hỗ trợ HTTPS.",
    });
  } else {
    addCheck({
      id: "hsts",
      category: "HTTPS Security",
      title: "HTTP Strict Transport Security",
      status: "info",
      detail:
        security.hsts_check_status === "error"
          ? "Không thể hoàn tất kiểm tra HSTS do không nhận được phản hồi HTTPS hợp lệ."
          : "Không có đủ dữ liệu để đánh giá HSTS.",
      recommendation:
        "Thử quét lại website để kiểm tra trạng thái HSTS.",
    });
  }

  // ----------------------------------------
  // SCORING
  // ----------------------------------------

  const totalDeduction = checks.reduce(
    (total, check) => total + (check.deduction || 0),
    0
  );

  const score = Math.max(0, 100 - totalDeduction);

  const evaluatedChecks = checks.filter(
    (check) => check.status !== "info"
  );

  const passed = checks.filter(
    (check) => check.status === "pass"
  ).length;

  const warnings = checks.filter(
    (check) => check.status === "warning"
  ).length;

  const failed = checks.filter(
    (check) => check.status === "fail"
  ).length;

  let grade = "Poor";
  let gradeLabel = "Cần cải thiện";
  let gradeDescription =
    "Website có các vấn đề bảo mật cần được xử lý.";

  if (score >= 90) {
    grade = "Excellent";
    gradeLabel = "Rất tốt";
    gradeDescription =
      "Các tiêu chí được kiểm tra nhìn chung đang ở trạng thái tốt.";
  } else if (score >= 80) {
    grade = "Good";
    gradeLabel = "Tốt";
    gradeDescription =
      "Website có cấu hình tương đối tốt nhưng vẫn còn điểm cần lưu ý.";
  } else if (score >= 65) {
    grade = "Moderate";
    gradeLabel = "Trung bình";
    gradeDescription =
      "Website còn một số vấn đề nên được ưu tiên khắc phục.";
  }

  return {
    score,
    grade,
    gradeLabel,
    gradeDescription,
    checks,
    evaluatedCount: evaluatedChecks.length,
    passed,
    warnings,
    failed,
  };
}

// ==========================================
// MAIN COMPONENT
// ==========================================

function AssessmentPage({ result, onGoToScanner }) {
  if (!result) {
    return (
      <section className="assessment-page">
        <div className="assessment-heading">
          <div>
            <div className="assessment-eyebrow">
              SECURITY ANALYSIS
            </div>

            <h1>Security Assessment</h1>

            <p>
              Đánh giá cấu hình TLS và mức độ an toàn của website
              dựa trên dữ liệu quét thực tế.
            </p>
          </div>
        </div>

        <div className="assessment-empty">
          <div className="assessment-empty-icon">◈</div>

          <h2>Chưa có dữ liệu để đánh giá</h2>

          <p>
            Hãy thực hiện quét website bằng TLS Scanner trước.
            Hệ thống sẽ sử dụng kết quả đó để phân tích và chấm điểm
            bảo mật.
          </p>

          <button
            type="button"
            className="assessment-primary-button"
            onClick={onGoToScanner}
          >
            Đi đến TLS Scanner →
          </button>
        </div>
      </section>
    );
  }

  const assessment = evaluateSecurity(result);

  const {
    score,
    grade,
    gradeLabel,
    gradeDescription,
    checks,
    evaluatedCount,
    passed,
    warnings,
    failed,
  } = assessment;

  const tls = result.tls || {};
  const certificate = result.certificate || {};
  const security = result.security || {};

  const issueChecks = checks.filter(
    (check) =>
      check.status === "warning" ||
      check.status === "fail"
  );

  const categories = [
    ...new Set(checks.map((check) => check.category)),
  ];

  return (
    <section className="assessment-page">

      {/* ==================================
          PDF REPORT HEADER
      ================================== */}

      <div className="assessment-print-header">
        <div>
          <strong>TLS GUARDIAN</strong>
          <span>SSL/TLS SECURITY ASSESSMENT REPORT</span>
        </div>

        <div>
          <span>REPORT GENERATED</span>
          <strong>{formatDate(new Date().toISOString())}</strong>
        </div>
      </div>

      {/* ==================================
          PAGE HEADER
      ================================== */}

      <div className="assessment-heading">
        <div>
          <div className="assessment-eyebrow">
            SECURITY ANALYSIS
          </div>

          <h1>Security Assessment</h1>

          <p>
            Kết quả đánh giá cấu hình bảo mật của website
            dựa trên dữ liệu TLS Scanner.
          </p>
        </div>

        <div className="assessment-heading-actions">
          <button
            type="button"
            className="assessment-export-button"
            onClick={() => window.print()}
          >
            <span>↓</span>
            Xuất báo cáo PDF
          </button>

          <button
            type="button"
            className="assessment-secondary-button"
            onClick={onGoToScanner}
          >
            Quét website khác
          </button>
        </div>
      </div>

      {/* ==================================
          TARGET DOMAIN
      ================================== */}

      <div className="assessment-target">
        <div className="assessment-target-icon">⌕</div>

        <div>
          <span>ĐỐI TƯỢNG ĐÁNH GIÁ</span>
          <strong>{result.domain || "Unknown domain"}</strong>
          <small>
            {result.server_ip || "Không có IP"}
            {" · "}
            Port {result.port || 443}
          </small>
        </div>

        <div className="assessment-target-version">
          {tls.version || "TLS"}
        </div>
      </div>

      {/* ==================================
          SCORE OVERVIEW
      ================================== */}

      <div className="assessment-overview">
        <div className="assessment-score-card">
          <div
            className="assessment-score-ring"
            style={{
              background: `conic-gradient(#36d399 ${score * 3.6}deg, #27354a 0deg)`,
            }}
          >
            <div className="assessment-score-inner">
              <strong>{score}</strong>
              <span>/100</span>
            </div>
          </div>

          <div className="assessment-score-text">
            <span>SECURITY SCORE</span>

            <strong className={`grade-${grade.toLowerCase()}`}>
              {gradeLabel}
            </strong>

            <p>{gradeDescription}</p>
          </div>
        </div>

        <div className="assessment-stat-grid">
          <AssessmentStat
            label="Đã kiểm tra"
            value={evaluatedCount}
            tone="blue"
          />

          <AssessmentStat
            label="Đạt yêu cầu"
            value={passed}
            tone="green"
          />

          <AssessmentStat
            label="Cảnh báo"
            value={warnings}
            tone="amber"
          />

          <AssessmentStat
            label="Không đạt"
            value={failed}
            tone="red"
          />
        </div>
      </div>

      {/* ==================================
          TECHNICAL OVERVIEW
      ================================== */}

      <section className="assessment-panel assessment-technical-panel">
        <div className="assessment-panel-heading">
          <div>
            <h2>Technical Overview</h2>
            <p>
              Thông tin kết nối TLS và chứng chỉ số được thu thập
              trong quá trình quét.
            </p>
          </div>
        </div>

        <div className="assessment-technical-grid">
          <div className="assessment-technical-item">
            <span>TLS VERSION</span>
            <strong>{tls.version || "—"}</strong>
          </div>

          <div className="assessment-technical-item">
            <span>CIPHER SUITE</span>
            <strong>{tls.cipher_suite || "—"}</strong>
          </div>

          <div className="assessment-technical-item">
            <span>SERVER IP</span>
            <strong>{result.server_ip || "—"}</strong>
          </div>

          <div className="assessment-technical-item">
            <span>COMMON NAME</span>
            <strong>{certificate.common_name || "—"}</strong>
          </div>

          <div className="assessment-technical-item">
            <span>ISSUER</span>
            <strong>{certificate.issuer || "—"}</strong>
          </div>

          <div className="assessment-technical-item">
            <span>PUBLIC KEY</span>
            <strong>
              {certificate.public_key_algorithm || "—"}
              {certificate.public_key_size
                ? ` ${certificate.public_key_size} bit`
                : ""}
            </strong>
          </div>

          <div className="assessment-technical-item">
            <span>SIGNATURE ALGORITHM</span>
            <strong>
              {certificate.signature_algorithm || "—"}
            </strong>
          </div>

          <div className="assessment-technical-item">
            <span>CERTIFICATE EXPIRES</span>
            <strong>
              {formatDate(certificate.valid_until)}
            </strong>
          </div>
        </div>

        <div className="assessment-technical-fingerprint">
          <span>SHA-256 CERTIFICATE FINGERPRINT</span>

          <code>
            {certificate.sha256_fingerprint || "Không có dữ liệu"}
          </code>
        </div>
      </section>

      {/* ==================================
          RISK SUMMARY
      ================================== */}

      <section className="assessment-panel">
        <div className="assessment-panel-heading">
          <div>
            <h2>Risk Summary</h2>
            <p>
              Những vấn đề cần được chú ý trong kết quả đánh giá.
            </p>
          </div>

          <span className="assessment-count">
            {issueChecks.length} vấn đề
          </span>
        </div>

        {issueChecks.length === 0 ? (
          <div className="assessment-no-issues">
            <span>✓</span>

            <div>
              <strong>
                Không phát hiện vấn đề trong các tiêu chí đã đánh giá
              </strong>

              <p>
                Điều này không đồng nghĩa website đã được kiểm định
                an toàn toàn diện.
              </p>
            </div>
          </div>
        ) : (
          <div className="assessment-issues">
            {issueChecks.map((check) => (
              <div
                className={`assessment-issue issue-${check.status}`}
                key={check.id}
              >
                <div className="assessment-issue-icon">
                  {check.status === "fail" ? "✕" : "!"}
                </div>

                <div className="assessment-issue-content">
                  <div className="assessment-issue-title">
                    <strong>{check.title}</strong>

                    <span>
                      {check.status === "fail"
                        ? "Không đạt"
                        : "Cảnh báo"}
                    </span>
                  </div>

                  <p>{check.detail}</p>

                  {check.recommendation && (
                    <div className="assessment-recommendation">
                      <strong>Khuyến nghị:</strong>{" "}
                      {check.recommendation}
                    </div>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* ==================================
          DETAILED SECURITY CHECKS
      ================================== */}

      <section className="assessment-panel">
        <div className="assessment-panel-heading">
          <div>
            <h2>Detailed Security Checks</h2>
            <p>
              Chi tiết từng tiêu chí được sử dụng trong quá trình
              đánh giá.
            </p>
          </div>

          <span className="assessment-count">
            {checks.length} tiêu chí
          </span>
        </div>

        {categories.map((category) => (
          <div className="assessment-category" key={category}>
            <h3>{category}</h3>

            <div className="assessment-check-list">
              {checks
                .filter((check) => check.category === category)
                .map((check) => (
                  <div
                    className="assessment-check"
                    key={check.id}
                  >
                    <div
                      className={`assessment-check-symbol status-${check.status}`}
                    >
                      {check.status === "pass"
                        ? "✓"
                        : check.status === "warning"
                          ? "!"
                          : check.status === "fail"
                            ? "✕"
                            : "—"}
                    </div>

                    <div className="assessment-check-main">
                      <div className="assessment-check-title">
                        <strong>{check.title}</strong>

                        <span
                          className={`assessment-status status-text-${check.status}`}
                        >
                          {getStatusLabel(check.status)}
                        </span>
                      </div>

                      <p>{check.detail}</p>

                      {check.recommendation && (
                        <small>{check.recommendation}</small>
                      )}
                    </div>
                  </div>
                ))}
            </div>
          </div>
        ))}
      </section>

      {/* ==================================
          SCORING METHODOLOGY
      ================================== */}

      <section className="assessment-panel assessment-methodology">
        <div className="assessment-panel-heading">
          <div>
            <h2>Scoring Methodology</h2>
            <p>
              Nguyên tắc chấm điểm được sử dụng trong TLS Guardian.
            </p>
          </div>
        </div>

        <div className="assessment-method-grid">
          <div>
            <strong>100 điểm</strong>
            <span>Điểm tối đa ban đầu</span>
          </div>

          <div>
            <strong>Trừ điểm</strong>
            <span>Theo mức độ rủi ro phát hiện</span>
          </div>

          <div>
            <strong>Không đánh giá</strong>
            <span>
              Không tự động trừ điểm khi thiếu dữ liệu
            </span>
          </div>
        </div>

        <div className="assessment-grade-table">
          <div>
            <span>90 – 100</span>
            <strong>Excellent · Rất tốt</strong>
          </div>

          <div>
            <span>80 – 89</span>
            <strong>Good · Tốt</strong>
          </div>

          <div>
            <span>65 – 79</span>
            <strong>Moderate · Trung bình</strong>
          </div>

          <div>
            <span>0 – 64</span>
            <strong>Poor · Cần cải thiện</strong>
          </div>
        </div>

        <div className="assessment-disclaimer">
          <strong>Lưu ý về phạm vi đánh giá:</strong>

          <p>
            Điểm số được tính từ những dữ liệu mà TLS Scanner thu thập
            và các quy tắc kiểm tra được triển khai trong TLS Guardian.
            Hệ thống hiện chưa thực hiện kiểm thử xâm nhập, kiểm tra
            lỗ hổng ứng dụng, truy vấn OCSP/CRL để xác minh trạng thái
            thu hồi chứng chỉ hoặc đánh giá toàn bộ cấu hình máy chủ.
          </p>

          <p>
            Riêng HSTS hiện được kiểm tra trên các phản hồi HTTPS
            bằng HEAD và GET. Vì vậy, không tìm thấy header ở các
            phản hồi được kiểm tra chưa đủ để kết luận toàn bộ website
            không hỗ trợ HSTS.
          </p>
        </div>
      </section>

      {/* ==================================
          FOOTER
      ================================== */}

      <footer className="assessment-footer">
        TLS Guardian · Security Assessment
      </footer>
    </section>
  );
}

// ==========================================
// REUSABLE COMPONENTS
// ==========================================

function AssessmentStat({ label, value, tone }) {
  return (
    <div className={`assessment-stat stat-${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  );
}

export default AssessmentPage;
