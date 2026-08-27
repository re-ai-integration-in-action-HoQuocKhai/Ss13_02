package com.rikkei.express.security;

import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * =========================================================================================
 * RIKKEI EXPRESS - LOG INCIDENT DTO (LỚP 3: PII DATA MASKING & STRUCTURED PARSING)
 * =========================================================================================
 * 
 * Record lưu trữ sự cố nhật ký vận tải đã được bóc tách và che giấu dữ liệu nhạy cảm (PII):
 * - timestamp      : Thời điểm xảy ra sự cố (yyyy-MM-dd HH:mm:ss)
 * - serviceName    : Tên microservice phát sinh sự cố (vd: sorting-hub-hn, payment-service)
 * - hubCode        : Mã bưu cục/kho hàng xử lý (vd: HN-01, SG-02)
 * - trackingCode   : Mã vận đơn chuẩn RikkeiExpress (RK-YYYY-XXX)
 * - maskedCustomer : Thông tin khách hàng đã được che giấu họ tên và số điện thoại
 * - errorMessage   : Chi tiết thông điệp lỗi nghiệp vụ
 */
public record LogIncidentDTO(
        String timestamp,
        String serviceName,
        String hubCode,
        String trackingCode,
        String maskedCustomer,
        String errorMessage
) {

    // Regex kiểm tra định dạng mã vận đơn chuẩn RK-YYYY-XXX (ví dụ: RK-2026-001)
    private static final Pattern TRACKING_PATTERN = Pattern.compile("^RK-\\d{4}-\\d{3}$");

    // Regex phát hiện số điện thoại 10 chữ số (vd: 0912345678, Phone: 0912345678)
    private static final Pattern PHONE_PATTERN = Pattern.compile("(?:Phone:\\s*)?(0\\d{2})(\\d{4})(\\d{3})\\b");

    // Regex trích xuất linh hoạt các trường từ dòng log
    private static final Pattern TIMESTAMP_PATTERN = Pattern.compile("\\[(\\d{4}-\\d{2}-\\d{2}\\s+\\d{2}:\\d{2}:\\d{2})\\]");
    private static final Pattern SERVICE_PATTERN = Pattern.compile("ERROR\\s+\\[([^\\]]+)\\]");
    private static final Pattern TRACKING_EXTRACT_PATTERN = Pattern.compile("Tracking:\\s*(RK-\\d{4}-\\d{3})");
    private static final Pattern HUB_EXTRACT_PATTERN = Pattern.compile("Hub:\\s*([A-Z0-9-]+)");
    private static final Pattern CUSTOMER_EXTRACT_PATTERN = Pattern.compile("Customer:\\s*(.+)$");
    private static final Pattern MESSAGE_EXTRACT_PATTERN = Pattern.compile("\\]\\s+-\\s+(.*?)(?:,\\s*Tracking:|\\s+Tracking:)");

    /**
     * Compact Constructor: Xác thực tính toàn vẹn và chuẩn hóa dữ liệu
     */
    public LogIncidentDTO {
        Objects.requireNonNull(timestamp, "Timestamp không được null");
        Objects.requireNonNull(serviceName, "ServiceName không được null");
        Objects.requireNonNull(hubCode, "HubCode không được null");
        Objects.requireNonNull(trackingCode, "TrackingCode không được null");
        Objects.requireNonNull(maskedCustomer, "MaskedCustomer không được null");
        Objects.requireNonNull(errorMessage, "ErrorMessage không được null");

        // YÊU CẦU 2.1: Kiểm tra định dạng mã vận đơn chuẩn RK-\d{4}-\d{3}
        if (!TRACKING_PATTERN.matcher(trackingCode.trim()).matches()) {
            throw new IllegalArgumentException(
                    "[VALIDATION ERROR] Mã vận đơn không đúng định dạng chuẩn RK-YYYY-XXX (VD: RK-2026-001). Thực tế: " + trackingCode
            );
        }
    }

    /**
     * YÊU CẦU 2.2: Logic che giấu thông tin cá nhân (PII Data Masking)
     * - Ẩn 4 số giữa của số điện thoại: 0912345678 -> 091****678
     * - Rút gọn và che giấu họ tên: "Nguyen Van An" -> "N*** A***"
     * - Định dạng đầu ra: "N*** A*** (091****678)"
     * 
     * @param rawCustomerInfo Chuỗi thông tin khách hàng thô
     * @return Chuỗi thông tin khách hàng đã được che giấu PII an toàn
     */
    public static String maskCustomerInfo(String rawCustomerInfo) {
        if (rawCustomerInfo == null || rawCustomerInfo.trim().isEmpty()) {
            return "N/A";
        }

        String cleaned = rawCustomerInfo.trim();

        // 1. Bóc tách số điện thoại nếu có
        Matcher phoneMatcher = PHONE_PATTERN.matcher(cleaned);
        String maskedPhone = "";
        String namePart = cleaned;

        if (phoneMatcher.find()) {
            // Che 4 số giữa của số điện thoại: 091****678
            maskedPhone = phoneMatcher.group(1) + "****" + phoneMatcher.group(3);

            // Tách phần tên khách hàng ra khỏi phần chứa số điện thoại
            namePart = cleaned.substring(0, phoneMatcher.start())
                    .replaceAll("[\\(\\)\\[\\]\\-:,]", " ")
                    .trim();
        }

        // 2. Che giấu họ tên khách hàng
        String maskedName = maskFullName(namePart);

        // 3. Kết hợp lại thành định dạng chuẩn
        if (!maskedPhone.isEmpty()) {
            return maskedName + " (" + maskedPhone + ")";
        } else {
            return maskedName;
        }
    }

    /**
     * Thuật toán che giấu họ tên: Giữ chữ cái đầu của Họ và Tên, che giấu các ký tự còn lại
     * "Nguyen Van An" -> "N*** A***"
     * "Tran Thi Binh" -> "T*** B***"
     * "John"          -> "J***"
     */
    public static String maskFullName(String fullName) {
        if (fullName == null || fullName.trim().isEmpty()) {
            return "K***";
        }

        String[] words = fullName.trim().split("\\s+");
        if (words.length == 0) {
            return "K***";
        }

        if (words.length == 1) {
            return words[0].substring(0, 1).toUpperCase() + "***";
        }

        // Lấy chữ cái đầu của từ đầu tiên (Họ) và từ cuối cùng (Tên)
        String firstInitial = words[0].substring(0, 1).toUpperCase() + "***";
        String lastInitial = words[words.length - 1].substring(0, 1).toUpperCase() + "***";

        return firstInitial + " " + lastInitial;
    }

    /**
     * Phương thức bóc tách dòng log thô thành đối tượng LogIncidentDTO có cấu trúc
     */
    public static LogIncidentDTO fromRawLog(String rawLogLine) {
        if (rawLogLine == null || rawLogLine.trim().isEmpty()) {
            throw new IllegalArgumentException("Dòng log không được để trống");
        }

        String line = rawLogLine.trim();

        // 1. Extract Timestamp
        Matcher tsMatcher = TIMESTAMP_PATTERN.matcher(line);
        String timestamp = tsMatcher.find() ? tsMatcher.group(1) : "2026-08-21 00:00:00";

        // 2. Extract Service Name
        Matcher srvMatcher = SERVICE_PATTERN.matcher(line);
        String serviceName = srvMatcher.find() ? srvMatcher.group(1) : "unknown-service";

        // 3. Extract Tracking Code
        Matcher trkMatcher = TRACKING_EXTRACT_PATTERN.matcher(line);
        String trackingCode = trkMatcher.find() ? trkMatcher.group(1) : "RK-2026-000";

        // 4. Extract Hub Code
        Matcher hubMatcher = HUB_EXTRACT_PATTERN.matcher(line);
        String hubCode = hubMatcher.find() ? hubMatcher.group(1) : "UNKNOWN";

        // 5. Extract Raw Customer and Mask
        Matcher custMatcher = CUSTOMER_EXTRACT_PATTERN.matcher(line);
        String rawCustomer = custMatcher.find() ? custMatcher.group(1).trim() : "Unknown";
        String maskedCustomer = maskCustomerInfo(rawCustomer);

        // 6. Extract Error Message
        Matcher msgMatcher = MESSAGE_EXTRACT_PATTERN.matcher(line);
        String errorMessage = msgMatcher.find() ? msgMatcher.group(1).trim() : "Incident occurred";

        return new LogIncidentDTO(timestamp, serviceName, hubCode, trackingCode, maskedCustomer, errorMessage);
    }
}