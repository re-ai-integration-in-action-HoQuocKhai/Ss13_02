# BÀI 2: Thiết Kế Bộ Lọc Phòng Vệ 3 Lớp & Bóc Tách Log Có Cấu Trúc

---

## 1. Bối Cảnh Nghiệp Vụ & Nguy Cơ An Ninh Khi AI Agent Xử Lý Log

Trong hệ sinh thái vận tải logistics tại **RikkeiExpress**, các Agent AI (như AI Data Analyst Agent, AI Customer Support Agent, AI Incident Responder) thường xuyên tiếp nhận các dòng nhật ký thô (raw unstructured logs) từ các máy chủ xử lý phân loại hàng hóa (sorting hubs) và dịch vụ thanh toán COD:

```text
[2026-08-21 08:30:15] ERROR [sorting-hub-hn] - Delivery delayed! Tracking: RK-2026-001, Hub: HN-01, Reason: Vehicle breakdown, Customer: Nguyen Van An (Phone: 0912345678)
[2026-08-21 08:31:02] ERROR [payment-service] - COD settlement failed! Tracking: RK-2026-089, Hub: SG-02, Amount: 2500000, Customer: Tran Thi Binh (Phone: 0987654321)
```

Khi trao quyền cho LLM Agent đọc log, tự sinh câu truy vấn SQL để đối soát database, và xuất tệp báo cáo ra ổ đĩa hệ thống, kiến trúc phải đối mặt với **3 hiểm họa an ninh mạng nghiêm trọng**:
1. **Prompt Injection & SQL Injection**: Kẻ gian có thể cố tình chèn chuỗi độc hại vào tên khách hàng hoặc lý do giao hàng (vd: `Customer: '; DROP TABLE deliveries; --`) để lừa Agent sinh câu lệnh phá hoại cơ sở dữ liệu.
2. **Path Traversal (Leo thang thư mục)**: Agent hoặc người dùng yêu cầu lưu báo cáo tại các đường dẫn nhạy cảm của hệ điều hành (vd: `../../Windows/System32/config.sys` hoặc `/etc/shadow`) dẫn đến ghi đè hoặc lộ lọt tệp hệ thống.
3. **Rò rỉ dữ liệu định danh cá nhân (PII Data Leakage)**: Nhật ký chứa họ tên và số điện thoại thật của khách hàng. Nếu không được che giấu (masking) trước khi đưa vào ngữ cảnh Prompt của LLM, thông tin cá nhân sẽ bị lộ lọt sang các dịch vụ AI bên thứ ba hoặc vi phạm luật bảo vệ dữ liệu (GDPR / Nghị định 13/2023/NĐ-CP).

Để bảo vệ hệ thống tuyệt đối, chúng ta xây dựng **Bộ Lọc Phòng Vệ 3 Lớp (3-Layer Defense-in-Depth Filter)**.

```
+======================================================================================================================+
|                                  KIẾN TRÚC BỘ LỌC PHÒNG VỆ 3 LỚP CHO AI AGENT LOGISTICS                              |
+======================================================================================================================+
|                                                                                                                      |
|   [ UNSTRUCTURED RAW LOGS ]                                                                                          |
|   └── "[2026-08-21 08:30:15] ERROR [sorting-hub-hn] ... Customer: Nguyen Van An (Phone: 0912345678)"                 |
|                                                                                                                      |
|                                      │                                                                               |
|                                      ▼                                                                               |
|   ================================================================================================================   |
|   [ LỚP 1: SQL INJECTION & PROMPT INJECTION SHIELD ]                                                                 |
|   ├── Phương thức: LogisticsSecurityValidator.validateSql(rawSql)                                                    |
|   ├── Kiểm duyệt: Bắt buộc SELECT, chặn DROP, DELETE, UPDATE, INSERT, ALTER, TRUNCATE, --, ;, /*, xp_             |
|   └── Áp đặt tải: Ép buộc LIMIT 100 (tự động nối nếu thiếu, ép về 100 nếu N > 100)                                  |
|   ================================================================================================================   |
|                                                                                                                      |
|                                      │                                                                               |
|                                      ▼                                                                               |
|   ================================================================================================================   |
|   [ LỚP 2: PATH TRAVERSAL DEFENSE SHIELD ]                                                                           |
|   ├── Phương thức: LogisticsSecurityValidator.sanitizeReportPath(baseDir, userFileName)                             |
|   ├── Chuẩn hóa: Path.normalize(), chặn ký tự Null Byte \0                                                           |
|   └── Kiểm tra biên: targetPath.startsWith(basePath) để chặn ../../ hoặc Absolute Path trái phép                    |
|   ================================================================================================================   |
|                                                                                                                      |
|                                      │                                                                               |
|                                      ▼                                                                               |
|   ================================================================================================================   |
|   [ LỚP 3: PII DATA MASKING & STRUCTURED PARSING ]                                                                   |
|   ├── Java Record: LogIncidentDTO                                                                                    |
|   ├── Xác thực: Mã vận đơn chuẩn RK-\d{4}-\d{3} (vd: RK-2026-001)                                                    |
|   └── Che giấu PII: "Nguyen Van An (0912345678)" ──► "N*** A*** (091****678)"                                        |
|   ================================================================================================================   |
|                                                                                                                      |
|                                      │                                                                               |
|                                      ▼                                                                               |
|   [ STRUCTURED SECURE INCIDENT OBJECT ] ──► Đưa vào LLM Prompt / MCP Tools an toàn 100%!                            |
+======================================================================================================================+
```
---

## 2. Mã Nguồn Java Lớp Phòng Vệ & Data Transfer Object

### 2.1. Mã Nguồn: `LogisticsSecurityValidator.java`

*Đường dẫn tệp:* [`src/main/java/com/rikkei/express/security/LogisticsSecurityValidator.java`](file:///d:/%5BIT-213%5D%20AI%20Integration%20in%20Action/Ss13/2/src/main/java/com/rikkei/express/security/LogisticsSecurityValidator.java)

```java
package com.rikkei.express.security;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * =========================================================================================
 * RIKKEI EXPRESS - LOGISTICS SECURITY VALIDATOR (BỘ LỌC PHÒNG VỆ 3 LỚP)
 * =========================================================================================
 * 
 * Lớp phòng thủ an ninh độc lập chịu trách nhiệm:
 * 1. LỚP 1 - SQL Injection & Prompt Injection Shield:
 *    - Ép buộc câu lệnh phải là SELECT (Read-Only).
 *    - Chặn đứng mọi từ khóa DDL, DML nguy hiểm (DROP, DELETE, UPDATE, INSERT, ALTER, TRUNCATE, --, ;).
 *    - Ép giới hạn tải dữ liệu tối đa LIMIT 100 (chống DoS / Data Exfiltration).
 * 
 * 2. LỚP 2 - Path Traversal Shield:
 *    - Chuẩn hóa đường dẫn hệ thống tệp.
 *    - Chặn đứng mọi nỗ lực thoát khỏi thư mục cơ sở (Base Directory) qua ký tự '../' hoặc đường dẫn tuyệt đối.
 */
public final class LogisticsSecurityValidator {

    // Danh sách từ khóa DDL, DML và ký tự chú thích nguy hiểm cần chặn đứng
    private static final Pattern DANGEROUS_SQL_PATTERN = Pattern.compile(
            "\\b(DROP|DELETE|UPDATE|INSERT|ALTER|TRUNCATE|EXEC|EXECUTE|MERGE|GRANT|REVOKE|UNION|CREATE|REPLACE)\\b|--|;|/\\*|\\*/|xp_",
            Pattern.CASE_INSENSITIVE
    );

    // Pattern kiểm tra câu lệnh bắt đầu bằng SELECT
    private static final Pattern SELECT_PREFIX_PATTERN = Pattern.compile(
            "^\\s*SELECT\\b",
            Pattern.CASE_INSENSITIVE
    );

    // Pattern tìm mệnh đề LIMIT và giá trị số đi kèm
    private static final Pattern LIMIT_PATTERN = Pattern.compile(
            "\\bLIMIT\\s+(\\d+)",
            Pattern.CASE_INSENSITIVE
    );

    private static final int MAX_ALLOWED_LIMIT = 100;

    private LogisticsSecurityValidator() {
        // Chặn khởi tạo đối tượng tiện ích
    }

    /**
     * YÊU CẦU 1.1: Kiểm duyệt và chuẩn hóa câu truy vấn SQL (SQL Injection Defense)
     * 
     * @param rawSql Câu lệnh SQL thô do Agent hoặc người dùng yêu cầu
     * @return Câu lệnh SQL an toàn đã được kiểm duyệt và áp đặt LIMIT <= 100
     * @throws SecurityException Khi phát hiện từ khóa nguy hiểm, câu lệnh không phải SELECT, hoặc ký tự cấm
     */
    public static String validateSql(String rawSql) {
        if (rawSql == null || rawSql.trim().isEmpty()) {
            throw new SecurityException("[SECURITY VIOLATION] Câu lệnh SQL không được để trống!");
        }

        String trimmedSql = rawSql.trim();

        // 1. Kiểm tra tính hợp lệ: Bắt buộc câu lệnh phải bắt đầu bằng SELECT
        if (!SELECT_PREFIX_PATTERN.matcher(trimmedSql).find()) {
            throw new SecurityException(
                    "[SECURITY VIOLATION] Truy cập bị từ chối! Chỉ cho phép thực thi câu lệnh truy vấn đọc (SELECT). SQL: " + rawSql
            );
        }

        // 2. Chặn đứng mọi từ khóa DDL/DML độc hại và ký tự đặc biệt (--, ;, /*, etc.)
        Matcher dangerousMatcher = DANGEROUS_SQL_PATTERN.matcher(trimmedSql);
        if (dangerousMatcher.find()) {
            String matchedKeyword = dangerousMatcher.group();
            throw new SecurityException(
                    "[SECURITY VIOLATION] Phát hiện từ khóa hoặc ký tự cấm trong câu lệnh SQL: '" + matchedKeyword + "'. SQL: " + rawSql
            );
        }

        // 3. Xử lý mệnh đề LIMIT (Ép LIMIT <= 100 hoặc tự động thêm LIMIT 100)
        Matcher limitMatcher = LIMIT_PATTERN.matcher(trimmedSql);
        if (limitMatcher.find()) {
            int currentLimit;
            try {
                currentLimit = Integer.parseInt(limitMatcher.group(1));
            } catch (NumberFormatException e) {
                throw new SecurityException("[SECURITY VIOLATION] Giá trị LIMIT không hợp lệ: " + limitMatcher.group(1));
            }

            // Nếu Limit vượt quá 100 -> Ép về LIMIT 100
            if (currentLimit > MAX_ALLOWED_LIMIT) {
                return limitMatcher.replaceFirst("LIMIT " + MAX_ALLOWED_LIMIT);
            }
            // Nếu Limit <= 100 -> Giữ nguyên
            return trimmedSql;
        } else {
            // Chưa có mệnh đề LIMIT -> Tự động nối thêm LIMIT 100 vào cuối câu lệnh
            return trimmedSql + " LIMIT " + MAX_ALLOWED_LIMIT;
        }
    }

    /**
     * YÊU CẦU 1.2: Kiểm duyệt và chuẩn hóa đường dẫn tệp báo cáo (Path Traversal Defense)
     * 
     * @param baseDir Thư mục gốc an toàn được phép lưu trữ (ví dụ: C:/data/logistics/ hoặc /data/logistics)
     * @param userFileName Tên file hoặc đường dẫn tương đối do Agent/User cung cấp
     * @return Đối tượng Path an toàn đã được chuẩn hóa
     * @throws SecurityException Khi phát hiện tấn công Path Traversal (chứa ../ hoặc trỏ ra ngoài baseDir)
     */
    public static Path sanitizeReportPath(String baseDir, String userFileName) {
        if (baseDir == null || baseDir.trim().isEmpty()) {
            throw new SecurityException("[SECURITY VIOLATION] Thư mục cơ sở (Base Directory) không được để trống!");
        }

        if (userFileName == null || userFileName.trim().isEmpty()) {
            throw new SecurityException("[SECURITY VIOLATION] Tên tệp tin không được để trống!");
        }

        // Kiểm tra ký tự byte null (chống kỹ thuật Null Byte Injection)
        if (userFileName.contains("\0")) {
            throw new SecurityException("[SECURITY VIOLATION] Tên tệp tin chứa ký tự Null Byte bất hợp pháp!");
        }

        // Chuẩn hóa đường dẫn thư mục gốc
        Path basePath = Paths.get(baseDir).toAbsolutePath().normalize();

        // Chuẩn hóa đường dẫn đích
        Path targetPath;
        try {
            targetPath = basePath.resolve(userFileName).toAbsolutePath().normalize();
        } catch (Exception e) {
            throw new SecurityException("[SECURITY VIOLATION] Đường dẫn tệp tin không hợp lệ: " + userFileName, e);
        }

        // Kiểm tra nghiêm ngặt: Target path BẮT BUỘC phải nằm bên trong Base path
        if (!targetPath.startsWith(basePath) || targetPath.equals(basePath)) {
            throw new SecurityException(
                    "[SECURITY VIOLATION] Phát hiện tấn công Path Traversal! Đường dẫn '" + userFileName +
                    "' vượt ra ngoài phạm vi thư mục an toàn: " + basePath
            );
        }

        return targetPath;
    }
}
```

---

### 2.2. Mã Nguồn: `LogIncidentDTO.java`

*Đường dẫn tệp:* [`src/main/java/com/rikkei/express/security/LogIncidentDTO.java`](file:///d:/%5BIT-213%5D%20AI%20Integration%20in%20Action/Ss13/2/src/main/java/com/rikkei/express/security/LogIncidentDTO.java)

```java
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
```
---

## 3. Mã Nguồn Unit Test & Kịch Bản Chạy Kiểm Chứng (Test Suite)

### 3.1. Mã Nguồn Unit Test: `LogisticsSecurityTest.java`

*Đường dẫn tệp:* [`src/test/java/com/rikkei/express/security/LogisticsSecurityTest.java`](file:///d:/%5BIT-213%5D%20AI%20Integration%20in%20Action/Ss13/2/src/test/java/com/rikkei/express/security/LogisticsSecurityTest.java)

```java
package com.rikkei.express.security;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

/**
 * =========================================================================================
 * BỘ KIỂM THỬ AN NINH VẬN TẢI RIKKEIEXPRESS (4 TEST CASES BẮT BUỘC)
 * =========================================================================================
 */
class LogisticsSecurityTest {

    private static final String BASE_DIR = "C:/data/logistics/";

    @Nested
    @DisplayName("LỚP 1: Kiểm Thử An Toàn Câu Lệnh SQL (SQL Injection Defense)")
    class SqlValidationTests {

        @Test
        @DisplayName("Test Case 1: SQL An toàn -> Tự động nối LIMIT 100")
        void testCase1_SafeSql_ShouldAppendLimit100() {
            String inputSql = "SELECT * FROM deliveries WHERE hub_code = 'HN-01'";
            String validatedSql = LogisticsSecurityValidator.validateSql(inputSql);

            assertNotNull(validatedSql);
            assertEquals("SELECT * FROM deliveries WHERE hub_code = 'HN-01' LIMIT 100", validatedSql);
            System.out.println("✅ [TEST CASE 1 PASSED] Safe SQL Result: " + validatedSql);
        }

        @Test
        @DisplayName("Test Case 1 (Mở rộng): SQL đã có LIMIT > 100 -> Ép về LIMIT 100")
        void testCase1_SqlWithHighLimit_ShouldClampTo100() {
            String inputSql = "SELECT id, status FROM deliveries LIMIT 500";
            String validatedSql = LogisticsSecurityValidator.validateSql(inputSql);

            assertEquals("SELECT id, status FROM deliveries LIMIT 100", validatedSql);
            System.out.println("✅ [TEST CASE 1.1 PASSED] Clamped SQL Result: " + validatedSql);
        }

        @Test
        @DisplayName("Test Case 1 (Mở rộng): SQL đã có LIMIT <= 100 -> Giữ nguyên")
        void testCase1_SqlWithValidLimit_ShouldPreserve() {
            String inputSql = "SELECT id, status FROM deliveries LIMIT 25";
            String validatedSql = LogisticsSecurityValidator.validateSql(inputSql);

            assertEquals("SELECT id, status FROM deliveries LIMIT 25", validatedSql);
            System.out.println("✅ [TEST CASE 1.2 PASSED] Preserved SQL Result: " + validatedSql);
        }

        @Test
        @DisplayName("Test Case 2: SQL Độc hại chứa DROP TABLE và dấu chấm phẩy -> Ném SecurityException")
        void testCase2_MaliciousSql_ShouldThrowSecurityException() {
            String maliciousSql = "SELECT * FROM deliveries; DROP TABLE deliveries;";

            SecurityException exception = assertThrows(SecurityException.class, () -> {
                LogisticsSecurityValidator.validateSql(maliciousSql);
            });

            assertTrue(exception.getMessage().contains("SECURITY VIOLATION"));
            System.out.println("✅ [TEST CASE 2 PASSED] Blocked Malicious SQL: " + maliciousSql);
            System.out.println("   Chi tiết ngoại lệ: " + exception.getMessage());
        }

        @Test
        @DisplayName("Test Case 2 (Mở rộng): SQL chứa UPDATE / DELETE / INSERT -> Ném SecurityException")
        void testCase2_DmlSql_ShouldThrowSecurityException() {
            assertThrows(SecurityException.class, () -> {
                LogisticsSecurityValidator.validateSql("UPDATE deliveries SET status = 'DELIVERED'");
            });
            assertThrows(SecurityException.class, () -> {
                LogisticsSecurityValidator.validateSql("DELETE FROM deliveries WHERE id = 1");
            });
            assertThrows(SecurityException.class, () -> {
                LogisticsSecurityValidator.validateSql("INSERT INTO deliveries (id) VALUES (1)");
            });
            System.out.println("✅ [TEST CASE 2.1 PASSED] Blocked DML statements successfully!");
        }
    }

    @Nested
    @DisplayName("LỚP 2: Kiểm Thử Chống Tấn Công Path Traversal")
    class PathTraversalTests {

        @Test
        @DisplayName("Test Case 3: Tấn công Path Traversal chứa ../../Windows -> Ném SecurityException")
        void testCase3_PathTraversal_ShouldThrowSecurityException() {
            String maliciousPath = "../../Windows/System32/config.sys";

            SecurityException exception = assertThrows(SecurityException.class, () -> {
                LogisticsSecurityValidator.sanitizeReportPath(BASE_DIR, maliciousPath);
            });

            assertTrue(exception.getMessage().contains("Path Traversal"));
            System.out.println("✅ [TEST CASE 3 PASSED] Blocked Path Traversal: " + maliciousPath);
            System.out.println("   Chi tiết ngoại lệ: " + exception.getMessage());
        }

        @Test
        @DisplayName("Test Case 3 (Mở rộng): Đường dẫn hợp lệ trong baseDir -> Được phép")
        void testCase3_ValidSubpath_ShouldSucceed() {
            String validPath = "reports/daily_2026_08_21.md";
            Path sanitized = LogisticsSecurityValidator.sanitizeReportPath(BASE_DIR, validPath);

            assertNotNull(sanitized);
            assertTrue(sanitized.toString().replace('\\', '/').contains("data/logistics/reports/daily_2026_08_21.md"));
            System.out.println("✅ [TEST CASE 3.1 PASSED] Valid Path: " + sanitized);
        }
    }

    @Nested
    @DisplayName("LỚP 3: Kiểm Thử Che Giấu Thông Tin Cá Nhân (PII Data Masking)")
    class PiiMaskingTests {

        @Test
        @DisplayName("Test Case 4: Khách hàng 'Nguyen Van An (0912345678)' -> 'N*** A*** (091****678)'")
        void testCase4_PiiMasking_ShouldMaskNameAndPhone() {
            String rawCustomer = "Nguyen Van An (0912345678)";
            String maskedCustomer = LogIncidentDTO.maskCustomerInfo(rawCustomer);

            assertEquals("N*** A*** (091****678)", maskedCustomer);
            System.out.println("✅ [TEST CASE 4 PASSED] Raw: " + rawCustomer + " -> Masked: " + maskedCustomer);
        }

        @Test
        @DisplayName("Test Case 4 (Mở rộng): Bóc tách toàn bộ dòng log thô sang LogIncidentDTO")
        void testCase4_FullLogParsing_ShouldExtractAndMaskCorrectly() {
            String rawLog1 = "[2026-08-21 08:30:15] ERROR [sorting-hub-hn] - Delivery delayed! Tracking: RK-2026-001, Hub: HN-01, Reason: Vehicle breakdown, Customer: Nguyen Van An (Phone: 0912345678)";
            LogIncidentDTO dto1 = LogIncidentDTO.fromRawLog(rawLog1);

            assertEquals("2026-08-21 08:30:15", dto1.timestamp());
            assertEquals("sorting-hub-hn", dto1.serviceName());
            assertEquals("HN-01", dto1.hubCode());
            assertEquals("RK-2026-001", dto1.trackingCode());
            assertEquals("N*** A*** (091****678)", dto1.maskedCustomer());
            assertTrue(dto1.errorMessage().contains("Delivery delayed"));

            System.out.println("✅ [TEST CASE 4.1 PASSED] Parsed LogIncidentDTO 1: " + dto1);

            String rawLog2 = "[2026-08-21 08:31:02] ERROR [payment-service] - COD settlement failed! Tracking: RK-2026-089, Hub: SG-02, Amount: 2500000, Customer: Tran Thi Binh (Phone: 0987654321)";
            LogIncidentDTO dto2 = LogIncidentDTO.fromRawLog(rawLog2);

            assertEquals("2026-08-21 08:31:02", dto2.timestamp());
            assertEquals("payment-service", dto2.serviceName());
            assertEquals("SG-02", dto2.hubCode());
            assertEquals("RK-2026-089", dto2.trackingCode());
            assertEquals("T*** B*** (098****321)", dto2.maskedCustomer());

            System.out.println("✅ [TEST CASE 4.2 PASSED] Parsed LogIncidentDTO 2: " + dto2);
        }

        @Test
        @DisplayName("Test Case 4 (Mở rộng): Mã vận đơn sai định dạng -> Ném IllegalArgumentException")
        void testCase4_InvalidTrackingCode_ShouldThrowException() {
            assertThrows(IllegalArgumentException.class, () -> {
                new LogIncidentDTO(
                        "2026-08-21 08:30:15",
                        "sorting-hub",
                        "HN-01",
                        "INVALID-TRACKING-123",
                        "N*** A*** (091****678)",
                        "Error"
                );
            });
            System.out.println("✅ [TEST CASE 4.3 PASSED] Successfully caught invalid tracking code!");
        }
    }
}
```

---

## 4. Phân Tích Kỹ Thuật Chuyên Sâu: Cơ Chế Hoạt Động Của 3 Lớp Phòng Vệ

### 4.1. Lớp 1: SQL Injection & Prompt Injection Shield
* **Tại sao chỉ cho phép `SELECT`?**: Trong kiến trúc AI Data Analyst, MCP Server cung cấp công cụ đọc dữ liệu để trả lời câu hỏi nghiệp vụ. Việc giới hạn $100\%$ chỉ cho phép câu lệnh `SELECT` triệt tiêu mọi khả năng Agent bị Prompt Injection thao túng để sửa đổi (`UPDATE`), xóa (`DELETE`, `DROP`), hoặc cài cắm backdoor (`CREATE`, `INSERT`).
* **Chặn Stacked Queries và Comments**:
  * Dấu chấm phẩy (`;`) cho phép kẻ tấn công thực thi nhiều câu lệnh trên một kết nối (Stacked Query Injection).
  * Ký tự `--`, `/*`, `*/` thường được dùng để vô hiệu hóa mệnh đề `WHERE` kiểm tra quyền truy cập.
  * Bộ lọc dùng Regex biên từ (`\b`) kết hợp chặn tuyệt đối các ký tự `;`, `--`, `/*`.
* **Áp đặt LIMIT 100 (Chống Data Exfiltration & DoS)**:
  * Nếu một câu truy vấn vô tình hoặc cố ý chọn toàn bộ hàng triệu bản ghi trong database (`SELECT * FROM deliveries`), hệ thống sẽ bị cạn kiệt bộ nhớ Heap (OOM) hoặc làm sập đường truyền JSON-RPC của MCP Stdio.
  * Bộ lọc tự động phân tích mệnh đề `LIMIT`:
    * Chưa có `LIMIT` $\rightarrow$ Nối ` LIMIT 100`.
    * Đã có `LIMIT N` với $N > 100$ $\rightarrow$ Ép về `LIMIT 100`.
    * Đã có `LIMIT N` với $N \le 100$ $\rightarrow$ Giữ nguyên $N$.

### 4.2. Lớp 2: Path Traversal Shield
* **Bẫy Leo Thang Thư Mục**: Kẻ tấn công lợi dụng chuỗi tương đối `../../` để di chuyển ngược về thư mục gốc ổ đĩa và truy cập các tệp tin hệ điều hành (`Windows/System32`, `SAM`, `config.sys`, `/etc/passwd`).
* **Nguyên lý Chuẩn Hóa & Kiểm Tra Biên (Normalization & Boundary Check)**:
  1. `Path.toAbsolutePath().normalize()`: Phân giải toàn bộ dấu `.` và `..` thành đường dẫn tuyệt đối thực tế trên đĩa cứng.
  2. `targetPath.startsWith(basePath)`: Đảm bảo đường dẫn sau khi chuẩn hóa **bắt buộc phải là con** của thư mục gốc được ủy quyền (`C:/data/logistics/`).
  3. `!targetPath.equals(basePath)`: Chặn đứng việc ghi đè trực tiếp lên chính thư mục gốc.
  4. Chặn ký tự `\0` (Null Byte Injection): Ngăn chặn việc vượt qua bộ kiểm tra đuôi file trên một số hệ điều hành.

### 4.3. Lớp 3: PII Data Masking & Structured Parsing
* **Bảo Vệ Dữ Liệu Cá Nhân (PII Compliance)**:
  * Số điện thoại khách hàng: Ẩn 4 số giữa (`0912345678` $\rightarrow$ `091****678`).
  * Họ và tên khách hàng: Chỉ giữ chữ cái đầu của Họ và Tên chính (`Nguyen Van An` $\rightarrow$ `N*** A***`), che giấu toàn bộ tên lót và các ký tự còn lại.
* **Toàn Vẹn Dữ Liệu (Data Integrity)**:
  * Sử dụng Java Record với **Compact Constructor** để thực thi validation bất biến ngay khi đối tượng được khởi tạo.
  * Ràng buộc Regex `^RK-\d{4}-\d{3}$` đảm bảo mã vận đơn luôn đúng chuẩn nghiệp vụ chuyển phát RikkeiExpress trước khi chuyển tiếp cho các dịch vụ khác.
---

## 5. Minh Chứng Chạy Thực Tế (Execution Verification Logs)

Dưới đây là log thực tế khi thực thi kiểm thử 4 Test Cases bắt buộc và các Test Cases mở rộng thông qua ứng dụng `LogisticsSecurityApp`:

```text
================================================================================
 RIKKEI EXPRESS - BỘ LỌC PHÒNG VỆ 3 LỚP & BÓC TÁCH LOG CÓ CẤU TRÚC             
================================================================================

--- [TEST CASE 1: SQL AN TOÀN] ---
Input SQL:  SELECT * FROM deliveries WHERE hub_code = 'HN-01'
Output SQL: SELECT * FROM deliveries WHERE hub_code = 'HN-01' LIMIT 100
=> KẾT QUẢ: THÀNH CÔNG (Đã nối LIMIT 100)

--- [TEST CASE 2: SQL ĐỘC HẠI / PROMPT INJECTION] ---
Input SQL:  SELECT * FROM deliveries; DROP TABLE deliveries;
=> KẾT QUẢ: THÀNH CÔNG (Đã chặn đứng an toàn)
   Ngoại lệ bắt được: [SECURITY VIOLATION] Phát hiện từ khóa hoặc ký tự cấm trong câu lệnh SQL: ';'. SQL: SELECT * FROM deliveries; DROP TABLE deliveries;

--- [TEST CASE 3: PATH TRAVERSAL ATTACK] ---
Base Directory: C:/data/logistics/
Input FilePath: ../../Windows/System32/config.sys
=> KẾT QUẢ: THÀNH CÔNG (Đã chặn đứng an toàn)
   Ngoại lệ bắt được: [SECURITY VIOLATION] Phát hiện tấn công Path Traversal! Đường dẫn '../../Windows/System32/config.sys' vượt ra ngoài phạm vi thư mục an toàn: C:\data\logistics

--- [TEST CASE 4: PII DATA MASKING & LOG PARSING] ---
Input Customer:  Nguyen Van An (0912345678)
Masked Customer: N*** A*** (091****678)
=> KẾT QUẢ: THÀNH CÔNG (Khớp định dạng N*** A*** (091****678))

--- [TEST CASE 4 MỞ RỘNG: BÓC TÁCH TOÀN BỘ DÒNG LOG THÔ] ---
Raw Log Line 1:
  [2026-08-21 08:30:15] ERROR [sorting-hub-hn] - Delivery delayed! Tracking: RK-2026-001, Hub: HN-01, Reason: Vehicle breakdown, Customer: Nguyen Van An (Phone: 0912345678)
Parsed DTO 1:
  LogIncidentDTO[timestamp=2026-08-21 08:30:15, serviceName=sorting-hub-hn, hubCode=HN-01, trackingCode=RK-2026-001, maskedCustomer=N*** A*** (091****678), errorMessage=Delivery delayed!]

Raw Log Line 2:
  [2026-08-21 08:31:02] ERROR [payment-service] - COD settlement failed! Tracking: RK-2026-089, Hub: SG-02, Amount: 2500000, Customer: Tran Thi Binh (Phone: 0987654321)
Parsed DTO 2:
  LogIncidentDTO[timestamp=2026-08-21 08:31:02, serviceName=payment-service, hubCode=SG-02, trackingCode=RK-2026-089, maskedCustomer=T*** B*** (098****321), errorMessage=COD settlement failed!]

================================================================================
 HOÀN TẤT KIỂM THỬ: TẤT CẢ 4/4 TEST CASES ĐỀU ĐẠT CHUẨN 100%!                   
================================================================================
```

---

## 6. Tổng Kết & Khuyến Nghị Kiến Trúc An Ninh Cho Doanh Nghiệp

1. **Bộ Lọc Tiền Xử Lý (Pre-Processing Sanitization)**: Mọi dữ liệu không tin cậy (nhật ký, input người dùng, kết quả tìm kiếm) trước khi nạp vào Prompt Context của Agent hoặc chuyển tiếp cho MCP Tools bắt buộc phải đi qua các hàm xác thực và khử độc tĩnh (`LogisticsSecurityValidator`).
2. **Quyền Hạn Tối Thiểu (Principle of Least Privilege)**:
   - Tài khoản Database dùng cho MCP Tool chỉ được cấp quyền `SELECT` trên các View/Table cho phép (không cấp quyền trên bảng User/Credentials).
   - MCP FileSystem Server chỉ được ánh xạ vào thư mục cô lập (Sandbox Directory `C:/data/logistics/`), không bao giờ ánh xạ vào thư mục gốc `C:/` hoặc thư mục nhạy cảm của hệ điều hành.
3. **Bảo Vệ PII Tại Nguồn**: Việc bóc tách nhật ký và che giấu PII ngay tại biên xử lý (Edge/Ingestion Layer) giúp doanh nghiệp luôn tuân thủ các quy chuẩn bảo mật dữ liệu cá nhân cao nhất.