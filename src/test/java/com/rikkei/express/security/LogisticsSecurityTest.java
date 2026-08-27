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
            assertTrue(dto1.errorMessage().contains("Vehicle breakdown"));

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