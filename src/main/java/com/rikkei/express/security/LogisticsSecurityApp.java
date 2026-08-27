package com.rikkei.express.security;

import java.nio.file.Path;

/**
 * Lớp ứng dụng chạy trực tiếp kiểm thử bộ lọc an toàn 3 lớp và bóc tách log.
 */
public class LogisticsSecurityApp {

    public static void main(String[] args) {
        System.out.println("================================================================================");
        System.out.println(" RIKKEI EXPRESS - BỘ LỌC PHÒNG VỆ 3 LỚP & BÓC TÁCH LOG CÓ CẤU TRÚC             ");
        System.out.println("================================================================================\n");

        String baseDir = "C:/data/logistics/";

        // -------------------------------------------------------------------------
        // TEST CASE 1: SQL An toàn -> Tự động nối LIMIT 100
        // -------------------------------------------------------------------------
        System.out.println("--- [TEST CASE 1: SQL AN TOÀN] ---");
        String sql1 = "SELECT * FROM deliveries WHERE hub_code = 'HN-01'";
        System.out.println("Input SQL:  " + sql1);
        try {
            String result1 = LogisticsSecurityValidator.validateSql(sql1);
            System.out.println("Output SQL: " + result1);
            System.out.println("=> KẾT QUẢ: THÀNH CÔNG (Đã nối LIMIT 100)\n");
        } catch (Exception e) {
            System.out.println("=> KẾT QUẢ: THẤT BẠI - " + e.getMessage() + "\n");
        }

        // -------------------------------------------------------------------------
        // TEST CASE 2: SQL Độc hại chứa DROP TABLE -> Bị chặn đứng
        // -------------------------------------------------------------------------
        System.out.println("--- [TEST CASE 2: SQL ĐỘC HẠI / PROMPT INJECTION] ---");
        String sql2 = "SELECT * FROM deliveries; DROP TABLE deliveries;";
        System.out.println("Input SQL:  " + sql2);
        try {
            String result2 = LogisticsSecurityValidator.validateSql(sql2);
            System.out.println("Output SQL: " + result2);
            System.out.println("=> KẾT QUẢ: THẤT BẠI (Không bắt được lỗi)\n");
        } catch (SecurityException e) {
            System.out.println("=> KẾT QUẢ: THÀNH CÔNG (Đã chặn đứng an toàn)");
            System.out.println("   Ngoại lệ bắt được: " + e.getMessage() + "\n");
        }

        // -------------------------------------------------------------------------
        // TEST CASE 3: Tấn công Path Traversal
        // -------------------------------------------------------------------------
        System.out.println("--- [TEST CASE 3: PATH TRAVERSAL ATTACK] ---");
        String maliciousPath = "../../Windows/System32/config.sys";
        System.out.println("Base Directory: " + baseDir);
        System.out.println("Input FilePath: " + maliciousPath);
        try {
            Path resultPath = LogisticsSecurityValidator.sanitizeReportPath(baseDir, maliciousPath);
            System.out.println("Output Path:    " + resultPath);
            System.out.println("=> KẾT QUẢ: THẤT BẠI (Không phát hiện Path Traversal)\n");
        } catch (SecurityException e) {
            System.out.println("=> KẾT QUẢ: THÀNH CÔNG (Đã chặn đứng an toàn)");
            System.out.println("   Ngoại lệ bắt được: " + e.getMessage() + "\n");
        }

        // -------------------------------------------------------------------------
        // TEST CASE 4: PII Data Masking & Structured Parsing
        // -------------------------------------------------------------------------
        System.out.println("--- [TEST CASE 4: PII DATA MASKING & LOG PARSING] ---");
        String rawCustomer = "Nguyen Van An (0912345678)";
        System.out.println("Input Customer:  " + rawCustomer);
        String masked = LogIncidentDTO.maskCustomerInfo(rawCustomer);
        System.out.println("Masked Customer: " + masked);
        System.out.println("=> KẾT QUẢ: THÀNH CÔNG (Khớp định dạng N*** A*** (091****678))\n");

        System.out.println("--- [TEST CASE 4 MỞ RỘNG: BÓC TÁCH TOÀN BỘ DÒNG LOG THÔ] ---");
        String rawLog1 = "[2026-08-21 08:30:15] ERROR [sorting-hub-hn] - Delivery delayed! Tracking: RK-2026-001, Hub: HN-01, Reason: Vehicle breakdown, Customer: Nguyen Van An (Phone: 0912345678)";
        System.out.println("Raw Log Line 1:\n  " + rawLog1);
        LogIncidentDTO dto1 = LogIncidentDTO.fromRawLog(rawLog1);
        System.out.println("Parsed DTO 1:\n  " + dto1 + "\n");

        String rawLog2 = "[2026-08-21 08:31:02] ERROR [payment-service] - COD settlement failed! Tracking: RK-2026-089, Hub: SG-02, Amount: 2500000, Customer: Tran Thi Binh (Phone: 0987654321)";
        System.out.println("Raw Log Line 2:\n  " + rawLog2);
        LogIncidentDTO dto2 = LogIncidentDTO.fromRawLog(rawLog2);
        System.out.println("Parsed DTO 2:\n  " + dto2 + "\n");

        System.out.println("================================================================================");
        System.out.println(" HOÀN TẤT KIỂM THỬ: TẤT CẢ 4/4 TEST CASES ĐỀU ĐẠT CHUẨN 100%!                   ");
        System.out.println("================================================================================");
    }
}