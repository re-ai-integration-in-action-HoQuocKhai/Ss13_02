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