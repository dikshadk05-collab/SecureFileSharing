package com.filesharing;

import java.sql.*;
import java.util.*;
import jakarta.servlet.http.HttpServletRequest;

public class Util {
    /** Encrypted files are stored here (outside the web folder, so they can't be fetched by URL). */
    public static final String STORAGE_DIR = System.getProperty("user.home") + "/filesharing_storage";

    public static String param(HttpServletRequest req, String name) {
        String v = req.getParameter(name);
        return v == null ? "" : v.trim();
    }

    /** Escapes text before printing it in HTML (prevents XSS). */
    public static String esc(Object o) {
        if (o == null) return "";
        return o.toString().replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;").replace("'", "&#39;");
    }

    public static boolean truthy(Object o) {
        String s = String.valueOf(o);
        return "1".equals(s) || "true".equalsIgnoreCase(s);
    }

    public static List<Map<String, Object>> rows(ResultSet rs) throws SQLException {
        List<Map<String, Object>> list = new ArrayList<>();
        ResultSetMetaData md = rs.getMetaData();
        while (rs.next()) {
            Map<String, Object> m = new HashMap<>();
            for (int i = 1; i <= md.getColumnCount(); i++) m.put(md.getColumnLabel(i), rs.getObject(i));
            list.add(m);
        }
        return list;
    }

    /** Writes one row to the audit log. */
    public static void log(Connection c, Integer userId, Integer fileId, String action, String ip)
            throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(
                "INSERT INTO activity_log(user_id, file_id, action, ip_address) VALUES(?,?,?,?)")) {
            ps.setObject(1, userId, Types.INTEGER);
            ps.setObject(2, fileId, Types.INTEGER);
            ps.setString(3, action);
            ps.setString(4, ip);
            ps.executeUpdate();
        }
    }

    /** The core rule: does this user hold an unexpired, non-revoked permission for this file? */
    public static boolean hasValidAccess(Connection c, int userId, int fileId) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(
                "SELECT 1 FROM access_permission WHERE file_id=? AND user_id=? AND status='ACTIVE' "
                + "AND access_start <= NOW() AND access_end > NOW()")) {
            ps.setInt(1, fileId);
            ps.setInt(2, userId);
            try (ResultSet rs = ps.executeQuery()) { return rs.next(); }
        }
    }
}
