package com.filesharing;

import java.io.IOException;
import java.sql.*;
import java.util.Base64;
import java.util.concurrent.ConcurrentHashMap;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.*;

/** Releases the file key only if the access time is running AND the recipient's login password is right. */
@WebServlet("/unlock")
public class UnlockServlet extends HttpServlet {
    private static final ConcurrentHashMap<Integer, long[]> FAILS = new ConcurrentHashMap<>();
    private static final long WINDOW_MS = 5 * 60 * 1000;

    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        resp.setHeader("Access-Control-Allow-Origin", "*");
        resp.setContentType("application/json; charset=UTF-8");
        int fid, pid;
        try {
            fid = Integer.parseInt(Util.param(req, "fid"));
            pid = Integer.parseInt(Util.param(req, "pid"));
        } catch (NumberFormatException e) { fail(resp, 400, "Bad request."); return; }
        String pw = req.getParameter("password") == null ? "" : req.getParameter("password");

        try (Connection c = DBUtil.getConnection()) {
            // 1. Access time - checked against the server clock on every open.
            Integer userId = null;
            try (PreparedStatement ps = c.prepareStatement(
                    "SELECT user_id FROM access_permission WHERE permission_id=? AND file_id=? "
                    + "AND status='ACTIVE' AND access_start <= NOW() AND access_end > NOW()")) {
                ps.setInt(1, pid);
                ps.setInt(2, fid);
                try (ResultSet rs = ps.executeQuery()) { if (rs.next()) userId = rs.getInt(1); }
            }
            if (userId == null) {
                fail(resp, 403, "Access ended. Log in and click 'Request access again'.");
                return;
            }
            if (locked(userId)) {
                fail(resp, 429, "Too many wrong passwords. Try again in 5 minutes.");
                return;
            }

            // 2. The recipient's own login password.
            String hash = null;
            try (PreparedStatement ps = c.prepareStatement("SELECT password_hash FROM users WHERE user_id=?")) {
                ps.setInt(1, userId);
                try (ResultSet rs = ps.executeQuery()) { if (rs.next()) hash = rs.getString(1); }
            }
            if (hash == null || !PasswordUtil.verify(pw, hash)) {
                failed(userId);
                Util.log(c, userId, fid, "DOWNLOAD_DENIED", req.getRemoteAddr());
                fail(resp, 403, "Wrong password. Use your login password.");
                return;
            }

            // 3. Release the file key.
            String wrapped = null;
            try (PreparedStatement ps = c.prepareStatement(
                    "SELECT encrypted_key FROM files WHERE file_id=? AND status='ACTIVE'")) {
                ps.setInt(1, fid);
                try (ResultSet rs = ps.executeQuery()) { if (rs.next()) wrapped = rs.getString(1); }
            }
            if (wrapped == null) { fail(resp, 404, "File not found."); return; }

            FAILS.remove(userId);
            String key = Base64.getEncoder().encodeToString(CryptoUtil.unwrapKey(wrapped).getEncoded());
            Util.log(c, userId, fid, "DOWNLOAD", req.getRemoteAddr());
            resp.getWriter().write("{\"key\":\"" + key + "\"}");
        } catch (Exception e) {
            fail(resp, 500, "Server error.");
        }
    }

    private static boolean locked(int userId) {
        long[] f = FAILS.get(userId);
        if (f == null) return false;
        if (System.currentTimeMillis() - f[1] > WINDOW_MS) { FAILS.remove(userId); return false; }
        return f[0] >= 5;
    }

    private static void failed(int userId) {
        FAILS.compute(userId, (k, f) -> {
            long now = System.currentTimeMillis();
            if (f == null || now - f[1] > WINDOW_MS) return new long[]{1, now};
            f[0]++;
            return f;
        });
    }

    private void fail(HttpServletResponse resp, int code, String msg) throws IOException {
        resp.setStatus(code);
        resp.getWriter().write("{\"error\":\"" + msg + "\"}");
    }
}