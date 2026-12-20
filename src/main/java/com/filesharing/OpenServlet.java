package com.filesharing;

import java.io.IOException;
import java.io.InputStream;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.sql.*;
import java.util.Arrays;
import jakarta.servlet.ServletException;
import jakarta.servlet.annotation.MultipartConfig;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.*;

/**
 * Opens a downloaded .sfs file. Order of checks:
 *   1. is it a file made by this system?   2. is the access time still running (or is this the owner)?
 *   3. too many wrong passwords recently?  4. is it the user's own login password?   5. decrypt with the server-held key.
 * After the access time ends step 2 fails, so even the correct password cannot open the file.
 */
@WebServlet("/open")
@MultipartConfig(maxFileSize = 25L * 1024 * 1024)
public class OpenServlet extends HttpServlet {
    protected void doPost(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {
        int uid = (Integer) req.getSession().getAttribute("userId");
        Part part = req.getPart("file");
        String password = Util.param(req, "password");
        if (part == null || part.getSize() == 0 || password.isEmpty()) {
            back(resp, "Choose the downloaded .sfs file and enter your login password."); return;
        }
        byte[] blob;
        try (InputStream in = part.getInputStream()) { blob = in.readAllBytes(); }
        if (blob.length < 8 + 12 + 16 || blob[0] != 'S' || blob[1] != 'F' || blob[2] != 'S' || blob[3] != '1') {
            back(resp, "This is not a file downloaded from this system."); return;
        }
        int fileId = ByteBuffer.wrap(blob, 4, 4).getInt();

        try (Connection c = DBUtil.getConnection()) {
            int ownerId; String fileName, wrappedKey;
            try (PreparedStatement ps = c.prepareStatement(
                    "SELECT owner_id, file_name, encrypted_key FROM files "
                    + "WHERE file_id=? AND status='ACTIVE'")) {
                ps.setInt(1, fileId);
                try (ResultSet rs = ps.executeQuery()) {
                    if (!rs.next()) { back(resp, "This file no longer exists."); return; }
                    ownerId = rs.getInt(1); fileName = rs.getString(2);
                    wrappedKey = rs.getString(3);
                }
            }
            // 2. Access time
            if (ownerId != uid && !Util.hasValidAccess(c, uid, fileId)) {
                Util.log(c, uid, fileId, "OPEN_DENIED_EXPIRED", req.getRemoteAddr());
                back(resp, "Your access time is over. This file can't be opened until the owner approves a new request.");
                return;
            }
            // 3. Brute-force limit: 5 wrong passwords in 10 minutes
            try (PreparedStatement ps = c.prepareStatement(
                    "SELECT COUNT(*) FROM activity_log WHERE user_id=? AND file_id=? AND action='OPEN_FAILED' "
                    + "AND logged_at > NOW() - INTERVAL 10 MINUTE")) {
                ps.setInt(1, uid); ps.setInt(2, fileId);
                try (ResultSet rs = ps.executeQuery()) {
                    rs.next();
                    if (rs.getInt(1) >= 5) { back(resp, "Too many wrong passwords. Try again in 10 minutes."); return; }
                }
            }
            // 4. The user's own login password (re-authentication)
            String pwHash;
            try (PreparedStatement ps = c.prepareStatement("SELECT password_hash FROM users WHERE user_id=?")) {
                ps.setInt(1, uid);
                try (ResultSet rs = ps.executeQuery()) { rs.next(); pwHash = rs.getString(1); }
            }
            if (!PasswordUtil.verify(password, pwHash)) {
                Util.log(c, uid, fileId, "OPEN_FAILED", req.getRemoteAddr());
                back(resp, "Wrong password. Enter your own login password."); return;
            }
            // 5. Decrypt (the key never leaves the server)
            byte[] plain;
            try {
                plain = CryptoUtil.decrypt(Arrays.copyOfRange(blob, 8, blob.length), CryptoUtil.unwrapKey(wrappedKey));
            } catch (GeneralSecurityException e) {
                back(resp, "The file is damaged or has been changed."); return;
            }
            Util.log(c, uid, fileId, "OPEN", req.getRemoteAddr());
            resp.setContentType("application/octet-stream");
            resp.setHeader("X-Content-Type-Options", "nosniff");
            resp.setHeader("Content-Disposition", "attachment; filename*=UTF-8''"
                    + URLEncoder.encode(fileName, "UTF-8").replace("+", "%20"));
            resp.setContentLength(plain.length);
            resp.getOutputStream().write(plain);
        } catch (SQLException e) {
            throw new ServletException(e);
        } catch (Exception e) {
            throw new ServletException("Could not open file", e);
        }
    }

    private void back(HttpServletResponse resp, String msg) throws IOException {
        resp.sendRedirect("dashboard?error=" + URLEncoder.encode(msg, "UTF-8"));
    }
}
