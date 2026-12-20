package com.filesharing;

import java.io.IOException;
import java.io.InputStream;
import java.net.URLEncoder;
import java.nio.file.*;
import java.security.MessageDigest;
import java.sql.*;
import java.util.UUID;
import javax.crypto.SecretKey;
import jakarta.servlet.ServletException;
import jakarta.servlet.annotation.MultipartConfig;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.*;

/** Owner uploads a file, picks a registered recipient and how many hours the access lasts. */
@WebServlet("/upload")
@MultipartConfig(maxFileSize = 20L * 1024 * 1024)
public class UploadServlet extends HttpServlet {
    protected void doPost(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {
        int ownerId = (Integer) req.getSession().getAttribute("userId");
        String recipientEmail = Util.param(req, "recipient").toLowerCase();
        Part part = req.getPart("file");

        int minutes;
        try { minutes = Integer.parseInt(Util.param(req, "minutes")); } catch (NumberFormatException e) { minutes = 0; }
        if (part == null || part.getSize() == 0 || minutes < 1 || minutes > 525600) {
            back(resp, "Choose a file and an access time between 1 and 525600 minutes.");
            return;
        }

        Path stored = null;
        try (Connection c = DBUtil.getConnection()) {
            // The recipient must be a registered user other than the owner.
            Integer recipientId = null;
            try (PreparedStatement ps = c.prepareStatement(
                    "SELECT user_id FROM users WHERE email=? AND status='ACTIVE'")) {
                ps.setString(1, recipientEmail);
                try (ResultSet rs = ps.executeQuery()) { if (rs.next()) recipientId = rs.getInt(1); }
            }
            if (recipientId == null || recipientId == ownerId) {
                back(resp, "Recipient must be another registered user.");
                return;
            }

            byte[] data;
            try (InputStream in = part.getInputStream()) { data = in.readAllBytes(); }
            SecretKey fileKey = CryptoUtil.newFileKey();
            byte[] encrypted = CryptoUtil.encrypt(data, fileKey);

            Files.createDirectories(Paths.get(Util.STORAGE_DIR));
            stored = Paths.get(Util.STORAGE_DIR, UUID.randomUUID() + ".enc");
            Files.write(stored, encrypted);

            StringBuilder hex = new StringBuilder();
            for (byte b : MessageDigest.getInstance("SHA-256").digest(data)) hex.append(String.format("%02x", b));
            String fileName = Paths.get(part.getSubmittedFileName()).getFileName().toString();

            c.setAutoCommit(false);
            int fileId;
            try (PreparedStatement ps = c.prepareStatement(
                    "INSERT INTO files(owner_id, file_name, file_type, file_size, file_path, encrypted_key, checksum) "
                    + "VALUES(?,?,?,?,?,?,?)", Statement.RETURN_GENERATED_KEYS)) {
                ps.setInt(1, ownerId);
                ps.setString(2, fileName);
                ps.setString(3, part.getContentType());
                ps.setLong(4, data.length);
                ps.setString(5, stored.toString());
                ps.setString(6, CryptoUtil.wrapKey(fileKey));
                ps.setString(7, hex.toString());
                ps.executeUpdate();
                try (ResultSet k = ps.getGeneratedKeys()) { k.next(); fileId = k.getInt(1); }
            }
            try (PreparedStatement ps = c.prepareStatement(
                    "INSERT INTO access_permission(file_id, user_id, access_start, access_end) "
                    + "VALUES(?,?,NOW(),DATE_ADD(NOW(), INTERVAL ? MINUTE))")) {
                ps.setInt(1, fileId);
                ps.setInt(2, recipientId);
                ps.setInt(3, minutes);
                ps.executeUpdate();
            }
            Util.log(c, ownerId, fileId, "UPLOAD_AND_SHARE", req.getRemoteAddr());
            c.commit();
            resp.sendRedirect("dashboard");
        } catch (Exception e) {
            if (stored != null) Files.deleteIfExists(stored);   // don't leave orphan files behind
            throw new ServletException(e);
        }
    }

    private void back(HttpServletResponse resp, String msg) throws IOException {
        resp.sendRedirect("dashboard?error=" + URLEncoder.encode(msg, "UTF-8"));
    }
}
