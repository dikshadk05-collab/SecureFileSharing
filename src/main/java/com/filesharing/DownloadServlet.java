package com.filesharing;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.file.*;
import java.sql.*;
import jakarta.servlet.ServletException;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.*;

/**
 * Owner: gets the original file back.
 * Recipient: gets the ENCRYPTED file (.sfs) only. The key never leaves the server, so the copy is
 * unreadable until it is opened through the "Open a downloaded file" form - which checks the file
 * password AND that the access time has not run out.
 */
@WebServlet("/download")
public class DownloadServlet extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {
        int uid = (Integer) req.getSession().getAttribute("userId");
        int fileId;
        try { fileId = Integer.parseInt(Util.param(req, "id")); }
        catch (NumberFormatException e) { resp.sendError(400); return; }

        try (Connection c = DBUtil.getConnection();
             PreparedStatement ps = c.prepareStatement(
                     "SELECT owner_id, file_name, file_path, encrypted_key FROM files "
                     + "WHERE file_id=? AND status='ACTIVE'")) {
            ps.setInt(1, fileId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) { resp.sendError(404); return; }

                boolean isOwner = rs.getInt("owner_id") == uid;
                if (!isOwner && !Util.hasValidAccess(c, uid, fileId)) {
                    Util.log(c, uid, fileId, "DOWNLOAD_DENIED", req.getRemoteAddr());
                    resp.sendError(403, "Your access time is over or was never granted.");
                    return;
                }

                byte[] encrypted = Files.readAllBytes(Paths.get(rs.getString("file_path")));
                String name = rs.getString("file_name");
                byte[] out;
                if (isOwner) {
                    out = CryptoUtil.decrypt(encrypted, CryptoUtil.unwrapKey(rs.getString("encrypted_key")));
                    Util.log(c, uid, fileId, "OWNER_DOWNLOAD", req.getRemoteAddr());
                } else {
                    // Container = "SFS1" + file id (4 bytes) + encrypted data
                    out = ByteBuffer.allocate(8 + encrypted.length)
                            .put(new byte[]{'S', 'F', 'S', '1'}).putInt(fileId).put(encrypted).array();
                    name = name + ".sfs";
                    Util.log(c, uid, fileId, "DOWNLOAD_ENCRYPTED", req.getRemoteAddr());
                }

                resp.setContentType("application/octet-stream");
                resp.setHeader("X-Content-Type-Options", "nosniff");
                resp.setHeader("Content-Disposition", "attachment; filename*=UTF-8''"
                        + URLEncoder.encode(name, "UTF-8").replace("+", "%20"));
                resp.setContentLength(out.length);
                resp.getOutputStream().write(out);
            }
        } catch (SQLException e) {
            throw new ServletException(e);
        } catch (Exception e) {
            throw new ServletException("Could not process file", e);
        }
    }
}
