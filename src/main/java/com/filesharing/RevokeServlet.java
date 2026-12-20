package com.filesharing;

import java.io.IOException;
import java.sql.*;
import jakarta.servlet.ServletException;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.*;

/** Owner ends a recipient's access immediately. */
@WebServlet("/revoke")
public class RevokeServlet extends HttpServlet {
    protected void doPost(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {
        int ownerId = (Integer) req.getSession().getAttribute("userId");
        int permissionId;
        try { permissionId = Integer.parseInt(Util.param(req, "permissionId")); }
        catch (NumberFormatException e) { resp.sendError(400); return; }

        try (Connection c = DBUtil.getConnection()) {
            Integer fileId = null;
            // Only the owner of the file can revoke, and only while the access is still running.
            try (PreparedStatement ps = c.prepareStatement(
                    "SELECT p.file_id FROM access_permission p JOIN files f ON f.file_id=p.file_id "
                    + "WHERE p.permission_id=? AND f.owner_id=? AND p.access_end > NOW()")) {
                ps.setInt(1, permissionId);
                ps.setInt(2, ownerId);
                try (ResultSet rs = ps.executeQuery()) { if (rs.next()) fileId = rs.getInt(1); }
            }
            if (fileId == null) { resp.sendError(403, "Not your file, or access already ended."); return; }

            try (PreparedStatement ps = c.prepareStatement(
                    "UPDATE access_permission SET access_end=NOW() WHERE permission_id=?")) {
                ps.setInt(1, permissionId);
                ps.executeUpdate();
            }
            try { Util.log(c, ownerId, fileId, "ACCESS_REVOKED", req.getRemoteAddr()); }
            catch (SQLException ignore) { /* activity_log.action may be an ENUM without this value */ }
            resp.sendRedirect("dashboard");
        } catch (SQLException e) {
            throw new ServletException(e);
        }
    }
}