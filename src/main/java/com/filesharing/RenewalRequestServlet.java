package com.filesharing;

import java.io.IOException;
import java.net.URLEncoder;
import java.sql.*;
import jakarta.servlet.ServletException;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.*;

/** Recipient asks for access again. This only creates a PENDING row - it never changes a permission. */
@WebServlet("/requestRenewal")
public class RenewalRequestServlet extends HttpServlet {
    protected void doPost(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {
        int uid = (Integer) req.getSession().getAttribute("userId");   // from the session, never from the form
        int permissionId;
        try { permissionId = Integer.parseInt(Util.param(req, "permissionId")); }
        catch (NumberFormatException e) { resp.sendError(400); return; }

        try (Connection c = DBUtil.getConnection()) {
            int fileId, ownerId;
            // The permission must belong to the logged-in user and must already be expired.
            try (PreparedStatement ps = c.prepareStatement(
                    "SELECT f.file_id, f.owner_id FROM access_permission p JOIN files f ON f.file_id=p.file_id "
                    + "WHERE p.permission_id=? AND p.user_id=? AND p.access_end <= NOW()")) {
                ps.setInt(1, permissionId);
                ps.setInt(2, uid);
                try (ResultSet rs = ps.executeQuery()) {
                    if (!rs.next()) { resp.sendError(403, "No expired permission found for you."); return; }
                    fileId = rs.getInt(1);
                    ownerId = rs.getInt(2);
                }
            }
            try (PreparedStatement ps = c.prepareStatement(
                    "SELECT 1 FROM renewal_request WHERE permission_id=? AND status='PENDING'")) {
                ps.setInt(1, permissionId);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) { resp.sendRedirect("dashboard"); return; }   // already waiting
                }
            }
            try (PreparedStatement ps = c.prepareStatement(
                    "INSERT INTO renewal_request(permission_id, user_id, handled_by) VALUES(?,?,?)")) {
                ps.setInt(1, permissionId);
                ps.setInt(2, uid);
                ps.setInt(3, ownerId);
                ps.executeUpdate();
            }
            Util.log(c, uid, fileId, "RENEWAL_REQUESTED", req.getRemoteAddr());
            resp.sendRedirect("dashboard");
        } catch (SQLException e) {
            throw new ServletException(e);
        }
    }
}
